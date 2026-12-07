---
phase: 5
title: "WireGuard engine"
status: completed
priority: P1
effort: "8h"
dependencies: [4]
---

# Phase 5: WireGuard engine

## Goal
`vpn-wireguard` implements `vpn_core::VpnEngine` with boringtun's sans-IO `noise::Tunn` over a tokio UDP socket: handshake, encapsulation, crypto-key routing checks, a 250 ms timer driver, re-handshake on expiry, bounded queues and clean cancellation, proven against an in-process boringtun peer over loopback.

## Context
- ADR 0002. boringtun 0.7.1 API verified in registry source on 2026-12-07:
  - `boringtun::noise::Tunn::new(static_private: x25519::StaticSecret, peer_static_public: x25519::PublicKey, preshared_key: Option<[u8; 32]>, persistent_keepalive: Option<u16>, index: u32, rate_limiter: Option<Arc<RateLimiter>>) -> Tunn` (index is shifted `<< 8` internally: pass a random value `& 0x00FF_FFFF`).
  - `encapsulate(&mut self, src: &[u8], dst: &mut [u8]) -> TunnResult` — panics if `dst.len() < src.len() + 32` or `< 148`.
  - `decapsulate(&mut self, src_addr: Option<IpAddr>, datagram: &[u8], dst: &mut [u8]) -> TunnResult` — after `WriteToNetwork`, call again with an empty datagram until `Done`.
  - `update_timers(&mut self, dst: &mut [u8]) -> TunnResult`; `format_handshake_initiation(&mut self, dst, force_resend: bool) -> TunnResult`; `time_since_last_handshake() -> Option<Duration>`; `stats() -> (Option<Duration>, usize, usize, f32, Option<u32>)`.
  - `enum TunnResult<'a> { Done, Err(WireGuardError), WriteToNetwork(&'a mut [u8]), WriteToTunnelV4(&'a mut [u8], Ipv4Addr), WriteToTunnelV6(&'a mut [u8], Ipv6Addr) }`; `WireGuardError::ConnectionExpired` exists.
  - Key types: use the re-export `boringtun::x25519::{StaticSecret, PublicKey}` (x25519-dalek 2.0.1). Do NOT add x25519-dalek as a direct dependency.
  - boringtun reads its own clock: `tokio::time::pause()` cannot fake rekeys. Rekey after 120 s, reject after 180 s.
- Kongming driver rules: one task owns `Tunn` + `UdpSocket` (no mutex); never `.await` a bounded channel send in a select arm (use `try_send`, count drops); treat `ConnectionExpired` as state.
<!-- Red Team: ConnectionExpired contract - 2026-12-07 -->
<!-- Advice checkpoint: boringtun expiry and rekey timers - 2026-12-07 -->
- `ConnectionExpired` contract (phase 7 asserts exactly this): when `update_timers` returns `Err(WireGuardError::ConnectionExpired)` (boringtun: no successful handshake for 540 s, i.e. `REJECT_AFTER_TIME * 3`; it also returns it after 90 s of unanswered handshake retries (REKEY_ATTEMPT_TIME), and it re-handshakes on its own 120 s after a handshake if any data packet was sent since), the driver emits exactly one `SessionEvent::ConnectionExpired` per expiry episode and does NOT exit. The session state stays `SessionState::Connected` (no `StateChanged` event, no `Failed`). The driver does NOT force a new handshake on its own; the next outbound packet from the netstack makes `encapsulate` start a fresh handshake, and when it completes the driver emits `SessionEvent::HandshakeCompleted` and clears the expiry flag. Only non-transient I/O errors or the netstack channel closing end the driver; a driver `Err` makes the phase-3 monitor set `Failed` and emit `SessionEvent::Warning("tunnel driver stopped: …")`.
<!-- Red Team: boringtun facts - 2026-12-07 -->
- `boringtun::x25519::StaticSecret::from([u8; 32])` does NOT clamp the bytes; clamping happens inside scalar multiplication. `time_since_last_handshake()` returns `Some` as soon as a session exists. `decapsulate(None, ..)` under rate limiting returns `TunnResult::Err(WireGuardError::UnderLoad)`, so always pass `Some(endpoint.ip())`.

## Files to Create / Modify
- Modify: `crates/vpn-wireguard/src/lib.rs`
- Create: `crates/vpn-wireguard/src/{keys.rs,config.rs,filter.rs,engine.rs,driver.rs}`
- Create: `crates/vpn-wireguard/tests/loopback_peer.rs`, `crates/vpn-wireguard/tests/support/mod.rs`

## Public contract
<!-- Red Team: static capabilities - 2026-12-07 -->
```rust
pub struct PrivateKey(secrecy::SecretBox<[u8; 32]>);
impl PrivateKey { pub fn from_base64(s: &str) -> Result<Self, KeyError>; pub fn generate() -> Self; pub fn public_key(&self) -> PublicKey; }
impl std::fmt::Debug for PrivateKey  // prints "PrivateKey(<redacted>)"
#[derive(Clone, Copy, PartialEq, Eq)] pub struct PublicKey([u8; 32]);
impl PublicKey { pub fn from_base64(s: &str) -> Result<Self, KeyError>; pub fn to_base64(&self) -> String; }
impl std::fmt::Debug for PublicKey   // prints base64
pub struct PresharedKey(secrecy::SecretBox<[u8; 32]>);  // from_base64, generate, redacted Debug
#[derive(Debug, thiserror::Error)] pub enum KeyError { #[error("key must be 32 bytes of standard base64")] Invalid }
#[derive(Debug)]
pub struct PeerConfig { pub public_key: PublicKey, pub preshared_key: Option<PresharedKey>, pub endpoint: String, pub allowed_ips: Vec<ipnet::IpNet>, pub persistent_keepalive: Option<u16> }
#[derive(Debug)]
pub struct WireGuardConfig { pub private_key: PrivateKey, pub addresses: Vec<ipnet::IpNet>, pub dns: Vec<std::net::IpAddr>, pub mtu: u16, pub peer: PeerConfig }
impl WireGuardConfig { pub const DEFAULT_MTU: u16 = 1420; pub fn validate(&self) -> Result<(), vpn_core::VpnError>; }
pub struct WireGuardEngine { /* config */ }
impl WireGuardEngine { pub fn new(config: WireGuardConfig) -> Result<Self, vpn_core::VpnError>; pub fn static_capabilities() -> vpn_core::Capabilities; }  // new calls validate; static_capabilities needs no instance (used by vpn_client::protocols())
impl vpn_core::VpnEngine for WireGuardEngine
```

## Tasks

### Task 5.1 — Keys
- Goal: key newtypes with secret hygiene.
- Target files: `crates/vpn-wireguard/src/keys.rs`.
- Steps:
  1. Decode with `base64::engine::general_purpose::STANDARD`; input must decode to exactly 32 bytes, else `KeyError::Invalid`. Decode into a `zeroize::Zeroizing<Vec<u8>>` and copy into the `SecretBox` via `SecretBox::init_with_mut(|k: &mut [u8; 32]| k.copy_from_slice(&decoded))`. If that constructor name does not compile, use `SecretBox::new(Box::new(array))` and zeroize the stack array with `zeroize::Zeroize::zeroize(&mut array)` afterwards.
  <!-- Red Team: generate without clamping claim - 2026-12-07 -->
  2. `generate()`: `let mut b = [0u8; 32]; getrandom::fill(&mut b).expect("OS RNG unavailable");` move into the `SecretBox`, then `zeroize::Zeroize::zeroize(&mut b)`. Do not clamp: `StaticSecret::from` does not clamp either; x25519 scalar multiplication clamps internally, so unclamped bytes are valid.
  3. `public_key()`: `boringtun::x25519::PublicKey::from(&boringtun::x25519::StaticSecret::from(*self.0.expose_secret()))` → `PublicKey(pk.to_bytes())`.
  4. Crate-private helpers `pub(crate) fn to_static_secret(&self) -> boringtun::x25519::StaticSecret` and `pub(crate) fn psk_bytes(&self) -> [u8; 32]` for the engine.
  <!-- Red Team: no key literals in tests - 2026-12-07 -->
  5. Unit tests (in `keys.rs` `#[cfg(test)] mod tests`), exactly these 5: `public_key_base64_round_trip` (generated key: `PublicKey::from_base64(&pk.to_base64())` equals `pk`); `rejects_31_bytes` (`STANDARD.encode([0u8; 31])` → `Invalid`); `rejects_non_base64` (`"not base64!"` → `Invalid`); `private_key_debug_redacted` (generated key: `format!("{:?}", k)` equals `PrivateKey(<redacted>)`); `fixed_bytes_key_is_deterministic` (build the base64 string inside the test with `STANDARD.encode([7u8; 32])`, parse it twice with `PrivateKey::from_base64`, assert both `public_key()` values are equal and differ from the public key of `STANDARD.encode([8u8; 32])`). Never write a base64 key string literal in source or tests.
- Success criteria: unit tests pass.
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-wireguard --lib keys` exits 0.

### Task 5.2 — Config validation and crypto-key routing filter
- Goal: validated config and allowed-IPs checks.
- Target files: `crates/vpn-wireguard/src/config.rs`, `crates/vpn-wireguard/src/filter.rs`.
- Steps:
  1. `validate`: addresses non-empty, ≤ 1 IPv4 and ≤ 1 IPv6; `mtu` in 1280..=1500; `allowed_ips` non-empty; `endpoint` non-empty and contains a `:` port separator. Errors are `VpnError::Config(<message naming the field>)`.
  2. `filter.rs`: `pub(crate) fn inner_src(packet: &[u8]) -> Option<IpAddr>` and `inner_dst(packet)` parsing IPv4 (bytes 12..16 / 16..20) and IPv6 (8..24 / 24..40) headers after a length check; `pub(crate) fn allowed(nets: &[IpNet], ip: IpAddr) -> bool`.
  3. Unit tests: v4 src/dst extraction; v6 extraction; truncated packet → `None`; `allowed` true for `10.99.0.1` in `10.99.0.0/24`, false for `10.98.0.1`; config errors for empty addresses, mtu 1279, empty allowed_ips.
- Success criteria: unit tests pass.
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-wireguard --lib` exits 0.

### Task 5.3 — Engine connect (handshake)
- Goal: `WireGuardEngine::connect` performs the handshake and spawns the driver.
- Target files: `crates/vpn-wireguard/src/engine.rs`.
- Steps:
  1. Resolve `peer.endpoint` with `tokio::net::lookup_host` (first result; this uses the OS resolver for the outer endpoint only — document it in the rustdoc). Bind `UdpSocket` to `0.0.0.0:0` or `[::]:0` matching the endpoint family; `socket.connect(endpoint)`.
  <!-- Red Team: rng error mapping - 2026-12-07 -->
  2. Build the tunnel: `Tunn::new(private.to_static_secret(), boringtun::x25519::PublicKey::from(peer_public_bytes), psk, peer.persistent_keepalive, index, None)` where `peer_public_bytes: [u8; 32]` comes from `PeerConfig::public_key` (add `pub(crate) fn as_bytes(&self) -> [u8; 32]` on `PublicKey`), `psk = peer.preshared_key.as_ref().map(|k| k.psk_bytes())`, and `index = random_u32()? & 0x00FF_FFFF`. Implement `fn random_u32() -> Result<u32, VpnError> { getrandom::u32().map_err(|e| VpnError::Engine(format!("rng: {e}"))) }` (getrandom 0.4.4 provides `getrandom::u32() -> Result<u32, getrandom::Error>`; there is no `From<getrandom::Error> for VpnError`, so never apply `?` directly to a getrandom result).
  3. Buffers: `let mut out = vec![0u8; MAX_IP_PACKET + 32]; let mut inb = vec![0u8; MAX_IP_PACKET + 32];` (`vpn_core::MAX_IP_PACKET`).
  <!-- Red Team: decapsulate source and transient I/O - 2026-12-07 -->
  4. Handshake loop under `ctx.cancel` and `ctx.connect_timeout` (the session already applies the timeout; still stop on cancel): send `format_handshake_initiation(&mut out, false)` (`WriteToNetwork(b)` → `socket.send(b).await`); then loop `select! { biased; _ = cancel.cancelled() => return Err(VpnError::Cancelled), r = socket.recv(&mut inb) => …, _ = sleep(5 s) => resend with force_resend = true }`. On each datagram: `decapsulate(Some(endpoint.ip()), &inb[..n], &mut out)`; on `WriteToNetwork(b)` send and then repeat `decapsulate(Some(endpoint.ip()), &[], &mut out)` until `Done`; ignore `WriteToTunnel*` during handshake (drop); on `Err(e)` log `tracing::debug!(?e)`. Finish when `tunn.time_since_last_handshake().is_some()`. Transient I/O rule (used here and in the driver): match every `socket.send`/`socket.recv` result; `Err(e)` with `e.kind()` in `ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset | ErrorKind::WouldBlock` → `tracing::debug!(?e, "transient udp error")`, increment a `transient_io: u64` counter, continue; any other `Err(e)` → `return Err(VpnError::Io(e))` (existing `VpnError::Io` variant).
  <!-- Red Team: single rekey emitter - 2026-12-07 -->
  5. After the handshake: `events.try_send(SessionEvent::HandshakeCompleted)` (the only time `connect` emits it); `let initial = tunn.time_since_last_handshake();` create `packet_channel(ctx.packet_capacity)`; spawn `driver::run(tunn, socket, endpoint, engine_packets, allowed_ips.clone(), mtu, initial, ctx.events.clone(), ctx.cancel.clone())`; return `EstablishedTunnel { config: TunnelConfig { addresses, dns, mtu, routes: allowed_ips }, packets, driver }`. After connect, the driver is the only emitter of `HandshakeCompleted`.
  <!-- Red Team: static capabilities - 2026-12-07 -->
  6. `pub fn static_capabilities() -> Capabilities`: `ProtocolKind::WireGuard`, modes `[Userspace]`, ipv4 true, ipv6 true, interactive_auth false. The trait method `capabilities(&self)` returns `Self::static_capabilities()`.
- Success criteria: compiles.
- Verify: `ak host gate --max-wait 2m -- cargo build -p vpn-wireguard` exits 0.

### Task 5.4 — Driver loop
- Goal: the steady-state data and timer loop.
- Target files: `crates/vpn-wireguard/src/driver.rs`.
- Steps:
  <!-- Red Team: driver signature and timer starvation - 2026-12-07 -->
  1. Signature: `pub(crate) async fn run(mut tunn: Tunn, socket: UdpSocket, endpoint: SocketAddr, mut packets: EnginePackets, allowed_ips: Vec<IpNet>, mtu: usize, initial: Option<Duration>, events: mpsc::Sender<SessionEvent>, cancel: CancellationToken) -> vpn_core::Result<()>`.
  <!-- Advice checkpoint: async run_timers - 2026-12-07 -->
  2. `let mut tick = tokio::time::interval(Duration::from_millis(250)); tick.set_missed_tick_behavior(MissedTickBehavior::Delay);` State: `last_handshake: Option<Duration> = initial`, `expired = false`, `last_timer = Instant::now()`, `dropped_in: u64 = 0`, `dropped_out: u64 = 0`, `transient_io: u64 = 0`, `last_underload_warn: Option<Instant> = None`, `ticks: u32 = 0`. Put the timer body (below) in a private `async fn run_timers(state: &mut DriverState, socket: &UdpSocket, events: &mpsc::Sender<SessionEvent>) -> vpn_core::Result<()>` (a `struct DriverState` holding the fields above plus `tunn`, `out`) that sets `last_timer = Instant::now()` at its end.
  <!-- Advice checkpoint: run_timers call site - 2026-12-07 -->
  3. `loop {` first statement: `if state.last_timer.elapsed() >= Duration::from_millis(250) { run_timers(&mut state, &socket, &events).await?; }` (timers run even when recv/netstack arms are always ready). Then `tokio::select! { biased;` with arms in exactly this order:
     - `_ = cancel.cancelled() =>` RST flush, then `return Ok(())`: `for _ in 0..64 { let Ok(p) = packets.from_netstack.try_recv() else { break }; if let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&p, &mut out) { let _ = socket.try_send(b); } }` (all errors ignored).
     <!-- Advice checkpoint: run_timers call site - 2026-12-07 -->
     - `_ = tick.tick() => run_timers(&mut state, &socket, &events).await?`. Timer body: `match tunn.update_timers(&mut out)`: `WriteToNetwork(b)` → send (transient rule); `Err(WireGuardError::ConnectionExpired)` → `if !expired { expired = true; let _ = events.try_send(SessionEvent::ConnectionExpired); }` (no forced handshake initiation — see the Context contract); other `Err` → `tracing::debug!`. Then: `if let Some(t) = tunn.time_since_last_handshake() { if last_handshake.map_or(true, |last| t < last) { let _ = events.try_send(SessionEvent::HandshakeCompleted); expired = false; } last_handshake = Some(t); }`. Because `last_handshake` starts at `initial`, the handshake reported by `connect` is not reported twice. `ticks += 1`; when `ticks % 4 == 0`, for each direction whose count is nonzero emit `PacketsDropped { direction, count }` via `try_send` and reset that count to 0.
     - `r = socket.recv(&mut inb) =>` apply the transient rule; on `Ok(n)`: `match tunn.decapsulate(Some(endpoint.ip()), &inb[..n], &mut out)`: `WriteToNetwork(b)` → send, then drain with `decapsulate(Some(endpoint.ip()), &[], &mut out)` until `Done`; `WriteToTunnelV4(p, src)` / `V6` → accept only if `filter::allowed(&allowed_ips, src.into())` and `vpn_core::is_plausible_ip_packet(p, mtu)`, then `packets.to_netstack.try_send(Bytes::copy_from_slice(p))`; on failure or rejection `dropped_in += 1`; `Err(WireGuardError::UnderLoad)` → if `last_underload_warn.map_or(true, |t| t.elapsed() >= Duration::from_secs(5))` then `let _ = events.try_send(SessionEvent::Warning("wireguard peer under load".into())); last_underload_warn = Some(Instant::now());`; other `Err(e)` → `tracing::debug!`.
     - `pkt = packets.from_netstack.recv() =>` `None` ⇒ `return Ok(())`; `Some(p)`: drop (`dropped_out += 1`) unless `inner_dst(&p)` is in `allowed_ips`; else `encapsulate(&p, &mut out)` and on `WriteToNetwork(b)` send (transient rule).
     `} }`
  4. No `.await` on any `mpsc::Sender::send` anywhere in this file (check with grep in Verify).
- Success criteria: compiles; behaviour proven in task 5.5.
- Verify: `ak host gate --max-wait 2m -- cargo clippy -p vpn-wireguard --all-targets -- -D warnings` exits 0 AND `grep -n '\.send(.*)\.await' crates/vpn-wireguard/src/driver.rs | grep -v 'socket\.send'` prints nothing.

### Task 5.5 — Loopback peer integration tests
- Goal: prove handshake and TCP through WireGuard against an independent `Tunn` instance.
- Target files: `crates/vpn-wireguard/tests/support/mod.rs`, `crates/vpn-wireguard/tests/loopback_peer.rs`.
- Steps:
  <!-- Red Team: test peer options for flood and restart - 2026-12-07 -->
  1. Support: `#[derive(Default, Clone, Copy)] pub struct PeerOptions { pub port: u16 /* 0 = ephemeral */, pub secret: Option<[u8; 32]> /* None = random */, pub flood: bool }`; `pub struct TestPeer { pub addr: SocketAddr, pub public_key: PublicKey, pub secret: [u8; 32], pub keepalives_received: Arc<AtomicU64>, pub handle: JoinHandle<()> }`; `TestPeer::start(client_public: PublicKey) -> TestPeer` calls `TestPeer::start_with(client_public, PeerOptions::default()).await`. Peer key: if `secret` is None fill `[u8; 32]` with `getrandom::fill(&mut b).expect("OS RNG unavailable")`; build `boringtun::x25519::StaticSecret::from(bytes)` for the peer `Tunn`, and compute `public_key` with `boringtun::x25519::PublicKey::from(&secret)` → `PublicKey::from_base64(&STANDARD.encode(pk.to_bytes()))`. The client's public bytes for the peer `Tunn` come from decoding `client_public.to_base64()` with `STANDARD` into `[u8; 32]` (integration tests cannot call `pub(crate)` helpers). The client key is a crate `PrivateKey::generate()`. Add `base64` and `getrandom` (workspace) to `[dev-dependencies]`. The peer binds `UdpSocket` `127.0.0.1:<port>`; creates `Tunn::new(peer_secret, boringtun::x25519::PublicKey::from(client_public_bytes), None, None, 1, None)`; calls `let (stack_side, loop_side) = vpn_core::packet_channel(1024)`; spawns a `vpn_netstack::NetStack` with address `10.99.0.1/24`, mtu 1420 on `stack_side`; the peer loop owns `loop_side` (`EnginePackets`); the peer stack listens on port 7 with an echo server. Peer loop: learns the client address from the first datagram (`recv_from`); counts keepalives (received datagram with `len == 32 && datagram[0] == 4` → `keepalives_received.fetch_add(1, Ordering::Relaxed)`); decapsulates with `Some(client_addr.ip())` (sending `WriteToNetwork` replies with `send_to` and draining with empty datagrams); forwards `WriteToTunnel*` packets to `loop_side.to_netstack` (`try_send`); encapsulates packets from `loop_side.from_netstack` and sends them to the client; calls `update_timers` every 250 ms; ignores `send_to` errors. If `flood`: once `tunn.time_since_last_handshake().is_some()`, for 3 s send as fast as possible (with `tokio::task::yield_now().await` between sends) encapsulated dummy packets: 1200-byte IPv4 (valid 20-byte header, total length 1200, protocol 17, src `10.99.0.1`, dst `10.99.0.2`, correct header checksum) + 8-byte UDP header + zero payload; then stop flooding. `TestPeer::stop(self) -> ([u8; 32], u16)` aborts `handle`, awaits it (ignore `JoinError`), returns `(secret, addr.port())`; aborting drops the socket.
  2. Client config: private key generated, address `10.99.0.2/32`, mtu 1420, peer endpoint `"127.0.0.1:<port>"`, allowed_ips `10.99.0.0/24`, keepalive `None` unless the test states otherwise.
  <!-- Red Team: drain events concurrently - 2026-12-07 -->
  3. Events: every test that connects calls `session.take_events().unwrap()` right after connect and moves the receiver into a `tokio::spawn`ed task that pushes each event into an `Arc<std::sync::Mutex<Vec<SessionEvent>>>` until the channel closes; assertions read that vector. Never leave the events receiver unread.
  4. Tests (each under a 20 s timeout unless stated, using `vpn_core::TunnelSession::connect` with `connect_timeout` 5 s and `max_attempts` 1, then `vpn_netstack::NetStack::spawn(NetStackConfig::from_tunnel(..), session.take_packets().unwrap())` unless stated):
     - `handshake_completes`: connect returns Ok in < 2 s; after 1 s the collected events contain `HandshakeCompleted` exactly once.
     - `tcp_echo_through_tunnel`: `tcp_connect(10.99.0.1:7)`, echo `b"ping"`.
     - `bulk_4mib_through_tunnel`: 4 MiB pattern echoed and verified.
     - `wrong_peer_key_fails`: client configured with a random peer public key → connect returns `Err(VpnError::Timeout { .. })` with `connect_timeout` 1 s.
     - `cancel_during_handshake`: endpoint is a bound UDP socket that never answers; cancel the parent token after 100 ms → `Err(VpnError::Cancelled)` in < 1 s.
     - `disconnect_is_clean`: after echo, `session.disconnect()` returns Ok within 2 s and `netstack.shutdown()` returns within 1 s.
     <!-- Red Team: timer starvation test - 2026-12-07 -->
     <!-- Advice checkpoint: flood test timing - 2026-12-07 -->
     - `timers_survive_inbound_flood`: `TestPeer::start_with(client_public, PeerOptions { flood: true, ..Default::default() })`; client `persistent_keepalive = Some(1)`. After connect, `let _held = session.take_packets().unwrap();` and never read `_held.rx` (no NetStack spawned). Read `keepalives_received` right after connect, sleep 3.5 s, read again: assert the difference is ≥ 2; assert the collected events contain at least one `SessionEvent::PacketsDropped { direction: Direction::Inbound, .. }`. Collect events as `(Instant, SessionEvent)`; assert the first `PacketsDropped { direction: Direction::Inbound, .. }` arrived less than 2.5 s after connect returned (a starved timer cannot emit it before the 3 s flood ends).
     <!-- Red Team: transient refused handling test - 2026-12-07 -->
     - `peer_restart_recovers` (timeout 45 s): client `persistent_keepalive = Some(1)` (so it sends to the closed port and receives ECONNREFUSED); echo `b"one"` succeeds; `let (secret, port) = peer.stop().await;` sleep 500 ms; `TestPeer::start_with(client_public, PeerOptions { port, secret: Some(secret), flood: false }).await`; then, retrying `tcp_connect(10.99.0.1:7)` every 1 s for up to 30 s (each attempt with a 3 s timeout), an echo of `b"two"` succeeds. The window is 30 s because the restarted peer has no session and drops the client's packets until boringtun's own timer re-initiates the handshake (data sent with no reply for KEEPALIVE_TIMEOUT + REKEY_TIMEOUT = 15 s). Assert `session.state() == SessionState::Connected` (the driver did not exit on ECONNREFUSED).
- Success criteria: 8 integration tests pass.
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-wireguard` exits 0 and prints `test result: ok. 8 passed` for `loopback_peer`, and the lib unit test run includes the 5 `keys::tests` names listed in Task 5.1.

## Failure Protocol
If any Verify step does not meet its stated pass condition, STOP this phase.
Do not improvise a fix, retry blindly, or reason around the failure.
Spawn the `kongming` subagent for next-step counsel and pass:
- the phase and task id,
- what you attempted (the steps you ran),
- the exact command and its full output,
- the pass condition it failed to meet.
Apply kongming's guidance, then re-run the Verify step.
If `kongming` cannot be spawned in this environment, STOP and report the same
failure evidence to the user. Never continue by self-reasoning.

## Phase Verification
- `cargo fmt --all --check`; workspace clippy and `cargo test --workspace --all-features` exit 0; `cargo deny check` exits 0.
- Commit: `feat(wireguard): add boringtun-based userspace WireGuard engine`.

## Risk Assessment
- The offline peer shares boringtun with the client: it proves our driver, not independent interop. Phase 7 is the interop proof; never describe phase 5 as "compatible with WireGuard".
- Zeroization is partial (boringtun copies keys; PSK is a `Copy` array). Do not claim otherwise in rustdoc.
- Signal: rekey stalls only show after 120 s; phase 7 soak test is the gate.

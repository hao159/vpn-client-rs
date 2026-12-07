---
phase: 3
title: "Core session model and mock engine"
status: completed
priority: P1
effort: "6h"
dependencies: [2]
---

# Phase 3: Core session model and mock engine

## Goal
`vpn-core` provides the protocol-agnostic contract (errors, tunnel config, capabilities, packet channel, state machine, events, engine trait, session lifecycle with retry/backoff, cancellation and bounded shutdown) plus a feature-gated mock engine, all covered by tests.

## Context
- ADR 0004 is the authority for the contract. Kongming rule: never `.await` a bounded channel send inside a driver loop; use `try_send` and count drops.
- `#![warn(missing_docs)]` is active via workspace lints and clippy runs with `-D warnings`: every `pub` item needs a `///` doc line.
<!-- Red Team: Engine contract scope - 2026-12-07 -->
- Engine contract scope: retry/backoff in `TunnelSession::connect` applies to the initial connect only. Once `Connected`, a driver exit ends the session (`Failed`); mid-session rebind/re-establishment is unsupported. Write this sentence verbatim as the `///` doc on `ReconnectPolicy` and on `VpnEngine`.
<!-- Red Team: Test helper pattern - 2026-12-07 -->
<!-- Advice checkpoint: pattern seed u64 - 2026-12-07 -->
- Test helper `pattern(seed: u64, len: usize) -> Vec<u8>` (used by later phases): each crate that needs it defines its own copy in `crates/<crate>/tests/support/mod.rs` (no cross-crate test dependency, no shared test crate). `vpn-core` tests in this phase do not need it; do not create it here.

## Files to Create / Modify
- Modify: `crates/vpn-core/src/lib.rs`
- Create: `crates/vpn-core/src/{error.rs,tunnel.rs,capabilities.rs,packet.rs,state.rs,engine.rs,session.rs,mock.rs}`
- Create: `crates/vpn-core/tests/session_lifecycle.rs`

## Contract (implement exactly these public items; private helpers are free)

```rust
// error.rs
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VpnError {
    #[error("invalid configuration: {0}")] Config(String),
    #[error("{operation} timed out after {after:?}")] Timeout { operation: &'static str, after: std::time::Duration },
    #[error("operation cancelled")] Cancelled,
    #[error("handshake failed: {0}")] Handshake(String),
    #[error("engine failure: {0}")] Engine(String),
    #[error("invalid session state transition {from:?} -> {to:?}")] InvalidTransition { from: SessionState, to: SessionState },
    #[error("session is closed")] SessionClosed,
    #[error("unsupported: {0}")] Unsupported(&'static str),
    #[error(transparent)] Io(#[from] std::io::Error),
}
pub type Result<T, E = VpnError> = std::result::Result<T, E>;

// tunnel.rs
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig { pub addresses: Vec<ipnet::IpNet>, pub dns: Vec<std::net::IpAddr>, pub mtu: u16, pub routes: Vec<ipnet::IpNet> }
impl TunnelConfig { pub fn validate(&self) -> Result<()> } // addresses non-empty; 576 <= mtu <= 9000

// capabilities.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)] #[non_exhaustive]
pub enum OperatingMode { Userspace, System }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)] #[non_exhaustive]
pub enum ProtocolKind { WireGuard, #[cfg(feature = "mock")] Mock }
<!-- Red Team: Static capabilities - 2026-12-07 -->
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities { pub protocol: ProtocolKind, pub modes: Vec<OperatingMode>, pub ipv4: bool, pub ipv6: bool, pub interactive_auth: bool }
impl Capabilities { pub fn supports(&self, mode: OperatingMode) -> bool }
// Every engine type also exposes an associated, instance-free constructor
// `pub fn static_capabilities() -> Capabilities`, and its `VpnEngine::capabilities()`
// returns exactly `Self::static_capabilities()`. `vpn_client::protocols()` (phase 6) uses these.

// packet.rs
pub const DEFAULT_PACKET_CAPACITY: usize = 1024;
pub const MAX_IP_PACKET: usize = 65_535;
/// Netstack side of the packet channel.
pub struct NetstackPackets { pub tx: tokio::sync::mpsc::Sender<bytes::Bytes>, pub rx: tokio::sync::mpsc::Receiver<bytes::Bytes> }
/// Engine side of the packet channel.
pub struct EnginePackets { pub to_netstack: tokio::sync::mpsc::Sender<bytes::Bytes>, pub from_netstack: tokio::sync::mpsc::Receiver<bytes::Bytes> }
pub fn packet_channel(capacity: usize) -> (NetstackPackets, EnginePackets); // panics if capacity == 0 (document it)
/// true when len is 20..=mtu and the version nibble is 4 (len >= 20) or 6 (len >= 40).
pub fn is_plausible_ip_packet(packet: &[u8], mtu: usize) -> bool;

// state.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState { Connecting, Reconnecting { attempt: u32 }, Connected, Disconnecting, Disconnected, Failed }
impl SessionState { pub fn can_transition_to(self, next: SessionState) -> bool }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction { Inbound, Outbound }
#[derive(Debug, Clone, PartialEq, Eq)] #[non_exhaustive]
pub enum SessionEvent {
    StateChanged(SessionState),
    HandshakeCompleted,
    ConnectionExpired,
    PacketsDropped { direction: Direction, count: u64 },
    Warning(String),
}

// engine.rs
pub struct EngineContext { pub cancel: tokio_util::sync::CancellationToken, pub events: tokio::sync::mpsc::Sender<SessionEvent>, pub packet_capacity: usize, pub connect_timeout: std::time::Duration }
<!-- Red Team: Driver abort handle - 2026-12-07 -->
pub struct EstablishedTunnel { pub config: TunnelConfig, pub packets: NetstackPackets, pub driver: tokio::task::JoinHandle<Result<()>> }
// TunnelSession takes `driver.abort_handle()` (tokio::task::AbortHandle) before handing the JoinHandle to the monitor.
#[async_trait::async_trait]
pub trait VpnEngine: Send + Sync + 'static {
    fn capabilities(&self) -> Capabilities;
    /// Authenticate and establish one tunnel. Dropping the future must release every resource.
    /// The driver must stop when `ctx.cancel` is cancelled.
    async fn connect(&self, ctx: EngineContext) -> Result<EstablishedTunnel>;
}

// session.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(u64);              // allocated from a static AtomicU64 starting at 1
impl std::fmt::Display for SessionId    // "session-<n>"
#[derive(Debug, Clone)]
pub struct ReconnectPolicy { pub max_attempts: u32, pub initial_backoff: Duration, pub max_backoff: Duration }
impl Default for ReconnectPolicy        // 3, 500 ms, 8 s
impl ReconnectPolicy { pub fn backoff(&self, attempt: u32) -> Duration } // attempt 1 -> initial, doubles, capped at max
#[derive(Debug, Clone)]
pub struct SessionOptions { pub connect_timeout: Duration, pub shutdown_timeout: Duration, pub reconnect: ReconnectPolicy, pub packet_capacity: usize, pub event_capacity: usize, pub cancel: CancellationToken }
impl Default for SessionOptions         // 15 s, 5 s, default policy, DEFAULT_PACKET_CAPACITY, 64, CancellationToken::new()
pub struct TunnelSession { /* private */ }
impl TunnelSession {
    pub async fn connect(engine: std::sync::Arc<dyn VpnEngine>, opts: SessionOptions) -> Result<TunnelSession>;
    pub fn id(&self) -> SessionId;
    pub fn tunnel_config(&self) -> &TunnelConfig;
    pub fn capabilities(&self) -> &Capabilities;
    pub fn state(&self) -> SessionState;
    pub fn watch_state(&self) -> tokio::sync::watch::Receiver<SessionState>;
    pub fn take_events(&mut self) -> Option<tokio::sync::mpsc::Receiver<SessionEvent>>;
    pub fn take_packets(&mut self) -> Option<NetstackPackets>;
    pub async fn disconnect(self) -> Result<()>;
}
impl Drop for TunnelSession             // cancels the session token; never blocks
```

Allowed state transitions (everything else returns false):
Connecting→{Connected, Reconnecting, Disconnecting, Failed, Disconnected}; Reconnecting→{Connecting, Disconnecting, Failed, Disconnected}; Connected→{Disconnecting, Failed}; Disconnecting→{Disconnected, Failed}; Disconnected→{} ; Failed→{Disconnected}.
<!-- Red Team: Cancellation state path - 2026-12-07 -->
Cancellation of a connected session (parent `opts.cancel` cancelled, or the session dropped) always goes `Connected → Disconnecting → Disconnected` (two legal transitions, set by the monitor task). A direct `Connected → Disconnected` is illegal and must never be attempted.

## Tasks

### Task 3.1 — Errors, tunnel config, capabilities, packet channel
- Goal: `error.rs`, `tunnel.rs`, `capabilities.rs`, `packet.rs` implement the contract above.
- Target files: those four files and `lib.rs` (`pub mod` each and `pub use` every public item at crate root; `#[cfg(feature = "mock")] pub mod mock;`).
- Steps:
  1. Implement the items exactly as in the contract.
  2. Add `#[cfg(test)] mod tests` in `packet.rs` covering: IPv4 20-byte header accepted at mtu 1420; 19 bytes rejected; version nibble 5 rejected; IPv6 39 bytes rejected, 40 accepted; 1421 bytes rejected at mtu 1420; channel of capacity 2 returns `TrySendError::Full` on the third `try_send` from `NetstackPackets::tx`.
  3. Add a test in `tunnel.rs`: empty addresses → `Err(VpnError::Config(_))`; mtu 575 → Err; mtu 1420 with one address → Ok.
- Success criteria: tests pass.
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-core --lib` exits 0 and prints `test result: ok`.

### Task 3.2 — State machine and events
- Goal: `state.rs` with the transition table above.
- Target files: `crates/vpn-core/src/state.rs`.
- Steps:
  1. Implement `can_transition_to` as an exhaustive `match (self, next)` over the table.
  2. Unit test: iterate a fixed array of all states (use `Reconnecting { attempt: 1 }`) × all states and assert the result equals the table; assert `Disconnected` has no outgoing transitions.
- Success criteria: the table is enforced in exactly one function.
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-core --lib state` exits 0.

### Task 3.3 — Engine trait and session lifecycle
- Goal: `engine.rs` and `session.rs` implement connect-with-retry, monitoring, disconnect and drop semantics.
- Target files: `crates/vpn-core/src/engine.rs`, `crates/vpn-core/src/session.rs`.
- Steps:
  1. `TunnelSession::connect`:
     a. Create `state_tx = watch::channel(SessionState::Connecting)`, `events = mpsc::channel(opts.event_capacity)`, `session_cancel = opts.cancel.child_token()`.
<!-- Red Team: Atomic set_state - 2026-12-07 -->
     <!-- Advice checkpoint: silent same-state set_state - 2026-12-07 -->
     b. A private `fn set_state(state_tx: &watch::Sender<SessionState>, events_tx: &mpsc::Sender<SessionEvent>, next: SessionState) -> bool` helper implemented with `state_tx.send_if_modified(|cur| { if cur.can_transition_to(next) { *cur = next; true } else { false } })` so check-and-set is one atomic step (no TOCTOU between the monitor, `disconnect` and `Drop` paths). Do NOT use `borrow()` followed by `send_replace`. If it returned `true`: `events_tx.try_send(SessionEvent::StateChanged(next))` (ignore Full, `tracing::debug!` it). If `false`: `tracing::warn!(?next, "illegal session state transition ignored")`. Return the bool. If `*cur == next`, return `false` without logging (record it in a captured `let mut same = false;` inside the closure); warn only for a genuinely illegal transition.
     c. Loop `attempt` from 1 to `opts.reconnect.max_attempts`: build `EngineContext { cancel: session_cancel.child_token(), events: events_tx.clone(), packet_capacity, connect_timeout }`; run `tokio::select! { biased; _ = session_cancel.cancelled() => Err(Cancelled), r = tokio::time::timeout(opts.connect_timeout, engine.connect(ctx)) => r.map_err(|_| Timeout{operation:"connect", after: opts.connect_timeout}).and_then(|x| x) }`.
     d. On Ok: validate `config` (`TunnelConfig::validate`); on validation error cancel the context token and treat as failure. On success → `Connected`; spawn the monitor task (step 2); return the session.
     e. On `Err(Cancelled)`: state → `Disconnected`, return `Err(Cancelled)` immediately (no retry).
     f. On other Err with attempts remaining: state → `Reconnecting { attempt }`, sleep `backoff(attempt)` inside a `select!` with `session_cancel.cancelled()` (cancel → Disconnected, Err(Cancelled)), then state → `Connecting` and loop.
     g. On final failure: state → `Failed`, return the last error.
<!-- Red Team: Monitor cancellation path - 2026-12-07 -->
  2. Monitor task: before spawning it, take `let driver_abort: tokio::task::AbortHandle = tunnel.driver.abort_handle();`. The monitor owns the driver `JoinHandle`; awaits it; then if `session_cancel.is_cancelled()` → `set_state(Disconnecting)` (returns false harmlessly if `disconnect` already set it) then `set_state(Disconnected)`; else → `set_state(Failed)` and `events.try_send(SessionEvent::Warning(format!("tunnel driver stopped: {e}")))` (use `"driver exited"` for `Ok(())` and `"driver panicked"` for `JoinError`). The session stores the monitor `JoinHandle<()>` AND `driver_abort` (field `driver_abort: Option<tokio::task::AbortHandle>`). No driver task is ever left detached.
<!-- Red Team: Shutdown timeout aborts driver - 2026-12-07 -->
  <!-- Advice checkpoint: timeout borrows monitor - 2026-12-07 -->
  3. `disconnect(self)`: `set_state(Disconnecting)`; cancel `session_cancel`; `tokio::time::timeout(shutdown_timeout, &mut monitor)`. On timeout: call `driver_abort.abort()` and `monitor.abort()`, `tracing::warn!("driver did not stop within shutdown timeout; aborted")`, `set_state(Disconnected)` (legal from `Disconnecting`), and return `Ok(())` — the session is cleanly torn down by abort, so this is not an error. Otherwise ensure state is `Disconnected` (call `set_state(Disconnected)`; false is fine if the monitor already did) and return `Ok(())`. Implement `disconnect` by moving fields out with `Option::take` so `Drop` still runs safely afterwards.
  4. `Drop`: `session_cancel.cancel()` only (the monitor then performs `Disconnecting → Disconnected`).
- Success criteria: code compiles; behaviour proven in task 3.5.
- Verify: `ak host gate --max-wait 2m -- cargo build -p vpn-core --all-features` exits 0.

### Task 3.4 — Mock engine
- Goal: a feature-gated `MockEngine` whose far end is handed to the test so tests can attach a peer.
- Target files: `crates/vpn-core/src/mock.rs`.
- Steps:
  1. Public items:
     ```rust
     #[derive(Debug, Clone)]
     pub struct MockBehavior { pub fail_first: u32, pub connect_delay: Duration, pub tunnel: TunnelConfig }
     pub struct MockEngine { /* behavior, attempts: AtomicU32, peers: mpsc::Sender<EnginePackets> */ }
     pub struct MockPeers { pub rx: mpsc::Receiver<EnginePackets> }
     impl MockEngine { pub fn new(behavior: MockBehavior) -> (MockEngine, MockPeers); pub fn attempts(&self) -> u32 }
     ```
     The internal peers channel is `mpsc::channel(8)`.
  2. `connect`: increment `attempts`; sleep `connect_delay` inside `select!` with `ctx.cancel.cancelled()` (→ `Err(Cancelled)`); if `attempts <= fail_first` → `Err(VpnError::Handshake("mock failure".into()))`; otherwise `packet_channel(ctx.packet_capacity)`, send the `EnginePackets` through the internal `peers` sender (`try_send`; if it fails return `Err(Engine("mock peer receiver dropped"))`), spawn a driver `async move { ctx.cancel.cancelled().await; Ok(()) }`, return `EstablishedTunnel` with `behavior.tunnel.clone()`.
<!-- Red Team: Static capabilities - 2026-12-07 -->
  3. `pub fn static_capabilities() -> Capabilities` on `MockEngine` (associated fn, no `self`): `ProtocolKind::Mock`, modes `[Userspace]`, ipv4 and ipv6 true, interactive_auth false. `capabilities()` returns `Self::static_capabilities()`.
- Success criteria: `cargo build -p vpn-core --features mock` succeeds and `mock` is absent without the feature.
- Verify: `ak host gate --max-wait 2m -- cargo build -p vpn-core` and `... cargo build -p vpn-core --features mock` both exit 0.

### Task 3.5 — Lifecycle integration tests
- Goal: `tests/session_lifecycle.rs` proves the session contract with the mock engine.
- Target files: `crates/vpn-core/tests/session_lifecycle.rs` (top line `#![cfg(feature = "mock")]`).
<!-- Red Team: IgnoreCancel probe mode - 2026-12-07 -->
- Steps: write these `#[tokio::test]` tests; tunnel config is `10.0.0.2/24`, mtu 1420 unless stated; every await on the session is wrapped in `tokio::time::timeout(Duration::from_secs(5), …)` so a hang fails instead of blocking. Also define in the test file a private `ProbeEngine` implementing `VpnEngine` with fields `mode: ProbeMode` and `last_driver: Arc<std::sync::Mutex<Option<tokio::task::AbortHandle>>>`; `capabilities()` returns `MockEngine::static_capabilities()`. `connect` returns a fresh `packet_channel(ctx.packet_capacity)` (keep the `EnginePackets` inside the spawned driver so it lives as long as the driver), spawns a driver chosen by `mode`, stores `handle.abort_handle()` into `last_driver`, and returns the `JoinHandle`. `enum ProbeMode { FailAfter(Duration), UntilCancelled(Arc<tokio::sync::Notify>), IgnoreCancel }`. `FailAfter(d)` sleeps `d` then returns `Err(VpnError::Engine("boom".into()))`. `UntilCancelled(n)` awaits `ctx.cancel.cancelled()`, calls `n.notify_one()`, returns `Ok(())`. `IgnoreCancel` never looks at the token: `std::future::pending::<()>().await; Ok(())`.
  1. `connect_then_disconnect`: state `Connected` after connect; `disconnect()` returns Ok within 5 s; a cloned `watch_state()` receiver ends at `Disconnected`.
  2. `cancel_during_connect`: `connect_delay` 10 s; cancel the parent token after 50 ms from a spawned task; connect returns `Err(VpnError::Cancelled)` in < 1 s; `engine.attempts() == 1`.
  3. `retries_then_succeeds`: `fail_first = 2`, policy `max_attempts 3, initial 10 ms, max 40 ms`; connect Ok; `attempts() == 3`; events received in order contain `StateChanged(Reconnecting{attempt:1})` and `StateChanged(Reconnecting{attempt:2})` before `StateChanged(Connected)`.
  4. `retries_exhausted`: `fail_first = 5`, `max_attempts 3`; connect returns `Err(VpnError::Handshake(_))`; `attempts() == 3`.
  5. `connect_timeout_applies`: `connect_delay` 2 s, `connect_timeout` 100 ms, `max_attempts 1`; returns `Err(VpnError::Timeout { operation: "connect", .. })`.
  6. `driver_exit_marks_failed`: `ProbeEngine` with `FailAfter(20 ms)`; after connect, `watch_state()` reaches `Failed` within 1 s and a `SessionEvent::Warning` containing `boom` arrives on `take_events()`.
  7. `packet_channel_is_bounded`: `packet_capacity = 4`; keep `MockPeers` and the received `EnginePackets` alive but never read `from_netstack`; take packets; `try_send` 4 packets OK, the 5th returns `TrySendError::Full`.
  8. `sessions_are_isolated`: two sessions from two `MockEngine`s with identical tunnel config; send a packet `b"A..."` (any 20-byte IPv4-looking buffer starting 0x45) on session A's `NetstackPackets::tx`; A's peer `from_netstack.recv()` gets it; B's peer `from_netstack.try_recv()` returns `Empty`.
  9. `drop_cancels_driver`: `ProbeEngine` with `UntilCancelled(notify)`; connect; drop the session; `notify.notified()` completes within 1 s.
<!-- Red Team: Cancellation tests - 2026-12-07 -->
  10. `parent_cancel_marks_disconnected`: `MockEngine` (fail_first 0, connect_delay 0); keep `opts.cancel` clone; connect; clone `watch_state()`; `cancel.cancel()`; `rx.wait_for(|s| *s == SessionState::Disconnected)` completes within 1 s (`tokio::time::timeout(Duration::from_secs(1), …)`); events received include `StateChanged(Disconnecting)` immediately before `StateChanged(Disconnected)`.
  11. `drop_marks_disconnected`: `MockEngine` (keep `MockPeers` alive for the whole test, as in tests 10 and 1); connect; clone `watch_state()` into `rx`; `drop(session)`; `rx.wait_for(|s| *s == SessionState::Disconnected)` completes within 1 s.
  12. `shutdown_timeout_aborts_driver`: `ProbeEngine` with `IgnoreCancel`, `shutdown_timeout = 200 ms`; connect; record `Instant::now()`; `session.disconnect().await` returns `Ok(())` and elapsed < 2 s (well under the 5 s hang limit; 300 ms was too tight for macOS/Windows CI timers); then poll `last_driver.lock().unwrap().as_ref().unwrap().is_finished()` every 10 ms for up to 1 s — it must become `true`; a watch receiver cloned before disconnect reads `Disconnected`.
- Success criteria: all 12 tests pass, none takes > 5 s.
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-core --all-features` exits 0 and output contains `test result: ok. 12 passed` for `session_lifecycle`.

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
- `cargo fmt --all --check` and `ak host gate --max-wait 2m -- cargo clippy -p vpn-core --all-targets --all-features -- -D warnings` exit 0.
- Commit: `feat(core): add engine contract, session lifecycle and mock engine`.

## Risk Assessment
- Signal: a test hangs past its 5 s timeout → a missing cancel path. Response: Failure Protocol, do not raise timeouts.
- Mid-session re-establishment is intentionally absent (ADR 0004); do not add it.

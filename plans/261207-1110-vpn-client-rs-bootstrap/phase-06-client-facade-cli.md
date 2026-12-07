---
phase: 6
title: "Client façade, CLI, examples"
status: completed
priority: P1
effort: "5h"
dependencies: [5]
---

# Phase 6: Client façade, CLI, examples

## Goal
`vpn-client-rs` (lib `vpn_client`) gives applications one API (`VpnClient` → `Session` → `TcpStream`), loads TOML profiles with credentials kept in separate 0600 key files, proves multi-session isolation on identical CIDRs with the mock engine, and `vpn-cli` ships a real `vpn-client proxy` (loopback-only) and `vpn-client profiles list`.

## Context
- ADR 0005 (profiles). Profile format (the only format):
  ```toml
  # <profiles_dir>/<name>.toml
  protocol = "wireguard"

  [wireguard]
  private_key_file = "company.key"     # relative paths resolve against the profile's directory
  addresses = ["10.99.0.2/32"]
  dns = []
  mtu = 1420

  [wireguard.peer]
  public_key = "<base64>"
  # preshared_key_file = "company.psk"
  endpoint = "203.0.113.10:51820"
  allowed_ips = ["10.99.0.0/24"]
  persistent_keepalive = 25
  ```
<!-- Red Team: Key and profile file checks - 2026-12-07 -->
- Key files (private key and optional PSK) contain one base64 key line. On unix, a key file that is a symlink, is not a regular file, or whose mode has any group/other bit (`mode & 0o077 != 0`) is rejected. The profile TOML file and its directory must not be group/world-writable (`mode & 0o022 == 0`).
<!-- Red Team: Std-only default profiles dir - 2026-12-07 -->
- Default profiles dir (std only, no `directories` crate — its dependency `option-ext` is MPL-2.0 and banned): unix → `$XDG_CONFIG_HOME` if set, non-empty and absolute, else `$HOME/.config`, then `.join("vpn-client").join("profiles")`; windows → `%APPDATA%\vpn-client\profiles`. Returns `None` if the needed env var is missing.
<!-- Updated: Validation Session 1 - protocol registry is ConnectConfig enum + cargo features + protocols() -->
- Protocol registry (ADR 0004): the `ConnectConfig` enum + cargo features + `vpn_client::protocols()`. No dynamic plugin registry. Engines expose `WireGuardEngine::static_capabilities() -> Capabilities` (phase 5) and `MockEngine::static_capabilities() -> Capabilities` (phase 3); no instance needed.

## Files to Create / Modify
- Modify: `crates/vpn-client/src/lib.rs`, `crates/vpn-cli/src/main.rs`
<!-- Red Team: Proxy loopback module and registry test - 2026-12-07 -->
- Create: `crates/vpn-client/src/{client.rs,session.rs,profile.rs,error.rs,proxy.rs}`
- Create: `crates/vpn-client/tests/{multi_session.rs,profile.rs,registry.rs,proxy.rs}`
- Create: `crates/vpn-client/examples/{wireguard_tcp.rs,tcp_proxy.rs,multi_session.rs}`
- Create: `crates/vpn-cli/src/{proxy.rs,profiles.rs}`, `crates/vpn-cli/tests/cli.rs`

## Public contract (`vpn_client`)
```rust
pub use vpn_core::{SessionEvent, SessionId, SessionState, TunnelConfig, Capabilities, OperatingMode, ReconnectPolicy};
<!-- Updated: Validation Session 1 - TcpListener stays netstack-only; no tcp_listen in façade -->
pub use vpn_netstack::TcpStream;
#[cfg(feature = "wireguard")] pub use vpn_wireguard::{WireGuardConfig, PeerConfig, PrivateKey, PublicKey, PresharedKey};
#[cfg(feature = "mock")] pub use vpn_core::mock::{MockEngine, MockBehavior, MockPeers};

#[derive(Debug, thiserror::Error)] #[non_exhaustive]
pub enum Error { #[error(transparent)] Vpn(#[from] vpn_core::VpnError), #[error(transparent)] Net(#[from] vpn_netstack::NetStackError), #[error("profile error: {0}")] Profile(String), #[error(transparent)] Io(#[from] std::io::Error) }

// Manual `impl fmt::Debug for ConnectConfig`: prints `ConnectConfig::WireGuard { addresses, endpoint, mtu, private_key: "<redacted>", preshared_key: "<redacted>" }` / `ConnectConfig::Mock`. Never derives Debug.
#[non_exhaustive]
pub enum ConnectConfig { #[cfg(feature = "wireguard")] WireGuard(WireGuardConfig), #[cfg(feature = "mock")] Mock(MockEngine) }
#[derive(Debug, Clone, Default)]
pub struct ConnectOptions { pub session: vpn_core::SessionOptions }   // SessionOptions: Default exists from phase 3

/// Capabilities of every compiled-in protocol, in this order: WireGuard (feature `wireguard`), then Mock (feature `mock`).
pub fn protocols() -> Vec<Capabilities>;
// body: let mut v = Vec::new(); #[cfg(feature = "wireguard")] v.push(vpn_wireguard::WireGuardEngine::static_capabilities()); #[cfg(feature = "mock")] v.push(vpn_core::mock::MockEngine::static_capabilities()); v

// proxy.rs
pub mod proxy {
    /// Ok(()) iff `addr.ip().is_loopback()`; else Err(Error::Profile("--listen must be a loopback address (non-loopback listeners are not supported)".into())).
    pub fn ensure_loopback(addr: std::net::SocketAddr) -> Result<(), Error>;
}

pub struct VpnClient { /* Mutex<BTreeMap<SessionId, SessionSummary>> shared via Arc with sessions */ }
impl VpnClient {
    pub fn new() -> Self;
    pub async fn connect(&self, config: ConnectConfig, options: ConnectOptions) -> Result<Session, Error>;
    pub fn sessions(&self) -> Vec<SessionId>;     // live sessions, ascending
}
pub struct Session { /* TunnelSession, NetStack, Arc to registry */ }
impl Session {
    pub fn id(&self) -> SessionId;
    pub fn tunnel_config(&self) -> &TunnelConfig;
    pub fn state(&self) -> SessionState;
    pub fn take_events(&mut self) -> Option<tokio::sync::mpsc::Receiver<SessionEvent>>;
    pub async fn tcp_connect(&self, remote: std::net::SocketAddr) -> Result<TcpStream, Error>;
    /// (inbound, outbound) netstack-side drop counters: (netstack.dropped_inbound(), netstack.dropped_outbound()).
    pub fn netstack_drops(&self) -> (u64, u64);
    pub async fn disconnect(self) -> Result<(), Error>;   // shuts down the netstack, then the tunnel; removes from registry
}
impl Drop for Session  // removes the id from the registry; TunnelSession/NetStack drops cancel their tasks

// profile.rs
pub struct Profile { pub name: String, pub protocol: String, /* private: parsed body */ }
impl Profile {
    pub fn default_dir() -> Option<std::path::PathBuf>;   // std-only, see Context
    pub fn list(dir: &std::path::Path) -> Result<Vec<String>, Error>;     // *.toml file stems, sorted
    pub fn load(dir: &std::path::Path, name: &str) -> Result<Profile, Error>; // name must match ^[A-Za-z0-9_-]{1,64}$
    #[cfg(feature = "wireguard")]
    pub fn into_connect_config(self) -> Result<ConnectConfig, Error>;     // reads key files here
}
```

## Tasks

### Task 6.1 — Façade client and session
- Goal: `client.rs`, `session.rs`, `error.rs`, `lib.rs` per contract.
- Target files: those files.
- Steps:
  1. `VpnClient::connect`: build `Arc<dyn VpnEngine>` from `ConnectConfig` (`WireGuardEngine::new(cfg)?` or the mock engine); `TunnelSession::connect(engine, options.session).await?`; `let packets = tunnel.take_packets().expect("fresh session has packets")`; `NetStack::spawn(NetStackConfig::from_tunnel(tunnel.tunnel_config()), packets)?`; register `SessionSummary { id }`; return `Session`.
  <!-- Advice checkpoint: Session Option fields - 2026-12-07 -->
  2. `Session::disconnect`: `netstack.shutdown().await`, then `tunnel.disconnect().await?`, then remove from registry (also done in `Drop`, removal is idempotent). Fields are `netstack: Option<NetStack>` and `tunnel: Option<TunnelSession>`; `disconnect` uses `.take()` on both.
<!-- Red Team: Registry, drops, ensure_loopback - 2026-12-07 -->
  3. `lib.rs`: `pub fn protocols()` exactly as in the contract; `pub mod proxy;` with `ensure_loopback`; `Session::netstack_drops()` returns `(self.netstack.dropped_inbound(), self.netstack.dropped_outbound())`. There is no `Session::tcp_listen` and no `TcpListener` re-export.
  4. Every WireGuard-specific item (`ConnectConfig::WireGuard`, `Profile::into_connect_config`, WireGuard parsing structs, key-file reading) is behind `#[cfg(feature = "wireguard")]` so the mock-only build has no unused-code warnings.
  5. Test `crates/vpn-client/tests/registry.rs` (top line `#![cfg(all(feature = "wireguard", feature = "mock"))]`): `protocols_lists_compiled_engines` — `let p = vpn_client::protocols(); assert_eq!(p.len(), 2); assert!(matches!(p[0].protocol, ProtocolKind::WireGuard)); assert!(matches!(p[1].protocol, ProtocolKind::Mock));` (import `ProtocolKind` from `vpn_core`; add `ProtocolKind` to the `pub use vpn_core::{…}` list).
  6. Test `crates/vpn-client/tests/proxy.rs`: `ensure_loopback_accepts_loopback` (`127.0.0.1:1` and `[::1]:1` → Ok) and `ensure_loopback_rejects_other` (`0.0.0.0:1`, `192.168.1.1:1` → Err whose `to_string()` contains `loopback`).
  7. Crate doc in `lib.rs` shows the usage snippet from `examples/wireguard_tcp.rs` as a `no_run` doctest.
- Success criteria: builds with default features and with `--no-default-features --features mock`.
- Verify: `ak host gate --max-wait 2m -- cargo build -p vpn-client-rs` and `ak host gate --max-wait 2m -- cargo build -p vpn-client-rs --no-default-features --features mock` both exit 0 with no warnings; `ak host gate --max-wait 2m -- cargo test -p vpn-client-rs --all-features --test registry` prints `1 passed`; `ak host gate --max-wait 2m -- cargo test -p vpn-client-rs --test proxy` prints `2 passed`.

### Task 6.2 — Profiles
- Goal: `profile.rs` parses the TOML format above with credential separation.
- Target files: `crates/vpn-client/src/profile.rs`, `crates/vpn-client/tests/profile.rs`.
- Steps:
  1. Private serde structs mirroring the TOML with `#[serde(deny_unknown_fields)]`; there is no field that can hold a key inline.
<!-- Red Team: Hardened profile loading - 2026-12-07 -->
  2. `load`: validate name, then on unix check the profile dir and `<dir>/<name>.toml` with `std::fs::metadata(..)?.permissions().mode() & 0o022 == 0`, else `Error::Profile(format!("{path} must not be writable by group/others (chmod go-w)"))`. Read the file, parse with `toml::from_str`. Map `toml::de::Error` as: `let span = e.span().unwrap_or(0..0); Error::Profile(format!("invalid profile {name}: parse error at byte {}..{}", span.start, span.end))` — never include `e.to_string()`, `e.message()` or any source text. `protocol` must be `"wireguard"` (else `Error::Profile(format!("unsupported protocol {protocol:?}"))`).
  3. Shared helper `fn read_key_file(path: &Path) -> Result<Zeroizing<String>, Error>` used for both `private_key_file` and `preshared_key_file` (paths resolved relative to the profile dir):
     a. `std::fs::symlink_metadata(path)?`; if `file_type().is_symlink()` → `Error::Profile(format!("key file {} must not be a symlink", path.display()))`.
     b. `let mut f = std::fs::File::open(path)?; let m = f.metadata()?;` (metadata of the open handle); `!m.is_file()` → `Error::Profile("key file … must be a regular file")`.
     c. unix: `m.permissions().mode() & 0o077 != 0` → `Error::Profile(format!("key file {} must not be readable by group/others (chmod 600)", path.display()))`.
     d. `f.read_to_string(&mut Zeroizing<String>)`, trim into a new `Zeroizing<String>`.
     Then `PrivateKey::from_base64(&s)` / `PresharedKey::from_base64(&s)`; map parse failures to `Error::Profile(format!("key file {} is not a valid base64 32-byte key", path.display()))`. Build `WireGuardConfig` with `mtu` default `WireGuardConfig::DEFAULT_MTU` when absent. No Windows permission check (documented limitation).
  4. Error messages (both `Display` and `Debug`) never include key file contents or profile source text.
  5. Tests in `crates/vpn-client/tests/profile.rs` (top line `#![cfg(feature = "wireguard")]`; use `tempfile::tempdir()`; generate keys at runtime with `PrivateKey::generate()` and base64-encode them — never key literals; `chmod 600` key files and `chmod 700` the dir via `std::fs::set_permissions`). Exactly these 12 tests (unix-only ones marked `#[cfg(unix)]`; this host is Linux so all 12 run):
     - `profile_loads_and_converts` — valid profile (with PSK file) loads and `into_connect_config` returns `Ok`.
     - `profile_list_sorted_ignores_non_toml` — `b.toml`, `a.toml`, `notes.txt` → `["a", "b"]`.
     - `profile_rejects_inline_key` — `private_key = "..."` field → `Err` (deny_unknown_fields).
     - `profile_rejects_world_readable_key` (unix) — key mode 0644 → error containing `chmod 600`.
     - `profile_rejects_world_readable_psk` (unix) — private key 0600, PSK mode 0644 → error containing `chmod 600`.
     - `profile_rejects_symlinked_key` (unix) — `company.key` is a `std::os::unix::fs::symlink` to a 0600 key file → error containing `symlink`.
     - `profile_rejects_group_writable_dir` (unix) — dir mode 0775 → `load` error containing `chmod go-w`.
     - `profile_rejects_bad_name` — name `../etc` → error.
     - `profile_rejects_unsupported_protocol` — `protocol = "openvpn"` → error containing `unsupported protocol`.
     - `profile_parse_error_does_not_echo_source` — profile text containing `public_key = "SECRETMARKERxyz"` plus a syntax error (`mtu = = 1`); error `to_string()` and `format!("{:?}")` contain `parse error at byte` and do not contain `SECRETMARKERxyz`.
     - `connect_config_debug_redacts` — `format!("{:?}", config)` contains `<redacted>` and contains neither the private key's nor the PSK's base64 text.
     - `errors_never_contain_key_material` — for each bad key file case (0644 key, symlinked key, PSK file containing a valid base64 key followed by `garbage`, private key file containing a valid key truncated by 4 chars) format the error with `{}` and `{:?}`; assert none contains the base64 key text written to disk (nor its first 20 chars).
- Success criteria: tests pass.
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-client-rs --test profile` exits 0 and prints `12 passed`.

### Task 6.3 — Multi-session isolation test
- Goal: two concurrent sessions on the same CIDR reach different peers through explicit session selection.
- Target files: `crates/vpn-client/tests/multi_session.rs` (top line `#![cfg(feature = "mock")]`).
- Steps:
<!-- Red Team: Drop unused helper parameter - 2026-12-07 -->
  1. Helper `fn mock() -> (ConnectConfig, MockPeers)` with tunnel `10.0.0.2/24`, mtu 1420. Helper `spawn_peer(peers: MockPeers, banner: &'static [u8])`: receive `EnginePackets` from `peers.rx`, wrap them as a `NetstackPackets { tx: ep.to_netstack, rx: ep.from_netstack }` for a peer `NetStack` with address `10.0.0.1/24`, listen on port 5432, and for each accepted stream write `banner` then echo.
  2. Test `same_destination_two_sessions`: connect sessions A (banner `b"A"`) and B (banner `b"B"`); `tcp_connect(10.0.0.1:5432)` on each; first byte read is `A` and `B` respectively; `client.sessions().len() == 2`.
  3. Test `disconnect_one_keeps_other`: after both streams are open, `A.disconnect()`; B's stream still echoes `b"still-up"`; `client.sessions()` equals `[B.id()]`.
  4. Test `concurrent_streams_per_session`: 8 streams on each session, each echoes 32 KiB pattern; all verified.
- Success criteria: 3 tests pass.
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-client-rs --all-features --test multi_session` exits 0 and prints `3 passed`.

### Task 6.4 — CLI
- Goal: `vpn-client profiles list` and `vpn-client proxy`.
- Target files: `crates/vpn-cli/src/{main.rs,profiles.rs,proxy.rs}`, `crates/vpn-cli/tests/cli.rs`.
- Steps:
  1. clap derive: global `--profiles-dir <PATH>` (default `Profile::default_dir()`; error exit 2 if none), global `-v/--verbose` count for `tracing_subscriber` (`EnvFilter` default `warn`, `-v` → `info`, `-vv` → `debug`; logs to stderr). Subcommands: `profiles list`; `proxy --profile <NAME> --listen <SOCKETADDR> --remote <SOCKETADDR> [--max-connections <N, default 64>]`. No argument accepts key material.
  2. `profiles list`: print one profile name per line to stdout; exit 0 (empty dir prints nothing).
<!-- Red Team: Shared loopback check and honest listening log - 2026-12-07 -->
  3. `proxy`: first call `vpn_client::proxy::ensure_loopback(listen)`; on `Err(e)` print `error: {e}` to stderr and exit 2 **before** loading the profile. Otherwise load profile, `VpnClient::connect`, print `connected <session-id>` to stderr, bind `tokio::net::TcpListener::bind(listen)` (bind failure → exit 1), and only AFTER bind succeeds print `listening on <listener.local_addr()>` to stderr. Then accept loop with a `tokio::sync::Semaphore(max_connections)`; per connection: `session.tcp_connect(remote)` then `tokio::io::copy_bidirectional`; log errors per connection at `info`. On `tokio::signal::ctrl_c()`: stop accepting, `session.disconnect().await`, exit 0.
  4. Exit codes: 0 success, 1 runtime error, 2 usage/validation error. `main` returns `std::process::ExitCode`.
  5. Tests in `tests/cli.rs` using `std::process::Command::new(env!("CARGO_BIN_EXE_vpn-client"))`: `proxy --profiles-dir <tmp> --profile x --listen 0.0.0.0:15432 --remote 10.0.0.1:1` exits with code 2 and stderr contains `loopback`; `profiles list` on a temp dir with `b.toml`, `a.toml`, `notes.txt` prints exactly `a\nb\n`; `--help` exits 0 and stdout contains `proxy`. Test names: `cli_rejects_non_loopback_listen`, `cli_profiles_list_sorted`, `cli_help_lists_proxy`.
- Success criteria: CLI tests pass.
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-cli` exits 0 and prints `3 passed`.

### Task 6.5 — Examples
- Goal: three runnable examples.
- Target files: `crates/vpn-client/examples/{wireguard_tcp.rs,tcp_proxy.rs,multi_session.rs}`; add `[[example]] name = "multi_session" required-features = ["mock"]` to `crates/vpn-client/Cargo.toml`.
- Steps:
  1. `wireguard_tcp`: args `<profiles-dir> <profile> <remote-addr>`; connects, opens TCP, writes `hello\n`, reads up to 1 KiB with a 10 s timeout, prints the bytes received count and the text, disconnects. Exit nonzero on error.
  2. `tcp_proxy`: args `<profiles-dir> <profile> <listen-loopback-addr> <remote-addr>`; minimal library-level proxy; calls `vpn_client::proxy::ensure_loopback(listen)?` first (the same function the CLI uses) for embedding reference.
  3. `multi_session`: uses two mock engines with identical CIDRs and in-process peer stacks (same as task 6.3) and prints `session-1 -> A`, `session-2 -> B`.
- Success criteria: examples compile; `multi_session` runs offline.
- Verify: `ak host gate --max-wait 2m -- cargo build -p vpn-client-rs --all-features --examples` exits 0 AND `cargo run -q -p vpn-client-rs --all-features --example multi_session` prints two lines ending in `-> A` and `-> B`.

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
- `cargo fmt --all --check`; `ak host gate --max-wait 2m -- cargo clippy --workspace --all-targets --all-features -- -D warnings`; `ak host gate --max-wait 2m -- cargo test --workspace --all-features`;
  <!-- Red Team: Mock-only build and offline deny split - 2026-12-07 -->
  `ak host gate --max-wait 2m -- cargo build -p vpn-client-rs --no-default-features --features mock`; `cargo deny check licenses bans sources` all exit 0 (offline). `cargo deny check advisories` needs network once to fetch the RustSec DB; a network failure there is an environment issue → Failure Protocol, never a license/ban change.
- Expected test counts: vpn-client-rs `profile` 12 passed, `multi_session` 3 passed, `registry` 1 passed, `proxy` 2 passed; vpn-cli 3 passed.
- Commit: `feat(client): add session API, profiles, CLI proxy and examples`.

## Security Considerations
- Loopback check (`vpn_client::proxy::ensure_loopback`, single implementation) precedes any network or credential work.
- Inbound listeners are not exposed by the façade (`TcpListener` is netstack-internal).
- Profiles cannot carry inline keys; key files (private key and PSK) must be regular non-symlink files with mode 0600-or-stricter on unix; profile file and dir must not be group/world-writable; TOML parse errors report byte spans only. Windows permission checks are not implemented: document as a limitation in phase 8.

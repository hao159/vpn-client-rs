# Omnitun research report

Evaluation of [GarageDeveloper/omnitun](https://github.com/GarageDeveloper/omnitun) against the checklist in `docs/master-prompt.md` §3. Fetched 2026-12-07 from branch `HEAD` (default branch `main`, last push 2026-12-06). Every claim below comes from a file listed under Sources; claims about files that were not fetched are marked `[UNVERIFIED]`. No Omnitun code is copied into this repository.

## Summary

Omnitun is a multi-vendor **system VPN** for macOS, Linux and Windows (README). A root daemon (`omnitund`) creates one tun interface per session and installs routes and split DNS; protocol engines (`omnitun-engine`) run unprivileged and exchange IP packets with the daemon. The README lists Fortinet SSL VPN, IPsec (IKEv2, IKEv1 with XAuth), OpenVPN 2.4–2.6, L2TP over IPsec and WireGuard (on boringtun).

Metadata (GitHub API, 2026-12-07): repository license Apache-2.0; workspace `license = "MIT OR Apache-2.0"` (root `Cargo.toml`); created 2026-10-27; 3 stars; workspace version 0.5.0, edition 2024, `rust-version = "1.95"`. It is young (about six weeks old) and has little external adoption, so its design choices are useful ideas, not a proven base.

Fit for vpn-client-rs: Omnitun targets Mode B (system VPN). Its engine/packet-channel split matches our needs; its tun, OS network configuration and daemon layers do not apply to application-scoped Mode A.

## Workspace and crate boundaries

Root `Cargo.toml`: `resolver = "3"`, `members = ["crates/*"]`, shared `[workspace.dependencies]` for the internal crates and common libraries (`tokio`, `tokio-util`, `bytes`, `thiserror`, `anyhow`, `async-trait`, `serde`, `toml`, `tracing`, `ipnet`, `clap`, `rand`, `hex`).

The README crate table lists: `vpn-core` (engine trait, `TunnelSettings`, profiles, `Prompter`, IPC protocol), `vpn-platform` (tun per session, routes, split DNS, conflict registry), one crate per protocol (`vpn-fortissl`, `vpn-ipsec`, `vpn-openvpn`, `vpn-l2tp`, `vpn-wireguard`), `vpn-tls` (client certificates), `daemon` → `omnitund`, `engine` → `omnitun-engine`, `vpn-client` (user side: profiles, Keychain, daemon client, imports), `vpn-ffi` (UniFFI for Swift) and `cli` → `omnitunctl`. The workspace also declares `vpn-dnsproxy` and `vpn-transport` (`Cargo.toml`); their roles were not read `[UNVERIFIED]`.

## Engine abstraction

`crates/vpn-core/src/engine.rs` defines:

- `trait Engine: Send` (via `async_trait`) with `connect(&mut self, &SessionContext) -> anyhow::Result<TunnelSettings>`, `run(&mut self, &SessionContext, PacketIo) -> anyhow::Result<()>` and `disconnect(&mut self)`.
- `SessionContext { name, prompter: Arc<dyn Prompter>, cancel: CancellationToken, stats: Arc<TunnelStats> }`.
- `PacketIo { to_tun: mpsc::Sender<Bytes>, from_tun: mpsc::Receiver<Bytes> }`: IP packets as `Bytes` over Tokio mpsc channels.
- `TunnelStats` with relaxed `AtomicU64` counters for packets and bytes.

The lifecycle is documented in the trait comment: `connect` authenticates and negotiates, the session manager creates the tun interface from the returned settings, `run` moves packets until the tunnel ends or `cancel` fires, then `disconnect` does a best-effort logout. Control plane (`connect` → `TunnelSettings`) and data plane (`run` with `PacketIo`) are separate calls on one mutable engine object. There is no capability-discovery method on the trait.

## Protocol implementations

Only `crates/vpn-wireguard/src/lib.rs` was read. `WireGuardEngine` wraps boringtun's sans-IO `noise::Tunn` (`boringtun = { version = "0.7", default-features = false }` in `crates/vpn-wireguard/Cargo.toml`):

- One connected `tokio::net::UdpSocket` per session; datagrams from other sources never reach boringtun and the endpoint does not roam.
- Handshake: 3 attempts of 5 s each, by calling `format_handshake_initiation` and feeding replies to `decapsulate`; after `WriteToNetwork` it calls `decapsulate(None, &[], …)` again to flush queued packets.
- `run` is a `tokio::select!` over UDP receive, outbound packets, a 250 ms `update_timers` tick and cancellation. `ConnectionExpired` from the timers ends the session with a timeout failure.
- Cryptokey routing: inbound packets are accepted only if the source is in `AllowedIPs` and the destination is one of the local addresses. IPv4 only; IPv6 packets are dropped.
- Transient UDP errors (ICMP unreachable during a peer restart) are ignored once the session is established.
- The receiver index is 24 random bits from `rand`.

Other engines (Fortinet SSL, IPsec, OpenVPN, L2TP) were not read; their feature claims come from the README only `[UNVERIFIED]`.

## Auth and session lifecycle

- Secrets are requested through `Prompter::ask` and returned as `Zeroizing<String>`; the WireGuard private key and PSK are parsed into `Zeroizing<[u8; 32]>` (`vpn-wireguard/src/lib.rs`). The README states secrets stay in the user's Keychain and reach an engine only on request.
- `crates/daemon/src/manager.rs`: one task per session drives its engine, tun interface and network configuration. Constants include `MAX_RECONNECTS = 5`, `MAX_SESSIONS = 16`, `MAX_SESSIONS_PER_USER = 8`, `STABLE_UPTIME = 60 s` (resets the reconnect counter), bounds on what a gateway may push (`MAX_ROUTES = 256`, `MAX_DNS_SERVERS = 4`, `MAX_DNS_DOMAINS = 32`, MTU 576–9000) and reserved prefixes no tunnel may route (`0/8`, `127/8`, `224/3`). State changes are broadcast to watchers (`WATCH_QUEUE = 256`). Shutdown is a `CancellationToken`.
- README: reconnection after a drop uses 5 attempts with exponential backoff, keeping the secrets in memory for the session.

## Packet exchange

`crates/vpn-platform/src/tun.rs` bridges a `tun_rs::AsyncDevice` to `PacketIo` with two bounded `mpsc::channel::<Bytes>(512)` queues and two pump tasks (reader, writer) that stop on cancellation or channel close; `Drop` aborts the pumps. Each packet is copied into a fresh `Bytes` (`Bytes::copy_from_slice`). The WireGuard engine awaits `to_tun.send(...)` inside its select loop, so a full tun queue blocks the loop, including the timer tick (an inference from the code, not tested) `[UNVERIFIED]`.

## Protocol vs platform separation

The README principle "Independent engines behind one trait" holds in the WireGuard engine: it uses only a UDP socket and `PacketIo`, and never touches tun devices, routes or DNS. All OS work sits in `vpn-platform` and the daemon:

- `tun.rs` creates interfaces (`tun_rs`, Wintun on Windows) and on unix can pass the descriptor to the engine process (`TunDevice::fd`, `attach(OwnedFd, …)` with one `unsafe` block for `from_fd`).
- `netconfig.rs` installs routes and DNS per session, recording each change as an `Undo` step; on Linux it shells out to `ip route` (and per the README, `resolvectl`); gateway host routes are reference-counted in a global map shared by sessions.

This separation is the part most relevant to us: an engine that only produces and consumes IP packets can be paired with a userspace TCP/IP stack instead of a tun interface.

## Configuration

`crates/vpn-core/src/profile.rs`: a `Profile` stored in the user's `profiles.toml` with identity (UUID `id`, `name`, `folder`), routing choices (`routes`, `full_tunnel`, `split_routes`, `extra_routes`, `excluded_domains`, `via` for chaining, `exclusive`) and a `#[serde(tag = "protocol")]` enum `ProtocolConfig { FortiSsl, Ipsec, OpenVpn, L2tp, WireGuard }` flattened into it. Some profile types implement `Debug` by hand to elide fields (for example `keychain_ca_pem` printed as `…`). README limitation: OpenVPN client keys and tls-auth/tls-crypt keys are stored inline in `profiles.toml`.

The tagged-enum protocol config is a good fit for our `ConnectConfig`; the routing fields are system-VPN concerns that do not apply to Mode A.

## Error handling

`crates/vpn-core/src/failure.rs`: errors are `anyhow::Error`; a typed `Failure { kind: FailureKind, message }` can be attached anywhere in the chain and recovered with `kind_of`. `FailureKind` has variants such as `Unreachable`, `AuthFailed`, `OtpRejected`, `PskRejected`, `CertificateUntrusted`, `Conflict`, `NeedsUser`, `Cancelled`, `Timeout`, `ServiceUnavailable`, `Other`. A `FailureExt::kind` adapter tags results. This gives clients a stable reason without string parsing, but the library-level API is `anyhow`, not typed `thiserror` enums.

## Security assumptions and limits

From the README and the WireGuard engine:

- Privilege separation: only `omnitund` runs as root and contains no protocol code; engines run as an unprivileged `_omnitun` account, sandboxed on macOS; Linux engines are "not sandboxed yet".
- WireGuard: connected UDP socket, cryptokey-routing check on inbound packets, keys asked at connect time rather than stored in the daemon's profile.
- Limitations stated in the README: no IPv6 inside tunnels; IKEv1 PSK only; IKEv2 without IKE SA rekey, fragmentation or MOBIKE; no certificate revocation checks; OpenVPN keys inline in `profiles.toml`; compressed OpenVPN packets dropped (VORACLE).
- The daemon is root-equivalent and changes system routes and DNS, which our Mode A forbids.

## Tests and docs

Test counts in the fetched files: `profile.rs` 11 `#[test]`, `failure.rs` 1, `vpn-wireguard/src/lib.rs` 2 `#[test]` + 1 `#[tokio::test]` (an in-process boringtun server answering handshakes), `netconfig.rs` 4, `manager.rs` 17 `#[test]` + 21 `#[tokio::test]`. The README describes loopback tests against fake gateways and Docker interop folders (`interop/`) against strongSwan 5.9, OpenVPN 2.6, xl2tpd/pppd and kernel WireGuard; CI runs `cargo fmt --check`, `clippy -D warnings`, `cargo test --locked` and `cargo deny check licenses`. Interop folders were not read `[UNVERIFIED]`.

## Reuse verdict

Omnitun is a system VPN (daemon, TUN, OS netconfig). Its TUN, netconfig and daemon layers are unsuitable for application-scoped Mode A. Its boringtun usage (`default-features = false`) and per-protocol crate split are reusable as ideas. No code is copied.

| Area | Reuse / Redesign / Unsuitable | Reason |
| --- | --- | --- |
| Per-protocol crate split over a core crate | Reuse (idea) | Keeps protocol dependencies isolated; we create crates only when their code lands |
| boringtun `Tunn` with `default-features = false` | Reuse (idea) | Sans-IO, no device or daemon code pulled in; same choice in ADR 0002 |
| `Engine` trait: `connect` → settings, `run` with `PacketIo` | Redesign | Packet channel fits; we return an established tunnel with its own driver task, add events, capabilities and typed errors (ADR 0004) |
| Bounded `mpsc<Bytes>` packet queues | Reuse (idea) | Matches the bounded-channel requirement; we avoid awaiting a full queue inside the timer loop |
| Inbound cryptokey-routing check | Reuse (idea) | Cheap defence that applies equally to a userspace stack |
| `anyhow` + attached `FailureKind` | Redesign | We expose typed `thiserror` errors from library crates |
| Tagged-enum `ProtocolConfig` profiles | Redesign | Same shape, but keys stay in separate files, never inline (ADR 0005) |
| Root daemon, IPC, reconnection manager | Unsuitable | Mode A runs inside the application process with no privileged helper |
| `vpn-platform` tun interfaces | Unsuitable | Mode A forbids TUN devices |
| `netconfig` routes and DNS | Unsuitable | Mode A forbids OS route and DNS changes |

## Sources

Fetched 2026-12-07 with `curl -sf https://raw.githubusercontent.com/GarageDeveloper/omnitun/HEAD/<path>` (kept in memory, not stored in this repository):

- `README.md`
- `Cargo.toml`
- `crates/vpn-core/src/engine.rs`
- `crates/vpn-core/src/profile.rs`
- `crates/vpn-core/src/failure.rs`
- `crates/vpn-wireguard/src/lib.rs`
- `crates/vpn-wireguard/Cargo.toml`
- `crates/vpn-platform/src/tun.rs`
- `crates/vpn-platform/src/netconfig.rs`
- `crates/daemon/src/manager.rs`

Repository metadata: `curl -s https://api.github.com/repos/GarageDeveloper/omnitun | jq -r '.license.spdx_id, .created_at, .stargazers_count, .pushed_at, .default_branch'` → `Apache-2.0`, `2026-10-27T22:30:38Z`, `3`, `2026-12-06T19:23:19Z`, `main`.

Background: `plans/reports/brainstorm-261207-vpn-client-rs-bootstrap.md` (Omnitun summary, 2026-12-07).

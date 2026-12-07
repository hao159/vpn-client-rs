# Brainstorm — vpn-client-rs bootstrap (Phase 0, Phase 1, minimal Phase 2)

Source brief: `docs/master-prompt.md`. Status: contract accepted for planning.

## Observed environment (2026-12-07)

| Item | State |
|---|---|
| Dev host | Debian 13, 4 CPU, 5.8 GiB RAM, 81 GB free; user `hao` in `sudo` group |
| Rust | not installed; current stable is 1.100.1 (rustup, user-space install) |
| C toolchain / git | `gcc`, `cc`, `git` missing; user installs `build-essential git pkg-config` |
| Docker / wg locally | missing; not needed locally |
| Test VM | `hao@10.222.1.115`, Ubuntu 22.04, kernel 5.15, Docker 29.6.1, user in `docker` group, `wireguard.ko` present but not loaded, sudo needs a password. Key auth: `~/.ssh/vpn_testvm`. Host is shared (`docker-vela-db-demo`, several existing bridges). |
| Repo | only `docs/master-prompt.md` and agent tooling; no git repo |

## Research facts checked (crates.io / GitHub API, 2026-12-07)

| Candidate | Version | License | Last update | Note |
|---|---|---|---|---|
| boringtun | 0.7.1 | BSD-3-Clause | 2026-05-01 | Sans-IO `noise::Tunn`; used by Omnitun and onetun |
| gotatun (Mullvad) | 0.10.3 | MPL-2.0 | 2026-11-09 | Active boringtun fork; weak copyleft |
| defguard_boringtun | 0.7.2 | BSD-3-Clause | 2026-11-17 | Maintained boringtun fork |
| tokio-wireguard | 0.1.3 | MIT OR Apache-2.0 | 2024-08-04 | Stale, 365 recent downloads |
| smoltcp | 0.14.0 | 0BSD | 2026-08-17 | De-facto Rust userspace TCP/IP |
| onetun | 0.3.10 | MIT | 2024-12-01 | boringtun + smoltcp port-forwarder; pattern reference |
| hickory-proto | 0.26.4 | MIT OR Apache-2.0 | 2026-11-24 | Tunnel DNS, later milestone |

Omnitun (`GarageDeveloper/omnitun`, Apache-2.0 repo, workspace `MIT OR Apache-2.0`, created 2026-10-27, 3 stars): a **system VPN** — daemon, `vpn-platform` (TUN, netconfig, fd passing), Swift and Tauri apps. Its `vpn-wireguard` uses `boringtun 0.7` with `default-features = false`. Reusable as reference: crate split by protocol, boringtun usage, profile/prompt model. Unsuitable for Mode A: TUN and OS netconfig coupling, daemon/IPC lifecycle.

crates.io names: `vpn-client` is **taken** (0.0.7); `vpn-client-rs`, `vpn-core`, `vpn-netstack` are free.

## Contract

**Outcome.** A Rust application opens a TCP connection to a private service through an in-process WireGuard tunnel (boringtun + smoltcp). No TUN, no root, no route or DNS changes on the dev host. Phase 0 docs and a Phase 1 core with a mock engine back it.

**Constraints.**
- Stable Rust via rustup, edition 2024, Tokio, `thiserror`, `tracing`; workspace license `MIT OR Apache-2.0`, enforced by `cargo-deny`.
- No custom crypto; boringtun supplies Noise/ChaCha20-Poly1305.
- Bounded channels everywhere; packet length validation; `secrecy` + `zeroize` for keys; no secrets in CLI args or logs.
- Mode A only; engines never touch OS routing or DNS.
- Test VM is shared: tests run under a dedicated Docker network and compose project, use unique ports, and are torn down after each run. No changes to existing containers. Credentials stay out of the repo.
- Offline tests never need the VM; live tests are opt-in through an env var.

**Non-goals.** OpenVPN, IPsec/IKEv2, and Fortinet code; they get research notes and matrix rows marked "not started" only. Also out: Mode B, empty placeholder crates, a plugin system, UDP sockets and tunnel DNS (both deferred to the multi-session milestone), a daemon behind `connect`/`status`/`disconnect`, GUI work, and telemetry.

**Acceptance criteria.**
1. `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` and `cargo deny check` pass offline.
2. Mock-engine tests cover lifecycle transitions, cancellation mid-connect, graceful shutdown with task cleanup, a full bounded queue applying backpressure, and two concurrent mock sessions on the same CIDR staying isolated.
3. Netstack test: two smoltcp stacks joined by an in-memory packet pipe exchange TCP data through the public `AsyncRead`/`AsyncWrite` stream.
4. Offline WireGuard test: client engine ↔ in-process boringtun peer over loopback UDP completes a handshake and carries a TCP echo.
5. Live interop, opt-in: a kernel WireGuard peer in a privileged container on the test VM, plus a TCP service behind it. `examples/wireguard_tcp.rs` gets data from that service while running as non-root. Before/after snapshots of `ip route`, `ip addr` and `/etc/resolv.conf` on the dev host are identical, and no tun device is created.
6. Shutdown completes within a bounded timeout; all session tasks join and the UDP socket closes.
7. CLI: `vpn-client proxy --profile X --listen 127.0.0.1:P --remote IP:PORT` works end to end and rejects non-loopback listeners. `profiles list` reads the config dir. No stub commands.
8. Docs: `ARCHITECTURE.md`, `PROTOCOL_MATRIX.md`, `SECURITY_MODEL.md`, `ROADMAP.md`, `research/omnitun.md`, `research/dependencies.md`, ADRs and the final engineering report. Every claim is tagged verified or unverified. The cross-platform CI workflow is written but recorded as unverified until a remote exists.

## Trade-offs

| Decision | Option | Load-bearing assumption | Fails first when |
|---|---|---|---|
| WireGuard core | **boringtun 0.7.1 (chosen)** | Sans-IO `Tunn` API stays stable and security fixes keep landing | Upstream stalls on a CVE; the swap target is defguard_boringtun or gotatun |
| | gotatun 0.10.3 | MPL-2.0 is acceptable as an unmodified dependency | A downstream user bans copyleft, or its API is not sans-IO (unverified) |
| | tokio-wireguard | It keeps being maintained | It already looks unmaintained (no release since 2024-08) |
| Workspace | **5 crates (chosen)**: `vpn-core`, `vpn-netstack`, `vpn-wireguard`, façade package `vpn-client-rs` (lib `vpn_client`), `vpn-cli` | Netstack and engines evolve independently | Over-split if no second protocol ever lands; merge cost is low |
| | Single crate with features | All protocols share one dependency graph | OpenVPN FFI or IKE C dependencies bloat the build for everyone |
| | Proposed 9 crates | Empty crates cost nothing | They violate the no-placeholder rule; vpn-dns, ipsec, openvpn and fortinet would hold no code yet |
| Data plane | **Engine returns `TunnelConfig` + bounded bidirectional `Bytes` IP-packet channel + event stream (chosen)** | Every target protocol yields IP packets | A socket-only transport appears; none is evidenced in the roadmap |

Second-case trace, OpenVPN: this adds a `vpn-openvpn` crate that implements the same engine trait and sits behind a façade feature. `vpn-core` and `vpn-netstack` stay unchanged. Fortinet SSL is PPP-over-TLS, which also yields IP packets after PPP decapsulation, so the packet contract holds.

## Better approaches

- **9-crate layout → 5 crates now.** The others are created when their code lands. Evidence: the master prompt bans placeholders, and only WireGuard is in scope.
- **Publish as `vpn-client-rs`.** The name `vpn-client` is taken on crates.io. The package is `vpn-client-rs` and the lib name stays `vpn_client`, so `use vpn_client::…` keeps the brief's API.
- **CLI `connect`/`status`/`disconnect` deferred.** They need a background process and IPC. The foreground `proxy` delivers the real use case now.
- **No socket-transport abstraction.** All listed protocols are packet-based (see the trace above).

## Risks — resolved under `--advice` (kongming checkpoint, 2026-12-07)

Verdict: **GO on boringtun 0.7.1**; no risk blocks the plan. Watch next: timer-task starvation under backpressure.

| Risk | Decision | Proof / gate |
|---|---|---|
| smoltcp throughput, MTU | Configurable socket buffers (256 KiB–1 MiB default; window scale derives from rx-buffer size), `socket-tcp-cubic` congestion control per socket, MTU from `TunnelConfig` (default 1420, user override), batched drain per wake, packet channel ≥1024 | 100 MB checksum-verified transfer each direction through the kernel peer, at MTU 1420 and 1280 and under `tc netem` loss; record the throughput floor as a regression number |
| boringtun timers | One task owns `Tunn` and the UDP socket (no mutex). It selects over cancel, UDP recv, outbound recv and a 250 ms tick. Inside select arms, never await a bounded send: use `try_send`, count drops. After `WriteToNetwork`, repeat decapsulate until `Done`. Treat `ConnectionExpired` as state: emit an event, re-initiate the handshake | **Phase 2 exit gate:** a 200 s continuous echo with no stream errors and a fresh `latest-handshake`. Also a stalled-reader test, plus a nightly idle >540 s then reconnect. boringtun reads its own clock, so `tokio::time::pause()` cannot fake rekeys |
| UDP dev host → VM | **Verified 2026-12-07:** a datagram to a Docker-published UDP port (51900) on the VM arrived in the container. Endpoint comes from an env var; the live test is `#[ignore]` | Fallback: run the client test binary in a second container on the same compose network |
| Shared VM privilege | No sudo grant. Docker-group membership is already root-equivalent. The peer runs with `--cap-add NET_ADMIN` (not `--privileged`); the TCP service shares the peer's netns (`--network container:<peer>`). Use a unique compose project name and subnet; containers are prefixed `vpnrs-` | The owner loads the module once as explicit consent (`sudo modprobe wireguard`); `lsmod` is captured before and after |
| Zeroization | `SECURITY_MODEL.md` states three things. **Wiped:** config-layer keys in `secrecy`/`Zeroizing` until handoff, with redacted `Debug`. **Not wiped:** the boringtun PSK (a `Copy` array), session keys, compiler copies, swap and core dumps. **Out of scope:** an attacker who can read process memory. Never claim "keys are zeroized" | Redaction tests on `Debug`, errors and events |
| Engine dependency | boringtun 0.7.1. Fallback is defguard_boringtun 0.7.2, a near drop-in. gotatun is not adopted now (MPL-2.0, different API). No boringtun or x25519 types in public signatures; record an ADR | Switch if a RUSTSEC advisory stays unfixed for 30 days, or a fix lands only in a fork |

Still unverified, to check during implementation: smoltcp lacks path-MTU discovery and SACK retransmit; Docker-published ports bypass ufw (the probe passed, but the rule was not inspected); x25519-dalek wipes `StaticSecret` on drop.

## Environment status (updated)

- Dev host: rustc/cargo 1.100.1 (minimal profile + rustfmt + clippy) in `~/.cargo`, `build-essential`, `git`, `pkg-config` installed; linker verified by building a binary. Repo initialized with `git init -b main` (no commits).
- `cargo-deny` 0.22.3 (prebuilt musl release, SHA-256 verified) and `cargo-nextest` 0.9.152 (official prebuilt) in `~/.cargo/bin`. Building from source via `cargo install` timed out after 30 min, so prebuilt binaries are the install path.
- VM: key auth working, user in `docker` group, image `alpine:3` pulled, no `vpnrs-*` containers left running.

## Handoff

Next: `/ak-plan --advice` using this report, then `/ak-cook --advice`. Only remaining owner action: `sudo modprobe wireguard` on the VM, run once before the live interop test.

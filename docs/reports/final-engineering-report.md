# Final engineering report: vpn-client-rs bootstrap

Date: 2026-12-07. Scope: master prompt §13 (Phase 0 research, Phase 1 core, smallest Phase 2 slice). Code state: commits `544e1a7` … `c5d4d4b` on `main` (`git log --oneline`). Every claim is **verified** (a test, command output or report section is named) or **unverified**. Nothing is released and nothing here is a production readiness statement.

## What was implemented

- **Research and decisions** (`544e1a7`): protocol landscape, Omnitun study, feasibility and risks, dependency and license review (`docs/research/`); ADRs 0001–0005 (`docs/adr/`).
- **Workspace** (`8055ac1`): five crates, `MIT OR Apache-2.0`, `unsafe_code = "forbid"`, CI workflow for Linux/macOS/Windows, `cargo deny` policy.
- **Core** (`e9750d7`, `0834fbf`): `VpnEngine` contract, `Capabilities`, `TunnelSession` with retry/backoff, cancellation and shutdown timeout, `SessionState`/`SessionEvent`, bounded packet channel, `MockEngine`. Zero channel capacities are rejected as a config error.
- **Netstack** (`9ce93ee`, `b3f50d8`, `bb8901a`): smoltcp stack per session with `TcpStream`/`TcpListener`, `LISTEN_BACKLOG` = 16, random ISN seed and port start. Fixes: 130 s stream timeout (above smoltcp's 60 s maximum probe back-off), keep-alive disabled on orphaned (dropped) streams so they are reaped, `ConnectionReset` instead of EOF when a half-closed stream is reset, monotonic clock for smoltcp timestamps, minimum RTO 200 ms (see Decisions).
- **WireGuard engine** (`b72ab65`, `6e95d08`): boringtun 0.7.1 sans-IO `Tunn` driven by one task per session, allowed-IPs filter in both directions, handshake resend and cancel, 250 ms timer tick that is not starved under load, 4 MiB `SO_RCVBUF` request via socket2, transient handling of ICMP-driven UDP errors.
- **Client façade and CLI** (`5ccc8de`, `c4620fe`): `VpnClient`, `Session`, `ConnectConfig` with redacted `Debug`, TOML profiles with keys in separate files, protocol registry `vpn_client::protocols() -> Vec<Capabilities>`, examples `wireguard_tcp`, `tcp_proxy`, `multi_session`, binary `vpn-client` with `profiles list` and a loopback-only `proxy`. Hardening: key files must be regular files (FIFOs rejected instead of hanging) and the opened file must match the checked one by device and inode; `--max-connections` is a `NonZeroU16`; the proxy installs its Ctrl-C handler before printing its readiness line.
- **Live interop** (`c5d4d4b`): `scripts/interop/*` and `crates/vpn-client/tests/live_wireguard.rs`.

### Decisions and fixes made during implementation

| Topic | Decision or fix | Source |
| --- | --- | --- |
| RUSTSEC-2026-0620 | Ignored in `deny.toml`: curve25519-dalek's AVX-512 backend needs a nightly compiler; boringtun reaches it only through x25519-dalek. Remove once boringtun depends on curve25519-dalek >= 5.1.0; defguard_boringtun 0.7.2 (x25519-dalek ^3.0) would clear it | ADR 0002, `deny.toml` |
| smoltcp minimum RTO | Pinned to smoltcp main rev `7de3776` for `set_min_rto(200 ms)` (user decision). 0.14.0 fixes the minimum RTO at 1 s, and each unrepaired loss stalled a stream for 1 s. 8 MiB echo at MTU 1420: 93 s → 6.7 s (commit `bb8901a`); in the interop calibration 82.3 s → 5.6 s | ADR 0003, `bb8901a`, [interop report](interop-wireguard-2026-12.md) Path conditions |
| Bulk test timeout | Default raised from 300 s to 600 s (user decision); the 1 % loss row uses 900 s | `live_wireguard.rs` (`VPNRS_BULK_TIMEOUT_S`) |
| UDP receive buffer | Tunnel socket requests a 4 MiB `SO_RCVBUF` (socket2). The Linux default (208 KiB) queues about 93 full-size datagrams, below the netstack's 512 KiB TCP window; loopback tests measured the drop point at the default size. Live `RcvbufErrors` delta was 0 for all four bulk transfers | `crates/vpn-wireguard/src/engine.rs`, `b72ab65`, interop report Throughput |
| ICMP-driven UDP errors | Connection refused/reset, `EMSGSIZE`, host unreachable and network unreachable are transient (unauthenticated ICMP must not end a session; the kernel fragments later datagrams). Consequence: a dead network leaves the session `Connected` until WireGuard expiry | `6e95d08`; `message_too_long_is_transient`, `peer_restart_recovers` |
| Keepalive after expiry | After `ConnectionExpired`, persistent keepalive stops until the next outbound packet (differs from kernel WireGuard) | boringtun behaviour; unverified by a dedicated test |
| Test VM incident | A high-rate (about 4000 pps) diagnostic UDP probe made the VM unreachable for about 20 minutes, likely a path filter. Rule since then: only the live tests' own traffic goes to the VM | Phase 7 execution notes |

## What was tested

Offline gate, run 2026-12-07 on Linux (dev host):

```
cargo fmt --all --check                                                       -> rc=0
cargo clippy --workspace --all-targets --all-features -- -D warnings          -> Finished `dev` profile ..., rc=0
cargo test --workspace --all-features                                         -> every "test result: ok", 0 failed, rc=0
cargo deny check                                                              -> advisories ok, bans ok, licenses ok, sources ok
cargo build -p vpn-client-rs --no-default-features --features mock           -> Finished `dev` profile ..., rc=0
```

Offline test counts per crate (`cargo test --workspace --all-features`):

| Crate | Unit | Integration | Total |
| --- | --- | --- | --- |
| vpn-core | 9 | 12 (`session_lifecycle`) | 21 |
| vpn-netstack | 4 | 13 (`pipe_tcp`) | 17 |
| vpn-wireguard | 17 | 8 (`loopback_peer`) | 25 |
| vpn-client-rs | 0 | 19 (`multi_session` 3, `profile` 13, `proxy` 2, `registry` 1); `live_wireguard` 6 ignored | 19 |
| vpn-cli | 0 | 4 (`cli`) | 4 |
| Doc tests | | | 1 |
| **Total** | | | **87 passed, 0 failed, 6 ignored** |

Live interop against Linux kernel WireGuard 5.15 in Docker on the test VM, debug build, non-root client, no tun device ([interop report](interop-wireguard-2026-12.md)): all 11 steps of `scripts/interop/run-matrix.sh` PASS.

| Check | Result |
| --- | --- |
| Echo (`live_echo`), CLI proxy, `wireguard_tcp` example | PASS |
| 100 MiB echoed and compared, MTU 1420 | 34.01 s, 5.88 MiB/s round trip |
| 100 MiB, MTU 1280 | 29.68 s, 6.74 MiB/s |
| 100 MiB, MTU 1280, 1 % netem loss peer→client | 54.03 s, 3.70 MiB/s |
| Drops in a 20 MiB echo (`live_dropped_packets_low`) | 0 events, 0 netstack, `RcvbufErrors` delta 0 |
| Rekey soak 200 s (`live_rekey_soak_200s`) | 2001 round trips; handshakes at 0.0 s and 120.3 s; VM latest handshake advanced |
| Idle 545 s (`live_idle_545s`) | `ConnectionExpired` at 540.0 s; re-handshake on next packet at 560 s |
| Stalled reader (`live_stalled_reader`) | stalled 4 MiB writer pending at 150 s; 30/30 round trips on a second stream |
| Host isolation | routes, addresses, links, `resolv.conf`, tun devices unchanged |
| Leak check | `git grep --untracked` for key shapes and the client key: clean |

Lab path conditions: 0.6–2.8 % ambient loss each way (unverified for the interop run itself), path MTU dev host → VM 1420, so tunnel MTU 1420 runs over locally fragmented outer datagrams (1480 B) with about 13.6 % reordering; the largest unfragmented inner MTU is 1360. Throughput numbers are for a debug build on this path and are not a performance claim.

## What is still experimental

- The WireGuard engine and the whole public API (`vpn_client`); no stability guarantee.
- smoltcp from a git revision instead of a release.
- IPv6 inner traffic: implemented and unit-tested, unverified live.
- Interop with any WireGuard peer other than Linux kernel WireGuard 5.15: unverified.

## What is not yet supported

- Protocols other than WireGuard: OpenVPN, IPsec/IKEv2, Fortinet IPsec, Fortinet SSL VPN, SSTP, L2TP/IPsec, AnyConnect (Cisco SSL VPN protocol) — not started ([protocol matrix](../PROTOCOL_MATRIX.md)).
- Mode B (system TUN, routes, DNS).
- UDP sockets and tunnel DNS; destinations are IP addresses only.
- TCP listen in the `vpn_client` façade (exists in `vpn-netstack` only).
- Multiple peers per WireGuard session.
- Session-level reconnect or rebinding after a tunnel drop.
- Live interop on macOS and Windows (CI builds and runs the offline tests there; nothing live).
- CLI `connect` / `status` / `disconnect` commands (master prompt §10); the CLI has `profiles list` and `proxy` only.

## Security concerns

From [SECURITY_MODEL.md](../SECURITY_MODEL.md):

- Needs independent review before production: boringtun integration (index handling, timer driver), smoltcp exposure to hostile authenticated peers, profile parsing and permission checks, the proxy.
- Zeroization is partial: config-layer keys are wiped; the boringtun preshared key (a `Copy` array), session keys, compiler copies, swap and core dumps are not. Process-memory attackers are out of scope.
- The loopback proxy has no authentication; any local process or browser page that can reach it can use the tunnel.
- Windows key-file permissions are not checked.
- A dead network does not end a session until WireGuard expiry, because ICMP-driven errors are transient.
- RUSTSEC-2026-0620 is ignored with a documented reason (ADR 0002).

## Recommended next milestone

M1, multi-session hardening ([roadmap](../ROADMAP.md)): overlapping CIDRs verified live on two VM peers, UDP sockets, tunnel DNS via hickory-proto 0.26, and session rebinding after a tunnel drop.

## Verification gaps

- CI first ran after publishing (GitHub Actions run 47867374734, 2026-12-07): fmt, clippy, tests and the mock-only build on `ubuntu-latest`, `macos-latest` and `windows-latest`, plus `cargo deny`, all green. The live suite does not run in CI.
- Interop covered only Linux kernel WireGuard 5.15.
- Windows key-file permissions are not checked.
- CI YAML was not machine-validated locally (no YAML parser on the host).
- `cargo deny check advisories` needs network access to the advisory DB (it passed in this run).
- smoltcp has no PMTUD, and ignores received SACK, so multi-segment loss recovers only by retransmission timeout.
- Whether Docker-published ports bypass the VM's ufw rules was not investigated.
- The loopback proxy has no authentication.
- Ambient path loss figures were measured during diagnosis, not re-measured in the interop run.
- No test checks that `SessionEvent`s carry no key material; it holds by construction (the only `Warning` texts are a fixed string in the WireGuard driver and the driver's error text in `vpn-core`'s session monitor).

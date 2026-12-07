# WireGuard interop report, December 2026

Live interop of the vpn-client-rs WireGuard slice (boringtun + smoltcp, fully in process) against the Linux kernel WireGuard implementation. All numbers below come from one run of `scripts/interop/run-matrix.sh` on 2026-12-07, unless a line says otherwise. Claims are marked `[VERIFIED]` (observed in this run) or `[UNVERIFIED]`.

## Setup

| Item | Value |
| --- | --- |
| Date | 2026-12-07 |
| Commit | Library code at `bb8901a`; interop scripts and `crates/vpn-client/tests/live_wireguard.rs` as committed in `c5d4d4b` |
| Client | dev host, non-root, debug build (`cargo test` default profile), no tun device |
| Peer | Docker container `vpnrs-wg-peer` (`alpine:3`, Alpine 3.25.0, `--cap-add NET_ADMIN`) on the test VM |
| VM kernel | `5.15.0-202-generic` (in-kernel WireGuard) |
| wireguard-tools | `1.0.20260223-r1` |
| Echo service | `socat TCP-LISTEN:7,bind=10.99.0.1,fork,reuseaddr EXEC:cat` in the peer's network namespace |
| Tunnel addresses | client `10.99.0.2/32`, peer `10.99.0.1/24`; client `allowed_ips = 10.99.0.0/24` |
| Keys | generated inside the container per bring-up; client key kept only under `target/interop/` and deleted by `down.sh` |

The wireguard-tools version was read from a fresh bring-up right after the matrix (the run's `versions.txt` captured the package description instead of the version; `run-matrix.sh` now records `apk list --installed`). `[VERIFIED]`

## Path conditions

- Path MTU dev host → VM is 1420. With tunnel MTU 1420 the outer UDP datagrams are 1480 B, so the host fragments them; the largest unfragmented inner MTU is 1360. The MTU 1280 and 1% loss rows run unfragmented. `[VERIFIED]` during phase 5/6 diagnosis, not re-measured in this run.
- The lab path has 0.6–2.8 % ambient packet loss in each direction, and MTU 1420 rows see about 13.6 % reordering from the fragmented outer packets. Measured during the bulk-throughput diagnosis on 2026-12-07, not re-measured in this run `[UNVERIFIED]` for this run.
- smoltcp is pinned to git rev `7de3776` and every socket uses `set_min_rto(200 ms)` (commit `bb8901a`). With smoltcp 0.14.0's fixed 1 s minimum RTO, each unrepaired loss stalled a stream for 1 s: before that change an 8 MiB echo at MTU 1420 took 82.3 s (0.19 MiB/s round trip); after it, 5.6 s (2.86 MiB/s). `[VERIFIED]` (both calibration runs observed).
- The 1 % loss row adds `netem loss 1%` on the peer container's `eth0` egress (peer → client) on top of the ambient loss.

## Matrix

Every step was run by `scripts/interop/run-matrix.sh` (exit 0). `cargo test` steps use `-p vpn-client-rs --test live_wireguard -- --ignored --nocapture --test-threads=1 <tests>`.

| Step | Command | Result |
| --- | --- | --- |
| host-snapshot-before | `scripts/interop/host-snapshot.sh target/interop/before.txt` | PASS |
| peer-up | `scripts/interop/up.sh` (MTU 1420) | PASS |
| mtu1420 | `cargo test … live_echo live_bulk_verified live_dropped_packets_low live_stalled_reader` | PASS |
| soak | `cargo test … live_rekey_soak_200s` plus VM `wg show wg0 latest-handshakes` before/after | PASS |
| idle | `down.sh; up.sh; cargo test … live_idle_545s` (profile `vm-idle`, no keepalive) | PASS |
| mtu1280 | `down.sh; VPNRS_MTU=1280 up.sh; cargo test … live_bulk_verified` | PASS |
| loss1pct | `netem.sh on; VPNRS_BULK_TIMEOUT_S=900 cargo test … live_bulk_verified; netem.sh off` | PASS |
| cli-proxy | `vpn-client --profiles-dir target/interop/profiles proxy --profile vm --listen 127.0.0.1:15007 --remote 10.99.0.1:7`, `nc` round trip, `ss` listener check, SIGINT exit 0 | PASS |
| example | `cargo run -p vpn-client-rs --example wireguard_tcp -- target/interop/profiles vm 10.99.0.1:7` | PASS |
| leak-check | `git grep --untracked` for base64 key shapes and for the client key itself | PASS |
| host-unchanged | `host-snapshot.sh target/interop/after.txt; diff before.txt after.txt` | PASS |

Per test inside the `mtu1420` step: `live_echo` PASS, `live_bulk_verified` PASS, `live_dropped_packets_low` PASS, `live_stalled_reader` PASS.

## Throughput

100 MiB written and the same 100 MiB echoed back and compared chunk by chunk; throughput = round-trip bytes (200 MiB) / elapsed. Debug build. `[VERIFIED]`

| Row | Elapsed | Throughput (round trip) | UDP `RcvbufErrors` delta |
| --- | --- | --- | --- |
| MTU 1420 (fragmented outer packets) | 34.01 s | 5.88 MiB/s | 0 |
| MTU 1280 | 29.68 s | 6.74 MiB/s | 0 |
| 1 % loss, peer→client, MTU 1280 | 54.03 s | 3.70 MiB/s | 0 |

The `RcvbufErrors` delta is the host-wide `/proc/net/snmp` Udp counter read before and after each transfer; kernel receive-buffer drops are invisible to the event and netstack counters. It was 0 for all four bulk transfers (the three rows above and the 20 MiB drop-accounting run). `[VERIFIED]`

## Drop accounting

20 MiB echo at MTU 1420 (`live_dropped_packets_low`), threshold < 150 for each source. `[VERIFIED]`

| Source | Inbound | Outbound |
| --- | --- | --- |
| `PacketsDropped` events | 0 | 0 |
| `Session::netstack_drops()` | 0 | 0 |

## Rekey soak

`live_rekey_soak_200s`: 1 KiB echo every 100 ms for 200 s, 2001 verified round trips, zero stream errors. `[VERIFIED]`

- Client `HandshakeCompleted` offsets from connect: 0.0 s, 120.3 s (`handshakes_after_115s=1`).
- VM `latest-handshakes` (Unix time): before the soak 1796659457 (from the previous step's session), after the soak 1796659610; VM clock at soak end 1796659691, so the peer's latest handshake was 81 s old at soak end (limit 95 s). The kernel peer saw the client's rekey.

## Idle expiry

`live_idle_545s` with the no-keepalive profile, offsets from just before connect, no data before the idle period. `[VERIFIED]`

- `expired_at_s=540.0`: exactly one `ConnectionExpired`, inside [540, 560] s.
- No `HandshakeCompleted` between 10 s and 540 s; the session stayed `Connected` at 560 s (no `Failed`).
- `rehandshake_at_s=560.0`: the first outbound packet after the idle period (new `tcp_connect` + echo of `after-idle`) started a fresh handshake, and the echo succeeded within 15 s.

## Stalled reader

`live_stalled_reader` at MTU 1420: stream A wrote 4 MiB without reading; its `write_all` was still pending, without error, at 150 s. Meanwhile stream B completed all 30 echo round trips (one every 5 s, 5 s limit each). A's echo was then read in full and matched the pattern. `[VERIFIED]`

## CLI proxy and example

- The proxy printed `listening on 127.0.0.1:15007`; `printf 'proxy-check\n' | nc -q1 127.0.0.1 15007` returned `proxy-check`; `ss` showed only `127.0.0.1:15007` listening; SIGINT made it disconnect and exit 0. `[VERIFIED]`
- `wireguard_tcp` printed `received 6 bytes` and `hello`, exit 0. `[VERIFIED]`

## Host isolation

- `diff target/interop/before.txt target/interop/after.txt` printed nothing: IPv4/IPv6 routes, addresses, links, `/etc/resolv.conf` and tun devices were unchanged on the dev host. `[VERIFIED]`
- The client ran as a non-root user; `host-snapshot.sh` refuses to run as root. `[VERIFIED]`
- VM module list (`lsmod` names) at the last bring-up and after teardown are identical (`up.sh` rewrites `lsmod-before.txt` on every bring-up, so the baseline is the last bring-up, not the state before this phase); no `vpnrs-*` container or network remained after the run. `[VERIFIED]` `sch_netem` is in both lists: it was not preloaded and was auto-loaded on 2026-12-07 by a `--cap-add NET_ADMIN` container's `tc qdisc add … netem` during environment preparation, before this run. The pulled `alpine:3` image stays in the VM's Docker image cache.

## Scope

Interop verified against Linux kernel WireGuard 5.15 only; other peers unverified. Throughput figures are for a debug build over a lossy lab path and are not a performance claim.

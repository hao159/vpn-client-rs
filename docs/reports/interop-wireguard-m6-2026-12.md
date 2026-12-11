# WireGuard M6 interop report — 2026-12-10

The Linux live matrix passed every step against three peer implementations: Linux kernel WireGuard, wireguard-go and boringtun-cli. The client ran unprivileged on a Debian 13 host; each peer ran in a run-owned Docker container on the lab VM. This is local evidence, not a GitHub Actions result. Scope: [M6 phase 5](../../plans/261210-0715-m6-cli-docs-profiling/phase-05-lab-vm-interop-and-leak-reruns.md).

## Setup

| Item | Value |
| --- | --- |
| Client commit | `c6beda1` (all three runs) |
| Lab VM | Ubuntu 22.04.5 LTS, kernel `5.15.0-202-generic` |
| Kernel peer | the VM kernel's WireGuard module in an `alpine:3.25` container |
| wireguard-go peer | Alpine package `wireguard-go=0.0.20250522-r11` in `alpine:3.25` |
| boringtun peer | `boringtun-cli` 0.7.1, built with `cargo install --locked` in `rust:1-alpine3.22` pinned by digest |

`VPNRS_WG_IMPL=kernel|go|boringtun` selects the peer in [`up.sh`](../../scripts/interop/up.sh); the pins live there. The peer also serves UDP echo on port 7 and a DNS server that answers `desktop.test`.

**boringtun shares the client's core:** the client's WireGuard engine is built on the boringtun crate. Its column checks packaging, not independent interop. The independent result is the wireguard-go column.

## Results

| Step | kernel | wireguard-go | boringtun (same core as the client; checks packaging, not independent interop) |
| --- | --- | --- | --- |
| host snapshot before | PASS | PASS | PASS |
| peer up | PASS | PASS | PASS |
| MTU 1420: bulk, drops, echo, UDP + tunnel DNS, stalled reader | PASS | PASS | PASS |
| rekey soak (200 s) | PASS | PASS | PASS |
| idle expiry (545 s) | PASS | PASS | PASS |
| MTU 1280 bulk | PASS | PASS | PASS |
| 1% loss bulk | PASS | PASS | PASS |
| CLI daemon: `connect`, `status --json`, `disconnect` | PASS | PASS | PASS |
| CLI proxy | PASS | PASS | PASS |
| `wireguard_tcp` example | PASS | PASS | PASS |
| key leak check | PASS | PASS | PASS |
| host snapshot unchanged | PASS | PASS | PASS |

No step was kernel-only, so no `N/A` appears. The before and after host network snapshots were identical on every run.

## Observations

These come from one run each and are not benchmarks.

| Measure | kernel | wireguard-go | boringtun |
| --- | --- | --- | --- |
| Bulk 100 MiB, MTU 1420 | 5.67 MiB/s | 0.37 MiB/s | 3.30 MiB/s |
| Bulk 100 MiB, MTU 1280 | 6.34 MiB/s | 7.19 MiB/s | 5.95 MiB/s |
| Bulk 100 MiB, 1% loss | 3.78 MiB/s | 4.92 MiB/s | 3.67 MiB/s |
| Soak round trips / client rekey at | 2,001 / 120.3 s | 2,001 / 125.5 s | 2,001 / 120.3 s |
| Idle expiry / next handshake | 540.0 s / 560.0 s | 540.0 s / 560.0 s | 540.0 s / 560.0 s |
| `desktop.test` through the tunnel DNS | `10.99.0.7` | `10.99.0.7` | `10.99.0.7` |

The wireguard-go MTU 1420 bulk run took 537 s against 28 s at MTU 1280 on the same peer, with no UDP receive-buffer errors and no dropped packets reported by the client. A later investigation on the same lab found the cause in the path, not in the client:

- The path between the client host and the VM carries at most 1420-byte IP packets in both directions; don't-fragment pings pass at 1420 bytes and fail at 1421. At tunnel MTU 1420 a full-size packet becomes a 1480-byte outer UDP datagram (60 bytes of WireGuard overhead over IPv4), which does not fit.
- Kernel WireGuard sends those datagrams whole with don't-fragment off, and the router splits them in transit. wireguard-go uses an ordinary Linux UDP socket: its first oversized datagrams go out with don't-fragment set, the router at 10.222.1.1 answers "need to frag (mtu 1420)", and from then on the peer's host splits every full-size datagram into two fragments itself.
- In a 10 MiB transfer the wireguard-go peer created 15,332 fragments and resent 1,945 TCP segments (about 25%); the kernel peer created none and resent 42. Losing either fragment loses the whole packet, so the 2–8% loss the path back from the VM shows at times ([DNS after rebind](../../plans/reports/debugger-261210-0425-dns-after-rebind.md)) is multiplied, and the fragments were lost far more often than that. Which element between the VM and the client drops them was not found; it needs a capture with root outside the peer container.
- The client's own oversized datagrams toward the peer were reassembled on the VM without failures.
- With the outer datagram sized to the path, wireguard-go is fast: 7.64 MiB/s at tunnel MTU 1360 (1420 − 60) and 7.19 MiB/s at 1280.

The MTU 1420 step stays as it is: it matches WireGuard's default and exposes how each peer handles a path smaller than 1500. The fix for a user on such a path is a lower profile `mtu` ([troubleshooting](../guide/troubleshooting.md#mtu)).

## MTU 1360 rerun — 2026-12-11

A 100 MiB bulk step at tunnel MTU 1360, the largest whose outer datagrams fit the 1420-byte lab path, was added to [`run-matrix.sh`](../../scripts/interop/run-matrix.sh) after the runs above. The whole matrix was then run again on client commit `30fe98c` against the same three peers, with the pins in `up.sh` unchanged. Every step passed on every peer, the new one included. Each figure below is one run and not a benchmark.

| Bulk 100 MiB | kernel | wireguard-go | boringtun |
| --- | --- | --- | --- |
| MTU 1420 | 6.06 MiB/s | 0.39 MiB/s (513 s) | 5.30 MiB/s |
| MTU 1360 (new step) | 6.85 MiB/s | 8.67 MiB/s | 6.27 MiB/s |
| MTU 1280 | 7.20 MiB/s | 9.02 MiB/s | 6.12 MiB/s |
| MTU 1280, 1% loss | 3.84 MiB/s | 5.02 MiB/s | 3.38 MiB/s |

The rerun confirms the cause above. Once outer datagrams fit the path, wireguard-go goes from the slowest peer to the fastest. The kernel and boringtun peers gain 10–20% from MTU 1420 to 1360, a smaller version of the same fragmentation cost.

## Fixes found by the runs

- `boringtun-cli`'s UAPI reports `last_handshake_time_sec` as the time since the handshake, not a Unix time (boringtun 0.7.1 `src/device/api.rs`). The soak's peer-side age check reads it directly for boringtun.
- The key-shape scan now skips Go module checksums (`go.sum`), which arrived with the desktop interop peer and have the shape of a WireGuard key.
- The tunnel DNS resolver now resends an unanswered UDP query up to twice within its 5 s deadline. A lost reply on the lab path had failed `live_session_rebind` in 2 of 7 runs.

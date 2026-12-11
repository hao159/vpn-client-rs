# Memory profile, 0.1.0

This report gives the heap cost of a session and the results of two leak checks: a long-running session that keeps a steady heap, and connect/disconnect churn that returns the heap to where it started. The figures come from one machine. Absolute sizes depend on the allocator and the build, so compare them only with later runs on the same machine. CI asserts the leak checks only.

## Setup

- Test: `crates/vpn-client/tests/memory_profile.rs`, a `harness = false` target that runs every scenario in sequence under one [dhat](https://crates.io/crates/dhat) 0.3.3 profiler in testing mode. It does nothing unless `VPNRS_MEMORY_PROFILE=1` is set.
- Command, through `ak host gate`:

  ```sh
  VPNRS_MEMORY_PROFILE=1 cargo test --release -p vpn-client-rs \
    --features testing,mock,wireguard --test memory_profile
  ```

- Commit: 0194a27 (`test(client): dhat heap profile with steady-state and churn leak checks`).
- Toolchain: rustc 1.100.1, `release` profile, Tokio multi-thread runtime with 2 workers.
- Machine: Intel Xeon E-2276M, 4 cores visible, 5.8 GB RAM, Debian 13 (Linux 6.12).
- Peers: the in-process WireGuard `TestPeer` (`vpn_wireguard::testing`), real boringtun over loopback UDP, with its own netstack (64 KiB TCP buffers) and TCP and UDP echo on port 7. Peers share the profiled heap, so an idle-peer control is measured and subtracted.

## Heap per session

| Scenario | Heap |
| --- | ---: |
| 16 idle peers (control) | 36.1 MiB |
| 64 idle peers (control) | 144.4 MiB |
| Idle peer, 16→64 slope | 2.26 MiB |
| 1 session, after connect (peer included) | 2.41 MiB |
| 16 sessions, after connect (peers included) | 38.6 MiB |
| 64 sessions, after connect (peers included) | 154.5 MiB |
| 64 sessions, after one 1 KiB TCP echo each (peers included) | 227.2 MiB |
| **Client session, connected, idle** (16→64 slope minus idle peer) | **160.6 KiB** |
| **Client session with one open TCP stream** (same method) | **1.29 MiB** |
| Mock session, netstack and session machinery only (256 sessions) | 8.2 KiB |

Reading the table:

- A connected WireGuard session costs about 160 KiB of client heap: boringtun's tunnel state, the session's netstack and the packet buffers between them. The mock session, without WireGuard, costs 8 KiB.
- An open TCP stream adds about 1.14 MiB, almost all of it socket buffers allocated up front: the client netstack's default 512 KiB receive and 512 KiB transmit buffers (`NetStackConfig::tcp_rx_buffer`, `tcp_tx_buffer`), plus the peer's 64 KiB pair, which stays in the figure because the control has no streams. So the client's own cost per stream is about 1 MiB with default settings. Applications that open many streams can lower both buffers in `NetStackConfig`.
- The per-session figures are upper bounds because the peer's per-connection state is not subtracted.

## Steady state

One session ran 20 000 TCP echo round trips of 1 KiB, with one UDP echo round trip every 10 TCP round trips (2 000 in total). The current heap was sampled every 1 000 round trips after a 2 000-trip warm-up.

| Round trips | Heap |
| ---: | ---: |
| 2 000 | 3716.3 KiB |
| 5 000 | 3716.3 KiB |
| 10 000 | 3716.4 KiB |
| 15 000 | 3716.4 KiB |
| 20 000 | 3716.6 KiB |

Growth from the first to the last sample: +0.01% (about 300 bytes). The check allows 10%. DNS (`Session::resolve`) is not exercised, because `TestPeer` serves no DNS; the live interop runs cover it.

## Churn

200 WireGuard sessions were connected and disconnected in sequence against one peer, after one warm-up cycle. The heap was 2364.4 KiB before the first connect and after the last disconnect: a difference of 0 bytes. The check allows 64 KiB.

## The checks catch a leak

To confirm that the steady-state check fails when it should, a temporary local patch kept a copy of every buffer read from a netstack `TcpStream` in a `static` list. It was not committed. With the patch, the run failed:

```text
growth first->last +468.25%
thread 'main' panicked at crates/vpn-client/tests/memory_profile.rs:311:9:
steady-state heap grew +468.25% (first 8460608, last 48077376)
```

## Findings

No growth was found. The leak checks run in CI on the Linux `check` job.

## Daemon RSS

The `vpn-client` daemon runs without a dhat allocator, and none is added to a shipped binary. These figures are resident set size (`VmRSS` from `/proc/<pid>/status`), not heap, so they include the binary, its libraries, and memory the allocator keeps after a free.

The test `daemon_resident_set_with_sixteen_sessions` (`crates/vpn-cli/tests/cli_daemon.rs`) connects 16 WireGuard profiles through `vpn-client connect`, each to its own in-process `TestPeer`, then runs `disconnect --all`. It samples the daemon 2 s after each stage. Release build, Debian 13, commit `1854e89`, three runs:

| Run | 1 session | 16 sessions | Per added session | After `disconnect --all` |
| --- | --- | --- | --- | --- |
| 1 | 5,900 KiB | 8,052 KiB | 143 KiB | 7,904 KiB |
| 2 | 5,764 KiB | 7,696 KiB | 128 KiB | 7,236 KiB |
| 3 | 5,908 KiB | 7,964 KiB | 137 KiB | 7,808 KiB |

Each added idle session costs about 128–143 KiB of RSS, in line with the 160 KiB heap measured per idle client session above. RSS stays near its 16-session level after the sessions end, because the allocator keeps freed pages; the heap churn result above shows the session memory itself is returned.

Reproduce: `VPNRS_MEMORY_PROFILE=1 cargo test --release -p vpn-cli --test cli_daemon daemon_resident_set -- --nocapture` (Linux only; the test skips itself without the variable).

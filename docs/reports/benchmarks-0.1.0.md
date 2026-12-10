# Benchmarks, 0.1.0 baseline

These are the baseline numbers for version 0.1.0, from one machine. Compare them only with later runs on the same machine; lab and laptop hardware differ too much for cross-machine comparison.

## Setup

- Commit: 0e53b0f (`perf(bench): measure per-packet crypto, framing and end-to-end session cost`).
- Toolchain: rustc 1.100.1, `bench` profile (inherits `release`), criterion 0.8.
- Machine: Intel Xeon E-2276M, 4 cores visible, 5.8 GB RAM, Debian 13 (Linux 6.12). `ak host gate` held each run until the machine was not under load. During part of the second run a short cross-compile lint ran at low priority; that run's results stayed within the spread of the other two.
- Command, run three times through `ak host gate`:

  ```sh
  cargo bench --workspace --all-features \
    --bench esp --bench data_channel --bench framing --bench session_throughput -- --noplot
  ```

- Each figure below is the median of the three runs' criterion point estimates. "Spread" is the gap between the slowest and fastest run as a share of the median. It stayed under 8% for every benchmark except the mock connect.

## Per-packet crypto

Seal and open of one packet with a fixed key. Opens are timed on packets that the same handle sealed beforehand, so they include the replay check and authentication.

| Benchmark | 64 B | 576 B | 1400 B |
| --- | ---: | ---: | ---: |
| ESP AES-GCM seal | 367 ns (166 MiB/s) | 543 ns (1011 MiB/s) | 842 ns (1586 MiB/s) |
| ESP AES-GCM open | 214 ns (286 MiB/s) | 377 ns (1456 MiB/s) | 729 ns (1832 MiB/s) |
| ESP AES-CBC + HMAC-SHA256 seal (`fortigate_compat`) | 1.51 µs (40 MiB/s) | 3.80 µs (145 MiB/s) | 7.26 µs (184 MiB/s) |
| ESP AES-CBC + HMAC-SHA256 open (`fortigate_compat`) | 933 ns (65 MiB/s) | 2.75 µs (200 MiB/s) | 5.58 µs (239 MiB/s) |
| OpenVPN data channel AES-256-GCM seal | 159 ns (385 MiB/s) | 322 ns (1705 MiB/s) | 704 ns (1895 MiB/s) |
| OpenVPN data channel AES-256-GCM open | 179 ns (341 MiB/s) | 334 ns (1644 MiB/s) | 697 ns (1915 MiB/s) |

## Fortinet SSL VPN framing

| Benchmark | Time | Throughput |
| --- | ---: | ---: |
| Frame encode, 64 B | 9.2 ns | 6.5 GiB/s |
| Frame encode, 576 B | 18.3 ns | 29 GiB/s |
| Frame encode, 1400 B | 26.3 ns | 50 GiB/s |
| Reassemble 64 KiB of frames from 1-byte reads | 601 µs | 106 MiB/s |
| Reassemble 64 KiB of frames from 97-byte reads | 8.6 µs | 7.3 GiB/s |
| Reassemble 64 KiB of frames from 1460-byte reads | 4.0 µs | 15 GiB/s |
| Reassemble 64 KiB of frames from 16 KiB reads | 3.4 µs | 19 GiB/s |

## End-to-end sessions

Measured through `VpnClient`, the session netstack and a TCP stream. The WireGuard peer is a real boringtun peer on loopback UDP in the same process, so it shares the CPU with the client. The mock engine has no crypto and isolates the netstack.

| Benchmark | Median | Spread |
| --- | ---: | ---: |
| Connect, WireGuard over loopback (handshake included) | 1.37 ms | 2% |
| Connect, mock engine | 3.02 ms | 23% |
| Bulk TCP, WireGuard over loopback: 64 MiB sent and echoed back at the same time | 429 ms (149 MiB/s each way) | 7% |
| Bulk TCP, mock engine: 64 MiB one way, then a 1-byte acknowledgement | 55 ms (1163 MiB/s) | 4% |

## Reading the numbers

- On this CPU, AES-GCM is 7 to 9 times faster than the AES-CBC + HMAC-SHA256 suite at full-size packets. `fortigate_compat` profiles that negotiate CBC therefore pay about 6.4 µs more to seal and 4.9 µs more to open each 1400-byte packet.
- With 1-byte reads, frame reassembly still handles 106 MiB/s, which is far above any link rate a TLS record stream can deliver one byte at a time.
- The WireGuard bulk figure counts each direction once: the client encrypts 64 MiB and decrypts 64 MiB while the in-process peer does the same, all on four cores. It is a lower bound for a client talking to a remote peer.
- The mock connect takes longer than the WireGuard connect and varies by 23% between runs. The mock engine is a test engine, and the cause has not been investigated. It does not affect a real engine's connect path, but it is listed below as an open question.
- No result points to a defect in a shipped code path.

## Open questions

- Why the mock-engine connect is slower and noisier than a WireGuard loopback connect.

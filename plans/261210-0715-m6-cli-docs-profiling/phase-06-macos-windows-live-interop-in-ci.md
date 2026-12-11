---
phase: 6
title: "macOS and Windows live interop in CI"
status: completed
priority: P2
effort: "16h"
dependencies: [1]
---

# Phase 6: macOS and Windows live interop in CI

## Goal

Replace the WireGuard "live interop is unverified" note for macOS and Windows clients (`docs/PROTOCOL_MATRIX.md:36`) with a CI job that runs the WireGuard client against an independent WireGuard peer on the same runner. The job checks a TCP echo, a UDP echo, tunnel DNS and a completed handshake. The IPsec and OpenVPN macOS/Windows rows (`:57`, `:76`) stay unverified: this job tests WireGuard only. <!-- Red Team: matrix rows -->

## Context

- Research: [macOS/Windows WireGuard CI peer](../reports/researcher-261209-2259-macos-windows-wireguard-ci-peer.md).
  - Hosted runners cannot reach the lab VM.
  - A native peer (utun via `wg-quick`, or the WireGuard for Windows tunnel service) has no public CI example.
  - A peer on wireguard-go's userspace netstack (`golang.zx2c4.com/wireguard/tun/netstack`) needs no driver, root or TUN, and is independent of boringtun.
- Runner labels move: `macos-latest` is macOS 26 arm64 and `windows-latest` is Server 2025 x64 (per the report). Pin `macos-26` and `windows-2025`.
- `crates/vpn-client/tests/live_wireguard.rs` serves the lab VM.
  - `live_echo` (`:233`), `live_dropped_packets_low` (`:380`) and `live_stalled_reader` (`:413`) need only `VPNRS_LIVE_PROFILE_DIR`/`VPNRS_LIVE_PROFILE` and the TCP echo at `10.99.0.1:7` (`:24`).
  - The UDP, DNS, overlap and rebind tests need the M1 two-peer fixture, marked echoes and `VPNRS_M1_*` variables (`:455-832`).
  - The bulk, soak and idle tests run for minutes (`:248`, `:272`, `:310`). <!-- Red Team: unfiltered run -->

## Files

- Create: `scripts/interop/netstack-peer/main.go`, `go.mod`, `go.sum` (the peer fixture; wireguard-go pinned to one master commit by `go.mod`/`go.sum`, `toolchain` pinned)
- Create: `.github/workflows/interop-desktop.yml`
- Modify: `crates/vpn-client/tests/live_wireguard.rs` (one new ignored test `live_single_peer_udp_dns`: a UDP echo on `10.99.0.1:7` and a `resolve` of `desktop.test` expecting `10.99.0.7`, with the expected values from `VPNRS_LIVE_*` variables so the lab peer can serve it too)
- Modify: `docs/PROTOCOL_MATRIX.md` (line 36 only), `README.md` (status line)

## Steps

1. **Peer fixture** (about 250 lines of Go):
   - **Keys and profile.** Generates both key pairs at start. Writes a client profile and key file into a given directory: mode 0600 on unix; on Windows under the runner's temp directory, whose inherited ACL M5 phase 3 confirmed. Never prints keys.
   - **Listening.** Listens on `127.0.0.1:51820`. Fails if the port is taken; no port hopping.
   - **In the tunnel**, at `10.99.0.1`: a TCP echo on 7, a UDP echo on 7, and DNS on 53 answering `desktop.test` with one A record over UDP.
   - **Handshake proof.** The fixture writes `HANDSHAKE ok` to a status file as soon as the first handshake completes, by polling its device's `last_handshake_time_sec`. The workflow checks that file before stopping the peer, so a forced kill on Windows cannot hide the result. <!-- Red Team: handshake proof -->
   - **Ready signal.** Prints `READY` once listening.
2. **Workflow** `interop-desktop.yml`:
   - Matrix `[macos-26, windows-2025]`.
   - `actions/setup-go` pinned by commit SHA, with the Go version from `go.mod`.
   - Build the peer, start it in the background, wait up to 20 s for `READY`.
   - Run `cargo test -p vpn-client-rs --test live_wireguard -- --ignored --exact --test-threads=1 live_echo live_dropped_packets_low live_stalled_reader live_single_peer_udp_dns`.
   - Check the handshake status file, then stop the peer in an `always()` step.
   - On Windows, add one inbound firewall rule for UDP 51820 bound to the peer binary, and remove it in the cleanup step.
   - Triggers: pull requests that touch `crates/` or the fixture, pushes to `main`, manual dispatch. No retries.
3. **Native-peer spike** (kept by user decision; non-blocking; time-boxed to one day or three failed runs per OS): try `wg-quick` with brew's `wireguard-go` on macOS, and `wireguard /installtunnelservice` on Windows, in a `workflow_dispatch`-only job. Record the result in the interop report either way; it does not gate this phase.
4. **Flakiness rule**: if the job fails more than 2 of 20 consecutive `main` runs for reasons outside the client, set `continue-on-error: true` for that OS, open an issue with the logs, and note it in PROTOCOL_MATRIX. Do not hide client failures this way.
5. **Docs**: PROTOCOL_MATRIX line 36 becomes "live: TCP, UDP, DNS against a wireguard-go netstack peer on the same runner (loopback)", with the run id. It says plainly that loopback does not exercise a real network path, NAT or MTU. Lines 57 and 76 are not changed.

## Verification

- A green `interop-desktop.yml` run on both OSes, with the handshake status file checked.
- A negative control: one manual run with a wrong peer public key in the profile makes the job fail (handshake timeout and no status file). This proves the job cannot pass without a tunnel.
- `live_single_peer_udp_dns` also passes once against the lab VM peer in phase 5, so the test is not fixture-specific.
- The blocking job uses no `docker`, `sudo` or drivers.

## Risk

- The Windows firewall may block loopback UDP, or the runner image may change. Signal: handshake timeouts on one OS only. Response: check the firewall rule and the pinned image; if no fix is found in 4h, apply the flakiness rule and record the blocker.
- wireguard-go has no recent tag, so it is pinned to a commit. Signal: the build fails after a Go update. Response: pin `toolchain` in `go.mod`, and update the commit on purpose.

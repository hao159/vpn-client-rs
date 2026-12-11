---
phase: 4
title: "Memory profiling"
status: completed
priority: P2
effort: "10h"
dependencies: [1]
---

# Phase 4: Memory profiling

## Goal

Measure heap cost per concurrent session and prove that a long-running session does not grow without bound, then guard the result in CI.

## Context

- Benchmarks exist for time, not memory: [benchmarks-0.1.0](../../docs/reports/benchmarks-0.1.0.md), and `crates/vpn-client/benches/session_throughput.rs`, which runs one `TestPeer` per WireGuard session (`vpn_wireguard::testing`).
- `TestPeer` serves only a TCP echo on port 7 (`crates/vpn-wireguard/src/testing/peer.rs:1, 101-103`), has no DNS (`:93-99`), and runs in the profiled process with its own netstack and `TCP_BUFFER` 64 KiB buffers (`:24`). <!-- Red Team: TestPeer limits -->
- `MockEngine` hands out at most 8 tunnels through a bounded `try_send` channel (`crates/vpn-core/src/mock.rs:44, 96`).
- A global allocator needs `unsafe impl GlobalAlloc`, which the workspace forbids in our code. `dhat` 0.3.3 (MIT OR Apache-2.0, last release 2024-02-04) provides one, plus a testing mode with heap assertions. It is a dev-dependency only and never ships.
- dhat panics if two profilers run at once. The CI `check` job runs `cargo test --workspace --all-features` on three OSes in parallel (`.github/workflows/ci.yml:16, 26`). <!-- Red Team: dhat in parallel CI -->

## Files

- Create: `crates/vpn-client/tests/memory_profile.rs`, a `harness = false` test whose `main` runs every scenario in sequence under one profiler. It does nothing and exits 0 unless `VPNRS_MEMORY_PROFILE=1` is set, so the generic `cargo test` step skips it.
- Modify: `crates/vpn-wireguard/src/testing/peer.rs` (a UDP echo on port 7 beside the TCP echo, so UDP receive is measured)
- Modify: `Cargo.toml` (workspace dev-dependency `dhat = "0.3.3"`), `crates/vpn-client/Cargo.toml` (`[[test]] memory_profile`, `harness = false`, `required-features = ["testing", "mock", "wireguard"]`)
- Modify: `.github/workflows/ci.yml`: one step in the Linux `check` leg, `VPNRS_MEMORY_PROFILE=1 cargo test --release -p vpn-client-rs --features testing,mock,wireguard --test memory_profile`
- Modify: `deny.toml`, only if `cargo deny` reports a new duplicate that must be listed
- Create: `docs/reports/memory-profile-0.1.0.md`

## Steps

1. Scenarios, run in sequence inside one `dhat::Profiler::builder().testing()`. Each reads `HeapStats` before and after itself.
   - **Peer-only control:** start N `TestPeer`s (N = 16, 64) with no clients. Their heap is subtracted from the next scenario, so the report gives client cost only.
   - **Per session:** connect N WireGuard sessions (N = 1, 16, 64) to N `TestPeer`s, open one TCP stream each and echo 1 KiB. Record `curr_bytes` and `max_bytes` after connecting and after the echo. Derive bytes per client session from the 16→64 slope, minus the control.
   - **Steady state:** one session runs a TCP echo loop of 20 000 round trips of 1 KiB, plus 2 000 UDP echo round trips. `resolve` is not exercised, because `TestPeer` has no DNS; the report says so. Sample `curr_bytes` every 1 000 round trips after a 2 000-trip warm-up, and assert the last sample is within 10% of the first post-warm-up sample.
   - **Churn:** connect and disconnect 200 sessions in sequence. Assert `curr_bytes` after the last disconnect is within 64 KiB of the value before the first connect.
   - **Mock:** 256 mock sessions, one `MockEngine` per session, with each `MockPeers` drained, to separate netstack and engine cost from WireGuard cost.
2. The CI step asserts only the leak checks (steady state and churn), never absolute sizes, so it stays stable across allocators. Absolute numbers go to the report.
3. Run once on the lab machine through `ak host gate --`, in release, and write the report:
   - machine, commit and toolchain;
   - the per-session table with the peer control subtracted;
   - the steady-state series and the churn result;
   - any growth found, fixed in this phase with a regression test, or recorded as a finding with its cause.
4. **Daemon row.** The `vpn-client` binary has no dhat allocator, and none is added to a shipped binary. On Linux, connect 16 sessions through the phase 3 CLI to 16 lab or `TestPeer` profiles, and sample the daemon's `VmRSS` from `/proc/<pid>/status` before and after. Append it to the report as RSS, not heap, and label it so. If phase 3 has not landed when this phase closes, phase 8 does it. <!-- Red Team: daemon row -->

## Verification

- `ak host gate -- env VPNRS_MEMORY_PROFILE=1 cargo test -p vpn-client-rs --features testing,mock,wireguard --release --test memory_profile`
- `cargo test --workspace --all-features` (the generic CI command) passes on Linux with `memory_profile` exiting at once.
- The test fails when a leak is injected. A temporary local patch that keeps every echoed buffer in a `static` list must make the steady-state assertion fail. Record the output in the report; do not commit the patch.
- The Linux CI step runs the test; `cargo deny check` passes.

## Risk

- dhat's allocator may slow the echo loops enough to hit timeouts. Signal: timeouts only in the profiled run. Response: raise the test's own deadlines, not the library defaults.
- dhat's last release is old (2024-02). It is a dev-only dependency with no network or parsing role. If it fails to build on the pinned toolchain, fall back to Linux-only `/proc/self/statm` RSS sampling for the leak checks, and record the reduced precision.

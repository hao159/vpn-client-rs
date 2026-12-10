---
phase: 5
title: "Release-build benchmarks"
status: in-review
priority: P2
effort: "12h"
dependencies: [2]
---

# Phase 5: Release-build benchmarks

## Goal

- Measure throughput and per-packet cost in a release build.
- Keep the benchmarks compiling in CI.
- Publish one baseline report for 0.1.0.

Benchmarks inform; they gate nothing.

## Context

- No benchmark exists today.
- Phase 2's `testing` modules provide keyed handles. Each is built once from fixed keys, then called with `seal`/`open` per packet, so a benchmark never times key setup. <!-- Red Team: bench interfaces -->
- Hot paths:
  - netstack TCP over the packet channel (`crates/vpn-netstack`);
  - WireGuard through boringtun (`crates/vpn-wireguard`);
  - ESP with AES-GCM and with AES-CBC/HMAC (`crates/vpn-ipsec/src/esp.rs`, `cbc_hmac.rs`);
  - the OpenVPN data channel (`crates/vpn-openvpn/src/data.rs`);
  - SSL VPN framing and PPP (`crates/vpn-fortissl/src/frame.rs`, `ppp.rs`).
- The WireGuard loopback peer is the `TestPeer` in `crates/vpn-wireguard/tests/support/mod.rs:46`, an integration-test module that benches cannot import. Phase 2 moves it into `vpn-wireguard`'s `testing` module, so the end-to-end bench can use it.

## Files to Create / Modify

**Create:**
- `crates/vpn-client/benches/session_throughput.rs`;
- `crates/vpn-ipsec/benches/esp.rs`;
- `crates/vpn-openvpn/benches/data_channel.rs`;
- `crates/vpn-fortissl/benches/framing.rs`;
- `docs/reports/benchmarks-0.1.0.md`.

**Modify:**
- The four crates' `Cargo.toml`:
  - `criterion` as a dev-dependency;
  - a `[[bench]]` entry for each bench, with `harness = false` and `required-features = ["testing", …]`;
  - the `vpn-client` bench also lists `mock` and `wireguard` in its `required-features`.
- Workspace `Cargo.toml`: the `criterion` version.
- `.github/workflows/ci.yml`: `cargo bench --workspace --all-features --no-run` on Linux.

## Tasks & Steps

1. Add `criterion` with default features off, except the ones needed. Check its licences with `cargo deny`.
2. **Micro benchmarks:**
   - ESP seal and open, with AES-GCM and with AES-CBC/HMAC, at 64, 576 and 1400 bytes;
   - OpenVPN data-channel seal and open at the same sizes;
   - SSL VPN frame encoding, plus reassembly of a 64 KiB stream arriving in random chunks.
3. **End-to-end benchmarks.** Run a `VpnClient` session over the WireGuard `TestPeer` and over the mock engine (netstack only):
   - bulk TCP, 64 MiB in one direction, reported in MB/s;
   - connect latency to the in-process peers.
4. **Run and record.** Run on a quiet machine through `ak host gate`, with the release profile, three times. The report records the CPU model, OS, commit, toolchain and median results. A result that points to a defect (for example, netstack throughput capped by a timer) becomes an issue, not a fix in this phase.

## Verification

- `cargo bench --workspace --all-features --no-run` passes in CI.
- Every number in the report traces to a commit and a command line.

## Risk

- Shared lab hardware is noisy. The report states the machine and does not compare results across machines.

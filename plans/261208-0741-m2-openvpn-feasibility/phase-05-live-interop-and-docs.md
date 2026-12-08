---
phase: 5
title: "Live interop and docs"
status: in-progress
priority: P1
effort: 10h
dependencies: [2, 4]
---

# Phase 5: Live interop and docs

## Goal

Meet the M2 exit criterion live (handshake and one TCP echo against OpenVPN in Docker) and update product docs with verified claims only.

## Files

- Create: `crates/vpn-client/tests/live_openvpn.rs` (`#[ignore]`, `required-features = ["openvpn"]` in `crates/vpn-client/Cargo.toml`), `docs/reports/interop-openvpn-m2-2026-12.md`.
- Modify: `scripts/interop/run-m2.sh` (cases `echo`, `all` = oracle, probe, smoke, data, echo), `docs/adr/0006-openvpn-rust-native.md` (result section), `docs/PROTOCOL_MATRIX.md`, `docs/ROADMAP.md` (M2 status), `docs/ARCHITECTURE.md` (crates table, data path note, "Adding a protocol" worked example now real), `README.md` (status line that lists protocols), `docs/SECURITY_MODEL.md` (server-certificate verifier, compression refusal, spoofable unauthenticated control packets without tls-crypt, partial key zeroization).

## Tasks

<!-- Red team: live compression case moved offline (user decision); deterministic address and retries -->

- [x] `live_openvpn_echo`: load paths from `VPNRS_OVPN_*`, read the key from a 0600 file, connect one session through `VpnClient` with `max_attempts: 1` and an explicit `connect_timeout`, assert `Connected`, the address equals `VPNRS_OVPN_EXPECTED_ADDR`, pushed DNS present, then a TCP stream to `10.208.0.1:7` echoes a run-scoped marker byte-for-byte; disconnect ends in `Disconnected` and the server log shows the client's exit notification. Record handshake duration and retransmit counts.
- [x] `run-m2.sh echo|all` runs each Cargo case with `--ignored --exact`, verifies exactly one test passed under the expected name, tears down by run label and compares host snapshots, client non-root.
- [x] Evidence report: server version, image, negotiated cipher and TLS version (from the server log), EMS, test names and timings, offline compression-refusal test name and the captured reply it uses, snapshot result, sanitized logs only.
- [x] ADR 0006 status `Proposed` → `Accepted` on a passing live echo, plus a result section: what the prototype proved, what stayed unproven, effort spent against the 7–10 day estimate, and a recommendation for the production milestone (or the documented stop reason).
- [x] PROTOCOL_MATRIX: OpenVPN row `experimental`, Mode A yes, auth "client certificate", verified against "OpenVPN 2.6.x (Docker)", UDP only, with a short OpenVPN feature table (handshake and TCP echo verified live; compression refusal verified offline; every non-goal listed as not supported). ROADMAP: M2 status completed with the report link.
- [ ] Push and confirm CI green on Linux, macOS and Windows plus the deny job for the implementation commit; record the run link.

## Verification

- `bash scripts/interop/run-m2.sh all` with `VPNRS_VM` set: oracle, probe, smoke, data and echo pass; resources and keys gone; snapshot unchanged.
- `ak host gate --max-wait 0 -- cargo test --workspace --all-features` (ignored tests skipped offline).
- Doc claims cross-checked against test names and the report before commit.

## Risk

A live failure after the phase 3 and 4 live steps pass most likely sits in the netstack/TCP path or the address filter: compare with the oracle's echo. The plan's stop budget covers this phase; if the cause stays unknown past it, record the stop reason in the ADR instead of widening scope.

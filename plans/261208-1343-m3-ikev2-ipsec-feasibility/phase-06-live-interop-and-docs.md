---
phase: 6
title: "Live interop and docs"
status: completed
priority: P1
effort: 13h
dependencies: [2, 5]
---

# Phase 6: Live interop and docs

## Goal

Meet the M3 exit criterion live (a handshake and one TCP echo against strongSwan in Docker with the host snapshot unchanged) and update product docs with verified claims only.

## Files

- Create: `crates/vpn-client/tests/live_ipsec.rs` (`#[ignore]`, with `required-features = ["ipsec"]` in `crates/vpn-client/Cargo.toml`), `docs/reports/interop-ipsec-m3-2026-12.md`.
- Modify:
  - `scripts/interop/run-m3.sh`: cases `echo` and `all` (preflight, oracle, probe, smoke, retry, data, echo).
  - `docs/adr/0007-ipsec-rust-native.md`: Result section.
  - `docs/adr/0004-engine-contract.md`: the feature list at line 21 names only `wireguard` and `mock`; add `openvpn` and `ipsec`.
  - `docs/PROTOCOL_MATRIX.md`, `docs/ROADMAP.md` (M3 status), `docs/ARCHITECTURE.md` (crates table, data path), `README.md` (protocol status line).
  - `docs/SECURITY_MODEL.md`: the gateway verifier and identity binding, the credential firewall, username disclosure in IDi, MSCHAPv2 strength, the unproven NAT-D forcing, transient denial of service from unauthenticated IKE_SA_INIT, and partial key zeroization.

## Tasks

<!-- Red team: exact-value leak check replaces the hex grep, positive userspace-ESP evidence, SA hygiene between cases, NAT-D wording, ADR 0004 feature list -->

- [x] `live_ipsec_echo`:
  - Load paths and public values from `VPNRS_IPSEC_*` and read the EAP password from its 0600 file.
  - Connect one session through `VpnClient` with `max_attempts: 1` and an explicit `connect_timeout`.
  - Assert `Connected`, that the address equals `VPNRS_IPSEC_EXPECTED_ADDR`, and that pushed DNS is present.
  - A TCP stream to `10.209.0.1:7` echoes `VPNRS_IPSEC_MARKER` byte for byte.
  - Disconnect ends in `Disconnected`, the gateway log shows the IKE SA deleted by the peer, and `m3-fixture.sh sas` shows no SA left for the user.
  - Record the handshake duration and retransmit counts.
- [x] `run-m3.sh echo|all` runs each Cargo case with `--ignored --exact` and verifies that exactly one test passed under the expected name. Before each case it asserts that no SA remains for the case's user. It tears down by run label, compares host snapshots and VM `/proc/modules`, runs `check_tree_for_secrets`, and the client runs as non-root.
- [x] Evidence report:
  - strongSwan version and image digest;
  - the userspace-ESP proof (`kernel-libipsec` backend, `ipsec0` counters) and the module checkpoints;
  - the negotiated IKE and ESP proposals and KE group from the gateway log, the EAP method, the COOKIE and INVALID_KE retry case;
  - UDP encapsulation confirmed from received traffic, noting that the lab gateway forces it on its own;
  - test names and timings, the known-answer test result, the snapshot result;
  - sanitized logs only.
- [x] ADR 0007 status Proposed → Accepted on a passing live echo, plus a Result section:
  - what the prototype proved, and what stayed unproven (the client's NAT-D forcing is among them);
  - the MSK half order: the RFC 3079 vector confirms the second half (server send key, Magic3); live strongSwan acceptance confirms the whole MSK (see phase 4 notes);
  - the effort spent against the 2–3 week estimate;
  - a recommendation for the production milestone: rekeying, fragmentation, MODP and AES-CBC, RSA signatures, client certificates and EAP-TLS/TTLS, fuzzing, review, and moving M1, M2 and WireGuard onto the shared helpers.

  Or record the documented stop reason.
- [x] PROTOCOL_MATRIX: the IPsec/IKEv2 row becomes `experimental`, Mode A yes, auth "gateway certificate (ECDSA) + EAP-MSCHAPv2", verified against "strongSwan 6.0.1 (Docker, kernel-libipsec)", UDP-encapsulated ESP only. Add a short IPsec feature table:
  - handshake, retry handling and TCP echo verified live;
  - key schedule verified against a strongSwan capture;
  - verifier, credential firewall and EAP binding verified offline;
  - NAT-D forcing not proven;
  - every non-goal listed as not supported.

  ROADMAP: M3 status completed with the report link.
- [x] Evidence report also records the post-migration M2 run (`run-m2.sh all`) from phase 5. <!-- Updated: Validation Session 1 - migrate OpenVPN onto the shared helpers in M3 -->
- [x] Push and confirm CI green on Linux, macOS and Windows plus the deny job for the implementation commit; record the run link in the report.

## Verification

- `bash scripts/interop/run-m3.sh all` with `VPNRS_VM` set passes; the snapshot and VM modules are unchanged; `check_tree_for_secrets` finds no run password, key body or `kat.txt` value outside the schema-checked fixture.
- The doc links in changed files resolve, and every claim in PROTOCOL_MATRIX cites the report or a test name.

## Risk

If the live echo fails after the smoke and data steps passed, the defect is in the netstack integration or the driver filters, not the IKE handshake. Debug with the gateway log at `ike 2, net 2` before touching the handshake code.

## Implementation notes (2026-12-08)

`run-m3.sh all` passed: lab fixture with oracle, probe, smoke, data and echo, then the retry fixture. The host snapshot and VM modules were unchanged, and the leak check passed. Evidence: `docs/reports/interop-ipsec-m3-2026-12.md`. ADR 0007 is Accepted with a Result section.

Deviations:

- **`all` runs two fixtures.** The retry case needs the retry variant's gateway, so `all` runs `all-lab`, which is oracle, probe, smoke, data and echo on one fixture, and then `retry` on its own fixture. The pre- and post-case SA checks run in every case.
- **Negotiated parameters.** The runner prints them from the gateway log, which is shared with the oracle and the probe. The report explains which lines belong to this client.
- **Retransmit counts** are not printed by the live tests. The engine's debug line records attempts, COOKIEs and the KE retry group, and every live case needed one attempt.
- **The KAT's MSK** checks only the 64-byte length, because the MSCHAPv2 challenges are not in the capture. The half order rests on the RFC 3079 vector and live acceptance, as the ADR Result records.
- **SECURITY_MODEL, PROTOCOL_MATRIX, ARCHITECTURE, ROADMAP, README and ADR 0004** are updated. Every cited test name was checked against the source, and every link resolves.


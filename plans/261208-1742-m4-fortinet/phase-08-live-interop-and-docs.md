---
phase: 8
title: "Live interop and docs"
status: pending
priority: P1
effort: "18h"
dependencies: [3, 5, 7]
---

# Phase 8: Live interop and docs

## Goal

Prove the IPsec FortiGate path live through `VpnClient`, record SSL VPN live as blocked with its reason, accept ADR 0008, and update the evergreen docs with verified claims only.

## Files to Create / Modify

- Create: `crates/vpn-client/tests/live_fortigate.rs` (`#[ignore]`, run by `run-m4.sh`), `docs/reports/interop-fortinet-m4-2026-12.md`
- Modify: `docs/adr/0008-fortinet.md` (Accepted + Result amendment), `docs/research/fortinet-protocol-notes.md` (re-tag claims as "observed live"), `docs/PROTOCOL_MATRIX.md`, `docs/ROADMAP.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY_MODEL.md`, `scripts/interop/run-m4.sh`

## Tasks & Steps

Each live case uses its own EAP user. SAs are flushed between cases (phase 3 step 8). <!-- Red Team: teardown flake -->

1. **`live_fortigate_ipsec_echo`.** One `VpnClient` session, one connect attempt, against the phase 3 FortiGate's ECDSA configuration:
   - legacy AUTH (method 9 or 10, whichever the capture showed), EAP-MSCHAPv2 and the CP-assigned address;
   - one TCP echo to the FortiGate-side echo target, verified byte for byte;
   - disconnect sends a DELETE. The test polls `diagnose vpn ike gateway list` for up to 10 s until no SA remains. An SA that outlives the poll is recorded as a finding, not retried.

   Run it as non-root, with the host snapshot unchanged.
2. **`live_fortigate_ipsec_rsa_legacy_auth`.** The same flow against the RSA-2048 configuration: an intermediate CA, three CERT payloads and method 1, with `fortigate_compat`. Record the measured IKE_AUTH response size. <!-- Red Team: RSA live -->
3. **`live_fortigate_ipsec_compat_cbc`.** With `fortigate_compat`, the gateway restricted to `aes256-sha256` and DH 20.
4. **`live_fortigate_ipsec_mfa`:**
   - **Case A:** an OTP appended through a scripted `Prompter` that computes the TOTP from the run seed. Or, if the FortiGate EAP proxy cannot carry it, record why.
   - **Case B:** the RADIUS-delayed accept (20 s) completes with `push_wait` = 30 s and emits `PushPending`. The same case with `push_wait` unset fails `Rejected` after one attempt, and the RADIUS log shows exactly one request.
5. **Repeatability.** `run-m4.sh all` runs the oracle, all live cases and teardown, then the leak check (tree, docker logs, run artifacts) and the snapshot comparison. It must pass twice from a clean state.
6. **Docs:**
   - **ADR 0008 Result:** what was proven live, offline, and not at all; the deviations; the effort actually spent.
   - **PROTOCOL_MATRIX:**
     - Fortinet IPsec becomes experimental, verified live on FortiOS 8.0.x only, with `fortigate_compat` noted.
     - Fortinet SSL VPN becomes experimental, offline only, live blocked.
     - IKEv2 SAML is blocked (proprietary).
   - **ROADMAP:** M4 status and links.
   - **ARCHITECTURE:** the `vpn-fortissl` crate, the prompter and the pausable deadline.
   - **SECURITY_MODEL:** the new review items:
     - the legacy AUTH adapters;
     - the fragment reassembly, if added;
     - the `fortigate_compat` downgrade boundary;
     - the localhost SAML listener and its residual session-fixation risk;
     - cookie handling and logout-on-failure.
   - **Evidence report:** the M3 format, sanitized. It records:
     - the run ids, the FortiOS build and the boot route (TCG or nested KVM);
     - the oracle latency, the IKE_AUTH sizes and the outbound hosts contacted at activation;
     - the SSL VPN block, with the exact reason and what would unblock it (a full-encryption 7.4.x gateway).
7. **Final review.** Before merge, run two independent code reviews: one on the verifier and crypto, one on SSL VPN and the prompter.

## Verification

- `run-m4.sh all` passes twice. The workspace with `--all-features`, the ipsec-only and fortissl-only builds, and `cargo deny check` all pass, and CI is green on three OSes.
- The exact-value leak check finds no run secret in the tree, in docker logs, or in the run artifacts.
- Every claim added to the docs traces to a test name, a run id or a cited source.

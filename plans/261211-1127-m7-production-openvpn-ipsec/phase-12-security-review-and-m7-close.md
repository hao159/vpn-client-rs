---
phase: 12
title: "Security review and M7 close"
status: completed
priority: P1
effort: "10h"
dependencies: [11]
---

# Phase 12: Security review and M7 close

## Goal

Review the new security-critical code, fix or reject every finding with evidence, and close M7 in the ADR, roadmap, protocol matrix, security model and guide.

## Context

- Security-critical new code: session rebinding for the new engines (phase 2), the tls-crypt/tls-auth unwrap and the static key parser (phase 4), the credential and token handling (phase 5), the rekey state machines and key derivation (phases 6 and 7), the profile secret files and the writer (phase 8), the importer's path and directive policy (phase 9), and the prompt relay with its kept password (phase 10).
- The M6 review pattern: `plans/reports/security-review-261209-m6-daemon.md` and its dispositions in `docs/SECURITY_MODEL.md`.

## Files

- Create: `plans/reports/security-review-261211-m7.md`
- Modify: `docs/SECURITY_MODEL.md` (OpenVPN control-channel authentication, credentials and tokens, rekey key separation, the prompt relay), `docs/security-review-scope.md` (areas for human review)
- Modify: `docs/adr/0011-production-openvpn-and-ipsec.md` (Accepted, with a Result section), `docs/ROADMAP.md` (M7 completed with evidence), `docs/PROTOCOL_MATRIX.md` (final rows: the "not supported" lists shrink to the non-goals), `docs/guide/*`, `CHANGELOG.md`, `README.md` only if its protocol summary changes
- Modify: `plans/261211-1127-m7-production-openvpn-ipsec/plan.md` (status)

## Steps

1. Run the review with two independent reviewers: one on the OpenVPN code and the importer (phases 3, 4, 5 and 9), one on rebinding, IPsec, profiles and the relay (phases 2, 6, 7, 8 and 10). Each gets the code and the threat model, not our conclusions.
2. For each finding: fix it with a test, or reject it with a source and record the rejection. Fixes land in this phase's PR or in a follow-up PR on the owning crate before the close.
3. Run a fuzz campaign of 30 minutes per new target (`fuzz.yml` manual dispatch, or local through `ak host gate --`), and record the results in the review report.
4. Update the docs, then reconcile the protocol matrix against the interop report row by row.
5. Run `cargo deny check`; CI must be green on all three OSes.

## Verification

- Every plan Success Criterion is checked with a link to its evidence.
- The docs link check passes, and a grep for "renegotiation is not supported" and "NO_ADDITIONAL_SAS" in the docs finds only historical sections.

## Risk

- A review finding needs design changes in an earlier phase. Response: open a fix PR on that crate and keep M7 open until it merges; do not close with an unfixed High or Critical.

---
title: "Release 0.1.0 tagged"
date: 2026-12-17
summary: "Closed M4 as blocked, rechecked the code added since the last review, and tagged v0.1.0 with Fortinet experimental"
---

# Release 0.1.0 tagged

## What happened

M4's live FortiGate tests still had no licence. On 2026-12-16 the user closed M4 as blocked (ADR 0008 amendment, #62) and chose to release 0.1.0 with Fortinet experimental and off by default.

Before the tag, the code added since the last security review was rechecked:

- **Review of SSTP, CSTP and the L2TP lab path.** Three Medium findings were fixed in #65. An injected bad TLS record on an established managed tunnel now reconnects instead of ending the session; the user chose this behaviour. The CSTP cookie keeps an HMAC history, and the SSTP and PPP EAP TLS stacks use an explicit ring provider, so a missing default provider no longer panics.
- **API surface.** The l2tp-lab re-exports are `#[doc(hidden)]` and ADR 0009 lists them as unstable (#64).
- **Fuzzing.** Nine new targets (#63, #66) and a 30-minute campaign over twelve targets found nothing ([report](../reports/261217-0116-fuzz-campaign-0-1-0.md)).

The release PR (#67) carried the CHANGELOG, the `repository` metadata, SECURITY.md and the review scope's area G. The user approved the release notes and kept the 2026-12-16 date. `v0.1.0` is tagged on `229c419`, and the GitHub Release body is the CHANGELOG `[0.1.0]` section.

## Friction

- macOS arm64 runners often went unassigned ("not acquired by Runner"), so the jobs had to be re-run several times. These were capacity failures, not test failures.
- A fixed WireGuard port (51820) clashed on Windows runners. The netstack peer now binds an ephemeral port (#61).
- cargo deny rejects a path dev-dependency without a version (`wildcard`).

## Still open

- Independent human security review, scoped in `docs/security-review-scope.md`.
- SSTP and FortiSSL still treat a corrupted record between the TLS handshake and tunnel-up as terminal.
- M4's live tests reopen as new work if a licensed FortiGate becomes available.

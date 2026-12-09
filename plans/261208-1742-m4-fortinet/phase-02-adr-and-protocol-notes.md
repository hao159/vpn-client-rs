---
phase: 2
title: "ADR and protocol notes"
status: pending
priority: P1
effort: "8h"
dependencies: [1]
---

# Phase 2: ADR and protocol notes

## Goal

Record the Fortinet decisions in ADR 0008 (Proposed), turn the research into evergreen protocol notes, and clear every new dependency against `deny.toml` before any code depends on it.

## Files to Create / Modify

- Create: `docs/adr/0008-fortinet.md`
- Create: `docs/research/fortinet-protocol-notes.md`
- Modify: `docs/adr/README.md` (index), `docs/research/protocol-landscape.md` (link the notes; drop the stale "no crate" guesses that the notes replace)

## Tasks & Steps

1. **ADR 0008**, in ADR 0006/0007 structure: Status Proposed, then Context, Decision, Consequences, Alternatives.
   - **IPsec.** Certificates only.
     - Accept these AUTH methods, next to RFC 7427 ECDSA:
       - legacy RSA method 1 (PKCS#1 v1.5 with SHA-1);
       - RFC 4754 ECDSA methods 9 and 10.

       Refuse P-521 method 11 (ring has no P-521) and RFC 7427 RSA/PSS, which is not FortiGate's default and has a known trailer quirk. <!-- Red Team: verifier scope -->
     - Tolerate extra self-signed CERT payloads.
     - AES-CBC/HMAC-SHA2 and AUTH method 1 live behind a per-profile `fortigate_compat` opt-in, off by default. With it off, the offer and the INVALID_KE acceptance set are exactly M3's, so an unauthenticated INVALID_KE cannot downgrade any profile. <!-- Red Team: downgrade -->
     - Take routes from CP `INTERNAL_IP4_SUBNET`.
     - MFA works by appending an OTP through the prompter, plus a bounded wait after the MSCHAPv2 response for an out-of-band push.
     - PSK gateway auth is rejected, with the RFC 7296 §2.16 reasoning.
     - IKEv2 SAML and in-band OTP are recorded as blocked (proprietary, FortiClient-only).
   - **SSL VPN.** A new crate `vpn-fortissl` behind a non-default `fortissl` feature, built on tokio-rustls, httparse and roxmltree, with LCP/IPCP written by hand (`ppproto` keeps its state machines private).
     - TLS only, no DTLS.
     - Trust is the profile CA only, the same as the other engines.
     - The target versions are FortiOS 7.4.x and 7.6.0–7.6.2, which reach end of support on 2028-11-11.
     - The live test is blocked for lack of a full-encryption gateway.
   - **Interactive auth.** A summary of phase 4's contract and an amendment note for ADR 0004.
   - **MODP-2048 deferred.** <!-- Updated: Validation Session 1 - MODP deferred --> ADR 0007's invariant that no crypto primitive is implemented in this repository stays. The ADR records MODP as out of scope: ring has no finite-field DH, and FortiOS 7.6.5+ and the wizard default to groups 20 and 21. The admin workaround is adding group 20 to older tunnels.
   - **IKE fragmentation.** RFC 7383 receive-side reassembly is added in phase 5 only if the RSA-chain IKE_AUTH reply measured in phase 3 exceeds 1280 bytes; otherwise the ADR records it as a known limit.
   - **Stop conditions.** Copy them from `plan.md`.
   - **Alternatives:** openconnect FFI (LGPL, C build, three OSes); openfortivpn (GPL-3.0, incompatible); a PSK opt-in; reverse-engineering IKEv2 SAML.
2. **License review.** For `tokio-rustls`, `httparse`, `roxmltree`, `aes` and `cbc`, record the version, license and transitive additions.
   - Integrity uses the existing `ring::hmac`; no second HMAC crate is added. <!-- Red Team: ring hmac -->
   - Run `cargo deny check` on a scratch branch that adds them all. `deny.toml` stays unchanged.
3. **Protocol notes.** Cover the IKEv2 delta table, the SSL VPN endpoints, framing, LCP/IPCP, token and SAML flows, the FortiOS version and support table, and the open questions.
   - Tag each claim with its source, or [UNVERIFIED]. Phase 8 changes tags to "observed live" only where the lab shows it.
   - Never copy code or text from openfortivpn (GPL-3.0); describe behaviour only.

## Verification

- `cargo deny check` passes on the scratch branch with every new crate added, and needs no new exception.
- Every link in the ADR and the notes resolves (check relative paths with `ls`). The ADR index lists 0008.

## Risk

- A dependency pulls in a license outside the allow list. Pick an alternative (for example `quick-xml` for XML); never add an exception.

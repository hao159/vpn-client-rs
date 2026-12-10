---
phase: 6
title: "Security review passes"
status: in-progress
priority: P1
effort: "20h"
dependencies: [2, 4]
---

# Phase 6: Security review passes

## Goal

- Run independent agent reviews over every item in SECURITY_MODEL's "Needs independent review before production" list.
- Fix or reject each finding, with evidence.
- Prepare a scope packet a human reviewer can start from.

Area B waits for phase 3 to merge. Areas A, C and D can start once phases 2 and 4 are done. <!-- Red Team: dependency -->

## Context

The review list (`docs/SECURITY_MODEL.md`, last section) groups into four areas:

- **A. Transport and stack:**
  - the boringtun integration (receiver index, the 250 ms timer driver, handshake resend and expiry);
  - smoltcp's exposure to hostile peers;
  - the loopback proxy.
- **B. Profiles and local surfaces:**
  - TOML profile parsing and path resolution;
  - the Unix permission checks;
  - the Windows ACL module from phase 3, the only `unsafe` code in the repository;
  - the SAML localhost listener.
- **C. Certificate and crypto glue:**
  - the OpenVPN server verifier (`crates/vpn-openvpn/src/tls.rs`);
  - the IKEv2 gateway verifier (`crates/vpn-ipsec/src/verifier.rs`) and the credential firewall;
  - the legacy AUTH adapters (`legacy_sig.rs`);
  - the AES-CBC/HMAC encrypt-then-MAC construction (`cbc_hmac.rs`, `sk.rs`, `esp.rs`);
  - the `fortigate_compat` boundary (`proposal.rs`);
  - NAT-detection forcing.
- **D. Parsers and session state**, reviewed with phase 2's fuzz results in hand:
  - the IKE, EAP and ESP parsers;
  - OpenVPN wire, push and control;
  - SSL VPN HTTP, XML, framing and LCP/IPCP;
  - fragment reassembly;
  - cookie handling and logout on failure.

The repository is public. Private vulnerability reporting was enabled on 2026-12-09 at the user's request, so the channel that `SECURITY.md:9` names now exists. Fuzz crashes and findings still stay private until they are fixed. <!-- Red Team: disclosure -->

## Files to Create / Modify

**Create:**
- Local drafts of the four review reports, under the ignored `target/review/`;
- after the fixes, `plans/reports/261209-security-review-{a,b,c,d}.md`;
- `docs/security-review-scope.md`.

**Modify:**
- Code and tests, as the findings require.
- `docs/SECURITY_MODEL.md`: updated rows, and review-list items annotated "agent-reviewed on <date>, human review open".

## Tasks & Steps

1. **Private vulnerability reporting.** The user had it enabled on 2026-12-09; the API now returns `{"enabled":true}`. Check that it is still on before the reviews start.
2. **Spawn four `code-reviewer` agents in parallel**, one per area, after checking `ak host status`. Each prompt gives:
   - the area's files, and the matching SECURITY_MODEL rows and tests;
   - the threat model: what each asset is and who is untrusted;
   - the instruction to verify every claim against source or a test before reporting it;
   - the status protocol.

   The agents report only; they edit nothing. Their reports go to `target/review/`, not to a committed path.
3. **Triage each finding in the controller session.**
   - Confirm it against source, or by writing a failing test first.
   - Classify it as Critical, High, Medium or Low.
   - Then either fix it with a regression test named after the behaviour, or reject it with its verification source, following the repository's review rules.
   - Send findings that need a product decision to the user.
   - Commit the details of an exploitable finding only after its fix lands. The committed report is written after the fixes.
4. **Re-review fixed Critical and High findings** with a fresh agent that gets only the diff and the finding.
5. **Write the human packet**, `docs/security-review-scope.md`:
   - the scope per area, with file and line anchors;
   - a summary of the threat model;
   - what was fuzzed and for how long, and the leak audit;
   - the known limits;
   - the findings already fixed, with their commits;
   - the questions the agent reviews could not settle.

   No secrets and no lab hostnames.
6. **Update SECURITY_MODEL.** Every changed mitigation names its test. The review list records the agent review date and notes that the human review is still open.

## Verification

- Every finding in the four reports has a disposition, with a commit or a verification source.
- After the fixes, the workspace tests, clippy, deny and the fuzz smoke pass, and CI is green on all three OSes.

## Risk

- Agent reviews can confirm their own framing. Mitigation: the prompts carry the code and the threat model, not the expected conclusions, and every finding is re-verified before it changes code.

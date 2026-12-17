---
title: "M4 — Fortinet"
description: "Reach FortiGate gateways: FortiGate deltas in the IKEv2/IPsec engine proven live against a FortiOS 8.0.x FortiGate-VM, a Rust-native SSL VPN tunnel-mode engine with password, OTP and SAML login, and an interactive-auth contract shared by both, with SSL VPN live interop recorded as blocked."
status: blocked
priority: P1
effort: 156h
branch: feat/fortinet
tags: [feature, networking, auth, experimental]
blockedBy: []
blocks: []
created: 2026-12-08
---

# M4 — Fortinet

## Overview

Reach FortiGate gateways with three pieces of work:
- FortiGate deltas in the IKEv2/IPsec engine, proven live against a FortiOS 8.0.x FortiGate-VM;
- a Rust-native SSL VPN tunnel-mode engine with password, OTP and SAML login, proven offline;
- an interactive-auth contract that both engines use.

Sources:
- [roadmap M4](../../docs/ROADMAP.md);
- [ADR 0004 engine contract](../../docs/adr/0004-engine-contract.md) and [ADR 0007 IPsec](../../docs/adr/0007-ipsec-rust-native.md);
- [completed M3](../261208-1343-m3-ikev2-ipsec-feasibility/plan.md);
- research: [Fortinet protocols](../reports/researcher-261208-0924-fortinet-protocols.md) and [FortiGate lab](../reports/researcher-261208-0924-fortigate-lab.md).

**Hold scope · Hard mode.** User decisions (2026-12-08):

- **Scope.** All three roadmap parts: IPsec deltas, SSL VPN, SAML/MFA.
- **Test gateway.** A FortiGate-VM on the shared lab VM, using the free permanent trial of FortiOS 8.0.x.
  - Before 8.0.1 the trial is DES-only, and SSL VPN tunnel mode was removed in 7.6.3.
  - The lab VM has no nested virtualization, so phase 3 first tries software emulation (QEMU TCG).
  - If emulation fails, the fallback is the user enabling nested virtualization on the Proxmox host.
- **Gateway authentication.** Certificates only, as ADR 0007 already requires and RFC 7296 §2.16 mandates with EAP. The stock PSK wizard setup is documented as unsupported. Legacy RSA AUTH (method 1) and RFC 4754 ECDSA (methods 9 and 10) are added, because FortiGate leaves RFC 7427 off by default. Method 1 and AES-CBC/HMAC sit behind a per-profile `fortigate_compat` opt-in, so a profile without it negotiates exactly as in M3.
- **SSL VPN.** Built in full and tested offline against an in-repo protocol fixture. The live test is recorded as blocked, because no full-encryption FortiOS ≤ 7.6.2 gateway is available; the roadmap's exit clause allows this.
- **SAML/MFA.** SAML and the token challenge are covered on SSL VPN. On IPsec, MFA works through an OTP appended to the password and through tolerance for an out-of-band RADIUS push. Proprietary IKEv2 SAML and in-band IKEv2 OTP are FortiClient-only and recorded as blocked.

**Non-goals:**
- MODP-2048 (deferred in validation: it would need an in-repo DH primitive, against ADR 0007). Older FortiGate tunnels need DH group 20 or 21 added on the gateway.
- PSK gateway auth, IKEv2 SAML and in-band IKEv2 OTP.
- SSL VPN DTLS and the non-PPP `tun` wire mode.
- RFC 8229 IKE over TCP, rekeying, MOBIKE and the `network-id` attribute.
- IPv6 inner traffic (IPv6CP), host-check posture, FortiToken Mobile provisioning.
- CLI and profile-file support.

```mermaid
flowchart LR
    App["App via VpnClient"] -->|"PromptRequest / answer"| P["Prompter (new, vpn-core)"]
    App --> S["Session: TCP / UDP / DNS"] --> NS["vpn-netstack (unchanged)"]
    NS -->|packet channel| IP["vpn-ipsec + FortiGate deltas"]
    NS -->|packet channel| FS["vpn-fortissl (new): HTTPS login, XML, PPP over TLS"]
    P -.-> IP
    P -.-> FS
    IP -->|ESP-in-UDP 4500| FG["FortiOS 8.0.x trial, QEMU in Docker on lab VM"]
    FS -.->|"offline fixture only (live blocked)"| FX["in-repo SSL VPN fixture"]
```

## Closure, 2026-12-16

Closed as blocked by user decision, so that M5 can tag `0.1.0`. The stop reason, what stands and what stays unproven are recorded in the [ADR 0008 amendment of 2026-12-16](../../docs/adr/0008-fortinet.md#amendment-2026-12-16-live-tests-blocked-milestone-closed). A licensed FortiGate reopens phases 3, 5 and 8 as new work.

## Phases

| # | Phase | Status |
|---|-------|--------|
| 1 | [macOS timing tests](./phase-01-macos-timing-tests.md) | Done |
| 2 | [ADR and protocol notes](./phase-02-adr-and-protocol-notes.md) | Done |
| 3 | [FortiGate lab fixture](./phase-03-fortigate-lab-fixture.md) | Blocked: capture on the user's FortiOS 7.4.14 trial done; live client runs need a full-encryption licence |
| 4 | [Interactive-auth contract](./phase-04-interactive-auth-contract.md) | Done |
| 5 | [IPsec FortiGate deltas](./phase-05-ipsec-fortigate-deltas.md) | Blocked: offline, capture, IDr DN and fragmentation done; the `INTERNAL_IP4_SUBNET` reply and the live smoke need a licensed gateway |
| 6 | [SSL VPN login and config](./phase-06-sslvpn-login-and-config.md) | Done (offline fixture) |
| 7 | [SSL VPN tunnel and engine](./phase-07-sslvpn-tunnel-and-engine.md) | Done (offline fixture) |
| 8 | [Live interop and docs](./phase-08-live-interop-and-docs.md) | Blocked: no full-encryption FortiGate licence |

Branches: phase 1 lands on `feat/ipsec-prototype`, so M3's PR goes green and merges. Phases 2–8 go on `feat/fortinet`, branched from `main` after that merge.

Execution order: 1 → 2 → 3 (its spike runs as early as the user's prerequisites allow) → 4 → 5 → 6 → 7 → 8. Phases 6 and 7 do not need the lab. Phase 5's live steps and phase 8 need phase 3.

## Success Criteria

- [ ] CI is green on Linux, macOS and Windows before any M4 code lands, and stays green with `--all-features`, an ipsec-only build and a fortissl-only build.
- [ ] ADR 0008 records the following, and phase 8 moves it to Accepted with a Result amendment:
  - the Fortinet decisions (certificates only, SSL VPN Rust-native, IKEv2 SAML blocked);
  - the license review;
  - the stop conditions.
- [ ] `docs/research/fortinet-protocol-notes.md` documents the IKEv2 deltas, the SSL VPN wire protocol and the auth flows, each claim marked as observed live, sourced, or [UNVERIFIED].
- [ ] A run-owned FortiOS 8.0.x trial gateway boots in QEMU inside a run-labelled container on the lab VM. It shows a valid license and accepts AES-GCM, and the host snapshot is unchanged.
- [ ] `live_fortigate_ipsec_echo` (ECDSA) and `live_fortigate_ipsec_rsa_legacy_auth` (RSA-2048 with an intermediate, method 1): one `VpnClient` session each completes certificate-authenticated IKEv2 with EAP-MSCHAPv2 against the FortiGate and runs one verified TCP echo. The MFA case proves a push wait that is never retried, and an appended OTP through the prompter, or records why the gateway cannot verify one.
- [ ] Offline tests cover:
  - legacy RSA/ECDSA AUTH from captured known-answer exchanges with negative cases, CP subnet routes that keep pushed DNS servers, AES-CBC/HMAC vectors, and no downgrade without `fortigate_compat`;
  - the prompter and the pausable deadline, on the mock engine and on the real IPsec engine (cancellation, no replay on retry, interactive wait outside `connect_timeout`, missing prompter fails before any attempt);
  - SSL VPN login, token, SAML callback, XML, framing, LCP/IPCP and the engine end to end against the fixture.
- [ ] `cargo deny check` passes with no new license exception. No run secret and no FortiCloud password appears in the tree, in docker logs or in the run artifacts (exact-value leak check).
- [ ] PROTOCOL_MATRIX, ROADMAP, ARCHITECTURE and SECURITY_MODEL are updated only with verified claims; the evidence report records SSL VPN live as blocked, with the reason.

## Stop conditions

Record the reason in ADR 0008 and stop the affected track, not the milestone, if:
- the 8.0.x trial does not negotiate AES with this client, even after nested virtualization is enabled;
- the FortiGate-VM cannot boot on the lab VM under TCG or nested KVM within the phase 3 budget (QEMU mechanics: restore failures fall back to a cold boot first);
- the trial license shows invalid after a restored or cold boot of the activated disk with outbound access closed (license refusal, recorded separately from QEMU failures);
- FortiGate's certificate AUTH cannot be verified with ring and webpki.

## Execution gates

- Heavy Cargo commands run through `ak host gate --max-wait 0 -- …`. Live runs need `VPNRS_VM` and its SSH identity; a missing prerequisite is a blocker, not a pass.
- User actions are explicit gates, never automated:
  - FortiCloud account creation and the image download;
  - one-time trial activation;
  - enabling nested virtualization on Proxmox.
- The FortiCloud password is typed by the user on an unlogged console (`--log-driver none`); FortiOS CLI history is cleared and the disk is grepped for it afterwards. The scripts never handle it.
- The activated golden disk lives only on the lab VM under `target/interop-m4/golden/`. It is never committed or pushed to a registry.
- Never change client routes, interfaces or resolver settings. Throwaway PKI, EAP passwords and logs go under the ignored `target/interop-m4/<run>/` with restricted permissions.

## Red Team Review

### Session — 2026-12-08
**Findings:** 39 raw from 4 reviewers (Security Adversary, Failure Mode Analyst, Assumption Destroyer, Scope & Complexity Critic), merged into 15 (15 accepted, 0 rejected). The user approved applying all of them. Finding 6 (MODP-2048) and the fragmentation part of finding 9 are open questions for the validation session.
**Severity breakdown:** 2 Critical, 11 High, 2 Medium. Evidence re-checked at source:
- `crates/vpn-ipsec/src/engine.rs:96-101` fixes the engine deadline from `connect_timeout`;
- `crates/vpn-ipsec/src/handshake.rs:916-921` applies `FIRST_AUTH_WAIT` only before gateway AUTH;
- `crates/vpn-core/src/session.rs:297-298` retries `Config` errors;
- `crates/vpn-ipsec/src/verifier.rs:250` uses the first certificate as the leaf;
- `crates/vpn-client/src/dns.rs:103-107` drops DNS servers outside every route.

| # | Finding | Severity | Disposition | Applied To |
|---|---------|----------|-------------|------------|
| 1 | The pausable deadline never reaches the engines' own fixed deadlines | Critical | Accept | Phase 4, 5 |
| 2 | `auth_wait` targeted `FIRST_AUTH_WAIT`, which never bounds the push wait; validation couldn't see the timeout; a push timeout was retried | Critical | Accept | Phase 5, 8 |
| 3 | Browser and PushPending semantics under "pause until prompt returns"; stale answers; prompt cancellation | High | Accept | Phase 4, 6 |
| 4 | `Config` errors are retried, so a missing prompter repeats logins | High | Accept | Phase 4, 7 |
| 5 | Prompter route undefined; `derive(Debug)`; `secrecy` missing; OtpMode duplicated | High | Accept | Phase 4, 5, 6 |
| 6 | In-repo MODP-2048 reverses ADR 0007's invariant without a recorded user decision | High | Accept (to validation) | Phase 2, 5 |
| 7 | Weak algorithms on for every profile; INVALID_KE downgrade; duplicate HMAC crate | High | Accept | Phase 2, 5 |
| 8 | Legacy AUTH needs a webpki adapter; leaf rule undefined; IDr DN type | High | Accept | Phase 5 |
| 9 | RSA SHA-1 path never live; small certs hide the IKE_AUTH size (fragmentation to validation) | High | Accept | Phase 3, 5, 8 |
| 10 | Trial activation on a throwaway overlay; loadvm on overlays; stale clock; QEMU vs license stop | High | Accept | Phase 3, plan |
| 11 | TCG latency vs the 5 s first wait; TOTP window and single-DELETE flakes | High | Accept | Phase 3, 8 |
| 12 | FortiCloud password in docker logs or CLI history; admin credential; slirp egress | High | Accept | Phase 3, plan |
| 13 | SSL VPN cookie lifetime, logout on failure, shutdown budget | High | Accept | Phase 7 |
| 14 | Form encoding; localhost SAML callback hijack or fixation | Medium | Accept | Phase 6 |
| 15 | Missing consumers (`protocols()` in lib.rs, registry test, `connect_rebinding`, IpsecConfig literals), Mode A, static capabilities, TLS reuse claim, DNS dropped by routes | Medium | Accept | Phase 4–7 |

### Whole-Plan Consistency Sweep
- Files reread: `plan.md` and phases 1–8.
- Decision deltas checked:
  - `ConnectDeadline` replaces `connect_timeout`;
  - `push_wait` replaces `auth_wait`;
  - `OpenBrowser` and `PushPending` become events;
  - the prompter is checked before the first attempt;
  - `OtpMode` lives in `vpn-core`;
  - `fortigate_compat`;
  - RFC 7427 RSA/PSS is dropped;
  - the cookie lasts one attempt;
  - effort 146h → 162h.
- Stale references: phases 2–8 were rewritten together, and a grep for `auth_wait`, `Mode A`, `sha2`, `key match`, `PromptRequest::PushPending` and `session builder` finds them only in this log, in comment markers, or as the new `SessionEvent::OpenBrowser`. 0 stale references remain.
- Unresolved contradictions: 0. Open decisions: MODP-2048 and IKE fragmentation (validation).


## Validation Log

### Session 1 — 2026-12-08
**Trigger:** The plan-creation validation gate, run after the red-team review.
**Questions asked:** 3

#### Verification Results
- **Tier:** Full. The red-team reviewers already re-checked the plan against source, so this pass only resolved open decisions.
- **Failed:** 0.
- **[UNVERIFIED] left for implementation to settle:**
  - the SSL VPN default MRU (phase 7);
  - FortiGate's ECDSA AUTH method and IDr type (phase 5 capture);
  - trial re-validation on boot and TCG viability (phase 3 spike).

  Each has a named step that settles it.

#### Questions & Answers
1. **[Risks]** Should M4 implement MODP-2048 in-repo on `crypto-bigint`, against ADR 0007's "no crypto primitive" invariant?
   - Options: Defer it (Recommended) | Implement behind `fortigate_compat`
   - **Answer:** Defer it.
   - **Rationale:** Only pre-7.6.5 CLI-made tunnels need it, and the admin workaround is one line.
2. **[Architecture]** Should M4 add IKE fragmentation (RFC 7383) for FortiGate's three-certificate IKE_AUTH reply?
   - Options: Measure, add if over 1280 B (Recommended) | Always add it | Non-goal
   - **Answer:** Measure, add if over 1280 B.
3. **[Delivery]** Where should the work happen while M3's PR is red on macOS?
   - Options: Fix on M3 PR, M4 on new branch (Recommended) | Everything on feat/ipsec-prototype | Everything on a new branch now
   - **Answer:** Fix on M3 PR, M4 on new branch.

#### Confirmed Decisions
- MODP-2048 is a non-goal. ADR 0007's invariant stands, and an INVALID_KE for group 14 names the admin workaround.
- RFC 7383 receive-side reassembly is added only if phase 3 measures an RSA-chain IKE_AUTH reply over 1280 bytes (+8h).
- Phase 1 goes on `feat/ipsec-prototype`. Phases 2–8 go on `feat/fortinet` from `main` after M3 merges.

#### Impact on Phases
- Phase 1: a Branch section.
- Phase 2: the ADR records that MODP is deferred and the fragmentation condition; `crypto-bigint` is dropped from the license review.
- Phase 3: the size measurement drives phase 5.
- Phase 5: the MODP steps are removed, a conditional fragmentation step is added, and the effort is 28h (+8h).
- Phase 8: the compat case uses DH 20; the MODP review item is replaced by fragment reassembly.
- plan.md: effort 156h, branch `feat/fortinet`, MODP among the non-goals.

### Whole-Plan Consistency Sweep
- Files reread: `plan.md` and phases 1–8.
- Decision deltas checked: 3.
- Stale references reconciled: a grep for `MODP`, `modp` and `crypto-bigint` finds them only in the non-goals, the phase 2 deferral, the phase 5 refusal and the review logs.
- Unresolved contradictions: 0.

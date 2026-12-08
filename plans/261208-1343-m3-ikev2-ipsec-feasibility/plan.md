---
title: "M3 — IKEv2/IPsec feasibility"
description: "Decide how to support IKEv2/IPsec in an ADR and prove the decision with a Rust-native initiator that authenticates a certificate gateway, logs in with EAP-MSCHAPv2 and runs one TCP echo over UDP-encapsulated ESP against stock strongSwan in Docker."
status: in-progress
priority: P1
effort: 118h
branch: main
tags: [feature, networking, auth, experimental]
blockedBy: []
blocks: []
created: 2026-12-08
---

# M3 — IKEv2/IPsec feasibility

## Overview

Decide how to support IKEv2/IPsec in an ADR and prove the decision with a Rust-native initiator. The initiator authenticates a certificate gateway, logs in with EAP-MSCHAPv2 and runs one TCP echo over UDP-encapsulated ESP against stock strongSwan in Docker. Sources: [roadmap M3](../../docs/ROADMAP.md) · [ADR 0004 engine contract](../../docs/adr/0004-engine-contract.md) · [ADR 0006 OpenVPN](../../docs/adr/0006-openvpn-rust-native.md), the pattern this plan follows · [completed M2](../261208-0741-m2-openvpn-feasibility/plan.md) · research: [Rust-native path](../reports/researcher-261208-0510-ikev2-rust-native.md), [FFI, licensing and lab](../reports/researcher-261208-0510-ikev2-ffi-and-lab.md).

**Hold scope · Hard mode.** User decisions (2026-12-08):

- A Rust-native initiator on ring and rustls-webpki, with no custom crypto.
- The gateway authenticates by certificate (RFC 7427), with ECDSA signatures only; RSA moves to M4. The client authenticates with EAP-MSCHAPv2, which adds RustCrypto `md4` and `des` (MIT OR Apache-2.0).
- The new crate is `vpn-ipsec`, behind a non-default `ipsec` feature.
- Only AES-GCM with ECP-256, X25519 or ECP-384 is offered; MODP-2048 and AES-CBC/HMAC are deferred to M4.
- The lab gateway runs on the shared lab VM with userspace ESP (strongSwan `kernel-libipsec` over a container TUN device), so the VM kernel's IPsec modules are never loaded.

`deny.toml` keeps its license allow list; `md4` and `des` fit it.

**Non-goals:**

- PSK authentication, RSA gateway signatures, client certificates, EAP-TLS and EAP-TTLS.
- MODP groups, AES-CBC/CTR, ChaCha20-Poly1305.
- CHILD SA and IKE SA rekeying, IKE fragmentation (RFC 7383), MOBIKE.
- IPv6 inner traffic, IKEv1, profile loading, CLI changes, session rebinding for IPsec, Mode B.

The ADR lists these as production follow-ups; FortiGate-specific deltas belong to M4.

```mermaid
flowchart LR
    App["App via VpnClient"] --> S["Session: TCP / UDP / DNS"]
    S --> NS["vpn-netstack (unchanged)"]
    NS -->|"packet channel"| DRV["vpn-ipsec driver"]
    DRV --> IKE["IKE SA: SA_INIT, cert AUTH, EAP-MSCHAPv2, CP, INFORMATIONAL"]
    DRV --> ESP["ESP: AES-GCM tunnel mode, replay window, NAT keepalive"]
    IKE --> UDP["tokio UdpSocket to published 4500/udp (non-ESP marker)"]
    ESP --> UDP
    UDP --> GW["strongSwan 6.0.1 + kernel-libipsec (Docker on lab VM)"]
```

## Phases

| # | Phase | Status |
|---|-------|--------|
| 1 | [ADR and license review](./phase-01-adr-and-license-review.md) | Completed |
| 2 | [strongSwan lab fixture](./phase-02-lab-fixture.md) | Completed |
| 3 | [IKE wire format and keys](./phase-03-ike-wire-and-keys.md) | Completed |
| 4 | [Handshake and authentication](./phase-04-handshake-and-auth.md) | Completed |
| 5 | [ESP, driver and engine](./phase-05-esp-driver-and-engine.md) | Completed |
| 6 | [Live interop and docs](./phase-06-live-interop-and-docs.md) | Pending |

Execution order: 1 → 2 → 3 → 4 → 5 → 6. Phase 3 needs phase 2's known-answer capture. Phase 4's mandatory live smoke and phase 5's live data step need the lab.

## Success Criteria

- [ ] ADR 0007 (Proposed in phase 1, Accepted in phase 6) records the decision (Rust-native), the strongSwan embedding, sidecar and OS-native alternatives, the license review against `deny.toml`, the prototype's limits and the stop conditions.
- [ ] A run-owned strongSwan 6.0.1 gateway with `kernel-libipsec` passes an oracle check with a stock strongSwan client through the single published VM port, and passes a runner-side IKE_SA_INIT probe. A seccomp profile prevents IPsec kernel module loads on the VM, userspace ESP is proven positively, and no keys or passwords remain afterwards.
- [ ] Offline tests cover:
  - wire format and parser bounds;
  - the key schedule against a known-answer vector from a strongSwan `ike 4`/`chd 4` capture pinned to the client's AES-GCM/ECP-256 suite;
  - RFC 5903 and RFC 2759 vectors;
  - the gateway certificate and identity verifier, including AUTH signatures and negative cases;
  - the credential firewall and the EAP-to-IKE binding, including spoofed and forged unauthenticated replies;
  - ESP, the replay window, client-initiated liveness, and no IKE nonce reuse across the handshake and the driver.
- [ ] Live, `vpn-ipsec` behind the non-default `ipsec` feature completes IKE_SA_INIT, a certificate-verified IKE_AUTH and EAP-MSCHAPv2. It then installs one CHILD SA with the pushed virtual IP; this is the mandatory smoke. A second live case completes the handshake after the gateway forces COOKIE and INVALID_KE retries.
- [ ] `live_ipsec_echo`: one `VpnClient` session with one connect attempt completes the handshake and one verified TCP echo through the unchanged netstack. The host snapshot is unchanged and the client runs as non-root.
- [ ] `cargo deny check` passes with no new license exception, and CI is green on Linux, macOS and Windows with `--all-features` and with an ipsec-only build.
- [ ] The exact-value leak check finds no run password, key body or key-log value anywhere in the tree outside the schema-checked known-answer fixture.
- [ ] PROTOCOL_MATRIX, ROADMAP, ARCHITECTURE and SECURITY_MODEL are updated only with verified claims, and the interop evidence report is written.

## Stop conditions

Stop and record the reason in ADR 0007, which the roadmap accepts as a documented reason to stop, if:

- the gateway sends raw ESP despite the forced NAT detection;
- the stock gateway rejects an RFC-following initiator after the oracle passed, and `ike 4` logs cannot isolate the cause within the phase 4–6 budget;
- strongSwan's RFC 7427 signatures cannot be verified with ring and webpki;
- the lab cannot host the gateway with userspace ESP under the seccomp profile and an unchanged host snapshot.

## Execution gates

- Heavy Cargo commands run through `ak host gate --max-wait 0 -- …`. Live runs need `VPNRS_VM` and its SSH identity; a missing prerequisite is a blocker, not a pass.
- Never change client routes, interfaces or resolver settings. VM changes stay inside run-labelled containers and networks. The fixture never runs `modprobe`, and its containers run under a seccomp profile that blocks XFRM and PF_KEY sockets.
- The throwaway PKI, EAP passwords and logs live under the ignored `target/interop-m3/<run>/` with restricted permissions. Only sanitized evidence is recorded.

## Red Team Review

### Session — 2026-12-08
**Findings:** 36 raw from 4 reviewers (Security Adversary, Failure Mode Analyst, Assumption Destroyer, Scope & Complexity Critic), merged into 15 groups. All 15 were accepted and none rejected; the user approved all of them. The user also decided that gateway signatures are ECDSA only in M3, with RSA moved to M4.
**Severity breakdown:** 0 Critical, 8 High, 7 Medium. Evidence re-checked at source:
- `git grep -nE '[0-9A-Fa-f]{32,}'` matches 3 lines on `main` today;
- `crates/vpn-client/src/session.rs:285` retires the netstack before cancelling the tunnel;
- `crates/vpn-core/src/session.rs:89` sets the 15 s connect timeout;
- `scripts/interop/m2-fixture.sh:149` installs with `--no-install-recommends`;
- `m2-fixture.sh:69-74` redacts lowercase spaced hex only.

| # | Finding | Severity | Disposition | Applied To |
|---|---------|----------|-------------|------------|
| 1 | Known-answer capture not pinned to the client's AES-GCM suite | High | Accept | Phases 2, 3 |
| 2 | Sanitizer keyed on a dump format strongSwan does not print | High | Accept | Phase 2 |
| 3 | Kernel-module guard only detects loads afterwards; no positive userspace-ESP proof | High | Accept | Phases 2, 6 |
| 4 | Hex-regex leak gate fails on the current tree, misses passwords; KAT fixture exemption unchecked | High | Accept | Phases 1, 2, 3, 6 |
| 5 | Liveness timer undefined; the gateway is silent on idle tunnels | High | Accept | Phases 1, 5 |
| 6 | IKE SK IV counter lost at the handshake→driver handoff (GCM nonce reuse) | High | Accept | Phases 3, 4, 5 |
| 7 | DELETE never sent on the real disconnect path (channel closes before cancel) | High | Accept | Phase 5 |
| 8 | EAP-MSCHAPv2 plugin missing from the Debian package list | High | Accept | Phase 2 |
| 9 | Gateway cannot select the connection by EAP identity; lease leaks; IDi type undecided and disclosed | High | Accept | Phases 1, 2, 4, 6 |
| 10 | Phase 4 live smoke needed I/O and DELETE code planned for phase 5 | High | Accept | Phases 4, 5 |
| 11 | Spoofable IKE_SA_INIT replies mapped to terminal `Rejected` | Medium | Accept | Phases 1, 4 |
| 12 | Gateway NAT-D assertion rejects no-NAT paths; lab cannot prove NAT-D forcing | Medium | Accept | Phases 1, 4, 6 |
| 13 | EAP-binding negative tests, live COOKIE/INVALID_KE, RealMessage1, independent MSK vector | Medium | Accept | Phases 2, 4 |
| 14 | Retransmit schedule (≈89 s) cannot fit the 15 s connect budget | Medium | Accept | Phase 4 |
| 15 | Third copies of the replay window, filters and shell helpers; contract gaps (crate deps, ipsec-only build, docs) | Medium | Accept | Phases 2, 3, 5, 6 |

### Whole-Plan Consistency Sweep
- Files reread: `plan.md` and phases 1 to 6.
- Decision deltas checked: 9.
  - ECDSA only.
  - Client DPD at 30 s.
  - IDi is `ID_RFC822_ADDR`, and each EAP user has its own gateway connection.
  - Unauthenticated failures are retryable.
  - The gateway NAT-D assertion is dropped.
  - Exact-value leak check with a schema-checked fixture.
  - Seccomp prevention.
  - Shared helpers in `vpn-core` and `lib-fixture.sh`.
  - Effort 104h → 118h.
- Stale references reconciled: 4. These were:
  - phase 6's hex-grep gate;
  - phase 4's "RSA-PSS/PKCS#1" verifier wording and the NAT-D "must not match" check;
  - phase 5's `shutdown_timeout` wording;
  - the phase 2 `eap_id = %any` connection.
- Unresolved contradictions: 0.

## Validation Log

### Session 1 — 2026-12-08
**Trigger:** The plan-creation validation gate, run after the red-team review.
**Questions asked:** 3

#### Verification Results
- **Tier:** Full. Red-team verification evidence existed already, so this pass re-checked the line references added while applying the red-team findings.
- **Claims checked:** 10
- **Verified:** 9 | **Failed:** 1 | **Unverified:** 1
- Verified:
  - `control.rs:124-131` (`sanitize`);
  - `driver.rs:219-225` (`notify_exit`);
  - `session.rs:186-192` (driver abort on `shutdown_timeout`);
  - `engine.rs:16-25` (no shutdown timeout in `EngineContext`);
  - `data.rs:65-105` (`ReplayWindow`);
  - `m2-fixture.sh:655` (top-level dispatcher);
  - `adr/0004-engine-contract.md:21` (feature list);
  - `crates/vpn-wireguard/src/filter.rs` exists;
  - `vpn-client/src/session.rs:285` (retire before cancel).

#### Failures
1. [Fact Checker] Phase 5 cited `driver.rs:205-236` for `inner_addr`; it is at `:238`. The citation was corrected to `:205-216`, `:238`; no plan decision depends on it.

#### Unverified
1. `libcharon-extauth-plugins` carries `eap-mschapv2` on Debian trixie. Phase 2's plugin-file check settles it before any oracle step.
   - Settled in phase 2: the plugin file is present and charon loads `eap-mschapv2` from `libcharon-extauth-plugins` 6.0.1-6+deb13u8.

#### Questions & Answers

1. **[Tradeoffs]** The strongSwan gateway sends nothing while a tunnel is idle. The revised M3 plan has the IPsec client send its own liveness check after a period of inbound silence, and declare the tunnel lost only when that check gets no answer after retries. How long should the client wait?
   - Options: 30 s (Recommended) | 60 s | Configurable, 30 s default
   - **Answer:** Configurable, 30 s default
   - **Rationale:** Detection time against idle traffic is a deployment choice; a bounded config field lets callers tune it.
2. **[Architecture]** The red-team review found replay-window, packet-filter and text-sanitizer helpers that the IPsec engine would copy from the OpenVPN engine. The revised plan moves them into `vpn-core` and switches `vpn-openvpn` to them in phase 5, a refactor of a working engine. How far should M3 go?
   - Options: Move and migrate OpenVPN (Recommended) | Move, leave OpenVPN as is
   - **Answer:** Move and migrate OpenVPN (Recommended)
   - **Rationale:** It keeps one copy of the security-relevant packet logic. OpenVPN's tests and one M2 live run guard the refactor.
3. **[Risks]** M2 never committed captured key material: it regenerated throwaway values for its test fixtures. For M3, the revised plan commits one known-answer file of ephemeral session keys captured from a torn-down strongSwan lab run. The file has a fixed set of fields that a test enforces, and every other secret is blocked from the repository. Is that acceptable?
   - Options: Commit, schema-checked (Recommended) | Keep it out of git
   - **Answer:** Commit, schema-checked (Recommended)
   - **Rationale:** CI then checks the key schedule against strongSwan on every OS. The values protect nothing after teardown.

#### Confirmed Decisions
- Liveness: `IpsecConfig.dpd_interval`, default 30 s, bounded 10 s–3600 s.
- Shared helpers: moved to `vpn-core` with `vpn-openvpn` migrated in M3; WireGuard's filter migration stays debt.
- Known-answer fixture: committed, schema-checked; deviation from M2 recorded in ADR 0007.

#### Impact on Phases
- Phase 1: the envelope names the configurable interval.
- Phase 4: `IpsecConfig` gains `dpd_interval` with bounds in `validate()`.
- Phase 5: the driver uses `dpd_interval`, a test covers a non-default value, and one `run-m2.sh all` run follows the helper migration.
- Phase 6: the evidence report records that M2 run.

### Whole-Plan Consistency Sweep
- Files reread: `plan.md` and phases 1 to 6.
- Decision deltas checked: 3.
- Stale references reconciled: 1 (the fixed "30 s" liveness wording; no other occurrences remain outside the review log).
- Unresolved contradictions: 0.

<!-- slug: m3-ikev2-ipsec-feasibility -->

---
title: "M7 — Production OpenVPN and IPsec"
description: "Take the OpenVPN and IKEv2/IPsec prototypes to sessions that outlive the server's rekey, with tls-crypt, tls-auth, username/password and failover for OpenVPN, rekeying for IPsec, session rebinding, TOML profiles with an .ovpn importer, daemon support with a credential prompt relay, and live UDP and DNS checks."
status: completed
priority: P1
effort: 178h
branch: feat/m7-production-openvpn-ipsec
tags: [feature, openvpn, ipsec, cli, security]
blockedBy: []
blocks: []
created: 2026-12-11
---

# M7 — Production OpenVPN and IPsec

## Overview

M6 closed on 2026-12-10. M4's live steps still wait for a FortiGate licence, and the `v0.1.0` tag waits for M4. Both engines work only for about an hour. OpenVPN ends the tunnel at the server's first `SOFT_RESET_V1` (`crates/vpn-openvpn/src/control.rs:290-294`). IPsec answers a gateway `CREATE_CHILD_SA` with `NO_ADDITIONAL_SAS` (`crates/vpn-ipsec/src/driver.rs:350-356`). Neither engine can be reached from a profile or the CLI (`crates/vpn-client/src/profile.rs:115-143`). M7 closes these gaps, following the production recommendations recorded in the Result sections of [ADR 0006](../../docs/adr/0006-openvpn-rust-native.md) and [ADR 0007](../../docs/adr/0007-ipsec-rust-native.md).

Research: [OpenVPN production](../reports/researcher-261211-0236-openvpn-production.md), [IKEv2 rekey](../reports/researcher-261211-0236-ikev2-rekey.md).

**User decisions (2026-12-11):**
- **Next milestone:** M7 is production OpenVPN and IPsec. It starts while M4 and the M5 tag stay blocked.
- **`.ovpn`:** an import command converts a `.ovpn` file into a TOML profile with separate 0600 secret files. The runtime loads only TOML.
- **Extras:** tls-auth beside tls-crypt, and failover across several remotes, are both in scope.
- **Rekey failure:** traffic keeps using the old keys until they expire or the peer deletes them. The tunnel then ends with `TunnelLost`, and the session rebinds.
- **IPsec rekey:** the client answers rekeys the gateway starts and also starts its own on fixed internal lifetimes. `IpsecConfig` gets no lifetime fields. An `AUTH_LIFETIME` from the gateway schedules a reconnect.
- **Red team follow-ups:**
  - **Reconnect:** session rebinding is extended to OpenVPN and IPsec (new phase 2), and the daemon and `proxy` use it. A reconnect with a different address or routes ends the session.
  - **Re-prompt:** the daemon keeps a relayed password, zeroized, for the session. A reconnect that needs a fresh OTP ends with `reauthentication needed`.
  - **Test lifetimes:** shortened only through `IpsecEngine::with_test_lifetimes` (`testing` feature, hidden).
  - **Pinning:** a profile that sends a password must set `verify_x509_name` unless it sets `insecure_any_server_name = true`.

**Non-goals:**
- OpenVPN TCP transport, tls-crypt-v2, ciphers other than AES-256-GCM, compression, static and dynamic (CRV1) challenges, web or pending authentication, `<connection>` blocks, proxies, PKCS#11/PKCS#12, IPv6 inner traffic, Mode B;
- IKE fragmentation, MODP groups, AES-CBC outside `fortigate_compat`, RSA signatures, client certificates, PSK, EAP-TLS/TTLS, MOBIKE, make-before-break reauthentication, a second IPsec gateway product;
- a reconnect that accepts a changed address or routes;
- Fortinet SSL VPN profiles and CLI (M4);
- configurable IPsec lifetimes;
- the `v0.1.0` tag, crates.io and installers.

```mermaid
flowchart LR
    P1["1 ADRs + roadmap"] --> P2["2 Rebinding"]
    P2 --> P3["3 OVPN reneg"] --> P4["4 tls-crypt/auth"] --> P5["5 user auth + failover"]
    P2 --> P6["6 IPsec responder rekey"] --> P7["7 IPsec initiator rekey"]
    P5 --> P8["8 Profiles"]
    P7 --> P8
    P8 --> P9["9 .ovpn import"] --> P10["10 Daemon prompt relay"] --> P11["11 Lab interop"] --> P12["12 Review + close"]
```

## Phases

| # | Phase | Status |
|---|-------|--------|
| 1 | [ADRs and roadmap](./phase-01-adr-and-roadmap.md) | Completed (#29) |
| 2 | [Session rebinding for OpenVPN and IPsec](./phase-02-session-rebinding-for-openvpn-and-ipsec.md) | Completed (#30) |
| 3 | [OpenVPN renegotiation](./phase-03-openvpn-renegotiation.md) | Completed (#32) |
| 4 | [OpenVPN tls-crypt and tls-auth](./phase-04-openvpn-tls-crypt-and-tls-auth.md) | Completed (#34) |
| 5 | [OpenVPN username/password and remote failover](./phase-05-openvpn-user-auth-and-remote-failover.md) | Completed (#37) |
| 6 | [IPsec rekey as responder](./phase-06-ipsec-responder-rekey.md) | Completed (#31) |
| 7 | [IPsec rekey as initiator and reauthentication](./phase-07-ipsec-initiator-rekey-and-reauth.md) | Completed (#35) |
| 8 | [Profiles for OpenVPN and IPsec](./phase-08-profiles-for-openvpn-and-ipsec.md) | Completed (#38) |
| 9 | [.ovpn import](./phase-09-ovpn-import.md) | Completed (#40) |
| 10 | [Daemon prompt relay and protocols](./phase-10-daemon-prompt-relay-and-protocols.md) | Completed (#41) |
| 11 | [Lab interop and leak runs](./phase-11-lab-interop-and-leak-runs.md) | Completed (#42, #43, #44, #45) |
| 12 | [Security review and M7 close](./phase-12-security-review-and-m7-close.md) | Completed (#46, #47, close PR) |

**Branches:** one branch and PR per phase from current `origin/main` (`feat/m7-<phase-slug>`), merged after green CI, as in M6. After phase 2, the OpenVPN track (3→4→5) and the IPsec track (6→7) run in parallel in separate worktrees (user decision, Validation Session 1). Their source files are disjoint, but both tracks edit `fuzz/Cargo.toml`, `docs/PROTOCOL_MATRIX.md` and `CHANGELOG.md`, so the later PR rebases. Phases 8 to 12 run in sequence.

**Shared files:** each later PR rebases on the earlier ones.
- `crates/vpn-openvpn/src/control.rs`, `wire.rs`, `config.rs`, `engine.rs`: 3, 4 and 5.
- `crates/vpn-ipsec/src/driver.rs`, `handshake.rs`, `esp.rs`, `engine.rs`: 6, 7, and 8 (`config.rs`, `engine.rs` and `handshake.rs` for the password and gateway).
- `crates/vpn-core/src/session.rs`, `crates/vpn-client/src/client.rs`: 2, then 5 (`needs_prompter`).
- `crates/vpn-cli/src/daemon/mod.rs`, `proxy.rs`: 2 and 10.
- `crates/vpn-client/src/profile.rs`: 8, then 9 (the `ovpn` submodule).
- `crates/vpn-cli/Cargo.toml`, `.github/workflows/ci.yml`: 8.
- `fuzz/Cargo.toml`: 3, 4, 6, 8 and 9.
- `docs/PROTOCOL_MATRIX.md`, `CHANGELOG.md`: every feature phase adds its rows; 12 reconciles.

## Success Criteria

- [x] ADR 0011 (M7 envelope, rebinding, prompt relay, profile secrets) is Accepted with its Result; ADRs 0005, 0006, 0007 and 0010 carry dated amendments; ROADMAP lists M7 with its evidence. Evidence: [ADR 0011 Result](../../docs/adr/0011-production-openvpn-and-ipsec.md#result), [ROADMAP](../../docs/ROADMAP.md).
- [x] An OpenVPN or IPsec session whose tunnel is lost rebinds on the same `Session`, offline and live, through the library and the daemon. Evidence: PR #30, #41 (`a_lost_tunnel_reconnects_with_the_relayed_password_and_asks_the_client_nothing`), [interop](../../docs/reports/interop-openvpn-ipsec-m7-2026-12.md) (`live_reauth_rebind`, `live_openvpn_key_expiry_rebind`).
- [x] An OpenVPN session survives at least 8 server-initiated renegotiations (key id wraps 7→1) and client-initiated ones, with no echo gap over 1 s, against OpenVPN 2.6.23. Evidence: [interop](../../docs/reports/interop-openvpn-ipsec-m7-2026-12.md), `reneg` and `reneg-client` 3 of 3 each (PR #42).
- [x] OpenVPN connects with tls-crypt, with tls-auth, and with username/password: good, bad and over-long passwords, and an `auth-gen-token` run where the verify script runs once. It connects without a client certificate, and fails over to a second remote when the first is closed or blackholed. Evidence: [interop](../../docs/reports/interop-openvpn-ipsec-m7-2026-12.md), PR #42.
- [x] An IPsec session survives gateway-initiated CHILD and IKE rekeys and client-initiated ones against strongSwan 6.0.1, including a PFS gateway, a group mismatch, and a gateway `AUTH_LIFETIME` that leads to a rebind before expiry. Evidence: [interop](../../docs/reports/interop-openvpn-ipsec-m7-2026-12.md), PR #43 (7 cases, 3 of 3 runs).
- [x] TOML profiles load OpenVPN and IPsec configurations with every secret in a checked file or prompted. `vpn-client profiles import` converts `.ovpn`, refuses every unsupported directive and every path outside the file's directory by name, and never copies a password. Evidence: PRs #38, #40, #47.
- [x] `connect`, `status`, `disconnect` and `proxy` work for OpenVPN and IPsec profiles through the daemon. A password or OTP prompt is relayed to the calling terminal, a relayed password survives a reconnect, and an OTP reconnect ends with `reauthentication needed`. No secret reaches the log, the status output or an error response. Evidence: PR #41 (redaction test), CLI live runs in PR #45.
- [x] Live UDP echo and tunnel DNS pass through both engines. M2, M3 and daemon leak audits pass with run ids recorded, and host snapshots are unchanged. Evidence: [leak audit M7 runs](../../docs/reports/leak-audit-0.1.0.md#m7-runs), PRs #42, #43, #45.
- [x] New parsers (tls-crypt/tls-auth unwrap, static key file, CREATE_CHILD_SA, `.ovpn`, the profile TOML for both protocols) have fuzz targets that reach them. The security review has every finding fixed with a test or rejected with a source, and CI is green on all three OSes. Evidence: [security review](../reports/security-review-261211-m7.md) (fuzzing and dispositions), PRs #46, #47.

## Execution gates

- Heavy Cargo commands and lab runs go through `ak host gate --`.
- Live runs use the lab VM (`VPNRS_VM` passed per command); a missing prerequisite is a blocker, not a pass. Client host interfaces, routes and resolver stay untouched, and snapshots are compared.
- Nothing is published or tagged. Unfixed review findings are not published before their fix lands.

## Red Team Review

### Session — 2026-12-11
**Findings:** 38 raw from 4 reviewers (Security Adversary, Failure Mode Analyst, Assumption Destroyer, Scope & Complexity Critic), merged into 15. All 15 were accepted and 0 rejected. One sub-point was rejected: the scope critic called the `status` protocol field unrequested, but with several protocols in the daemon, `status` must say which one each session uses. The user approved applying the findings and decided four follow-ups: rebinding, re-prompt, the test hook and pinning.
**Severity breakdown:** 2 Critical, 7 High, 6 Medium.

| # | Finding | Severity | Disposition | Applied To |
|---|---------|----------|-------------|------------|
| 1 | No reconnect path for OpenVPN/IPsec: `TunnelLost` makes a raw session `Failed` (`session.rs:638-668`); `connect_rebinding` refuses both (`client.rs:195-240`); the daemon uses raw connect | Critical | Accept (user: add rebinding for both) | New phase 2; 3, 5, 6, 7, 10 |
| 2 | Prompt relay bound to the `connect` stream; reconnect prompts have no terminal; 120 s timer duplicates `interactive_timeout` | Critical | Accept (user: keep password, fail on OTP) | Phase 1, 2, 7, 10 |
| 3 | `AUTH_FAILED` after a token mapped to terminal `Rejected`; token per attempt; password lifetime unstated | High | Accept | Phase 5 |
| 4 | Remotes typed `SocketAddr` but resolved "at connect time"; IPsec gateway likewise | High | Accept: `host:port` strings resolved per attempt | Phase 5, 8 |
| 5 | Failover placed in `driver.rs`, no budget, ICMP swallowed by `check_io`, `ControlChannel` bound to one IP | High | Accept | Phase 5, 11 |
| 6 | Importer reads any path a hostile `.ovpn` names; copies a password file | High | Accept | Phase 9 |
| 7 | tls-crypt unwrap order reversed (v1 authenticates plaintext) | High | Accept | Phase 4 |
| 8 | Phase 8/9 contract: no writer or `Serialize` types; client cert required; `vpn-cli` and fuzz features missing; importer unreachable from fuzz; duplicate `--profiles-dir` | High | Accept | Phase 5, 8, 9 |
| 9 | IPsec driver has one window-1 `Pending` slot shared with DPD; `exchange.rs` round trip would block ESP; flat SA state | High | Accept | Phase 6, 7 |
| 10 | Responder CHILD rekey switched outbound too early; no `REKEY_SA` checks | Medium | Accept | Phase 6 |
| 11 | Client PFS rekey ignores `INVALID_KE_PAYLOAD` | Medium | Accept | Phase 7, 11 |
| 12 | OpenVPN renegotiation collision rule and per-slot timer missing | Medium | Accept | Phase 3 |
| 13 | Imported profiles drop `verify-x509-name` types; prompt labels unsanitized | Medium | Accept (user: require pinning with opt-out) | Phase 5, 9, 10 |
| 14 | Relay: handler restructure, late frames vs proxy detach, malformed-frame redaction, upgrade path, test seam, name lock | Medium | Accept | Phase 10 |
| 15 | Serde enum breaks profile messages; IPsec empty-password marker; `auth-nocache`; audit markers; m3 users; ADR 0009 rule for new `unsafe`; post-setup push scope | Medium | Accept | Phase 1, 5, 8, 9, 10, 11 |

### Whole-Plan Consistency Sweep
- Files reread: `plan.md`, phases 1–12.
- Phases renumbered: a rebinding phase was inserted as phase 2, and every later phase moved up by one; the dependencies and cross-references were rewritten.
- Decision deltas checked: 11:
  - rebinding added;
  - the relay keeps the password and fails on OTP;
  - `with_test_lifetimes` on the engine;
  - pinning required with an opt-out;
  - `remotes`/`gateway` as strings;
  - the client certificate optional;
  - `Option<EapPassword>`;
  - the writer and features moved to phase 8;
  - the parser moved into `vpn-client-rs`;
  - `exchange.rs` dropped from phase 7;
  - phases 8 to 12 in sequence.
- Stale references reconciled: a grep for `Vec<SocketAddr>`, `120 s`, `builder field`, `exchange.rs` (outside its Context note), `before decryption`, `switch outbound to the new SA at once`, `enum tagged by` and `existing retry path` finds them only in this log.
- Effort: 156h → 178h (+12h rebinding, +4h phase 5, +4h phase 8, +2h phase 10).
- Unresolved contradictions: 0.

## Validation Log

### Session 1 — 2026-12-11
**Trigger:** Validation gate after the red-team review.
**Questions asked:** 3

#### Verification Results
- **Tier:** Full (12 phases). The four red-team reviewers acted as Fact Checker, Flow Tracer, Scope Auditor and Contract Verifier.
- **Claims checked:** about 90.
- **Verified / Failed / Unverified:** 78 / 11 / 1.
  - All 11 failures were fixed in the red-team edits:
    - the reconnect path;
    - the `key_path` feature gate;
    - the tls-crypt unwrap order;
    - the responder outbound switch;
    - the mock prompt premise;
    - the ADR 0009 `unsafe` rule;
    - the IPsec password callers;
    - the failover location;
    - the fuzz features;
    - the `--profiles-dir` duplicate;
    - the dispatch line.
  - The one unverified claim, the tls-auth layout, is gated by phase 4 step 1.
- The `derive_ike_keys` question is resolved: it takes the SKEYSEED as a parameter.

#### Questions & Answers

1. **[Scope]** Should the CLI rebind WireGuard sessions too?
   - Options: All protocols | Only OpenVPN/IPsec
   - **Answer:** All protocols
   - **Rationale:** One CLI behaviour; WireGuard rebinding was verified live in M1.
2. **[Dependencies]** Which crate reads passwords without echo?
   - Options: rpassword | Decide at phase 10
   - **Answer:** rpassword
   - **Rationale:** Cross-platform with no new `unsafe`; a CLI-only dependency.
3. **[Execution]** How should the OpenVPN and IPsec tracks run?
   - Options: Parallel worktrees | Sequential
   - **Answer:** Parallel worktrees
   - **Rationale:** The tracks share no source file; the later PR rebases the shared docs and the fuzz manifest.

#### Impact on Phases
- Phase 2: WireGuard CLI rebinding confirmed.
- Phase 10: `rpassword` named.
- `plan.md`: parallel tracks.

### Whole-Plan Consistency Sweep
- Files reread: `plan.md`, phases 2 and 10.
- Decision deltas checked: 3.
- Reconciled stale references: 1 ("such as `rpassword`").
- Unresolved contradictions: 0.

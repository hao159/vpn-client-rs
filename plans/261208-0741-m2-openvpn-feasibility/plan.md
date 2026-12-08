---
title: "M2 — OpenVPN feasibility"
description: "Decide how to support OpenVPN in an ADR and prove the decision with a Rust-native UDP prototype that completes a handshake and one TCP echo against a stock OpenVPN 2.6 server in Docker."
status: in-progress
priority: P1
effort: 78h
branch: main
tags: [feature, networking, experimental]
blockedBy: []
blocks: []
created: 2026-12-08
---

# M2 — OpenVPN feasibility

## Overview

Decide how to support OpenVPN in an ADR and prove the decision with a Rust-native UDP prototype that completes a handshake and one TCP echo against a stock OpenVPN 2.6 server in Docker. Sources: [roadmap M2](../../docs/ROADMAP.md) · [ADR 0004 engine contract](../../docs/adr/0004-engine-contract.md) · [completed M1](../261207-2359-wireguard-multi-session-hardening/plan.md) · research: [Rust-native path](../reports/researcher-261207-2324-openvpn-rust-native.md), [FFI, licensing and lab](../reports/researcher-261207-2324-openvpn-ffi-and-lab.md).

**Hold scope · Hard mode.** User decisions (2026-12-08): Rust-native prototype on rustls + ring; FFI (OpenVPN 3 core, MPL-2.0) and the openvpn 2.7 subprocess route are evaluated in the ADR only; UDP transport only; data keys from TLS-EKM only; any pushed compression is refused (fail closed). `deny.toml` stays unchanged.

**Non-goals:** TCP transport, tls-auth/tls-crypt, PRF/MD5 key derivation, renegotiation (`SOFT_RESET_V1`), username/password and challenge auth, `.ovpn`/TOML profile loading, CLI changes, session rebinding for OpenVPN, IPv6 inner traffic, Mode B. These belong to a later production milestone and are listed in the ADR.

```mermaid
flowchart LR
    App["App via VpnClient"] --> S["Session: TCP / UDP / DNS"]
    S --> NS["vpn-netstack (unchanged)"]
    NS -->|"packet channel"| DRV["vpn-openvpn driver"]
    DRV --> CC["Control: reliable layer + rustls + key method 2 + PUSH"]
    DRV --> DC["Data: AES-256-GCM DATA_V2, replay window, ping"]
    CC --> UDP["tokio UdpSocket"]
    DC --> UDP
    UDP --> SRV["openvpn 2.6.23 server (Docker on lab VM)"]
```

## Phases

| # | Phase | Status |
|---|-------|--------|
| 1 | [ADR and license review](./phase-01-adr-and-license-review.md) | Pending |
| 2 | [OpenVPN lab fixture](./phase-02-openvpn-lab-fixture.md) | Pending |
| 3 | [Control channel](./phase-03-control-channel.md) | Pending |
| 4 | [Data channel and engine](./phase-04-data-channel-and-engine.md) | Pending |
| 5 | [Live interop and docs](./phase-05-live-interop-and-docs.md) | Pending |

Execution order: 1 → 2 → 3 → 4 → 5. Phase 3 depends on phase 2: its mandatory live smoke, known-answer capture and captured compression reply come from the lab.

## Success Criteria

- [ ] ADR 0006 (Proposed in phase 1, Accepted in phase 5) records the decision (Rust-native), the FFI and subprocess comparison, the license review against `deny.toml`, the prototype's limits and the stop conditions.
- [ ] A run-owned OpenVPN 2.6 server fixture passes an oracle check with a stock `openvpn` client through the published VM port and a runner-side reachability probe; no keys remain afterwards.
- [ ] `vpn-openvpn` behind the non-default `openvpn` feature completes TLS, key method 2 and PUSH_REPLY live (mandatory smoke) and passes offline tests for wire format, session binding, reliability, certificate verification including handshake signatures, known-answer EKM and DATA_V2 vectors, replay window and push parsing, including refusal of a captured compression push.
- [ ] `live_openvpn_echo`: one `VpnClient` session completes the handshake and one verified TCP echo through the unchanged netstack with one connect attempt; host snapshot unchanged; client non-root.
- [ ] `cargo deny check` passes with no new license exception; CI green on Linux, macOS and Windows with `--all-features`.
- [ ] PROTOCOL_MATRIX, ROADMAP and ARCHITECTURE updated only with verified claims; interop evidence report written.

## Stop conditions

Stop and record the reason in the ADR (the roadmap allows "a documented reason to stop") if rustls cannot export keying material compatible with the server, if the stock server rejects a client that follows the wire draft after the oracle passes and the cause cannot be isolated within the phase 3–5 budget, or if the lab cannot host the server.

## Execution gates

- Heavy Cargo commands via `ak host gate --max-wait 0 -- …`. Live runs need `VPNRS_VM` and its SSH identity; missing prerequisites are blockers, not passes.
- Never mutate client routes, interfaces or resolver settings. VM changes stay inside run-labelled containers and networks.
- Throwaway PKI and logs live under ignored `target/interop-m2/<run>/` with restricted permissions; record sanitized evidence only.

## Red Team Review

### Session — 2026-12-08
**Findings:** 26 raw from 3 reviewers (Security Adversary, Assumption Destroyer, Failure Mode Analyst) → 15 groups after deduplication; 15 accepted, 0 rejected; user approved all. Group 15 (live compression test beyond the exit criterion) was resolved by the user as offline-only.
**Severity breakdown:** 1 Critical, 8 High, 6 Medium. Key evidence checked: `crates/vpn-core/src/session.rs:298` retries every non-cancel error; `crates/vpn-client/src/client.rs:128` matches `ConnectConfig` exhaustively; `deny.toml:2` checks all features; `crates/vpn-wireguard/src/driver.rs:371` filters outbound by route.

| # | Finding | Severity | Disposition | Applied To |
|---|---------|----------|-------------|------------|
| 1 | Verifier must check handshake signatures; more negative cert tests | Critical | Accept | Phase 3 |
| 2 | Interop evidence self-referential until phase 5: mandatory live smoke/data steps, known-answer vectors, forced TLS 1.2 | High | Accept | Phases 2, 3, 4 |
| 3 | Refusals retried and untyped: terminal `VpnError::Rejected` | High | Accept | Phases 1, 3, 4 |
| 4 | Replay window must commit only after AEAD; key_id, packet_id 0, peer-id checks | High | Accept | Phase 4 |
| 5 | Unauthenticated control packets: session-id pinning; document spoof and reneg-sec limits | High | Accept | Phases 1, 3, 4 |
| 6 | Post-establishment control channel and timer starvation | High | Accept | Phase 4 |
| 7 | Pushed secrets logged; unbounded control plaintext; server reason sanitizing | High | Accept | Phase 3 |
| 8 | Oracle needs TUN, must use the published VM port; separate certs, pinned addresses, exit notify | High | Accept | Phases 2, 4, 5 |
| 9 | Fixed port 1194 and wrong-namespace subnet check break isolation | Medium | Accept | Phase 2 |
| 10 | Push value range and duplicate checks | Medium | Accept | Phase 3 |
| 11 | Inbound/outbound filters must mirror WireGuard's | Medium | Accept | Phase 4 |
| 12 | Façade completeness: `connect_rebinding` arm, re-export, `protocols()` order, registry test | Medium | Accept | Phase 4 |
| 13 | rcgen default features pull aws-lc; time-injected verifier tests; grep exit code | Medium | Accept | Phases 3, 4 |
| 14 | Lab key hygiene on the VM; connect budget vs outer timeout; EMS and partial zeroization | Medium | Accept | Phases 1, 2, 3, 4, 5 |
| 15 | Live compression-refusal case beyond the exit criterion | Medium | Accept (user: offline only) | Phases 2, 3, 5 |

Whole-plan sweep (red team): phase dependencies updated (3 depends on 2); every phase now proves its claims against the stock server or an independent capture; the compression variant server is used only for a one-time capture; effort 68h → 78h; no contradiction with the user decisions (Rust-native, UDP only, EKM only, refuse compression, no `deny.toml` exception).

## Validation Log

### Session 1 — 2026-12-08
Verification: red-team evidence re-checked at source for `session.rs:298`, `client.rs:128`, `deny.toml:2`, `driver.rs:371`, `error.rs:8` (`#[non_exhaustive]`); 0 failed. Questions asked: 3.

| # | Question | Decision | Propagated to |
|---|----------|----------|---------------|
| 1 | Data-channel ciphers | AES-256-GCM only; ChaCha20 deferred | Phases 1, 3, 4 |
| 2 | ADR 0006 status before the prototype | Proposed in phase 1, Accepted in phase 5 | Phases 1, 5, Success Criteria |
| 3 | Known-answer vectors if `verb 7` is insufficient | Rely on the mandatory live steps; no separate vector tool | Phases 2, 4 |

Whole-plan sweep: no remaining "if trivial" or optional-cipher wording; ADR status consistent across phases 1 and 5; plan valid (`ak plan validate`).

<!-- slug: m2-openvpn-feasibility -->

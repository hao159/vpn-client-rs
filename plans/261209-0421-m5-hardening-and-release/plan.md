---
title: "M5 — Hardening and releases"
description: "Harden the library for a first release while M4's live FortiGate runs wait for a licence: coverage-guided fuzzing of every wire and profile parser in CI, a syscall-level traffic-leak audit, Windows key-file ACL checks (one scoped unsafe module), release-build benchmarks, agent-run security reviews with a packet for a human reviewer, and a tagged (not published) 0.1.0."
status: completed
priority: P1
effort: 102h
branch: feat/m5-hardening
tags: [hardening, security, release, ci]
blockedBy: []
blocks: []
created: 2026-12-09
---

# M5 — Hardening and releases

## Overview

M4 is merged (PR #7) except its live FortiGate steps, which wait for a full-encryption licence ([M4 plan](../261208-1742-m4-fortinet/plan.md), phases 3, 5 and 8). This plan runs the [roadmap M5](../../docs/ROADMAP.md) work in the meantime.

Sources:
- [ROADMAP M5](../../docs/ROADMAP.md) and the review list in [SECURITY_MODEL](../../docs/SECURITY_MODEL.md#needs-independent-review-before-production);
- [CI workflow](../../.github/workflows/ci.yml) (already green on Linux, macOS and Windows: run 48275080730 on `main`);
- [deny.toml](../../deny.toml), [CHANGELOG](../../CHANGELOG.md), the workspace [Cargo.toml](../../Cargo.toml).

**User decisions (2026-12-09):**

- **Ordering.** M5 starts now, in parallel with M4's licence wait. This overrides ROADMAP's "each starts only after the previous one meets its exit criteria" for M5 only; phase 1 records it.
- **Release.** `0.1.0` is a git tag and a GitHub Release. `publish = false` stays; nothing goes to crates.io. The tag is cut only after M4 closes (live proven, or its block recorded) and after the user approves.
- **Windows ACL.** First choice was a safe-wrapper crate; the red team found none maintained (last releases 2021). Revised decision after red team: one `cfg(windows)` module may use `unsafe` on `windows-sys`; `forbid` stays everywhere else.
- **Fuzzing.** `cargo-fuzz` (libFuzzer) in a separate `fuzz/` crate on a pinned nightly, in its own `fuzz.yml` (seed replay on PRs, time-boxed runs weekly).
- **M4 disposition (2026-12-16).** M4 closes with its live steps recorded as blocked ([ADR 0008 amendment](../../docs/adr/0008-fortinet.md#amendment-2026-12-16-live-tests-blocked-milestone-closed)). `0.1.0` ships the Fortinet paths experimental and off by default. The phase 7 recheck covers all code changed since the M7 security review (`f3152e6`), not only M4's.
- **Security review.** Independent agent reviews per area, findings fixed with tests, and a review packet for a human reviewer. The human review stays an open item until someone does it; it does not block the tag.

**Non-goals:**
- Publishing to crates.io (blockers are recorded in ADR 0009, among them the smoltcp git patch).
- CLI binary distribution, installers, signing.
- New protocol features, M4 live work, performance tuning beyond fixing what a benchmark shows to be broken.
- Fuzzing the crypto primitives themselves (ring, rustls, boringtun are dependencies).
- A general seccomp sandbox for the library.

```mermaid
flowchart LR
    P1["1 ADR 0009 + roadmap"] --> P2["2 Fuzzing"]
    P1 --> P3["3 Windows ACL"]
    P1 --> P4["4 Leak audit"]
    P2 --> P5["5 Benchmarks"]
    P2 --> P6["6 Security review"]
    P4 --> P6
    P3 -.->|area B| P6
    P3 --> P7
    P5 --> P7["7 Release 0.1.0 tag"]
    P6 --> P7
    M4["M4 closed (licence)"] -.-> P7
```

## Phases

| # | Phase | Status |
|---|-------|--------|
| 1 | [Release policy ADR and roadmap](./phase-01-release-policy-adr.md) | Done |
| 2 | [Parser fuzzing in CI](./phase-02-parser-fuzzing.md) | Merged (#11): 22 targets, 30-minute campaign clean |
| 3 | [Windows key-file ACL checks](./phase-03-windows-key-file-acl.md) | Merged (#9) |
| 4 | [Traffic-leak audit](./phase-04-traffic-leak-audit.md) | Merged (#10); [M6/M7 live reruns](../../docs/reports/leak-audit-0.1.0.md#live-results) recorded for prior revisions |
| 5 | [Release-build benchmarks](./phase-05-release-benchmarks.md) | Merged (#12) |
| 6 | [Security review passes](./phase-06-security-review.md) | Merged (#13 and #9); human review open |
| 7 | [Release 0.1.0](./phase-07-release-0-1-0.md) | Done: #67 merged, [`v0.1.0`](https://github.com/hao159/vpn-client-rs/releases/tag/v0.1.0) tagged on `229c419` (2026-12-17); human review open |

Branches: one branch and one PR per phase, each from current `origin/main` (`feat/m5-<phase-slug>`), so M4's resumed live work and M5 merge in small pieces. Phases 2, 3 and 4 may run in parallel after phase 1, but they share `docs/SECURITY_MODEL.md` and `.github/workflows/ci.yml` (2 and 4), the root `Cargo.toml` and `crates/vpn-client/Cargo.toml` (2 and 3). Merge order 3 → 4 → 2: each later PR rebases and keeps every earlier SECURITY_MODEL test name (check with `git diff` that no test name disappears). Phase 2's move of `vpn-ipsec` test builders lands early to limit conflicts with M4 phase 5. Phase 2 extends the existing `testing` feature, which phases 4 and 5 reuse. <!-- Red Team: shared files -->

## Success Criteria

- [ ] ADR 0009 records versioning, the stability promise with every feature classified (`mock`, `testing`, experimental engines), the scoped unsafe exception, MSRV policy, the tag-only release process and the crates.io blockers. ROADMAP shows M5 in progress in parallel with M4.
- [ ] Every parser listed in phase 2's Context has a fuzz target with a seed corpus; each target ran at least 30 minutes locally without a finding left open; `fuzz.yml` replays seeds on PRs and `main` and fuzzes every target weekly; the fuzz crate passes its own `cargo deny` run.
- [ ] On Windows, a key or PSK file that anyone other than the owner, SYSTEM or Administrators can read or modify (including `WRITE_DAC`, `WRITE_OWNER`, `DELETE`) is refused, a profile file or directory others can write is refused, a foreign owner and a reparse point are refused, and the CI Windows job runs these tests. SECURITY_MODEL's "Windows: unverified" entries are replaced with test names.
- [ ] A syscall-level audit on Linux shows that the offline tests of every engine (OpenVPN and IPsec at engine level, WireGuard and SSL VPN end to end) send only to exact printed endpoints or their own sockets, never to port 53 or a resolver socket, open no TUN device and no routing socket; every rule has a negative control that fails. It runs in CI. Live runs via `run-m1.sh`, `run-m2.sh` and `run-m3.sh` repeat it for WireGuard, OpenVPN and IPsec.
- [ ] Benchmarks build in CI (`--no-run`) and a release-build report records throughput and per-packet costs with the machine and commit.
- [ ] Four agent review reports cover every item under "Needs independent review before production"; each finding is fixed with a test or rejected with its verification source; `docs/security-review-scope.md` is ready for a human reviewer.
- [ ] `cargo deny check` passes with no new exception; CI is green on all three OSes after every phase.
- [ ] After M4 closes, its post-review code delta is reviewed and re-fuzzed, and the user approves: CHANGELOG `[0.1.0]`, SECURITY.md supported versions, tag `v0.1.0` and a GitHub Release exist; nothing is published to a registry.
- [ ] No crash reproducer or unfixed finding detail is published (CI artifacts, committed reports) before its fix lands.

## Execution gates

- Heavy Cargo commands, fuzz runs and benchmarks run through `ak host gate -- …`. Benchmarks run with no other heavy job on the machine.
- Live leak runs need `VPNRS_VM` and its SSH identity; a missing prerequisite is a blocker, not a pass. Host snapshots are compared as in M1–M3.
- Tagging, creating the GitHub Release and enabling private vulnerability reporting are outward actions: the agent prepares them and waits for explicit user approval.
- Never change client routes, interfaces or resolver settings. Fuzz artifacts, corpora growth and run logs stay under ignored `target/` paths; only minimized seed corpora are committed.

## Open items carried from M4

- M4 phase 5: the `INTERNAL_IP4_SUBNET` reply and the live smoke.
- M4 phase 8: all live cases, ADR 0008 Result, evidence report.
- M4 phase 8 step 7 (two independent reviews) is covered by phase 6 here for the code as it stands; code changed by the live work gets a delta review in M4 phase 8.

## Validation Log

### Session 1 — 2026-12-09
**Trigger:** Scope intake, before drafting.
**Questions asked:** 4

1. **[Scope]** Start M5 in parallel with M4, and what "release" means. **Answer:** Tag and GitHub Release, no crates.io publish; tag after M4 closes.
2. **[Architecture]** Windows ACL check under `forbid(unsafe_code)`. **Answer:** A safe-wrapper crate; stop and ask if none qualifies.
3. **[Tooling]** Fuzzing tool. **Answer:** `cargo-fuzz` with a nightly CI job.
4. **[Risk]** Who performs the independent security review. **Answer:** Agent reviews plus a packet for a human reviewer.

**Settled on 2026-12-09:**
- the Windows ACL crate: no maintained crate exists, so the module uses scoped unsafe (red team, user decision);
- the runner's temp ACL and strace usability: a probe workflow (run 48311607867) answered both; results are in phase 3 step 3 and phase 4 step 1;
- private vulnerability reporting: enabled on the user's request.

## Red Team Review

### Session — 2026-12-09
**Findings:** 35 raw from 4 reviewers (Security Adversary, Failure Mode Analyst, Assumption Destroyer, Scope & Complexity Critic), merged into 15 (15 accepted, 0 rejected; one sub-suggestion rejected: a tag-protection ruleset, moot once no release workflow exists). The user approved applying all of them and decided the Windows ACL fallback (scoped unsafe on `windows-sys`).
**Severity breakdown:** 2 Critical, 7 High, 6 Medium. Re-checked at source by the controller: `crates/vpn-ipsec/src/lib.rs:40-41` and `crates/vpn-openvpn/src/lib.rs:19-20` are `#[cfg(test)] mod testing`; `gh repo view` reports PUBLIC and private vulnerability reporting `{"enabled":false}`; crates.io shows `windows-acl` 0.3.0 (2021-01-11) and `windows-permissions` 0.2.4 (2021-06-29).

| # | Finding | Severity | Disposition | Applied To |
|---|---------|----------|-------------|------------|
| 1 | Fuzz crate's own workspace drops the smoltcp patch (`Cargo.toml:65-66`, `vpn-netstack/src/tcp.rs:44`) and its lockfile escapes `cargo deny` | Critical | Accept | Phase 2 |
| 2 | Leak scenarios need OpenVPN/IPsec peers that `VpnClient` cannot reach; the IPsec "peer" file is KAT parsers | Critical | Accept | Phase 4, plan |
| 3 | `internal-api` duplicates the existing `testing` surface and cannot reach `cfg(test)` helpers; ADR leaves `mock`/`testing` unclassified; WireGuard stability conflicts with PROTOCOL_MATRIX | High | Accept | Phase 1, 2, 5 |
| 4 | Leak checker allows any loopback (127.0.0.53 DNS), relies on cached resolver files, parallel tests and shared PID | High | Accept | Phase 4 |
| 5 | Windows rule omits the profile file, `WRITE_DAC`/`WRITE_OWNER`/`DELETE`/generic rights, owner pinning, handle-based reparse check | High | Accept | Phase 3 |
| 6 | No ACL crate meets the maintenance bar; phase 6 blocked on phase 3 | High | Accept (user decided: scoped unsafe) | Phase 1, 3, 6, plan |
| 7 | Fuzz targets shallow or missing: random OpenVPN sid, key-method behind TLS, IKE post-decrypt reply, `EapPeer` name, data open, verifier, filter; unsound round-trip oracle | High | Accept | Phase 2 |
| 8 | Public repo with private reporting off: crash artifacts and findings would be published before fixes; SECURITY.md not updated | High | Accept | Phase 2, 6, 7, plan |
| 9 | `release.yml` duplicates CI, needs write token and approval gate; crates.io-only metadata | High | Accept | Phase 1, 7 |
| 10 | Fuzz job triggers not expressible in `ci.yml`; PR cost; weekly run never on `main`; triage owner | Medium | Accept | Phase 1, 2, 7 |
| 11 | Corpus growth lands in committed seed dirs; nested toolchain file ignored from repo root | Medium | Accept | Phase 2 |
| 12 | "Disjoint files" claim false; SECURITY_MODEL and CI conflicts; M4 phase 5 overlap | Medium | Accept | plan |
| 13 | Second strace checker beside `run-m1.sh`'s; `run-matrix.sh` is WireGuard-only | Medium | Accept | Phase 4 |
| 14 | strace may record key bytes; trace storage unspecified | Medium | Accept | Phase 4 |
| 15 | Tag could ship M4 code changed after review and fuzzing | Medium | Accept | Phase 7 |

### Whole-Plan Consistency Sweep
- Files reread: `plan.md`, phases 1–7.
- Decision deltas checked: 8 (`internal-api` → `testing`; ACL crate → scoped unsafe; `release.yml` dropped; fuzz CI → `fuzz.yml`; leak scenarios → in-crate test binaries; live leak → `run-m1/2/3.sh`; phase 6 depends on 2 and 4 with area B after 3; phase 7 M4-delta preconditions).
- Stale references: a grep for `internal-api`, `release.yml`, `run-matrix.sh --leak-audit`, `EapClient`, `wireguard_key` and `round-trip` finds them only in this log.
- Effort: 98h → 102h (phase 2 +4h, phase 3 +2h, phase 7 −2h). The leak scenarios reuse in-crate tests, so no peer extraction is added.
- Unresolved contradictions: 0.

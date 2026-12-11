---
title: "M6 — CLI, docs and profiling"
description: "Finish the master prompt's Phase 7 items M5 left open: a per-user control daemon behind connect/status/disconnect, memory profiling, interop against more WireGuard peers and on macOS/Windows clients, M5's live leak re-runs, and a public guide with rustdoc checked in CI."
status: completed
priority: P1
effort: 104h
branch: feat/m6-cli-docs-profiling
tags: [feature, cli, docs, testing, security]
blockedBy: []
blocks: []
created: 2026-12-10
---

# M6 — CLI, docs and profiling

## Overview

The roadmap ends at M5, and its open items wait on outside prerequisites: M4's live steps need a FortiGate licence, and the `v0.1.0` tag waits for M4 and user approval ([M5 plan](../261209-0421-m5-hardening-and-release/plan.md)). This plan adds M6 from the parts of master prompt Phase 7 (`docs/master-prompt.md:499-512`) that M5 did not cover. The lab VM is available again, so M5's live leak runs close here.

Research: [daemon IPC security](../reports/researcher-261209-2259-daemon-ipc-security.md), [macOS/Windows CI peer](../reports/researcher-261209-2259-macos-windows-wireguard-ci-peer.md).

**User decisions (2026-12-09):**
- **Next milestone:** M6 = CLI, docs, profiling. It starts while M4 and the M5 tag stay blocked.
- **CLI model:** a per-user daemon with local IPC behind `connect`, `status`, `disconnect` and an attached `proxy`.
- **Profiles:** WireGuard only, so no prompt relay.
- **Windows IPC:** the `interprocess` crate with a DACL for the user SID and SYSTEM. One daemon per user at any elevation level.
- **Red team follow-ups (2026-12-10):** `proxy` goes through the daemon by default, with `--foreground` opt-in. The HMAC daemon proof runs on all three OSes. The native-peer CI spike, the Markdown link check and the daemon log file are kept.
- **Interop:** wireguard-go and boringtun peers on the lab VM, M5 live leak re-runs, and macOS/Windows clients in CI.
- **Docs:** a Markdown guide under `docs/guide/`, rustdoc and doctests in CI, no hosting.

**Non-goals:**
- profile formats and CLI support for OpenVPN, IPsec or SSL VPN;
- prompt relay;
- Mode B (TUN);
- SOCKS5;
- docs hosting;
- crates.io;
- binary distribution and installers;
- M4 live work;
- the `v0.1.0` tag (M5 phase 7);
- performance tuning beyond fixing growth that profiling finds.

```mermaid
flowchart LR
    P1["1 ADR 0010 + roadmap"] --> P2["2 Daemon + IPC"] --> P3["3 CLI commands"] --> P7["7 Guide + rustdoc"]
    P1 --> P4["4 Memory profiling"]
    P1 --> P5["5 Lab VM interop + leak re-runs"]
    P1 --> P6["6 macOS/Windows live CI"]
    P3 --> P8["8 Review + close"]
    P4 --> P8
    P5 --> P8
    P6 --> P8
    P7 --> P8
```

## Phases

| # | Phase | Status |
|---|-------|--------|
| 1 | [ADR 0010 and roadmap](./phase-01-adr-and-roadmap.md) | Completed |
| 2 | [Control daemon and IPC](./phase-02-control-daemon-and-ipc.md) | Completed (PR #18) |
| 3 | [CLI commands](./phase-03-cli-commands.md) | Completed (PR #19) |
| 4 | [Memory profiling](./phase-04-memory-profiling.md) | Completed (PR #17) |
| 5 | [Lab VM interop and leak re-runs](./phase-05-lab-vm-interop-and-leak-reruns.md) | Completed (this PR) |
| 6 | [macOS and Windows live interop in CI](./phase-06-macos-windows-live-interop-in-ci.md) | Completed (PR #16) |
| 7 | [Public docs and rustdoc](./phase-07-public-docs-and-rustdoc.md) | Completed (PR #20) |
| 8 | [Security review and M6 close](./phase-08-security-review-and-m6-close.md) | Completed (this PR) |

**Branches:** one branch and PR per phase, each from current `origin/main` (`feat/m6-<phase-slug>`), as in M5. Phases 4, 5 and 6 can run in parallel with 2 and 3.

**Shared files:** each later PR rebases on the earlier ones.
- `.github/workflows/ci.yml`: phases 4 and 7.
- `docs/PROTOCOL_MATRIX.md`: 5, 6 and 8.
- `CHANGELOG.md`: 1, 3 and 8.
- Root `Cargo.toml`: 2 and 4.
- `crates/vpn-client/tests/live_wireguard.rs`: 6, and used by 5.
- `crates/vpn-cli/src/daemon/mod.rs`: 2, and the audit hook in 5.

## Success Criteria

- [x] ADR 0010 is Accepted. It records the daemon model, the per-OS trust boundary, daemon authentication, lifetime and the CLI contract. ROADMAP lists M6 with its evidence.
- [x] Only the same OS user can use the control channel on all three OSes. Tests cover a foreign owner or loose mode on the runtime directory, a symlinked directory, a uid mismatch, a daemon with the wrong secret and two daemons racing on start. On a Windows runner, the pipe DACL, identification-only impersonation and the first-instance flag are checked. No new `unsafe` exists outside the Windows ACL module.
- [x] `connect`, `status [--json]`, `disconnect --profile|--all [--stop]`, `proxy` (through the daemon) and `proxy --foreground` pass end-to-end binary tests on Linux, macOS and Windows. Those tests include one session per key (narrowed to one session per profile by user decision, 2026-12-10) and the removal of ended sessions. The commands also pass a live run against the lab VM peer, and that run passes the leak audit.
- [x] The memory report records:
  - client heap per session at N = 1, 16 and 64, with the peer heap subtracted;
  - a steady-state series and a churn result;
  - one daemon RSS row.

  The leak assertions run in a dedicated Linux CI step and fail on an injected leak.
- [x] M5's live leak runs (`run-m1.sh`, `run-m2.sh --leak-audit`, `run-m3.sh --leak-audit`) pass with their run ids recorded. `run-matrix.sh` passes against the kernel, wireguard-go and boringtun peers, or a step reports a script-produced `N/A` with its reason. The boringtun results are labelled as a same-core packaging check. Host snapshots are unchanged.
- [x] `interop-desktop.yml` is green on `macos-26` and `windows-2025` against the netstack peer. It runs an explicit test list, and a negative control fails. The WireGuard macOS/Windows row of PROTOCOL_MATRIX (line 36) no longer says unverified. The IPsec and OpenVPN rows stay unchanged.
- [x] `docs/guide/` covers install, profiles, CLI, library and troubleshooting. Rustdoc and doctests run in a CI `docs` job with warnings denied, and the README links to the guide.
- [x] The daemon review has every finding fixed with a test or rejected with a source. SECURITY_MODEL has a control-daemon section with test names. `cargo deny check` passes with no new exception, and CI is green on all three OSes.

## Execution gates

- Heavy Cargo commands, profiling and benchmarks go through `ak host gate --`.
- Live runs need `VPNRS_VM` and its SSH identity; a missing prerequisite is a blocker, not a pass. The client host's interfaces, routes and resolver stay untouched, and snapshots are compared.
- Nothing is published or tagged in this plan. Unfixed review findings are not published before their fix lands.

## Red Team Review

### Session — 2026-12-10
**Findings:** 39 raw from 4 reviewers (Security Adversary, Failure Mode Analyst, Assumption Destroyer, Scope & Complexity Critic), merged into 15. All 15 were accepted, 0 rejected; the user approved applying them and decided three follow-ups (`proxy` mode, HMAC scope, extras).
**Severity breakdown:** 3 Critical, 8 High, 4 Medium.

| # | Finding | Severity | Disposition | Applied To |
|---|---------|----------|-------------|------------|
| 1 | Phase 6 runs every live test; most need the M1 two-peer fixture (`live_wireguard.rs:455-832`) | Critical | Accept: explicit `--exact` list plus `live_single_peer_udp_dns` | Phase 6, 5 |
| 2 | dhat profilers panic in CI's parallel `cargo test --all-features` on 3 OSes (`ci.yml:16,26`) | Critical | Accept: `harness = false`, gated by env, a dedicated Linux step | Phase 4 |
| 3 | Windows client opens the pipe without identification-only QoS; a squatter can impersonate (`windows_acl.rs:60-68`) | Critical | Accept | Phase 2, 8 |
| 4 | PROTOCOL_MATRIX lines 57/76 are IPsec and OpenVPN rows | Medium | Accept: line 36 only | Phase 6, plan |
| 5 | Reused profile checks are weaker than required; the key reader cannot read a binary secret (`profile.rs:286,410-443,459-541`) | High | Accept: runtime-dir rule, base64 secret, a new reader | Phase 2 |
| 6 | Public `platform` helpers fall under the ADR 0009 promise and widen the `unsafe` scope | High | Accept: `#[doc(hidden)]`, ADR 0009 rows | Phase 1, 2 |
| 7 | Daemon start race overwrites the secret or socket; no lock | High | Accept: lock first, atomic secret, retry within 5 s | Phase 2 |
| 8 | Windows pipe name ignores `VPNRS_RUNTIME_DIR`; tests collide and orphan daemons | High | Accept: pipe name hashed from the dir, idle override, drop guard, exit when the dir is gone | Phase 2, 3 |
| 9 | Mock engine unreachable from a daemon process (`mock.rs:28-39`); bin-only crate | High | Accept: `TestPeer` profiles, a `vpn-cli` lib target | Phase 2, 3 |
| 10 | Ended sessions stay in the table (`state.rs:18-20`) | High | Accept: state watcher | Phase 2 |
| 11 | Sessions keyed by name but `profiles_dir` per request | Medium | Accept: key by (dir, name) | Phase 2, 3 |
| 12 | Foreground `proxy` and daemon run two sessions on one key; a squat breaks `proxy` | High | Accept: daemon by default, `--foreground` with a per-profile lock (user decision) | Phase 3, 2 |
| 13 | `status --json` tcp/udp drops do not exist (`session.rs:269-271`) | Medium | Accept: inbound/outbound | Phase 3 |
| 14 | `HANDSHAKE ok` printed on exit is lost to a forced kill on Windows | High | Accept: status file on first handshake | Phase 6 |
| 15 | TestPeer lacks UDP/DNS; peer heap counted; mock channel of 8; daemon dhat row infeasible; boringtun not independent; `run-matrix.sh` cannot skip; no daemon leak audit; unowned files; redundant doc steps | High | Accept: UDP echo, peer control, one engine per session, RSS row, boringtun relabelled, `na` helper, `audit.sh --daemon`, Files lists fixed, redundant steps dropped | Phase 4, 5, 7, 8 |

Unrequested items dropped: a `--wait-timeout` flag, and printing the endpoint in `status -v` (`Session` has no endpoint accessor). Kept by user decision: the native-peer spike, the link check and the daemon log file.

### Whole-Plan Consistency Sweep
- Files reread: `plan.md`, phases 1–8.
- Decision deltas checked: 12:
  - `--mock-engine` → `TestPeer` profiles;
  - prompt relay → none;
  - HMAC scope → all OSes;
  - `proxy` → daemon default plus `--foreground`;
  - pipe name → SID plus a hash of the directory;
  - the secret format → base64;
  - the `platform` module → hidden;
  - drops → inbound/outbound;
  - phase 6 test list;
  - PROTOCOL_MATRIX → line 36;
  - dhat → `harness = false` plus an env gate;
  - the daemon memory row → RSS.
- Stale references reconciled: 0 remaining. A grep for `mock-engine`, `prompt relay`, `tcp\":`, `HANDSHAKE ok\` on exit`, `lines 36, 57, 76`, `deny(missing_docs)` and `wait-timeout` finds them only in this log.
- Effort: 92h → 104h (phase 2 +4h, phase 4 +2h, phase 5 +4h, phase 6 +2h).
- Unresolved contradictions: 0.

## Validation Log

### Session 1 — 2026-12-10
**Trigger:** Validation gate after the red-team review.
**Questions asked:** 3

#### Verification Results
- **Tier:** Full (8 phases). Four red-team reviewers fact-checked, traced flows, audited state lifetimes and verified contracts.
- **Claims checked:** about 60.
- **Verified / Failed / Unverified:** 54 / 4 / 2.
- **Failed** (all fixed in the plan):
  - the location of the unix rules;
  - the `vpn-cli` `mock` feature;
  - the PROTOCOL_MATRIX lines;
  - the reuse of the key reader.
- **Unverified** (gated by phase 2 step 1 on a Windows runner):
  - `interprocess` identification QoS;
  - the elevation label.

#### Questions & Answers

1. **[Tradeoffs]** How should the Go netstack peer be built for macOS/Windows CI?
   - Options: Build from source in CI | Prebuilt binary in a release
   - **Answer:** Build from source in CI
   - **Rationale:** Reviewable, pinned by go.mod/go.sum and a setup-go SHA.
2. **[Risks]** Accept dhat 0.3.3 (last release 2024-02) as a dev-only dependency?
   - Options: Accept as dev-only | RSS sampling only
   - **Answer:** Accept as dev-only
   - **Rationale:** A test tool that never ships; RSS sampling is the fallback.
3. **[Scope]** How should M6 land?
   - Options: One PR per phase | One branch for M6
   - **Answer:** One PR per phase
   - **Rationale:** Small reviews; phases 4–6 run in parallel with 2–3.

#### Confirmed Decisions
- The Go peer is built from source in CI.
- dhat is accepted as a dev-only dependency.
- Each phase lands as its own PR from `origin/main`.

#### Impact on Phases
- None: each answer matches the plan as written.

### Whole-Plan Consistency Sweep
- Files reread: plan.md, phases 1–8.
- Decision deltas checked: 3, all already reflected in the plan.
- Unresolved contradictions: 0.

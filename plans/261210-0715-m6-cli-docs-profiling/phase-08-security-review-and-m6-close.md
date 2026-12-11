---
phase: 8
title: "Security review and M6 close"
status: completed
priority: P1
effort: "10h"
dependencies: [2, 3, 4, 5, 6, 7]
---

# Phase 8: Security review and M6 close

## Goal

Review the daemon and its control channel, the new attack surface of M6, before M6 closes. Then update the evergreen docs and mark the milestone done.

## Context

- M5 phase 6 reviewed the library areas listed in [SECURITY_MODEL](../../docs/SECURITY_MODEL.md#needs-independent-review-before-production) and wrote `docs/security-review-scope.md` for a human reviewer. The daemon did not exist then.
- Private vulnerability reporting is enabled; no unfixed finding detail is published before its fix lands (M5 rule, kept).

## Files

- Create: `plans/reports/security-review-261209-m6-daemon.md` (the agent review; kept under `plans/reports/` until its findings are fixed)
- Modify: `docs/SECURITY_MODEL.md` (daemon trust boundary, control-channel threats, tests by name), `docs/security-review-scope.md` (add the daemon area), `docs/adr/0010-cli-control-daemon.md` (Proposed → Accepted, Result section), `docs/ROADMAP.md` (M6 completed with evidence links), `CHANGELOG.md` (`[Unreleased]`), `docs/PROTOCOL_MATRIX.md` (platform rows from phases 5 and 6)

## Steps

1. **Independent review** by a `code-reviewer` agent that sees only the code, ADR 0010 and SECURITY_MODEL, not this plan's reasoning. Its brief lists the threats to check:
   - another local user connecting to, or squatting, the control socket or pipe, including impersonation of a client that opens a squatted pipe;
   - a stale or forged socket path, and a symlink or reparse point in the runtime directory;
   - request parsing: size limits, malformed frames, an unknown `schema_version`;
   - the daemon-authentication proof: replay, a timing leak in the comparison, and a secret file readable by others;
   - key material or profile contents reaching logs, `status` output or a crash message;
   - the daemon outliving its user session or its runtime directory, two daemons racing on start (lock, secret write order), and ended sessions left in the table;
   - two sessions on one WireGuard key (daemon versus `proxy --foreground`), and a profile name reused from another profiles dir;
   - daemon traffic outside the tunnel (the phase 5 daemon leak audit);
   - the `VPNRS_RUNTIME_DIR`, `VPNRS_DAEMON_IDLE_SECS` and `VPNRS_AUDIT_MARKERS` knobs, and the daemon log file's permissions and contents;
   - `proxy` attach exposing a listener after its client detaches;
   - the profile path traversal a `connect --profile ../x` could cause (already refused by `Profile::load` name validation, `crates/vpn-client/src/profile.rs:203-209`; the review confirms a test covers it).
2. Each finding is fixed with a test, or rejected with its verification source (file:line or test name), per the repository review rules.
3. If phase 4 step 4 (daemon memory row) is still open, run it now.
4. Docs: SECURITY_MODEL gains a "Control daemon" section with each guarantee mapped to a test name, like the existing entries; the scope document gains the daemon area for the human reviewer. ADR 0010 gets its Result. ROADMAP marks M6 completed with links to the interop, leak, memory and review evidence.
5. CI green on all three OSes, including `docs`, `leak-audit`, the macOS/Windows live job (or its recorded blocker), and `fuzz.yml` seed replay; `cargo deny check` passes with no new exception.

## Verification

- Every review finding has a disposition and, when accepted, a named test that fails without the fix.
- `git diff origin/main -- docs/SECURITY_MODEL.md` drops no existing test name.
- `ak plan validate` passes; the plan status is `completed` only when every success criterion in `plan.md` is checked.

## Risk

- A finding needs `unsafe` to fix on Windows (for example, a pipe DACL). Response: stop; it is an ADR 0009 change, which the user decides.

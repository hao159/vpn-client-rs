---
phase: 1
title: "ADR 0010 and roadmap"
status: completed
priority: P1
effort: "4h"
dependencies: []
---

# Phase 1: ADR 0010 and roadmap

## Goal

Record the M6 decisions before any code lands: the CLI control daemon and its local IPC trust model (ADR 0010), and the M6 milestone in the roadmap.

## Context

- [ROADMAP](../../docs/ROADMAP.md) ends at M5. M4's live steps wait for a FortiGate licence; M5 phase 7 (tag `v0.1.0`) waits for M4 and user approval.
- The remaining items of master prompt Phase 7 (`docs/master-prompt.md:499-512`) that M5 did not cover: stable CLI commands, public documentation, memory profiling, wider interoperability.
- Target CLI: `docs/master-prompt.md:520-540` (`connect`, `status`, `disconnect --profile`, `proxy`).
- [ADR 0009](../../docs/adr/0009-versioning-and-releases.md): the stability promise covers the library only; the CLI has none yet. Any new `unsafe` needs a new ADR.

## Files

- Create: `docs/adr/0010-cli-control-daemon.md`
- Modify: `docs/adr/README.md` (index), `docs/adr/0009-versioning-and-releases.md` (stability rows and the scope of the `unsafe` exception), `docs/ROADMAP.md`, `CHANGELOG.md` (`[Unreleased]`: the ADR only) <!-- Red Team: unowned ADR 0009 edit -->

## Steps

1. ADR 0010, status Proposed (phase 8 moves it to Accepted). It records:
   - **Model.** A per-user daemon (`vpn-client daemon`, started on demand by `connect`) holds every session; `connect`, `status`, `disconnect` and an attached `proxy` talk to it over a local control channel. Sessions stay in-process (Mode A): the daemon changes no interface, route or resolver setting.
   - **Trust boundary.** Only the same OS user may use the channel. The mechanism per OS comes from the [IPC research report](../reports/researcher-261209-2259-daemon-ipc-security.md): a checked 0700 runtime directory plus peer uid on unix; on Windows, `interprocess` with a DACL for the user SID and SYSTEM (user decision). The same user at any elevation level shares one daemon (user decision). Phase 2 step 1 confirms the Windows behaviour. No new `unsafe`: if an OS cannot be secured without it, stop and amend this ADR with the user.
   - **Lifetime.** The daemon exits 60 s after its last session ends with no client attached (so `disconnect --all` leads to an exit), and on a shutdown request. One daemon per user; a second start detects the first and exits.
   - **Secrets.** No secret crosses the channel: the CLI handles WireGuard profiles only (user decision, 2026-12-09), and the daemon reads key files itself with the existing checks. Interactive prompts are a later protocol version.
   - **Daemon authentication** on all three OSes (user decision): an HMAC proof over a per-daemon secret file. On Windows it stops a process that squats the pipe name from posing as the daemon and intercepting proxied traffic; the client also opens the pipe with identification-only impersonation. On unix it is defence in depth against a forged or stale socket left by a same-user process; the runtime-directory rule is the primary control.
   - **Sessions and keys.** Sessions are keyed by (profiles dir, name); one WireGuard key runs one session, enforced by a per-profile lock shared with `proxy --foreground`. `proxy` goes through the daemon by default (user decision).
   - **Accepted risk.** The same user at any elevation level shares one daemon (user decision): a daemon started from an elevated shell holds an admin token that a medium-integrity process of that user can drive. <!-- Red Team: elevation note -->
   - **CLI contract.** The CLI surface (subcommands, flags, exit codes, `--json` output schema of `status`) is classified under ADR 0009: `status --json` has a `schema_version`; human-readable output carries no promise.
   - **Alternatives rejected:** foreground-only `connect` (no cross-invocation `status`/`disconnect`), a SOCKS5 front end (new feature, not requested), a loopback TCP control port (any local user can connect).
2. ADR 0009, amended by ADR 0010: <!-- Red Team: public API and unsafe scope -->
   - add a row for the CLI to the stability table that points at ADR 0010;
   - add a row for `vpn-client-rs`'s `#[doc(hidden)] platform` module: no promise, for `vpn-cli` only;
   - widen the stated scope of the Windows `unsafe` module to also cover the runtime-directory and secret-file checks and the SID string the daemon uses. The module gains no new `unsafe` block for these; if one turns out to be needed, that is a new ADR.
3. ROADMAP: add **M6 — CLI, docs and profiling** with goal, scope (daemon CLI, profiling, interop on more peers and on macOS/Windows clients, M5 live leak re-runs on the lab VM, public guide and rustdoc), exit criteria (copied from the plan's success criteria) and status "in progress". Record the ordering exception: by user decision on 2026-12-09, M6 starts while M4 waits for a licence and M5's tag waits for M4.

## Verification

- `ak plan validate plans/261210-0715-m6-cli-docs-profiling` exits 0.
- Every link in the changed docs resolves: `grep -o '](\([^)]*\))' docs/ROADMAP.md docs/adr/0010-cli-control-daemon.md` and check each relative path exists.

## Risk

- The IPC mechanism depends on research that may find no safe Windows option. Signal: phase 2 step 1 cannot meet the trust boundary without `unsafe`. Response: stop and ask the user whether to amend ADR 0009's exception (a second scoped module) or drop Windows daemon support.

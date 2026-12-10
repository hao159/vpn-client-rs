---
phase: 1
title: "Release policy ADR and roadmap"
status: done
priority: P1
effort: "4h"
dependencies: []
---

# Phase 1: Release policy ADR and roadmap

## Goal

Record how versions and releases work before any M5 code lands, and record the user's decision to run M5 in parallel with M4's licence wait.

## Context

- `Cargo.toml`: every crate shares `version = "0.1.0"`, `publish = false`, `rust-version = "1.100"`; `rust-toolchain.toml` pins 1.100.1.
- `[patch.crates-io] smoltcp` points at a git revision for `set_min_rto`; a crates.io package cannot carry that patch.
- `CHANGELOG.md` keeps an `[Unreleased]` section in Keep a Changelog format.
- Experimental engines are cargo features (`openvpn`, `ipsec`, `fortissl`); `docs/PROTOCOL_MATRIX.md` marks them experimental.

## Files to Create / Modify

- Create: `docs/adr/0009-versioning-and-releases.md`
- Modify: `docs/adr/README.md` (index), `docs/ROADMAP.md` (M5 status and the parallel-start note), `CONTRIBUTING.md` (release steps, only if it has a process section to extend)

## Tasks & Steps

1. Write ADR 0009 (Proposed, then Accepted in this phase):
   - SemVer 0.x, all workspace crates versioned in lockstep; a breaking change bumps the minor version.
   - The stability promise. <!-- Red Team: feature classification --> While the version is 0.x, every minor release may break the API; the CHANGELOG names each break. Beyond that, ADR 0009 classifies every feature by name:
     - `wireguard` (default): covered by the 0.x promise above. `docs/PROTOCOL_MATRIX.md:7` currently says "experimental, API may change". Reconcile that wording with the ADR in this phase, so the two documents do not contradict each other.
     - `openvpn`, `ipsec`, `fortissl`: experimental. They may change in any release, patch releases included.
     - `mock` and `testing` (the `testing` feature is extended to more crates in phase 2): doc-hidden test surfaces. They carry no stability promise and are not for production builds.
   - The `unsafe_code` invariant: `forbid` everywhere, except one `cfg(windows)` ACL module (phase 3, a user decision on 2026-12-09). That module needs its own review.
   - MSRV equals the pinned toolchain. Raising it is a minor bump while in 0.x.
   - The release process:
     - a CHANGELOG section and an updated SECURITY.md (supported versions);
     - green `ci.yml` on all three OSes, including the leak job, plus a `fuzz.yml` run on the tag commit, and `cargo deny`;
     - an annotated tag `vX.Y.Z`;
     - `gh release create` run by the maintainer after approval, with the CHANGELOG notes;
     - no registry publish and no release workflow.
   - The CI budget: `fuzz.yml` replays seeds on PRs, and the time-boxed fuzzing runs weekly.
   - crates.io blockers, for a later decision:
     - `publish = false`;
     - the smoltcp git patch, which needs a smoltcp release with `set_min_rto`;
     - crate-name availability;
     - the `vpn-cli` naming.
2. ROADMAP: M5 status "in progress, started in parallel with M4 by user decision (2026-12-09) while M4 waits for a FortiGate licence"; M5 exit criterion "`0.1.0` published" becomes "`0.1.0` tagged and released on GitHub (ADR 0009)". M4 status line: implemented and merged; live steps blocked on a full-encryption licence.
3. Link ADR 0009 from the ADR index.

## Verification

- Links resolve (`grep` the relative paths); ADR claims match `Cargo.toml` and `rust-toolchain.toml`.
- No code change in this phase.

## Risk

- Low. The only reversal risk is the roadmap ordering, which is an explicit user decision recorded with its date.

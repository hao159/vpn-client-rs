---
phase: 7
title: "Release 0.1.0"
status: completed
priority: P1
effort: "6h"
dependencies: [3, 5, 6]
---

# Phase 7: Release 0.1.0

## Goal

Cut `v0.1.0` as a git tag and a GitHub Release, following ADR 0009, after M4 has closed and the user approves. Nothing is published to a registry, and no release workflow is added. <!-- Red Team: release workflow -->

## Preconditions (all required)

- **M4 is closed.** Either its live steps are proven, or ADR 0008 records the licence block and the roadmap says so.
- **Any code M4 changed after phase 6 has been rechecked.** <!-- Red Team: M4 delta -->
  - The M4 delta-review report exists and its findings have dispositions.
  - Every fuzz target whose parser the M4 diff touched has re-run for at least 30 minutes.
  - The fuzz and leak figures in `docs/security-review-scope.md` are refreshed against the commit to be tagged.
- **CI is green on that commit:** `ci.yml` on all three OSes, including the leak job, plus a `fuzz.yml` run (push to `main` or a `workflow_dispatch`).
- **The user approves** the tag and the release notes.

## Files to Create / Modify

- `CHANGELOG.md`: rename `[Unreleased]` to `[0.1.0] - <date>` and add link references.
- `README.md`: status, the supported protocols with their experimental flags, and a link to the release.
- `SECURITY.md`: supported versions become 0.1.x, and the reporting channel matches the repository setting. <!-- Red Team: disclosure -->
- `docs/ROADMAP.md`: M5 completed, with links.
- `docs/PROTOCOL_MATRIX.md`: verified changes only.
- Root `Cargo.toml`: `repository` in `[workspace.package]`, inherited by the crates. `publish = false` stays.

## Tasks & Steps

1. Reconcile CHANGELOG with `git log` since the first commit. Cover every engine, the prompter, fuzzing, the leak audit and the Windows ACL check. Group entries by crate, as the existing ones are.
2. Make the metadata and SECURITY.md edits, and confirm that `cargo metadata` and a full CI run are unaffected.
3. Open the release PR. After it merges, show the user the tag command and the release notes, and wait for approval.
4. On approval:
   - `git tag -a v0.1.0 -m "vpn-client-rs 0.1.0"` on the merge commit, then push the tag;
   - check that the tag push's `ci.yml` run is green;
   - `gh release create v0.1.0 --verify-tag --notes-file <extracted CHANGELOG section>`, run once from the maintainer's own credentials.
5. Write a journal entry and close the plan.

## Verification

- The tag points at a commit whose CI is green on all three OSes.
- The GitHub Release body matches the CHANGELOG `[0.1.0]` section.
- `grep -n 'publish = false' Cargo.toml` still matches.

## Rollback

- Before any announcement, a wrong tag can be deleted (`git push --delete origin v0.1.0`) and the release removed with `gh release delete`. Both steps also need the user's approval.

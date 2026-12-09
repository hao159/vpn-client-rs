---
phase: 3
title: "Windows key-file ACL checks"
status: in-review
priority: P1
effort: "14h"
dependencies: [1]
---

# Phase 3: Windows key-file ACL checks

## Goal

On Windows, match the Unix rules:
- refuse key and PSK files that other principals can read or modify;
- refuse profile files and profile directories that other principals can write.

## Decision (user, 2026-12-09, after red team)

No maintained safe-wrapper crate exists. `windows-acl` 0.3.0 was last released on 2021-01-11, and `windows-permissions` 0.2.4 on 2021-06-29 (checked on crates.io on 2026-12-09).

The user chose one `cfg(windows)` module with `#![allow(unsafe_code)]`, built on Microsoft's `windows-sys`, that calls `GetSecurityInfo` on the open handle. Every other module keeps `unsafe_code = "forbid"`. This changes a repository invariant, so ADR 0005 and ADR 0009 record it. <!-- Red Team: ACL crate -->

## Context

- `crates/vpn-client/src/profile.rs:7` says "Windows permissions are not checked".
- `check_not_writable_by_others` has two callers: the profile directory and the profile `.toml` file (`profile.rs:99-100`). Its non-Unix stub returns `Ok(())` (`:216-219`).
- Key files go through `read_key_file` (`profile.rs:235-286`). It checks for a symlink and opens the file. On Unix only, it then compares device and inode (`#[cfg(unix)]`) and enforces `0o077`.
- `crates/vpn-client/tests/profile.rs:10` runs the permission tests only on Unix.
- SECURITY_MODEL, row "Key file tampering or disclosure": "Windows: unverified".

## Files to Create / Modify

**Create:**
- `crates/vpn-client/src/profile/windows_acl.rs`, or the closest path that fits the crate's module layout. It is the only module allowed `unsafe`.

**Modify:**
- `Cargo.toml`: a `windows-sys` workspace dependency with the `Win32_Security`, `Win32_Security_Authorization`, `Win32_Storage_FileSystem` and `Win32_Foundation` features.
- `crates/vpn-client/Cargo.toml`: `[target.'cfg(windows)'.dependencies]`.
- `crates/vpn-client/src/profile.rs`.
- `crates/vpn-client/tests/profile.rs`.
- `docs/SECURITY_MODEL.md`.
- `docs/adr/0005-profiles-and-credentials.md`: an amendment.

## Tasks & Steps

1. **Rule.** <!-- Red Team: ACL rule -->
   - **Open first, check the handle.** Open every checked object first with `FILE_FLAG_OPEN_REPARSE_POINT` through `std::os::windows::fs::OpenOptionsExt`, adding `FILE_FLAG_BACKUP_SEMANTICS` for directories. Refuse a handle whose attributes include `FILE_ATTRIBUTE_REPARSE_POINT`. All later checks use that handle, so there is no check-then-open race. Key files must also be regular files.
   - **Owner.** The owner SID must be the current user, `SYSTEM` (S-1-5-18) or `BUILTIN\Administrators` (S-1-5-32-544).
   - **DACL.** It must exist; a NULL DACL is refused.
   - **Key and PSK files.** An allow ACE may name only the owner, `SYSTEM` or Administrators if its mask includes any of these rights (generic rights mapped with the file generic mapping):
     - any read or write right;
     - `DELETE`, `WRITE_DAC` or `WRITE_OWNER`;
     - any `GENERIC_*` right.
   - **Profile file and profile directory.** Other principals may read. Only the owner, `SYSTEM` and Administrators may hold these rights:
     - write and append;
     - `DELETE`, `WRITE_DAC` and `WRITE_OWNER`;
     - `GENERIC_WRITE` and `GENERIC_ALL`;
     - on the directory, also `FILE_ADD_FILE`, `FILE_ADD_SUBDIRECTORY` and `FILE_DELETE_CHILD`.
   - **Ignored ACEs.** Deny ACEs are ignored, because they only narrow access. Inherit-only ACEs are ignored for the object itself.
   - **Errors.** An error names the file and the offending SID, never the file's contents.
2. **Implement the unsafe module.**
   - Call `GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER | DACL)` and walk the ACEs with `GetAce`.
   - Compare SIDs with `EqualSid` against the token user and the SIDs built by `CreateWellKnownSid`.
   - Free the security descriptor with `LocalFree` through a drop guard.
   - Every `unsafe` block carries a `// SAFETY:` comment.
   - The module exposes one safe function per rule. The Unix code paths stay unchanged.
3. **Tests** (`cfg(windows)`, in the existing Windows CI job). Where it is cheap, there is one test per right. Tests set ACLs with `icacls` through `std::process::Command`.
   - Accepted: a fresh file whose ACL is narrowed to the current user.
   - Refused, key file: `Everyone:R`, `Users:R` and `Authenticated Users:R`.
   - Refused, key file: `Users:(WDAC)`, `Users:(WO)` and `Users:(D)`.
   - Refused: `Users:W` on a profile file, and on a profile directory.
   - Refused: a file owned by another SID. This needs the runner to allow `icacls /setowner` to Administrators; otherwise a unit test of the SID check covers it.
   - Refused: a symlinked key and a junctioned directory.

   Verified on the runner (2026-12-09, probe run 48311607867, windows 2025 image 20261129):
   - the job runs as `runneradmin`, a member of Administrators at High integrity;
   - `%TEMP%` and a fresh file in it carry only `SYSTEM`, `Administrators` and `runneradmin` with full control, which the rule accepts as is;
   - `icacls /grant Users:R` and `Users:(WDAC)`, `(WO)`, `(D)` all apply;
   - `icacls /setowner Administrators` works;
   - creating a symlink works.

   `/inheritance:r /grant:r <user>:F` keeps the inherited entries as explicit ones, so tests that need a clean start set the ACL explicitly. The foreign-owner case still uses the SID-check unit test, because Administrators is an allowed owner.
4. **Docs.**
   - SECURITY_MODEL: replace "Windows: unverified" with the test names, and add the unsafe module to the review list.
   - ADR 0005 amendment: the rule, the `windows-sys` choice and the scoped unsafe exception.

## Verification

- The Windows CI job log lists the new tests by name.
- `grep -rn "allow(unsafe_code)" crates` finds only the new module.
- On Linux and macOS, the existing `profile_rejects_*` tests pass unchanged.
- `cargo deny check` passes with no new exception. `windows-sys` is MIT OR Apache-2.0.

## Risk

- **False refusals on managed machines.** Corporate machines may add inherited ACEs, for example for backup operators. The error names the SID and the `icacls` fix. This phase adds no bypass flag.
- **Unsafe FFI bugs.** They are confined to one module, which phase 6 area B reviews.

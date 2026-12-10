# Per-user daemon control channel without `unsafe` (2026-12-09, tokio 1.54.1, Linux/macOS/Windows)

## Outcome (ranked)

1. **Unix:** `tokio::net::UnixListener` in a daemon-created 0700 directory, ownership verified at startup,
   plus a `peer_cred().uid() == rustix::process::geteuid()` check per connection. No new deps.
2. **Windows:** `interprocess` 2.4.11 named pipe (feature `tokio`) with an explicit SDDL DACL
   (current user + SYSTEM only), built by the safe `SecurityDescriptor::deserialize`. The user SID string comes
   from a new safe `pub` wrapper around the existing `current_user_sid()` in `windows_acl.rs` (already
   unsafe-exempt, `Sid` already implements `Display`). Add a client-side server check (HMAC challenge
   with a per-daemon secret file) so a squatted pipe never receives credentials.
   Fallback if a new dependency is rejected: tokio `ServerOptions::create` with the default DACL (see Q2).
3. **Detach:** Unix: spawn with all stdio `Stdio::null()`, child calls `rustix::process::setsid()` first.
   Windows: `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` and null stdio. Do not add `DETACHED_PROCESS`.
4. **Hidden input:** `rpassword` 7.5.5, result wrapped in `zeroize::Zeroizing<String>`.

## Q1. Unix sockets

- **Directory mode.** On Linux, connecting needs write permission on the socket file. unix(7) warns that "on some
  systems (e.g., older BSDs), the socket permissions are ignored" and portable programs should not rely on
  them (https://man7.org/linux/man-pages/man7/unix.7.html). Path lookup needs search (x) permission on every
  directory on both OSes, so a 0700 parent directory is the portable control. Setting socket file mode is not enough.
- **Is directory mode enough?** It covers other non-root users if the directory is actually ours.
  At startup the daemon should create it with `std::os::unix::fs::DirBuilderExt::mode(0o700)`, then check
  `symlink_metadata`: it must be a real directory, `uid() == geteuid()`, and `mode() & 0o077 == 0`. If any
  check fails it refuses to start, which defeats a pre-created or squatted directory (e.g. a `/tmp` fallback).
  Root bypasses everything and is out of the threat model.
- **Locations.** Linux: `$XDG_RUNTIME_DIR/<app>/`. The XDG Base Directory spec requires it to be user-owned
  with mode 0700. If it is unset (su, containers, no logind), fall back to `/tmp/<app>-<uid>/` with the checks above.
  macOS: `$TMPDIR` (per-user `/var/folders/.../T/`, user-owned 0700, about 50 chars) is preferable to
  `~/Library/Application Support/...`, whose length grows with the username and app name.
  [UNVERIFIED] macOS periodic cleanup of `$TMPDIR` can delete files unused for about 3 days. The daemon should
  re-check that its socket path exists, or clients should report "daemon not reachable" clearly.
- **Peer uid.** `tokio::net::UnixStream::peer_cred() -> io::Result<UCred>` is unconditional in tokio
  1.54.1 (`src/net/unix/stream.rs:981`). `src/net/unix/ucred.rs` implements it with `SO_PEERCRED` on Linux and with
  `getpeereid` + `LOCAL_PEEREPID` on macOS (lines 82-103, 292-345), so it is safe to call on both. Compare it with
  `rustix::process::geteuid()` (safe; rustix 1.1.6 `src/process/id.rs:53`; `rustix` with feature
  `process` is already a workspace dep). Linux returns the credentials "in effect at the time of connect" (unix(7)).
  This is defense in depth, not the primary control.
- **Path length.** `sun_path` is 104 bytes on macOS/BSD (libc 0.2.191 `src/unix/bsd/mod.rs:150`) and 108 on
  Linux (`linux_like/mod.rs:211`, unix(7)). Budget at most 103 bytes plus NUL. Check the length up front so the
  error is clear; `bind` fails with `InvalidInput` otherwise.

## Q2. Windows named pipes

- **Default DACL (NULL security attributes):** "grant full control to the LocalSystem account, administrators,
  and the creator owner. They also grant read access to members of the Everyone group and the anonymous
  account" (CreateNamedPipe docs, https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea,
  and https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights).
  Consequence: other users **can connect read-only** but cannot write, so they cannot send commands. They can read
  anything the server writes on that instance and can hold instances open (DoS). Creating more instances needs
  `FILE_CREATE_PIPE_INSTANCE`, which read access does not include.
- **tokio defaults** (`ServerOptions::new`, tokio 1.54.1 `named_pipe.rs:1770-1780`): `reject_remote_clients: true`,
  `first_pipe_instance: false`, duplex. `create()` passes a null SECURITY_ATTRIBUTES (line 2284). The only way to pass
  a DACL is `pub unsafe fn create_with_security_attributes_raw` (line 2310). `write_dac(true)` + `SetSecurityInfo` (doc
  example, lines 2060-2100) also needs `unsafe` on a raw handle. **Tokio alone cannot restrict the pipe to the
  current user without `unsafe`.** tokio exposes no client PID or impersonation API on `NamedPipeServer`.
- **interprocess 2.4.11** (released 2026-11-30, `0BSD OR Apache-2.0`, about 5.5M recent downloads, windows-sys 0.61
  same as the workspace, tokio >= 1.36). Docs: https://docs.rs/interprocess/latest/x86_64-pc-windows-msvc/interprocess/os/windows/
  - `SecurityDescriptor::deserialize(&U16CStr) -> io::Result<Self>` is safe and parses SDDL
    (`security_descriptor/struct.SecurityDescriptor.html`). The raw `set_dacl`/`set_owner` are `unsafe`, so use SDDL.
  - `PipeListenerOptions::security_descriptor(Option<SecurityDescriptor>)`, `accept_remote(bool)` (default
    rejects; source `create_instance.rs:100`), and `create_tokio_duplex::<M>()` are all safe.
    The first instance automatically gets `FILE_FLAG_FIRST_PIPE_INSTANCE` (source `create_instance.rs:26,86`,
    `tokio/listener.rs:117`).
  - Tokio `PipeStream::client_process_id()` / `client_session_id()` are safe. A PID alone does not give the user
    without `OpenProcessToken` (unsafe), so the DACL remains the control. The sync `PipeStream::impersonate_client()`
    is safe, but no tokio counterpart is documented.
  - Suggested SDDL: `D:P(A;;GA;;;<user SID>)(A;;GA;;;SY)` (protected DACL, no Everyone/Anonymous).
    [UNVERIFIED] Using the alias `OW` (Owner Rights) instead of the literal SID would avoid the SID wrapper,
    but its effect when an elevated token's default owner is Administrators is untested.
- **Fail the 18-month bar** (crates.io API): windows-permissions 0.2.4 (2021-06), windows-acl 0.3.0 (2021-01), windows-security 0.23.0 (2022-11), parity-tokio-ipc 0.9.0 (2021-07).
- **Secret-file design.** The daemon writes 32 random bytes to `%LOCALAPPDATA%\<app>\control.key` and clients must prove
  they know it on every connection.
  - *ACL:* [UNVERIFIED by a primary source in this research] the profile ACL inherited by `%LOCALAPPDATA%` grants
    the user, SYSTEM and Administrators only. The repo already verifies owner and DACL with
    `windows_acl::open_checked` (ADR 0005), so reuse it to reject a loose file rather than trusting inheritance.
  - *Strength:* as the only control it is weak. Another user can read-connect, and a protocol mistake that writes before
    authenticating leaks data. As a complement to a restrictive DACL it adds the missing piece: **server
    authentication**.
  - *Squatting:* while the daemon is down, any local user can create `\\.\pipe\<name>` first. The pipe namespace is
    enumerable, so random names do not hide it. On the daemon side, the first-instance flag makes the daemon fail with
    `ERROR_ACCESS_DENIED` instead of joining the attacker's instances; treat that as fatal. On the client side, a
    client connecting to the squatter would hand over passwords/OTP. Fix: the client sends a nonce, and the server must
    return HMAC(key, "srv" || nonce) before the client sends anything sensitive. Then the client answers with its own
    HMAC. `ring::hmac` is already in the tree (`ring = "0.17.14"`), so this is pure safe Rust.
    Alternative: check that the pipe's owner SID equals the current user via the existing `security_info` path.
    [UNVERIFIED] that `GetSecurityInfo(SE_FILE_OBJECT)` on a pipe client handle returns the creating server's owner.
  - Not needed on Unix: the verified 0700 directory already prevents squatting.

## Q3. Detaching without `unsafe`

- **Unix.** `std::os::unix::process::CommandExt::process_group(0)` (stable since 1.64,
  https://doc.rust-lang.org/std/os/unix/process/trait.CommandExt.html#tymethod.process_group) keeps terminal
  SIGINT/SIGTSTP away. The child keeps the controlling terminal, though. A stricter, still-safe option is for the
  child to call `rustix::process::setsid()` (rustix `id.rs:234`) as its first action. Do not combine the two:
  `process_group(0)` makes the child a group leader, and `setsid` then fails with `EPERM`. `pre_exec` is `unsafe`,
  so avoid it.
  Pitfalls: set all stdio to `Stdio::null()` (or a log file), because an inherited pipe keeps `$(vpn up)` or
  `| tee` hanging and a background-group TTY read gets SIGTTIN. `current_dir("/")` avoids pinning a mount.
- **Windows.** Use `std::os::windows::process::CommandExt::creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)`.
  Per https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags:
  - `CREATE_NO_WINDOW` "is ignored ... if it is used with either CREATE_NEW_CONSOLE or DETACHED_PROCESS", so the
    proposed triple silently drops it.
  - `CREATE_NEW_PROCESS_GROUP` disables CTRL+C for the new group.
  - `CREATE_BREAKAWAY_FROM_JOB` requires the job to allow breakaway. Adding it unconditionally can make spawn fail,
    so add it only if the parent's job kills children on close. [UNVERIFIED which terminals/SSH hosts do.]
  Prefer `CREATE_NO_WINDOW` over `DETACHED_PROCESS`: a fully detached process has no console, and
  [UNVERIFIED] console children it later spawns would each open a visible console window. Use `Stdio::null()` for
  all three handles. The daemon still dies at user logoff, which is acceptable for a per-user daemon.

## Q4. Hidden password/OTP input

| Crate | Latest / released | License | Notes | Rank |
|---|---|---|---|---|
| rpassword | 7.5.5 / 2026-11-10 | Apache-2.0 | Reads `/dev/tty` (`unix.rs:11`) and `CONIN$` (`windows.rs:15`), so it works with redirected stdin. Deps are only rtoolbox 0.0.6 (2026-08-26) plus libc / windows-sys 0.61 (no duplicate). Internal `unsafe` (termios, console mode) is allowed because the workspace forbid does not apply to deps. On Ctrl-C it restores termios and then re-raises SIGINT (`unix.rs:168-173`). | 1 |
| dialoguer | 0.12.1 / 2026-12-07 | MIT | `Password` prompt, pulls `console`. Heavier than needed. | 2 |
| inquire | 0.9.5 / 2026-11-15 | MIT | Full TUI (crossterm). Overkill. | 3 |
| termion | 4.0.6 / 2025-11-21 | MIT | Unix only, so disqualified. | - |

API: `rpassword::prompt_password(impl ToString) -> io::Result<String>` (src/lib.rs:270;
https://docs.rs/rpassword/latest/rpassword/). It returns a plain `String`, so wrap it immediately in
`zeroize::Zeroizing` (zeroize 1.9 is already a workspace dep). All licenses above are in the `deny.toml` allowlist.

## Trade-offs (Windows, the only contested platform)

| Option | New unsafe | New deps | Blocks other-user writes | Blocks other-user reads | Squatting |
|---|---|---|---|---|---|
| A. interprocess + SDDL + HMAC (recommended) | none (SID via existing exempt module) | interprocess (+widestring, recvmsg) | yes | yes | daemon: first-instance; client: HMAC |
| B. tokio default DACL + HMAC | none | none | yes (doc'd default) | no (Everyone read) | daemon: `first_pipe_instance(true)`; client: HMAC |
| C. tokio `create_with_security_attributes_raw` | yes, needs an ADR exception | none | yes | yes | same as A |
B is acceptable only if the protocol never writes before the client authenticates.

## Adoption risk and limitations

- interprocess: single primary maintainer, past 1.x to 2.x breaking changes, actively released; pin the minor.
  Transitive licenses (recvmsg, widestring) are [UNVERIFIED]; run `cargo deny check`. rpassword is stable at 7.x.
- Nothing was run on Windows or macOS; the Windows claims come from Microsoft docs and crate source. Not checked:
  whether elevated and non-elevated processes of the same user both pass the SDDL.

## Unresolved questions

1. Is adding `interprocess` acceptable, or must Windows stay on tokio only (option B)?
2. Should the `windows_acl` unsafe exemption grow a `pub fn current_user_sid_string()` (an ADR 0005/0009 note)?
3. Should an elevated CLI be able to control a non-elevated daemon of the same user, and vice versa?

Status: DONE_WITH_CONCERNS
Summary: Unix is solved with a verified 0700 directory + tokio `peer_cred` + rustix `geteuid`. Windows needs `interprocess` (safe SDDL DACL) or the tokio default DACL, plus a client-side HMAC server check against pipe squatting. Detach via setsid / `CREATE_NO_WINDOW|CREATE_NEW_PROCESS_GROUP`. Use rpassword 7.5.5 for hidden input.
Concerns/Blockers: Windows claims are not empirically tested. Several items are marked [UNVERIFIED] (Owner Rights SDDL alias, pipe owner check via `GetSecurityInfo`, `%LOCALAPPDATA%` default ACL).

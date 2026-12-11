---
phase: 2
title: "Control daemon and IPC"
status: completed
priority: P1
effort: "24h"
dependencies: [1]
---

# Phase 2: Control daemon and IPC

## Goal

A per-user `vpn-client daemon` process that holds WireGuard sessions and serves a local control channel that only the same OS user can use, on Linux, macOS and Windows, without new `unsafe`.

## Context

- Research: [daemon IPC security](../reports/researcher-261209-2259-daemon-ipc-security.md).
- User decisions (2026-12-09):
  - a per-user daemon with local IPC;
  - `interprocess` on Windows;
  - WireGuard profiles only;
  - one daemon per user at any elevation level;
  - the HMAC daemon proof on all three OSes;
  - `proxy` goes through the daemon by default, with `--foreground` opt-in (phase 3);
  - a daemon log file.
- Reused code:
  - `Profile::load` / `into_connect_config` and `VpnClient` (`crates/vpn-client/src/client.rs:134-260`);
  - `Profile::load` name validation, which already refuses separators and `..` (`crates/vpn-client/src/profile.rs:105-110, 203-209`);
  - `Session::state` / `watch_state` (`crates/vpn-client/src/session.rs:226-232`), whose terminal states are `Disconnected` and `Failed` (`crates/vpn-core/src/state.rs:18-20, 41-47`);
  - the Windows owner/DACL reader and `current_user_sid()` (`crates/vpn-client/src/profile/windows_acl.rs:48, 98, 139`, the ADR 0009 `unsafe` exception);
  - `Sid`'s string form (`crates/vpn-client/src/profile/acl.rs:82-99`);
  - the loopback check (`crates/vpn-client/src/proxy.rs:9`);
  - `rustix` (`process` feature, `Cargo.toml:55`).
- The existing profile checks are not strict enough for this phase. On unix the profile-directory check follows symlinks (`profile.rs:286`), accepts root as owner (`profile.rs:441-443`) and refuses only `0o022` (`profile.rs:410-423`). On Windows, the `ProfileDir` rule lets others list (`acl.rs:58-62`). The key reader is WireGuard-gated, reads at most 127 bytes and trims a text key line (`profile.rs:32, 459-541`). <!-- Red Team: false reuse claims -->

## Architecture

```
vpn-client connect/status/disconnect/proxy ──(socket or pipe; frames)──> vpn-client daemon
                                                                          ├─ VpnClient + sessions keyed by (profiles dir, name)
                                                                          ├─ state watcher per session (removes ended sessions)
                                                                          └─ proxy listeners owned by attached clients
```

- **Runtime directory.**
  - Linux: `$XDG_RUNTIME_DIR/vpn-client`, else `/tmp/vpn-client-<uid>`.
  - macOS: `$TMPDIR/vpn-client`.
  - Windows: `%LOCALAPPDATA%\vpn-client\run`.
  - A new **runtime-directory rule**, separate from the profile rules:
    - unix: `symlink_metadata`, a real directory, owner equal to euid (no root exception), `mode & 0o077 == 0`;
    - Windows: no reparse point, owner the user, and a `KeyFile`-style DACL (only the user, SYSTEM and Administrators).
  - The daemon creates the directory with mode 0700 on unix. On Windows it relies on the inherited `%LOCALAPPDATA%` ACL and then verifies it with the rule. A failure refuses start with the reason. <!-- Red Team: runtime dir rule -->
  - The unix socket path must be at most 103 bytes; if it is longer, the error names the path.
- **Instance lock.**
  - The daemon first takes an exclusive `std::fs::File::try_lock` on `<dir>/daemon.lock`, held for its whole life (safe std API, stable since Rust 1.89; the toolchain is 1.100).
  - Only the lock holder may unlink a stale socket or write the secret. A daemon that cannot take the lock exits 0, because another daemon owns the directory. <!-- Red Team: start race -->
- **Transport.**
  - **Unix:** tokio `UnixListener` at `<dir>/control.sock`. Each accepted stream's `peer_cred().uid()` must equal `rustix::process::geteuid()`, or the stream is closed with no reply. The client checks the runtime directory with the same rule before it connects.
  - **Windows:** `interprocess` 2.4.11 named pipe `vpn-client-<user SID>-<first 16 hex of SHA-256(canonical runtime dir)>`.
    - Because the pipe name depends on the runtime directory, test daemons and a real daemon never share a pipe. <!-- Red Team: pipe isolation -->
    - SDDL DACL `D:P(A;;GA;;;<user SID>)(A;;GA;;;SY)`, remote clients rejected, first-instance flag set.
    - The client opens the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, so a squatting server can identify the user but never impersonate them. This is the rule `windows_acl.rs:60-68` already applies. <!-- Red Team: impersonation -->
  - A new public `cfg(windows)` helper returns the current user SID string. It is safe code; the existing module stays the only `unsafe`.
- **Daemon authentication**, on all three OSes (user decision):
  - **Secret.** After taking the lock, the daemon writes 32 random bytes (`getrandom`) as base64 text to a temporary file in the runtime directory, then renames it to `daemon.secret` before binding. Base64 lets the existing key-line reader format apply.
  - **Proof.** Before sending any request, the client sends a 32-byte nonce. The daemon answers `HMAC-SHA256(secret, "vpn-client-daemon/1" || nonce)` (`ring::hmac`). The client reads the secret through a new checked **secret-file reader**: the unix key-file rule (`O_NOFOLLOW`, device and inode match, `0o077`, owner) or the Windows `KeyFile` DACL rule, returning `Zeroizing<Vec<u8>>`. It is not gated on the `wireguard` feature. The client compares in constant time. The daemon writes nothing before the nonce arrives. <!-- Red Team: secret reader -->
  - **Mismatch.** Inside the client's 5 s start-up window a mismatch is retried, since it may be a daemon still starting. After the window, it is an error that names the socket or pipe path and says another process may be holding it.
  - **Unix threat** (recorded in ADR 0010): defence in depth against a same-user process that left a forged or stale socket in place. The directory rule is the primary control.
- **Frames.** A 4-byte big-endian length, then JSON (`serde_json`), at most 64 KiB, with `{"v":1, ...}`. An unknown version gets one error frame, then the stream closes.
  - Requests: `Connect{profile, profiles_dir}`, `Status`, `Disconnect{profile, profiles_dir | all}`, `ProxyAttach{profile, profiles_dir, listen, remote, max_connections}`, `Shutdown`. `Shutdown` is used by `disconnect --all --stop` (phase 3) and by the test guards.
  - Responses carry the result or a typed error with an exit-code class (usage or runtime), matching the CLI's codes 1 and 2.
- **Sessions keyed by (canonical profiles dir, name).** <!-- Red Team: session key -->
  - Connecting a key that is already up (`Connected` or `Reconnecting`) returns its status. The same name from a different directory is refused with a typed error, `already connected from <dir>`.
  - A per-profile lock `<dir>/profile-<hash of key>.lock` is held while the session lives. The phase 3 foreground `proxy` takes the same lock, so one WireGuard key never runs two sessions. <!-- Red Team: same key -->
  - Each session has a watcher task on `watch_state()`. On `Disconnected` or `Failed` it removes the entry, releases the profile lock and logs the reason. A later `connect` makes a new session. <!-- Red Team: dead sessions -->
- **Lifetime.**
  - `connect` finds a live daemon by connecting and authenticating. If there is none, it spawns `vpn-client daemon` with null stdio, then retries for up to 5 s.
    - On unix the child calls `rustix::process::setsid()` first, with no `process_group(0)`.
    - On Windows it is created with `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`, without `DETACHED_PROCESS`.
  - The daemon exits:
    - 60 s after its last session ends with no client attached;
    - on `Shutdown`;
    - on SIGTERM or Ctrl-C, disconnecting every session cleanly;
    - when its runtime directory or socket disappears (checked every 5 s), so a deleted test directory leaves no orphan.
  - The idle timeout can be overridden by `VPNRS_DAEMON_IDLE_SECS` (documented as a test and diagnostics knob, honoured only in the range 1–3600).
- **Log file.** The daemon writes `tracing` output at the level passed by `-v` to `<dir>/daemon.log` (created 0600 / checked like the secret). It rotates once to `daemon.log.1` at 1 MiB, and never logs keys, the secret or profile contents.
- **Proxy attach**: the daemon binds the loopback listener (loopback check reused). The listener lives as long as the attaching client's stream: when the stream closes, the daemon closes the listener and the relays it owns.

## Files

- Create: `crates/vpn-cli/src/lib.rs` (a library target, so the integration tests can use the protocol and the client), `crates/vpn-cli/src/daemon/mod.rs` (server loop, session table, watchers, lifetime, log file), `daemon/protocol.rs` (frames, requests, responses, versioning), `daemon/auth.rs` (secret file, HMAC proof), `daemon/transport.rs` (runtime dir, lock, unix and Windows listener and connector), `crates/vpn-cli/src/control.rs` (client side: find or spawn the daemon, authenticate, send a request) <!-- Red Team: lib target -->
- Modify: `crates/vpn-cli/src/main.rs` (hidden `daemon` subcommand), `crates/vpn-cli/Cargo.toml` (`[lib]`, dependencies `serde`, `serde_json`, `ring`, `getrandom`, `base64`, `zeroize`, `rustix`; `interprocess` for Windows only; dev-dependency `vpn-client-rs` with the `testing` feature for `TestPeer`), root `Cargo.toml` (`serde_json`, `interprocess` with only the needed features)
- Modify: `crates/vpn-client/src/profile.rs`, `crates/vpn-client/src/profile/acl.rs`, `crates/vpn-client/src/profile/windows_acl.rs` (the runtime-directory rule, the secret-file reader and the SID-string helper), `crates/vpn-client/src/lib.rs` (expose them in a `#[doc(hidden)] pub mod platform`, with no stability promise per ADR 0010; phase 1 records the ADR 0009 row) <!-- Red Team: public API -->
- Create: `crates/vpn-cli/tests/daemon.rs`, `crates/vpn-cli/tests/support/mod.rs` (`TestPeer`-backed profiles, a temporary runtime directory, a drop guard that sends `Shutdown` and then kills the daemon's PID)

## Steps

1. Confirm on a CI Windows runner, with a throwaway branch test, before building on these behaviours:
   - the pipe DACL is applied (`Get-Acl` on the pipe shows only the user and SYSTEM);
   - a second process creating the same name fails;
   - `interprocess`'s client can open with `SECURITY_IDENTIFICATION`, and a test server's impersonation attempt fails;
   - the `%LOCALAPPDATA%` runtime directory passes the runtime-directory rule.

   If any check fails, stop and ask the user (an ADR 0009 matter).
2. Protocol and auth, with unit tests:
   - the frame size limit, an unknown version and a truncated frame;
   - an HMAC that verifies, and one that fails with a wrong secret;
   - the secret reader under both feature sets (`--no-default-features` and default).
3. Transport, lock and runtime-directory rule, with tests:
   - unix: a directory owned by someone else (unit-level check function), group or other bits, a symlinked directory, a socket path that is too long, and a uid mismatch through the unit-level check;
   - Windows: a reparse point and a loose DACL;
   - two daemons racing on one directory: exactly one holds the lock, and the proof verifies against the survivor.
4. Daemon server, session table and watchers, idle and directory-gone exit, signal handling, log file, proxy attach with listener teardown on client close.
5. Integration tests in `tests/daemon.rs`, run on all three OSes in the existing `check` job. Each test starts a `vpn_wireguard::testing::TestPeer` in the test process and writes a real WireGuard profile for it, so the daemon runs production code with no test-only engine. <!-- Red Team: mock unreachable --> Each test gets its own runtime directory (`VPNRS_RUNTIME_DIR`, a documented override inherited by the spawned daemon) and the drop guard. Cases:
   - spawn and authenticate;
   - two concurrent connects of one profile yield one session;
   - the same name from another profiles dir is refused;
   - `Status` lists the session;
   - `Disconnect` removes it;
   - a session whose peer is stopped ends and is removed, and a new `Connect` succeeds;
   - idle exit with `VPNRS_DAEMON_IDLE_SECS=2`;
   - the daemon exits after its runtime directory is deleted;
   - the proxy listener closes when the attached client disconnects;
   - a fake daemon with the wrong secret is refused by the client;
   - two daemons with different runtime directories run at once.

## Verification

- `ak host gate -- cargo test -p vpn-cli --all-features` passes locally; CI `check` is green on Linux, macOS and Windows.
- `cargo clippy --workspace --all-features -- -D warnings`; `cargo deny check` passes (`interprocess` is `0BSD OR Apache-2.0`, both allowed).
- `grep -rn "unsafe" crates/vpn-cli crates/vpn-client/src --include=*.rs` finds only the existing Windows ACL module.
- After the test run, no `vpn-client daemon` process from the test run is left (`pgrep -f "vpn-client daemon"` on unix; `Get-Process vpn-client` on Windows, in a CI step).

## Risk

- `interprocess`'s client may not expose the security-QoS flag, or its SDDL path may differ from the research. Signal: step 1 fails. Response: stop and ask; do not fall back silently.
- An elevated and a normal shell of the same user share the daemon (user decision). If an elevated shell starts it, a medium-integrity process of that user can make an admin-token daemon read profile files that only admins can read. ADR 0010 records this as an accepted risk; it cannot be tested on hosted runners. <!-- Red Team: elevation note -->

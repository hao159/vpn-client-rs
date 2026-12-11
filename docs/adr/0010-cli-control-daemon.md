# ADR 0010: CLI control daemon

## Status

Accepted, 2026-12-10, after the M6 security review of the daemon closed ([review](../../plans/reports/security-review-261209-m6-daemon.md)). See [Result](#result).

## Context

The master prompt's target CLI (`docs/master-prompt.md:514-540`) has `connect --profile`, `status`, `disconnect --profile` and an application-scoped `proxy`. Today the `vpn-client` binary has `profiles list` and a standalone `proxy`, which holds its session only while the command runs. A session lives inside the process that made it (Mode A: no TUN device, no route or resolver change), so `status` and `disconnect` from a later command need a process that outlives `connect`.

On 2026-12-09 and 2026-12-10 the user decided that:

- the CLI uses a per-user daemon with a local control channel behind `connect`, `status`, `disconnect` and an attached `proxy`;
- the CLI handles WireGuard profiles only, so no credential prompt is relayed;
- Windows uses the `interprocess` crate with a DACL for the user SID and SYSTEM, and one daemon serves the user at any elevation level;
- the daemon proves its identity to clients with an HMAC on all three OSes;
- `proxy` goes through the daemon by default, and `proxy --foreground` keeps the standalone behaviour;
- the daemon writes a log file.

The options for each OS come from the [IPC research report](../../plans/reports/researcher-261209-2259-daemon-ipc-security.md). [ADR 0009](0009-versioning-and-releases.md) allows `unsafe` in one Windows module only.

## Decision

### Model

A per-user daemon, `vpn-client daemon` (a hidden subcommand), holds every CLI session. `connect` starts it on demand. `connect`, `status`, `disconnect` and `proxy` are clients of it over a local control channel. Sessions stay in-process (Mode A): the daemon changes no interface, route or resolver setting.

### Trust boundary

Only the same OS user may use the control channel.

- **Runtime directory.** Linux: `$XDG_RUNTIME_DIR/vpn-client`, else `/tmp/vpn-client-<uid>`. macOS: `$TMPDIR/vpn-client`. Windows: `%LOCALAPPDATA%\vpn-client\run`. `VPNRS_RUNTIME_DIR` overrides it for tests and diagnostics. A runtime-directory rule, stricter than the profile-directory rule, applies before the daemon binds and before a client connects:
  - unix: checked without following symlinks, a real directory, owned by the effective uid with no root exception, and no group or other permission bits;
  - Windows: no reparse point, owned by the user, and a DACL that grants only the user, SYSTEM and Administrators.
- **Unix transport.** A Unix socket `control.sock` in the runtime directory. The daemon closes, without a reply, any stream whose peer uid differs from its effective uid. The directory rule is the primary control; the peer-uid check is defence in depth.
- **Windows transport.** An `interprocess` named pipe `vpn-client-<user SID>-<16 hex digits of SHA-256 of the canonical runtime directory>` with the protected DACL `D:P(A;;GA;;;<user SID>)(A;;GA;;;SY)`, remote clients rejected and the first-instance flag set. Hashing the directory into the name keeps test daemons apart from a real one. The client opens the pipe with identification-only impersonation, so a process that squats the name can learn who connected but cannot act as that user.
- **Same user, any elevation.** One daemon serves the user whatever the integrity level of the shell that started it.

The design adds no `unsafe` code for the boundary itself. If an OS cannot meet this boundary without new `unsafe`, the work stops and this ADR is amended with the user.

Amendment (user decision, 2026-12-10): on Windows, `std::process::Command` starts children with handle inheritance on. So the daemon that `connect` starts kept the caller's stdout and stderr pipes open, and anything reading `connect`'s output to EOF waited for as long as the daemon ran. Stable Rust has no safe way to stop this. The CLI therefore clears the inherit flag on its own standard handles before it starts the daemon. It does this with one `SetHandleInformation` call in a new `unsafe` block in the existing `cfg(windows)` module, which stays the only module allowed `unsafe`.

### Daemon authentication

On all three OSes, the daemon proves it knows a per-daemon secret before a client sends a request.

- After taking the instance lock, the daemon writes 32 random bytes, base64-encoded, to a temporary file in the runtime directory and renames it to `daemon.secret`. It does this before it binds.
- The client reads the secret through a checked secret-file reader (the key-file rules of [ADR 0005](0005-profiles-and-credentials.md) on each OS), sends a 32-byte nonce, and requires `HMAC-SHA256(secret, "vpn-client-daemon/1" || nonce)` back, compared in constant time. The daemon writes nothing before the nonce arrives.
- A mismatch during the client's 5-second start-up window is retried, because a new daemon may still be starting. After the window it is an error that names the socket or pipe path.

On Windows this stops a process that squats the pipe name from posing as the daemon and receiving proxied traffic. On unix it is defence in depth against a forged or stale socket that a same-user process left behind.

### Secrets

No secret crosses the control channel. The daemon reads WireGuard key files itself, with the existing checks. Requests carry a profile name and a profiles directory, never key material. Interactive prompts, needed for other protocols, would be a new protocol version.

### Sessions and keys

- A session is keyed by (canonical profiles directory, profile name). Connecting a key that is already up returns its status. The same name from another directory is refused.
- A lock file per profile name in the runtime directory is held while a session lives. `proxy --foreground` takes the same lock, so a profile never runs two sessions at once, whichever profiles directory it is loaded from. The lock is per profile, not per key (user decision, 2026-12-10): two profiles that share a key file are the user's configuration choice.
- A watcher removes a session from the table when it ends (`Disconnected` or `Failed`), so a later `connect` makes a new one.

### Lifetime

- The daemon takes an exclusive lock on `daemon.lock` in the runtime directory first and holds it for its whole life. Only the lock holder may remove a stale socket or write the secret. A second daemon that cannot take the lock exits with status 0.
- On unix the spawned daemon calls `setsid()` and has null stdio. On Windows it is created with `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` and null stdio.
- The daemon exits 60 seconds after its last session ends with no client attached and no request running, on a shutdown request, on SIGTERM or Ctrl-C (after disconnecting every session), and when its runtime directory or socket disappears. It writes `daemon.pid` before anything else and also exits, dropping its sessions, when that file no longer names it: the directory was replaced and another daemon owns it (user decision, 2026-12-10). On the way out it removes only files that still belong to it. `VPNRS_DAEMON_IDLE_SECS` (1–3600) overrides the idle timeout for tests and diagnostics.
- A `proxy` listener lives in the daemon as long as the attached `proxy` command keeps its control stream open.
- The daemon logs to `daemon.log` in the runtime directory, rotated once at 1 MiB, and never logs keys, the secret or profile contents.

### CLI contract

Under [ADR 0009](0009-versioning-and-releases.md), the CLI's subcommands, flags, exit codes (0 success, 1 runtime error, 2 usage or profile error) and the JSON output of `status --json` carry the 0.x promise. `status --json` has a `schema_version`: adding a field is compatible, removing or renaming one bumps it. Human-readable output carries no promise. The control protocol between the CLI and the daemon is internal and versioned; an unknown version is refused.

### Accepted risk

A daemon started from an elevated shell holds an administrator token, and a medium-integrity process of the same user can drive it, for example to read a profile that only administrators can read. The user accepted this to keep one daemon per user (2026-12-09).

Two further risks were accepted after the security review (2026-12-10):

- **Endpoint squatting by another user** (user decision). Without `XDG_RUNTIME_DIR` the Unix runtime directory is `/tmp/vpn-client-<uid>`, and on Windows the pipe name is predictable. Another user can create either first, so the daemon refuses to start. This is denial of service only: the runtime-directory rule and the pipe checks refuse the squatted object, and nothing is exposed. The workaround is to set `VPNRS_RUNTIME_DIR` or `XDG_RUNTIME_DIR` to a private directory.
- **No read deadline after the identity proof.** A client that proves the daemon and then sends nothing holds one task. Only the same user can reach this point.

## Consequences

- `status` and `disconnect` work across commands, and many sessions share one process.
- `proxy` depends on the daemon unless `--foreground` is given; the CHANGELOG records the change.
- The library gains `#[doc(hidden)]` platform helpers (runtime-directory rule, secret-file reader, SID string) for `vpn-cli` only, with no stability promise (ADR 0009).
- The `cfg(windows)` `unsafe` module stays the only one, and its stated scope grows to cover those helpers' Windows checks, plus clearing the inherit flag on the CLI's standard handles before it starts the daemon (amendment above).
- New dependencies: `interprocess` (Windows only) and `serde_json`.

## Alternatives considered

- **Foreground-only `connect`.** Rejected: no `status` or `disconnect` from another command.
- **A SOCKS5 front end.** Rejected: a new feature that was not requested.
- **A loopback TCP control port.** Rejected: any local user can connect to it.
- **tokio named pipes with the default DACL.** Rejected: other users can read-connect, and a restrictive DACL needs `unsafe` in tokio.

## Result

M6 built the design as written, with the amendments above. Evidence:

- **Same-user boundary on all three OSes**, with a test for each refusal: see the Control daemon section of the [security model](../SECURITY_MODEL.md#control-daemon).
- **End-to-end CLI tests** for `connect`, `status [--json]`, `disconnect` and `proxy` (through the daemon and `--foreground`) pass on Linux, macOS and Windows in CI (`crates/vpn-cli/tests/cli_daemon.rs`, `daemon.rs`, `daemon_windows.rs`). A live run against the lab VM with three WireGuard peer implementations passed ([M6 interop](../reports/interop-wireguard-m6-2026-12.md)), and so did the daemon leak audit ([leak audit](../reports/leak-audit-0.1.0.md)).
- **Security review.** An agent review on 2026-12-10 found no way for another local user past the boundary. It found one Medium bug: a daemon whose runtime directory was replaced kept running beside the new one. It also found Low and Info items: in-flight requests ignored by the idle check, a lock per profile documented as per key, late profile-name checks, files left by a failed start, and the pid file mode. Each was fixed with a test, documented as accepted risk, or rejected with its source ([review](../../plans/reports/security-review-261209-m6-daemon.md)). Human review of the daemon is open in the [review scope](../security-review-scope.md).
- **Memory.** The daemon's resident set is about 5.8 MiB with one session and about 7.9 MiB with 16 ([memory profile](../reports/memory-profile-0.1.0.md#daemon-rss)).

## Amendment, 2026-12-11: OpenVPN, IPsec and the prompt relay

[ADR 0011](0011-production-openvpn-and-ipsec.md) extends the CLI to OpenVPN and IPsec profiles in M7. The control protocol moves to version 2 to relay credential prompts to the client that issued `connect` or `proxy`. The relayed answer becomes the only secret on the control channel, and the daemon keeps a relayed password for the session's life. Sessions connect through the rebinding path for every protocol.

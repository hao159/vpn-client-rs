# ADR 0005: Profiles and credentials

## Status

Accepted, 2026-12-07

## Context

The CLI and examples need named connection profiles. WireGuard profiles carry a private key and an optional preshared key. Secrets must never appear in CLI arguments (visible in process listings), environment variables (inherited by child processes, often logged), logs, error messages or git. Omnitun stores some protocol keys inline in its profile file (`docs/research/omnitun.md`), which makes the profile file itself a secret.

## Decision

- A profile is a TOML file holding public metadata only: endpoint, peer public key, addresses, allowed IPs, MTU, keepalive.
- The private key and the preshared key live in separate files referenced from the profile by path.
- On unix, key files must have mode `0600`; a looser mode is rejected at load time. Windows: see the 2026-12-09 amendment.
- Secrets are never accepted as CLI arguments or environment variables.

## Consequences

- Profiles can be shared, reviewed and committed without leaking keys.
- Users manage two or three files per profile instead of one.
- Key loading has to handle file-system races and permissions carefully; the exact checks are defined in the implementation phase.

## Amendment, 2026-12-09: Windows permission checks

Windows profiles get the same protection as unix ones, checked on the owner and the DACL:

- Every checked object (key file, PSK file, profile file, profile directory) is opened with `FILE_FLAG_OPEN_REPARSE_POINT`, and a handle that is a reparse point is refused. That includes symlinks and junctions, and also OneDrive placeholders and compressed or deduplicated files, so profiles and keys cannot live in such folders. Owner, DACL and type are read from that handle, and a file is read through it, so nothing can be swapped in between the check of a file and its read. The directory check is not tied to the later file open, and parent folders are not checked, as on unix: a principal who can write a parent folder can only point the load at another file that passes the same checks.
- The owner must be the current user, SYSTEM or Administrators. A NULL DACL is refused.
- Key and PSK files: no other principal may hold any right except reading attributes, reading the ACL and `SYNCHRONIZE`. Profile file and directory: others may read, but may not hold write, append, add-file, add-subdirectory, delete-child, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_WRITE` or `GENERIC_ALL`. Deny entries and inherit-only entries are ignored; entry types the check does not understand are refused.
- An error names the object, the offending SID and the `icacls` commands (cmd.exe syntax) that fix it. There is no bypass flag.

No maintained safe wrapper for Windows ACLs exists (`windows-acl` 0.3.0 was last released on 2021-01-11 and `windows-permissions` 0.2.4 on 2021-06-29). By user decision on 2026-12-09, one `cfg(windows)` module, `crates/vpn-client/src/profile/windows_acl.rs`, calls Microsoft's `windows-sys` and is the only module allowed `unsafe`. It only reads: the owner SID and the raw DACL bytes are copied out of the descriptor, and the rules run in safe code (`acl.rs`) that is unit-tested on every OS. Because `forbid` cannot be lifted for one module, `vpn-client-rs` sets `unsafe_code = "deny"` in its manifest and `forbid`s it in `lib.rs` on every other OS; every other crate keeps the workspace `forbid`. [ADR 0009](0009-versioning-and-releases.md) records the exception as part of the release policy.

## Alternatives considered

- Keys inline in the TOML profile: one file, but the whole profile becomes secret and is easy to leak.
- Keys in environment variables or CLI arguments: leak through process listings, shell history and child processes.
- OS keychains: platform-specific; can be added later behind the same file-reference boundary.

## Amendment, 2026-12-09: owners and key paths

Profiles may be written by someone else, so neither a profile's author nor a writer of a parent folder is trusted. By user decision on 2026-12-09:

- On unix, the profile directory, the profile file and the key files must be owned by the current user or root, so another user cannot substitute a profile of their own that passes the permission checks. The profile file is checked and read through one handle.
- On Windows, a key path must be a drive path or relative. UNC, device, `\\?\` and NT `\??\` paths, and joined paths that resolve to a device, are refused before any file system call, because opening one sends the user's credentials to a remote host or lets a named-pipe server impersonate the client. Key files are then touched only through the checked open, at identification-level impersonation. Local absolute paths and `..` remain allowed on every OS. A symlink in an intermediate folder can still lead a drive path to a share; creating one needs Developer Mode or the symlink privilege, and this is a known limit.
- A profile over 64 KiB and a key file over 127 bytes are refused.

## Amendment, 2026-12-11: OpenVPN and IPsec profiles

M7 extends these rules to OpenVPN and IPsec profiles ([ADR 0011](0011-production-openvpn-and-ipsec.md)). A client key, a static tls-crypt or tls-auth key and a password are secrets: each lives in its own file under the key-file rules above. A CA or client certificate is public and follows the profile-file rules. A profile without a password file is prompted for the password. `.ovpn` files are only imported into this format; the runtime never reads them.

## Amendment, 2026-12-23: password files stay in the profiles directory

A password file takes any line of text, and OpenVPN sends it to the server the profile names. A profile from someone else could so name a file such as an access token of the user. By user decision on 2026-12-23, a file named by `password_file`, `psk_file` or `ppp_password_file` must lie inside the profiles directory, in every protocol: a relative path, or an absolute one below the directory, without `..`. The check comes before the file is opened. It resolves links in both paths, so a linked folder does not lead outside; a link in place of the file itself is refused as before.

- **Opting out** is the caller's: `Profile::allow_outside_secrets`, or `--allow-outside-secrets` of `connect` and `proxy`. A key in the profile would let its author opt out.
- **Keys** may still lie elsewhere: private keys, OpenVPN static keys and WireGuard's `preshared_key_file`. They must parse as a key, and they are never sent.
- **Breaking:** a profile whose password file lies elsewhere stops loading, with a message that names both ways out.
- **Not covered:** a profile can name a password file of another profile in the same directory.

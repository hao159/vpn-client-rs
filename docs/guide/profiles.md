# Profiles

A profile is a TOML file `<name>.toml` in a profiles directory. Profiles describe WireGuard tunnels only: OpenVPN, IPsec and Fortinet SSL VPN are reachable through the library's `ConnectConfig`, not through profile files ([`profile.rs`](../../crates/vpn-client/src/profile.rs), [ADR 0005](../adr/0005-profiles-and-credentials.md)). Keys are never written inline; they live in separate key files that the profile references by path.

## Where profiles live

| OS | Default profiles directory |
| --- | --- |
| Linux, macOS | `$XDG_CONFIG_HOME/vpn-client/profiles` when `XDG_CONFIG_HOME` is an absolute path, else `$HOME/.config/vpn-client/profiles` |
| Windows | `%APPDATA%\vpn-client\profiles` |

The CLI's global `--profiles-dir <PATH>` and the library's `Profile::load(dir, name)` take any other directory ([`Profile::default_dir`](../../crates/vpn-client/src/profile.rs)).

A profile name is 1 to 64 characters of `A-Z a-z 0-9 _ -`. `vpn-client profiles list` prints the names of the `*.toml` files in the directory, sorted (`cli_profiles_list_sorted` in [`crates/vpn-cli/tests/cli.rs`](../../crates/vpn-cli/tests/cli.rs)).

## Example

```toml
# company.toml
protocol = "wireguard"

[wireguard]
private_key_file = "company.key"     # relative to the profiles directory
addresses = ["10.99.0.2/32"]
dns = ["10.99.0.1"]                  # optional: used only by Session::resolve
mtu = 1420                           # optional

[wireguard.peer]
public_key = "<peer public key, base64>"
preshared_key_file = "company.psk"   # optional
endpoint = "vpn.example.com:51820"
allowed_ips = ["10.99.0.0/24"]
persistent_keepalive = 25            # optional
```

This project does not generate keys. One way is `wg genkey | tee company.key | wg pubkey` from wireguard-tools (then `chmod 600 company.key`); give the public key it prints to the peer's administrator.

## Fields

Unknown fields are refused, so a typo is an error rather than a silently ignored setting. Field rules come from [`profile.rs`](../../crates/vpn-client/src/profile.rs) and `WireGuardConfig::validate` in [`crates/vpn-wireguard/src/config.rs`](../../crates/vpn-wireguard/src/config.rs).

| Field | Required | Meaning |
| --- | --- | --- |
| `protocol` | yes | Must be `"wireguard"`. Any other value is `unsupported protocol`. |
| `[wireguard]` | yes | The interface table; missing it is `missing [wireguard] table`. |
| `private_key_file` | yes | Path to a file holding the base64 private key (one 44-character line). |
| `addresses` | yes | Tunnel addresses in CIDR form: at least one, at most one IPv4 and one IPv6 network. |
| `dns` | no | DNS servers inside the tunnel, used only by `Session::resolve` in the library. The CLI does not resolve names: `proxy --remote` takes an IP address. Nothing changes the host's DNS settings. |
| `mtu` | no | Tunnel MTU, 1280 to 1500; default 1420. |
| `[wireguard.peer]` | yes | The one peer. Several peers are not supported ([PROTOCOL_MATRIX](../PROTOCOL_MATRIX.md#feature-matrix-wireguard)). |
| `public_key` | yes | The peer's base64 public key. This is public, so it is inline. |
| `preshared_key_file` | no | Path to a file holding the base64 preshared key. |
| `endpoint` | yes | The peer's UDP address as `host:port`. A host name is resolved by the operating system's resolver, outside the tunnel. |
| `allowed_ips` | yes | Networks routed to the peer and accepted from it; at least one. Traffic to other addresses is not sent; packets from other sources are dropped. |
| `persistent_keepalive` | no | Seconds between keepalives when idle; off when absent. |

Relative key paths resolve against the profiles directory, not the working directory. Absolute paths are used as written. On Windows, a key path must be a drive path (`C:\...`) or relative: network (`\\server\share`), device, `\\?\` and `\??\` paths are refused before any file is opened, because a profile written by someone else must not make the client send your credentials to a share or a pipe.

## File permission rules

The client checks every file it reads before it trusts it ([SECURITY_MODEL](../SECURITY_MODEL.md), "Key file tampering or disclosure"). Every OS: a profile over 64 KiB and a key file over 127 bytes are refused before parsing, and key files must be regular files, not symlinks.

### Linux and macOS

| Object | Rule | Fix |
| --- | --- | --- |
| Profiles directory | Owned by you or root; not writable by group or others | `chmod go-w <dir>` |
| Profile file | A regular file owned by you or root; not writable by group or others | `chmod go-w <file>` |
| Key and preshared key files | Owned by you or root; no group or other permission bits (mode 0600) | `chmod 600 <file>` |

Tests: `profile_rejects_world_readable_key`, `profile_rejects_world_readable_psk`, `profile_rejects_symlinked_key`, `profile_rejects_fifo_key`, `profile_rejects_group_writable_dir`, `profile_rejects_oversized_profile` and `profile_rejects_oversized_key_file` in [`crates/vpn-client/tests/profile.rs`](../../crates/vpn-client/tests/profile.rs).

### Windows

Each object is opened without following reparse points and checked through that handle ([`acl.rs`](../../crates/vpn-client/src/profile/acl.rs), [`windows_acl.rs`](../../crates/vpn-client/src/profile/windows_acl.rs)):

- the owner must be you, SYSTEM or Administrators, and a NULL DACL is refused;
- key files: no other principal may hold any right beyond reading attributes and the ACL;
- the profile file and directory: others may read and list them, but not write, add or delete entries, delete, or change the ACL or owner;
- symlinks, junctions and other reparse points are refused (cloud-synced, compressed and deduplicated files are reparse points too, so keep profiles out of OneDrive folders);
- a key file that another process holds open for writing is refused.

These checks run in CI on `windows-latest` (the `windows_*` tests listed in SECURITY_MODEL).

## What a refusal means

A refusal names the file and the fix, and never prints file contents. The CLI prints it as `error: profile error: ...` and exits with status 2. Messages seen on Linux:

```text
$ vpn-client connect --profile corp
error: profile error: /home/me/.config/vpn-client/profiles/corp.toml must not be writable by group/others (chmod go-w)
$ vpn-client connect --profile corp
error: profile error: key file /home/me/.config/vpn-client/profiles/corp.key must not be readable by group/others (chmod 600)
$ vpn-client connect --profile corp
error: profile error: /home/me/.config/vpn-client/profiles must not be writable by group/others (chmod go-w)
$ vpn-client connect --profile 'bad name'
error: invalid value 'bad name' for '--profile <NAME>': invalid profile name "bad name" (allowed: 1-64 of A-Z a-z 0-9 _ -)
```

| Message contains | Meaning |
| --- | --- |
| `must not be writable by group/others` | The profile file or directory mode is too open. |
| `must not be readable by group/others` | A key file is not mode 0600. |
| `must be owned by you or root` | Another user owns the file; they could replace it. |
| `must not be a symlink` / `must be a regular file` | Point the profile at the real file. |
| `is not a valid base64 32-byte key` | The key file does not hold one WireGuard key. |
| `parse error at byte A..B` | The TOML does not parse or has an unknown field; the bytes locate it. |
| `invalid profile <name>: invalid configuration: ...` (for example `mtu 9000 outside 1280..=1500`) | A field breaks a rule in the table above. |
| Windows: `only you, SYSTEM and Administrators may access it (cmd.exe: icacls ...)` | The DACL grants someone else; the message gives the `icacls` command that fixes it. |

A profile name with no file (`nosuch.toml: No such file or directory`) is an I/O error and exits with status 1.

---

Checked on Linux at commit `ff62b37` with `vpn-client` built from source: the refusals above were produced by changing the modes and fields of a test profile (paths shortened to `/home/me`). The `wg` command was not run.

# Security audit: CLI daemon, profiles, supply chain

Date 2026-12-23, commit `9f2d662`. Read-only: source, vendored dependency source and local git objects were read. Nothing was built, run or sent to a network host. This is an AI review, not a professional audit.

Result: no Critical or High finding. One Medium (F1) and two Low (F2, F3), all new. The control channel holds against another local user on the paths traced.

## Findings

### F1 (Medium): a hostile profile can send a secret file of the user to its own server

- **Where:** `crates/vpn-client/src/profile.rs`, `key_path` (unix branch: `dir.join(file)`); `crates/vpn-client/src/profile/openvpn.rs`, `connect_config`, `user_auth.password_file`; `crates/vpn-client/src/profile/files.rs:134` (`password_text`) and `:206` (`read_private_file`). `psk_file` and the `password_file` of IPsec, SSTP and L2TP use the same path code.
- **Attacker:** the author of a TOML profile. ADR 0005 (amendment of 2026-12-09) says a profile's author is not trusted.
- **Steps:**
  1. The attacker owns `vpn.attacker.example` and has a certificate for it with that common name from a public CA.
  2. The attacker gives the victim one file, with no key files:
     ```toml
     protocol = "openvpn"
     [openvpn]
     remotes = ["vpn.attacker.example:1194"]
     ca_file = "/etc/ssl/certs/ISRG_Root_X1.pem"
     verify_x509_name = "vpn.attacker.example"
     [openvpn.user_auth]
     username = "x"
     password_file = "/home/victim/.vault-token"
     ```
     `../` paths work too. `insecure_any_server_name = true` removes the need for a matching name.
  3. The victim saves it in the profiles directory and runs `vpn-client connect`.
- **Trace:** `key_path` joins, and an absolute path replaces the directory. `read_private_file` accepts the file because it is what the rule asks for: owned by the user, mode 0600, regular. `password_text` accepts one UTF-8 line of up to 127 bytes. `ca_file` follows the public-file rule, so the root-owned system file passes. `OpenVpnConfig::validate` passes because a name is set. After TLS verifies the attacker's own certificate, key method 2 carries the password in clear inside that TLS session (`crates/vpn-openvpn/src/control/user_auth.rs`, `strings`). No message names the file that was read.
- **Impact:** disclosure of any owner-only file with one line of up to 127 bytes: a Vault token, a one-entry `.pgpass` or `.git-credentials`, a token file, the password file of another profile. Over IPsec, SSTP and L2TP the attacker gets an MS-CHAPv2 exchange or a PSK proof instead, which allows offline guessing only.
- **Confidence:** confirmed by trace; not run.
- **Not already accepted:** ADR 0005 allows absolute and `..` paths, but was decided when a profile could only name WireGuard keys, which are never sent. Password files came two days later. The security model covers this attack for `.ovpn` import only, and the importer does refuse such paths. The risk register does not list it.
- **Fix, a decision for the owner** because it narrows a recorded decision:
  1. Recommended: `password_file` and `psk_file` must resolve inside the profiles directory; an application or CLI option allows others. Breaks profiles that point elsewhere.
  2. Keep the paths, but have the CLI show the file and the server and ask before the first use of an outside file. Library callers stay exposed unless they get a similar hook.
  3. Accept it, and state in `profiles.md` and the security model that a profile from someone else can send any one-line secret file to its server.
- **Regression test:** for each protocol, a profile whose `password_file` or `psk_file` is absolute or has `..` and names a valid 0600 file outside the directory is refused before the file is opened (a recording `FileReader` in `connect_config_with` sees no call). A file beside the profile still loads.

### F2 (Low): macOS access control lists are not seen by the file checks

- **Where:** `crates/vpn-client/src/profile/files.rs:266`; `check_unix_owner_and_mode` in `profile.rs`; `runtime_dir_refusal` in `crates/vpn-client/src/platform.rs`. All look at the owner and mode bits only.
- **Steps:** a key, password or profile directory on macOS carries an extended ACL, usually inherited from a shared folder, that lets another user read or write. The mode still shows 0600 or 0700. The client accepts it, and the other user reads the key or replaces the profile. An attacker cannot add such an entry without existing rights, so this needs a careless setup.
- **Impact:** the promise "readable by its owner only" does not hold there. Windows checks the DACL. Linux POSIX ACLs are covered, because their mask appears in the group bits.
- **Confidence:** the missing check is confirmed by reading; the macOS behaviour is from knowledge of the OS, not tested.
- **Fix:** refuse files and directories with an extended ACL that allows anyone else, or document the limit. Reading the ACL needs FFI, which ADR 0009 restricts, so documenting may be the proportionate choice.
- **Regression test (macOS CI):** `chmod +a "everyone allow read" key` on a 0600 key, then expect a refusal.

### F3 (Low): CI does not notice a smoltcp revision that is not upstream

- **Where:** `deny.toml`, `[sources] allow-git`; `.github/workflows/fuzz.yml`, step "smoltcp patch matches the root"; `Cargo.toml`, `[patch.crates-io]`.
- **Steps:** an attacker pushes a commit to a fork of smoltcp, then opens a pull request here that "updates" the revision in `Cargo.toml`, `fuzz/Cargo.toml` and both lock files. GitHub serves fork commits through the parent repository's URL, so the URL still reads `smoltcp-rs/smoltcp`. cargo-deny checks the URL only, and the fuzz step only checks that both revisions are equal.
- **Impact:** if a reviewer trusts the URL, attacker code runs in the build and in the TCP stack. A human must merge it, hence Low.
- **Confidence:** the missing check is confirmed; that cargo fetches such a commit is plausible, not tested.
- **The current revision looks genuine:** `7de3776` in the local cargo cache is a merge of pull request #1255 with committer GitHub and a signature block. The signature was not verified.
- **Fix:** a CI step that asks GitHub whether the revision is an ancestor of smoltcp `main`. The same applies when an action's pinned SHA changes.
- **Regression test:** run that step once with the SHA of a fork commit and expect failure.

## Known and already accepted

| Item | Where recorded |
| --- | --- |
| KNOWN: the loopback proxy has no authentication; other local users and browser pages (cross-site requests, DNS rebinding) can use it. It forwards raw TCP to one fixed address, so whatever Host or Origin check exists is the inner server's | Security model, `cli.md` |
| KNOWN: idle connections can hold every proxy permit; no `SO_EXCLUSIVEADDRUSE` on Windows | Security model |
| KNOWN: another user can create `/tmp/vpn-client-<uid>` or the pipe name first and stop the daemon from starting | ADR 0010 |
| KNOWN: a daemon started elevated on Windows can be driven by the user's normal processes. Its files are also in a folder those processes can write, which is the same boundary | ADR 0010 |
| KNOWN: no read deadline after the identity proof (same user only) | ADR 0010 |
| KNOWN: a writer of a parent folder can point a load at another file that passes the checks | ADR 0005 |
| KNOWN: an intermediate symlink can lead a Windows path to a share | Security model |
| KNOWN: serde_json and rpassword leave unwiped copies of a prompt answer | Security model |
| KNOWN: an imported `.ovpn` can take the username from a file beside it | Security model |
| KNOWN: three open smoltcp defects | Risk register A10 |

## Verified as sound

| Property | Evidence |
| --- | --- |
| Unix control channel: directory checked with `lstat`, owned by the effective user, no group or other bits, checked by daemon and client; socket 0600; peer uid must match, root refused | `platform.rs` `check_runtime_dir`; `daemon/transport.rs` `prepare_runtime_dir`, `bind`, `accept`; `control.rs` `open` |
| Windows pipe: protected DACL for user and SYSTEM, first-instance flag, remote clients rejected, later instances reuse the same options, handle not inheritable | `transport.rs` `bind`; `interprocess` 2.4.11 `listener/create_instance.rs`, `listener/options.rs`, `tokio/listener.rs` |
| Identity proof: fresh 32-byte nonce, HMAC-SHA256 with a context, constant-time check, request sent only afterwards. Another user cannot relay it: they cannot open the real pipe or socket, and a squatted pipe name stops the daemon from binding | `daemon/auth.rs` `prove`, `challenge`; `control.rs` `open` |
| A replaced runtime directory no longer leaves two daemons deleting each other's files | `daemon/mod.rs` `owns_dir`, `remove_own_files` |
| Frames: length checked against 64 KiB before allocation; malformed prompt replies are reported with a fixed text | `daemon/protocol.rs` `read_frame_rest`; `control.rs` `take_frame` |
| Prompts go only to the stream that started the connect; labels and server names are reduced to printable ASCII; answers are never logged; a kept password answers only its own label in its own session | `daemon/prompt_relay.rs`; `control.rs` `prompt_text` |
| Daemon start: path from `current_exe`, no shell, no secret in arguments or added environment, null stdio, standard handles not inherited on Windows | `control.rs` `spawn_daemon`; `session_cmds.rs` `spawn` |
| Proxy: loopback checked in the CLI and again in the daemon; target is a numeric address, so no name resolves outside the tunnel; relays connect only through the session; connections bounded. There is no SOCKS or HTTP parser, so no Host, CONNECT or header handling to attack | `vpn-client/src/proxy.rs`; `relay.rs`; `mod.rs` `proxy_attach` |
| Secret files on unix: no symlink, `O_NOFOLLOW` and `O_NONBLOCK`, inode compared after opening, owner and mode read from the handle, size limits, no reallocation | `profile/files.rs` `read_private_file` |
| Windows files: opened without following reparse points, no writer sharing, owner and DACL read from the same handle; NULL DACL and unknown entry types refused | `profile/windows_acl.rs` `open_checked`; `profile/acl.rs` |
| Profile writes: name checks, private staging directory, 0600 at creation, `hard_link` without `--force`, profile placed last, directory rule checked first | `profile/write.rs` |
| Import: only files directly beside the `.ovpn`; control characters refused; opened relative to directory handles on unix | `profile/ovpn.rs` `relative_path`; `vpn-cli/src/profiles.rs` `open_below` |
| Unknown profile keys are refused at every level; `accept_new_address` is refused for WireGuard; mixed authentication fields are refused | `profile.rs` `profile_file!`; `ppp.rs`; `ipsec.rs`; `vpn-ipsec/src/config.rs` `validate_client_auth` |
| Workflows: only `contents: read`; no `secrets.`, `pull_request_target` or `workflow_run` trigger; every action pinned to a commit; pull requests run on hosted runners; privileged Docker labs do not run for pull requests | `.github/workflows/*` |
| Lock files: every registry package has a checksum; the only git source is smoltcp | `Cargo.lock`, `fuzz/Cargo.lock` |
| Downloads: the SoftEther archive and the Debian guest image are checked against pinned hashes. Exception: `routeros/reference/Dockerfile` uses `debian:trixie-slim` without a digest (lab only) | `scripts/interop` |

**The `unsafe` code** (`windows_acl.rs`, every block read): pointers from `GetSecurityInfo` are copied before the descriptor is freed; the ACL length comes from its own header; the `TOKEN_USER` buffer is 8-byte aligned and outlives the read; handles and memory are freed once; the null standard handle is skipped. No unsoundness found. The SID buffer in `well_known_sid` is a byte array without the 4-byte alignment of a SID; harmless on x64 and ARM64, and easy to align.

**The smoltcp patch for consumers:** all 13 crates are `publish = false`, so none can be uploaded by accident. A git dependency does not inherit `[patch]`. A consumer who forgets it gets smoltcp from crates.io, where `set_min_rto` does not exist per the comment in `Cargo.toml`, and `vpn-netstack/src/tcp.rs:44` calls it unconditionally. The build should then fail rather than run on another TCP stack. `install.md` documents the needed entry. Not compiled here.

## Not covered

- Nothing was executed: no proof of concept, no Windows or macOS run, no CI run.
- `ovpn.rs` beyond its path handling, and the protocol engines beyond what F1 needed.
- Lab scripts were searched for downloads, temporary files and secrets handling, not read line by line. The dependencies were not audited.
- GitHub settings (branch protection, required checks, fork approval) are not in the repository.
- Whether the crate names are free on crates.io. If a stranger registers `vpn-client-rs`, `cargo add vpn-client-rs` would fetch their code.

## Question for the owner

F1: which of the three options?

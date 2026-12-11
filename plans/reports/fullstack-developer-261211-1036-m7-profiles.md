# Profiles for OpenVPN and IPsec: implementation report

## Phase Implementation Report

### Executed Phase
- Phase: phase-08-profiles-for-openvpn-and-ipsec
- Plan: plans/261211-1127-m7-production-openvpn-ipsec
- Status: completed (offline); the Windows ACL tests for the new file kinds run in CI only

### Outcome

TOML profiles load OpenVPN (`protocol = "openvpn"`) and IPsec (`protocol = "ipsec"`)
connections. Every secret (client key, tls-crypt/tls-auth static key, password) lives in
its own file under the key-file rules; certificates follow the profile-file rules; each
kind has its own size limit. A profile without a password file prompts for the
password. `IpsecConfig` takes the gateway as a `host:port` string resolved per attempt
and an optional password. A hidden `write_profile` writer for the importer, the
`vpn-cli` protocol features, and fuzz seeds for both protocols are in place.

### Files Modified

Crate `vpn-ipsec` (password and gateway contract):
- `src/config.rs`: `gateway: String` with `host:port` validation, `eap_password:
  Option<EapPassword>` (empty refused, `None` prompts), `needs_prompter()` true for a
  missing password or `OtpMode::Append`, doc on what makes `Default` invalid.
- `src/engine.rs`: password prompt (`PromptRequest::Secret`) then OTP prompt, both before
  any IKE traffic; per-attempt resolution (`resolve`, first IPv4 address else first
  address) inside the deadline and cancellation.
- `src/handshake.rs`: `AuthSession::new` takes the password beside the OTP;
  `establish`/`establish_with` take the resolved gateway; `Interactive.password`.
- `src/lib.rs` (live helper resolves too), `src/testing/{builders,fuzz}.rs`,
  `src/engine/tests.rs` (7 new tests), `src/handshake/tests.rs`,
  `tests/live_ipsec_steps.rs`.

Crate `vpn-client-rs`:
- `src/profile.rs`: two-step parse (`protocol` first, then a per-protocol file type with
  `deny_unknown_fields`); `ProfileSection` enum; `into_connect_config` under
  `any(wireguard, openvpn, ipsec)`; `key_path` un-gated; a `FileReader` seam keyed by
  `FileKind`; `windows_refusal_as` so refusals say "password file"/"certificate file".
- `src/profile/files.rs` (new): `FileKind` (limits: WireGuard key 127 B, certificate
  64 KiB, private key 16 KiB, static key 4 KiB, password max + line ending),
  `read_named_file`, `read_public_file`, `password_text`, and the moved
  `read_private_file`.
- `src/profile/openvpn.rs`, `src/profile/ipsec.rs` (new): sections (`Serialize` +
  `Deserialize`, `deny_unknown_fields`, `#[doc(hidden)] pub`) and conversion with
  field-named errors.
- `src/profile/write.rs` (new): `write_profile(dir, name, section, secrets, force)` and
  `NewFile` (redacted `Debug`).
- `src/lib.rs`: hidden exports; re-exports `ControlAuthConfig`, `StaticKey`,
  `TlsAuthDigest`. `src/client.rs`: IPsec `Debug` shows `<prompt>` for a missing
  password. `src/testing/fuzz.rs`: reader per kind, five new seeds, seed-replay test.
- Tests: `tests/profile.rs` (unknown protocol now `pptp`, feature-off and foreign-table
  cases), `tests/profile_protocols.rs` (new, 26 tests), `tests/data/` (fixture CA,
  client certificate and key, static key), `tests/live_ipsec.rs`.

Other: `crates/vpn-cli/Cargo.toml` (features `openvpn`, `ipsec`, default on),
`.github/workflows/ci.yml` (`cargo build -p vpn-cli --no-default-features`),
`fuzz/Cargo.toml` (+`openvpn`, `ipsec`), `fuzz/Cargo.lock`, `fuzz/corpus/profile_toml`
(regenerated and minimized), `docs/guide/profiles.md`, `docs/guide/README.md`,
`docs/PROTOCOL_MATRIX.md`, `docs/SECURITY_MODEL.md`, `CHANGELOG.md`.

### Tasks Completed
- [x] Step 1: shared helpers un-gated, WireGuard unchanged; its own commit with the
  existing profile tests passing unchanged.
- [x] Step 2: OpenVPN and IPsec sections, file reads, the pinning rule; host names stay
  strings.
- [x] Step 3: one-line password files; empty, NUL, multi-line, non-UTF-8 and over
  127/255 bytes refused.
- [x] Step 4: IPsec password contract and prompting: prompt, dismiss, no prompter
  (`Rejected`), password-then-OTP order, empty entered password.
- [x] Step 5: writer with round-trip tests (OpenVPN, IPsec), modes 0600/0644, refusal
  without `force`, nothing left after a failed write.
- [x] Step 6: `vpn-cli` and fuzz features; seed replay reaches a valid OpenVPN and IPsec
  configuration.
- [x] Step 7: errors name the file and the rule; tests assert no password, PEM or key
  text in `Display` or `Debug`.

### Tests Status
- `ak host gate -- cargo test --workspace --all-features`: pass.
- `cargo test -p vpn-client-rs --test profile` (default features): pass, including the
  feature-off case.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo fmt
  --all --check`: pass. `cargo clippy -p vpn-client-rs --no-default-features` with
  `mock`, `ipsec`, `openvpn`, `wireguard`: no warnings from this crate.
- `cargo build -p vpn-cli` with and without default features: pass.
- `fuzz/`: `cargo build --bins` pass; `cargo fuzz cmin profile_toml` over the new seeds.
- `RUSTDOCFLAGS=-D warnings cargo doc -p vpn-client-rs -p vpn-ipsec --all-features`:
  pass (run with `ak host gate --min-free-gb 15,/tmp=1`, the disk floor held at
  ~20 GB free while the CPU was idle).
- Windows: not compiled locally (`ring` needs an MSVC compiler); the Windows writer and
  ACL tests run in CI.

### Issues Encountered / Deviations
- The new OpenVPN/IPsec integration tests are in `tests/profile_protocols.rs` rather than
  `tests/profile.rs`, which requires the `wireguard` feature; WireGuard-side cases were
  added to `tests/profile.rs`.
- "Absolute, `..` and UNC" paths: per ADR 0005 key-path rules, absolute and `..` paths
  are accepted and tested as such; UNC and device paths are refused on Windows.
- "The wrong owner" for the new files is enforced through the shared
  `check_unix_owner`, covered by its unit test; an integration test needs another uid.
- The IPsec section also maps `fortigate_compat` and `push_wait_secs`, so every
  `IpsecConfig` field is reachable from a profile.
- IPsec resolution prefers the first IPv4 address: `localhost` resolves to `::1` first,
  and the tunnel is IPv4 only.
- On Windows the writer restricts its staging directory with `icacls` (no new `unsafe`);
  files inherit the owner-only DACL. With `force`, a failure part-way can leave files
  already replaced in their new version (documented on `write_profile`).
- `fuzz/Cargo.lock` gains `rustix`/`linux-raw-sys`: `vpn-client-rs` already depended on
  them, the fuzz lock was stale; kept because every fuzz build re-adds them.

### Next Steps
- The IPsec engine does not emit `SessionEvent::RemoteSelected` yet; the phase file does
  not assign it, so it is left for the daemon phase.
- `vpn-openvpn/src/data.rs:112` `DataChannel::new` is dead outside tests, so `cargo
  build -p vpn-cli` (now with OpenVPN by default) prints one warning; the fix
  (`#[cfg(any(test, feature = "testing"))]`) belongs to the OpenVPN engine.
- The importer can use `write_profile`, `ProfileSection` and the section types.

### Review fixes
- **Build blocker.** `client.key` and `tls.key` were excluded by `*.key` in `.gitignore`, so CI could not build.
  - `vpn_client::testing::pki` now generates the CA, the client certificate and key (rcgen with ring), and a static key (OS RNG). Generation happens once per process in a `OnceLock`, behind the `testing` feature.
  - The tests and the profile fuzz harness use it, and `crates/vpn-client/tests/data/` is gone. `profile_protocols` requires `testing`.
  - The `profile_toml` corpus seeds this branch added hold profile text only and name files the harness supplies; `git grep` finds no PEM block in them.
  - The one static key in a corpus is `fuzz/corpus/openvpn_static_key/52a2a0fa…`, from the already-merged commit 8f00a82, so it is outside this branch.
  - `git clean -ndX crates fuzz/corpus fuzz/fuzz_targets docs` lists nothing.
- **No-clobber writes.** Without `force`, files are placed with `hard_link` and the staged name is then removed. EEXIST fails and rolls back what this call placed. `force` still renames. Windows uses `hard_link` too (no `unsafe` `MoveFileExW`).
  - Test: `placing_without_replace_never_touches_an_existing_file` creates the target after the check.
  - A file system without hard links (FAT, some shares) fails a non-forced write. `force` still works there.
- **CLI prompting.** `vpn_cli::daemon::load_connect_config` refuses a configuration that `needs_prompter()`, so `connect` and `proxy` print "profile <name> needs a password_file (or a one-time code), and vpn-client cannot prompt yet".
  - It is a profile error, so it exits with code 2.
  - The guide quotes it and the library's own refusal.
  - Test: `a_profile_that_needs_a_prompt_is_refused_with_what_to_change`.
- **Stale staging.** `write_profile` first removes `.vpn-client-write-*` directories that are at least ten minutes old and owned by the current user.
  - On unix that means the euid. On Windows it means the runtime-directory ACL rule, which also refuses reparse points.
  - Symlinks are not followed.
  - Tests cover a fresh directory being kept, an old one swept, other entries kept, and a symlink not followed.
- **Windows ACEs.** Each staged file gets `icacls /inheritance:r /grant:r *SID:F` before placement, and the DACL moves with the file. icacls errors now include stderr. This path is verified by CI only.
- **File names.** `.toml` and duplicate checks ignore case. On every OS, CON/PRN/AUX/NUL/COM1-9/LPT1-9 (with any extension) and a trailing dot are refused, so a profile stays portable. A trailing space was already outside the allowed characters.
- **Field names.** OpenVPN `ca:`, `client certificate:` and `client key:` validation errors are renamed to `ca_file:`, `cert_file:` and `key_file:` at the profile layer. The engine messages are unchanged.
  - Test: `unreadable_certificates_and_keys_are_named_by_their_profile_field`.
- **Checks:**
  - vpn-client tests (`--all-features`, lib plus profile tests) and all vpn-cli tests pass.
  - Workspace clippy `--all-targets --all-features -D warnings` is clean, as is clippy for vpn-client-rs with `testing,mock`.
  - fmt, `cargo build -p vpn-cli --no-default-features` and the fuzz `cargo build --bins` are clean.
  - Heavy commands ran through `ak host gate --min-free-gb 15,/tmp=1`, because the gate held only on the disk floor (about 19-21 GB free) while the CPU was idle.

Status: DONE_WITH_CONCERNS
Summary: OpenVPN and IPsec profiles load with secrets in checked files, the IPsec password and gateway contract changed, and the writer, CLI features and fuzz seeds are in place.
Concerns/Blockers: Windows code paths (icacls staging and per-file ACLs, the ACL-checked staging sweep, ACL refusals for the new kinds) are verified only by CI. A non-forced write needs hard-link support from the profiles file system.

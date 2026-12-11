# .ovpn import: implementation report

## Phase Implementation Report

### Executed Phase
- Phase: phase-09-ovpn-import
- Plan: plans/261211-1127-m7-production-openvpn-ipsec
- Status: completed

### Outcome

`vpn-client profiles import <file.ovpn> --name <name> [--force] [--username <user>]
[--insecure-any-server-name]` writes an OpenVPN TOML profile and its owner-only files
through `write_profile`. The runtime still loads only TOML. Every directive is
accepted, ignored with a warning, or refused by name with its line (exit code 2);
messages never quote a value or an inline block. The import is checked by building the
connect configuration from the in-memory files exactly as `Profile::load` would, so a
written profile loads.

### Files Modified

- `crates/vpn-client/src/profile/ovpn.rs` (new, about 1,050 lines after rustfmt): tokenizer (BOM, CRLF,
  quotes, escapes, comments at word starts, `--` prefix, 16-word limit, inline blocks
  collected into one exact-size zeroized buffer), directive table, file-path check,
  conversion to `OpenVpnSection`, and the load check. `#[doc(hidden)] pub`, exported as
  `vpn_client::ovpn` under the `openvpn` feature.
- `crates/vpn-client/src/profile/ovpn/tests.rs` (new): 23 unit tests, one or more per
  directive group.
- `crates/vpn-client/src/profile.rs`, `src/lib.rs`: module and re-export.
  `profile/openvpn.rs` (`parse_digest` to `pub(super)`) and `profile/write.rs`
  (`DEVICE_NAMES` to `pub(super)`): visibility only, to reuse them.
- `crates/vpn-client/src/testing/fuzz.rs`: `ovpn_import` entry (`ovpn NUL file NUL ...`,
  generated PKI when parts run out), three seeds, seed-replay tests.
- `crates/vpn-cli/src/profiles.rs`: the `import` handler (bounded reads, symlink walk,
  directory creation with mode 0700, password note). `src/main.rs`: `Import` variant
  behind the `openvpn` feature; `profiles` help now says "List and import".
- `crates/vpn-cli/tests/import.rs` (new, 10 tests) and
  `crates/vpn-cli/tests/fixtures/ovpn/` (9 fixtures, no key material: PEM placeholders
  are filled with run-time PKI). `tests/cli.rs`: the import help block must be quoted.
- `fuzz/fuzz_targets/ovpn_import.rs`, `fuzz/Cargo.toml` `[[bin]]`,
  `fuzz/corpus/ovpn_import/` (3 seeds, no PEM). `fuzz/Cargo.lock` unchanged.
- `docs/guide/cli.md`, `docs/guide/profiles.md` (directive table, path and password
  rules), `docs/PROTOCOL_MATRIX.md`, `CHANGELOG.md`.

### Tasks Completed
- [x] Step 1: tokenizer and directive table with tests; errors name the line and the
  directive. A directive name is quoted only when it looks like one (lowercase,
  digits, `-`, at most 40 bytes), so a pasted key line is reported as "an unrecognized
  directive".
- [x] Step 2: paths are checked lexically on every OS before any read (absolute, UNC,
  `..`, drive or stream `:`, control characters, Windows device names; `/` and `\` both
  separate). The CLI refuses a symlink on any component and a non-regular file, and
  lists each file it reads on stderr.
- [x] Step 3: `auth-user-pass <file>` and `<auth-user-pass>` give the first line only;
  the profile has no `password_file`; stderr explains how to add one. `auth-nocache`
  accepted; the guide states the in-memory, zeroized lifetime of a prompted password.
- [x] Step 4: `auth-user-pass` without `verify-x509-name <name> name` is refused unless
  `--insecure-any-server-name`, which sets the flag.
- [x] Step 5: files `<name>.ca.crt`, `.crt`, `.key`, `.tc.key`, `.ta.key` through
  `write_profile`; no `cert`/`key` gives a profile without them.
- [x] Step 6: `an_imported_profile_matches_its_hand_written_equivalent` loads both with
  `Profile::load` and compares the `OpenVpnConfig`s (Debug, plus key file bytes since
  Debug redacts keys).

### Tests Status
- `ak host gate -- cargo test --workspace --all-features`: pass (run before the docs
  edits; `cargo test -p vpn-cli` re-run after them: pass, including
  `cli_help_matches_guide`).
- `cargo test -p vpn-client-rs --all-features --lib ovpn`: 23 + 2 fuzz-seed tests pass.
- `cargo test -p vpn-cli --test import`: 10 pass.
- `cargo clippy --workspace --all-targets --all-features -D warnings`, `cargo fmt --all
  --check`: clean. `cargo clippy -p vpn-client-rs --no-default-features --features
  openvpn`: no warnings from this crate (the pre-existing `DataChannel::new` dead-code
  warning in `vpn-openvpn` remains).
- `cargo build -p vpn-cli --no-default-features`: pass.
- `fuzz/`: `cargo build --bins` pass; `cargo fuzz run ovpn_import` for 120 s from the
  seeds: 1,572,796 runs, no crash (the grown corpus was discarded; the committed corpus
  is the three seeds, replayed with `-runs=0`).

### Deviations
- `--username` added to the CLI. The phase accepts `auth-user-pass` without a file, but
  the profile needs a username and the CLI cannot prompt, so without the flag the
  import is refused with "pass --username". The flag also replaces a file's username.
- Accepted beyond the phase's list, all with no effect on security: `pull` and
  `tls-client` (implied by `client`), `tls-version-min` 1.0/1.1/1.2 (the client never
  goes below TLS 1.2; 1.3-only is refused), `[inline]` markers. Ignored beyond the
  list: `mute-replay-warnings`, `allow-compression`, `comp-lzo no` and `compress`
  without an algorithm (the engine refuses pushed compression at connect), plain
  `setenv`, and the hooks `down-pre`, `up-delay`, `up-restart`, `route-up`,
  `route-pre-down`, `ipchange`, `plugin`.
- `cipher` is held to the same rule as `data-ciphers` (must list AES-256-GCM), as the
  phase says, so an old `cipher AES-256-CBC` profile is refused even though a 2.5+
  server would negotiate GCM.
- File directives may not be set twice (`ca` both inline and by path is refused); other
  repeated directives follow openvpn (the last wins), and `port`/`proto` apply to every
  remote wherever they appear.
- The profiles directory is created when missing (mode 0700 on unix), so a first import
  into the default directory works.

### Next Steps
- Phase 10's prompt relay makes imported password profiles usable from the CLI without
  a `password_file`.
- Windows: the symlink walk relies on `FileType::is_symlink`, which std reports for
  symlinks and junctions; verified by CI only.

Status: DONE
Summary: `.ovpn` import implemented in the library parser and the CLI, with fixtures, a round-trip test and the `ovpn_import` fuzz target.

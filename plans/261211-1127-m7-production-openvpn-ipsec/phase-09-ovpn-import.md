---
phase: 9
title: ".ovpn import"
status: completed
priority: P2
effort: "10h"
dependencies: [8]
---

# Phase 9: .ovpn import

## Goal

`vpn-client profiles import <file.ovpn> --name <name>` writes a TOML profile and its secret files from an `.ovpn` file. It refuses, by name, any directive the client does not support, and never reads a file outside the `.ovpn`'s own directory.

## Context

- User decision: the importer is the only use of `.ovpn`; the runtime loads TOML.
- `.ovpn` files usually come from a provider download, so they are untrusted input. <!-- Red Team: importer is an untrusted-input parser -->
- No usable crate exists: `ovpnfile` dates from 2017, and `corevpn-config` only generates profiles ([research](../reports/researcher-261211-0236-openvpn-production.md) §4).
- `--profiles-dir` is already a global argument (`crates/vpn-cli/src/main.rs:27-28`). The `profiles` subcommands live in `crates/vpn-cli/src/profiles.rs` (`ProfilesCommand`, `main.rs:58-61`).
- The fuzz crate does not depend on `vpn-cli` (`fuzz/Cargo.toml:15-22`), so the parser goes into `vpn-client-rs`, where the fuzz crate reaches it.
- Phase 8 provides the `Serialize` section types and `write_profile`.
- Directive policy, following OpenVPN 3's tables (`cliopt.hpp:688-880`):
  - **Accept:**
    - `client`, `dev tun`, `proto udp|udp4|udp6`, all `remote host [port] [udp*]` lines in order, `port`, `nobind`;
    - inline or file `ca`/`cert`/`key`/`tls-crypt`, and `tls-auth` with `key-direction 1`, plus `auth` as the tls-auth digest;
    - `verify-x509-name <name> name` (only the `name` type);
    - `remote-cert-tls server`;
    - `data-ciphers`/`cipher` when they include AES-256-GCM;
    - `auth-user-pass` with or without a file (the file supplies the username only; see step 3);
    - `auth-nocache`, `reneg-sec`, `tun-mtu`.
  - **Ignore with a warning:** `keepalive`, `explicit-exit-notify`, `persist-*`, `resolv-retry`, `verb`, `mute`, `sndbuf`/`rcvbuf`, `script-security`, `up`/`down`, and script hooks.
  - **Refuse by name:**
    - `proto tcp*`, `dev tap`, `tls-crypt-v2`, `secret`, real compression, `<connection>`;
    - `http-proxy`/`socks-proxy`, `pkcs11-*`/`pkcs12`, `static-challenge`;
    - `verify-x509-name` with the `subject` or `name-prefix` type; <!-- Red Team: x509 types -->
    - push-only options;
    - anything unknown, unless covered by `ignore-unknown-option` or `setenv opt`. Neither may cover a security directive: `verify-x509-name`, `remote-cert-tls`, `tls-*`, `auth-user-pass`, `cipher`/`data-ciphers`, `ca`, `cert` or `key`.

## Files

- Create: `crates/vpn-client/src/profile/ovpn.rs`, `#[doc(hidden)] pub`. It holds:
  - a line tokenizer with quotes and escapes, and inline `<tag>` blocks;
  - the directive table;
  - conversion to the phase 8 section types.

  It does pure parsing; file reads go through a callback that the CLI handler supplies.
- Modify: `crates/vpn-cli/src/profiles.rs`: the `import` handler. It resolves file directives, prints each resolved path, then calls `write_profile`.
- Modify: `crates/vpn-cli/src/main.rs`: an `Import` variant in `ProfilesCommand` with `--name` and `--force`. It uses the global `--profiles-dir`.
- Create: `crates/vpn-cli/tests/import.rs` and fixtures under `crates/vpn-cli/tests/fixtures/ovpn/`, including the client side of `m2-server.conf`.
- Create: `fuzz/fuzz_targets/ovpn_import.rs` and its `[[bin]]` entry in `fuzz/Cargo.toml`.
- Modify: `docs/guide/cli.md`, `docs/guide/profiles.md`, `CHANGELOG.md`

## Steps

1. Tokenizer and directive table, each directive with a test. An error names the line number and the directive, never a value.
2. **File paths.** <!-- Red Team: path safety -->
   - A file directive is resolved only relative to the `.ovpn`'s directory.
   - Absolute paths, `..` components, symlinks, and UNC or device paths (through the un-gated `key_path` from phase 8) are refused by name.
   - Inline blocks are preferred, and the resolved files are listed on stderr.
3. **Credentials.**
   - An `auth-user-pass <file>` contributes its first line as the username only. The password is never copied: the profile has no `password_file`, so the password is prompted, and the importer prints how to add a `password_file`.
   - `auth-nocache` is accepted, because no password is written to disk. The guide states that a prompted password is kept in memory, zeroized, for the session, as phase 5 and phase 10 specify.
4. **Pinning.** A profile with `auth-user-pass` and no `verify-x509-name` is refused unless the user passes `--insecure-any-server-name`, which sets that flag in the profile (user decision, 2026-12-11).
5. **Conversion.** Inline keys go to `<name>.key`, `<name>.tc.key` and so on, through `write_profile`. A missing `cert`/`key` gives a profile without `cert_file`/`key_file` (phase 5 supports this).
6. **Round trip.** An imported profile loads with `Profile::load` and builds the same `OpenVpnConfig` as a hand-written equivalent.

## Verification

- `ak host gate -- cargo test -p vpn-cli --test import` and `-p vpn-client-rs --all-features`
- `ovpn_import` replays its seeds. The CLI exit code is 2 for a refused directive or a refused path.
- Fixtures cover:
  - absolute, `..`, symlink and UNC paths;
  - `auth-user-pass` with a file;
  - `verify-x509-name` with the `subject` type;
  - `setenv opt verify-x509-name`;
  - several remotes;
  - `key-direction` set separately.

## Risk

- Real-world `.ovpn` files vary widely. The fixtures cover the common provider shapes.

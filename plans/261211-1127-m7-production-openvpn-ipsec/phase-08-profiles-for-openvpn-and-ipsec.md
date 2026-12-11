---
phase: 8
title: "Profiles for OpenVPN and IPsec"
status: completed
priority: P1
effort: "18h"
dependencies: [5, 7]
---

# Phase 8: Profiles for OpenVPN and IPsec

## Goal

Load OpenVPN and IPsec connections from TOML profiles, with every secret in a separate checked file or prompted, under the same rules as WireGuard key files (ADR 0005). Provide the profile writer the importer uses, and the `vpn-cli` protocol features.

## Context

- `Profile::from_text` reads `protocol` and dispatches by hand. Any protocol other than `wireguard` gives `Error::Profile("unsupported protocol ...")` (`crates/vpn-client/src/profile.rs:115-143`). A test asserts that message (`crates/vpn-client/tests/profile.rs:255`), and the guide documents it (`docs/guide/profiles.md:44-45`).
- `Profile` holds `wireguard` only under the `wireguard` feature (`profile.rs:35-44`). `deny_unknown_fields` applies only under that feature (`:47-48`). `into_connect_config` and the `ConnectConfig` import are wireguard-gated too (`:18-19, 145`), yet the daemon and the proxy call them unconditionally (`crates/vpn-cli/src/daemon/mod.rs:455-458`, `crates/vpn-cli/src/proxy.rs:124`).
- The section structs are private and only derive `Deserialize` (`profile.rs:46-76`).
- Reusable checks:
  - `key_path` (`:248`) refuses UNC and device paths, but is gated on `wireguard` (`:240-247`);
  - `read_private_file` (`:488`) and `check_unix_owner_and_mode` (`:419`);
  - the Windows `acl`/`windows_acl` modules;
  - `read_profile_text` (`:291-341`).
- WireGuard endpoints are strings, resolved in the engine on each attempt (`crates/vpn-wireguard/src/engine.rs:72-76`). Phase 5 makes OpenVPN remotes strings. `IpsecConfig.gateway` is still a `SocketAddr` (`crates/vpn-ipsec/src/config.rs:64`). <!-- Red Team: per-attempt resolution -->
- `EapPassword` is required and non-empty (`vpn-ipsec/src/config.rs:31, 118-120`). The handshake reads it from the config (`handshake.rs:578-588`), and `needs_prompter` checks only OTP (`config.rs:144`). <!-- Red Team: IPsec password contract -->
- `vpn-cli` has no `[features]` and uses `vpn-client-rs` defaults (`wireguard` only; `crates/vpn-cli/Cargo.toml:26`, `crates/vpn-client/Cargo.toml:24-25`). The fuzz crate builds `vpn-client-rs` with `["testing", "wireguard"]` only (`fuzz/Cargo.toml:22`). <!-- Red Team: features -->

## Profile shape

```toml
protocol = "openvpn"
[openvpn]
remotes = ["vpn1.example.com:1194", "203.0.113.7:1194"]
ca_file = "company-ca.pem"
cert_file = "client.pem"            # optional: omit both for username-only servers
key_file = "client.key"             # secret
verify_x509_name = "vpn.example.com"  # required with user_auth unless insecure_any_server_name = true
tls_crypt_key_file = "tc.key"       # secret; or tls_auth_key_file + tls_auth_digest
reneg_sec = 3600
mtu = 1400
[openvpn.user_auth]
username = "alice"
password_file = "alice.pass"        # secret; omit to be prompted
```

```toml
protocol = "ipsec"
[ipsec]
gateway = "vpn.example.com:4500"
gateway_id = "vpn.example.com"
ca_file = "gw-ca.pem"
eap_identity = "alice@example.com"
password_file = "alice.pass"        # secret; omit to be prompted
otp = "append"                      # or "none"
dpd_interval_secs = 30
mtu = 1400
```

## Files

- Modify: `crates/vpn-client/src/profile.rs`:
  - Keep the two-step parse: read `protocol: String`, then deserialize the matching section, extending the hand-written match. Today's messages for an unknown protocol and a missing section stay. A protocol whose feature is compiled out gets "protocol `openvpn` is not enabled in this build". <!-- Red Team: no serde enum -->
  - Un-gate `into_connect_config` under `any(wireguard, openvpn, ipsec)`, and un-gate `key_path`.
  - Section structs per protocol under their features, with `deny_unknown_fields`, deriving `Serialize` and `Deserialize`, and exposed `#[doc(hidden)] pub` for the importer.
  - A `#[doc(hidden)] pub fn write_profile(dir, name, section, secrets, force)`:
    - creates the profile and its secret files atomically (temporary files, then renames);
    - modes: 0600 for secrets and 0644 for the profile on unix, the owner-only DACL on Windows;
    - refuses to overwrite without `force`;
    - leaves no files behind on failure. <!-- Red Team: writer moved here from the importer phase -->
  - Secret files are read through `read_private_file` under the key-file rules; public files (CA, certificate) under the profile-file rules; each kind has its own size limit.
- Create: `crates/vpn-client/src/profile/openvpn.rs` and `profile/ipsec.rs` if `profile.rs` would pass ~800 lines.
- Modify: `crates/vpn-ipsec/src/config.rs`, `engine.rs`, `handshake.rs`:
  - `gateway: String` (`host:port`), resolved per attempt in the engine.
  - `eap_password: Option<EapPassword>`, with `None` meaning prompt, matching OpenVPN. `Default` stays invalid only through the other required fields; the doc says so.
  - `needs_prompter()` is true when the password is `None` or OTP is `Append`.
  - The engine prompts for the password first, then the OTP, once per attempt before IKE_SA_INIT. It passes the secret into `AuthSession::new` beside the OTP.
  - Callers to update:
    - `vpn-ipsec/src/testing/builders.rs:264`;
    - `vpn-ipsec/src/engine/tests.rs:51, 165, 185`;
    - `vpn-ipsec/src/handshake/tests.rs:810`;
    - `vpn-ipsec/tests/live_ipsec_steps.rs:36`;
    - `vpn-client/tests/live_ipsec.rs:69`;
    - `vpn-client/src/client.rs:74`;
    - `docs/SECURITY_MODEL.md:50`.
- Modify: `crates/vpn-cli/Cargo.toml`: features `openvpn` and `ipsec` that forward to `vpn-client-rs`, both on by default for the binary. Add a CI line `cargo build -p vpn-cli --no-default-features` in `.github/workflows/ci.yml`.
- Modify: `fuzz/Cargo.toml`: add `openvpn` and `ipsec` to the `vpn-client-rs` features. Modify `crates/vpn-client/src/testing/fuzz.rs` and `fuzz/fuzz_targets/profile_toml.rs`, with seeds for both protocols.
- Modify: `crates/vpn-client/tests/profile.rs`. Cases for both protocols:
  - loose modes, symlinks, the wrong owner, missing files;
  - unknown fields;
  - an over-long password;
  - a protocol whose feature is off;
  - `user_auth` without pinning;
  - absolute, `..` and UNC secret paths.
- Modify: `docs/guide/profiles.md` (both formats), `CHANGELOG.md`

## Steps

1. Un-gate the shared helpers and keep WireGuard behaviour unchanged. Existing profile tests pass unchanged in their own commit.
2. Add the OpenVPN and IPsec sections, their file reads and the pinning rule from phase 5. Hostnames stay strings to the engines.
3. Password files hold one line; a trailing newline is stripped. Refuse empty files, NUL bytes, and anything over 127 bytes (OpenVPN) or 255 bytes (IPsec).
4. The IPsec password contract change and prompting, with offline tests: prompt; dismiss; no prompter (`Rejected`, as today); password then OTP order.
5. The writer, with round-trip tests: write, then `Profile::load`, gives the same config. A failed write leaves nothing.
6. The `vpn-cli` features and the fuzz features. A seed-replay assertion checks that at least one OpenVPN seed and one IPsec seed reach `into_connect_config`.
7. Error messages name the file and the rule, never the content.

## Verification

- `ak host gate -- cargo test -p vpn-client-rs -p vpn-ipsec --all-features`
- `ak host gate -- cargo test --workspace --all-features` on Linux; the Windows ACL tests for the new file kinds run in CI.
- `cargo build -p vpn-cli --no-default-features` passes. `profile_toml` replays its seeds with both protocols reached.

## Risk

- Breaking WireGuard profiles while un-gating. Signal: an existing profile test fails. Response: step 1 lands as its own commit, with no behaviour change.

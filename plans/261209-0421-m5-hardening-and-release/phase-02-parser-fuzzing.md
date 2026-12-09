---
phase: 2
title: "Parser fuzzing in CI"
status: in-review
priority: P1
effort: "30h"
dependencies: [1]
---

# Phase 2: Parser fuzzing in CI

## Goal

Coverage-guided fuzzing for every parser that reads bytes from a peer, a gateway, a local browser or a profile file. It runs in CI and is seeded from the captures and fixtures already in the repo. The oracle is "no panic, bounded time and memory". <!-- Red Team: oracle -->

## Context

The parsers are `pub(crate)`, so a fuzz crate cannot reach them today:
- `vpn-ipsec`:
  - `wire::decode_message` / `decode_payloads` (`src/wire.rs:674,681`);
  - `EapPeer::handle` (`src/eap.rs:209,234`); its fixed-challenge hook is `#[cfg(test)]` at `:215-230`;
  - `EspSa::open` (`src/esp.rs:189`);
  - SK open and fragment reassembly: `Reassembly` and `open_fragment` (`src/sk.rs:59,366`);
  - the post-decryption reply parser `parse_reply` (`src/handshake.rs:409`);
  - `GatewayId::parse` (`src/verifier.rs:190`).
- `vpn-openvpn`:
  - packet `decode` (`src/wire.rs:103`);
  - `push::parse` (`src/push.rs:95`);
  - `Control::handle_datagram` (`src/control.rs:232`); it drops any datagram that does not echo a random `local_sid` (`:189-190,241-244`);
  - `server_key_method_2_len` (`src/control.rs:167`), reached only after TLS;
  - the data-channel open (`src/data.rs`).
- `vpn-fortissl`:
  - `http::parse_response` (`src/http.rs:77`), including chunked decoding;
  - `xml::parse` (`src/xml.rs:69`);
  - `form::parse_pairs` / `parse_inputs` (`src/form.rs:59,86`);
  - the frame reassembler (`src/frame.rs:74-136`);
  - `ppp::parse_control` / `parse_options` (`src/ppp.rs:89,105`);
  - the SAML callback request handling (`src/saml.rs`).
- `vpn-core`: `is_plausible_ip_packet`, `inbound_allowed` and `outbound_allowed` (`src/packet.rs:52,145,153`), already `pub`.
- `vpn-client`:
  - `Profile::load` (`src/profile.rs:92-108`), which reads from disk and calls `toml::from_str` inline;
  - the DNS answer check `decode_and_validate` (`src/dns.rs:386`).
- `vpn-wireguard`:
  - the allowed-IPs filter (`src/filter.rs`);
  - key decoding, `PrivateKey::from_base64` (`src/keys.rs:47`), which is already public and reached through the profile path.

Existing exposure pattern:
- `vpn-fortissl` has a `testing` feature: `testing = ["dep:rcgen"]` in its `Cargo.toml`, and `#[cfg(any(test, feature = "testing"))] pub mod testing` in `src/lib.rs:30-31`.
- `vpn-ipsec` and `vpn-openvpn` have only `#[cfg(test)] mod testing` (`lib.rs:40-41` and `lib.rs:19-20`), and `rcgen` only as a dev-dependency.

The workspace root carries `[patch.crates-io] smoltcp`: a git revision with `set_min_rto`, which is used at `crates/vpn-netstack/src/tcp.rs:44`. A crate with its own `[workspace]` does not inherit that patch. <!-- Red Team: smoltcp patch -->

The repository is public and private vulnerability reporting is disabled. CI artifacts and committed reports are world-readable. <!-- Red Team: disclosure -->

## Files to Create / Modify

**Create:**
- `fuzz/Cargo.toml`: its own `[workspace]`, plus a copy of the root `[patch.crates-io] smoltcp` entry with the same `rev`.
- `fuzz/Cargo.lock`: committed, seeded from the root lockfile.
- `fuzz/rust-toolchain.toml`: a dated nightly.
- `fuzz/fuzz_targets/*.rs`.
- `fuzz/corpus/<target>/`: minimized seeds only, read-only during runs.
- A seed-extraction script under `fuzz/`.
- `.github/workflows/fuzz.yml`.

**Modify:**
- `Cargo.toml` of `vpn-ipsec`, `vpn-openvpn`, `vpn-wireguard` and `vpn-client`: a `testing` feature that follows the fortissl pattern. Promote `rcgen` to an optional dependency where the module needs it.
- Their `lib.rs`: `#[cfg(any(test, feature = "testing"))] #[doc(hidden)] pub mod testing`.
- `vpn-fortissl/src/testing`: a `fuzz` submodule.
- `.gitignore`: `fuzz/artifacts`, `fuzz/target`, `target/fuzz-corpus`.
- `deny.toml`: amend the RUSTSEC-2026-0620 reason to say that the only nightly build is the fuzz binaries, which are never shipped.
- `CONTRIBUTING.md`.
- `docs/SECURITY_MODEL.md`.

## Tasks & Steps

1. **One hidden surface.** <!-- Red Team: single surface --> Extend the existing `testing` feature pattern to `vpn-ipsec`, `vpn-openvpn`, `vpn-wireguard` and `vpn-client` instead of adding a new feature. Each crate's `testing` module gains a `fuzz` submodule with:
   - one entry function per target, taking `&[u8]` and returning nothing. It calls the real parser and never weakens a check;
   - keyed handles for phase 5. `EspSa` and the OpenVPN data channel are each built once from fixed keys, then called with `seal`/`open` per packet.

   Move the fixed-key and fixed-challenge builders these need out of `#[cfg(test)]` into the module, so unit tests and fuzzing share one copy.

   Add injectable randomness, so the fuzzer gets past the session check and crashes reproduce:
   - a `Control` constructor with a fixed `local_sid`;
   - an `EapPeer` constructor with a fixed peer challenge.

   Test-only fixtures (KAT files and captures) stay under `#[cfg(test)]`.
2. **Fuzz crate.**
   - Use the `cargo fuzz init` layout with `libfuzzer-sys`. Depend on the crates with `features = ["testing", <engine features>]`.
   - Copy the smoltcp patch and commit `fuzz/Cargo.lock`.
   - Remove `corpus` from the `fuzz/.gitignore` that `cargo fuzz init` writes.
   - Pin the nightly by date. Every command names it explicitly (`cargo +nightly-YYYY-MM-DD fuzz …`), because the root `rust-toolchain.toml` pins stable. <!-- Red Team: toolchain -->
3. **Targets.** One file each. No round-trip assertions. <!-- Red Team: targets -->
   - IKEv2/IPsec:
     - `ike_message`;
     - `ike_sk_open`: decryption plus reassembly under fixed keys, with a mode that seals fuzz-chosen plaintext first;
     - `ike_auth_reply`: `parse_reply` on plaintext sealed under fixed SK keys;
     - `ike_gateway_id`;
     - `eap_mschapv2`;
     - `esp_open`, with the same seal-first mode.
   - OpenVPN:
     - `openvpn_packet`;
     - `openvpn_push`;
     - `openvpn_control`, with the sid pinned;
     - `openvpn_key_method`: calls `server_key_method_2_len` directly;
     - `openvpn_data_open`, with the seal-first mode.
   - Fortinet SSL VPN:
     - `fortissl_http_response`;
     - `fortissl_xml`;
     - `fortissl_form`;
     - `fortissl_frames`, with arbitrary chunking;
     - `ppp_control`;
     - `saml_callback`.
   - Shared:
     - `ip_packet_filters`;
     - `wireguard_filter`;
     - `profile_toml`: TOML parsing plus the post-parse validation and key decoding, from a string with no filesystem access;
     - `dns_answer`.
4. **Seeds.**
   - Extract seeds from the existing fixtures and unit-test vectors, with no network access, and minimize them with `cargo fuzz cmin`.
   - Keep the committed corpora under 1 MiB in total.
   - Runs write new inputs to `target/fuzz-corpus/<t>` and read `fuzz/corpus/<t>` as a second, read-only directory: `cargo fuzz run <t> target/fuzz-corpus/<t> fuzz/corpus/<t>`. <!-- Red Team: corpus -->
5. **Local campaign.** <!-- Red Team: disclosure --> Run each target for at least 30 minutes through `ak host gate`. Every crash or timeout becomes:
   - a minimized reproducer;
   - a regression unit test in the owning crate, named after the behaviour;
   - a fix, followed by a rerun.

   Until the fix is merged, reproducers and crash details stay local in the ignored `fuzz/artifacts`. The regression test lands in the same commit as the fix. Record each target's duration, executions and findings in `plans/reports/261209-fuzz-campaign.md`, describing findings only after their fix has merged.
6. **CI, in `fuzz.yml`, separate from `ci.yml`.** <!-- Red Team: CI triggers -->
   - On `pull_request` with `paths: [crates/**, fuzz/**, Cargo.toml, Cargo.lock]`, and on `push` to `main`:
     - build every target and replay the committed seeds (`-runs=0`);
     - check that the smoltcp `rev` in `fuzz/Cargo.toml` equals the root one;
     - run `cargo deny --manifest-path fuzz/Cargo.toml check licenses advisories sources` with the root `deny.toml`.
   - On `schedule` (weekly) and `workflow_dispatch`: a job matrix with one target per job, 10 minutes each.
   - Install with `cargo install cargo-fuzz --locked --version <pinned>`.
   - On a crash the job fails and uploads nothing; the log names only the target. The maintainer reproduces it locally with the same seed and duration.
   - Scheduled failures go to the repository owner through GitHub's failed-workflow email. CONTRIBUTING notes that GitHub stops scheduled workflows after 60 days without repository activity.
7. **Docs.**
   - CONTRIBUTING: how to run one target, the corpus layout, how to turn a crash into a regression test, and keeping crash details private until fixed.
   - SECURITY_MODEL: the hostile-input rows name their targets. Remove "(not fuzzed)" parser by parser, only for parsers that have a target.
   - `deny.toml`: amend the RUSTSEC-2026-0620 reason.

## Verification

- `cargo +<pinned-nightly> fuzz build` builds every target from the repo root, and seed replay passes for each.
- The workspace builds with and without `testing`. `cargo clippy --workspace --all-targets --all-features -D warnings` and both `cargo deny` runs pass.
- `fuzz.yml` is green on the PR. `ci.yml` runtime is unchanged, except that `--all-features` now includes `testing`.

## Risk

- **Shallow stateful targets.** Mitigated by the seal-first modes and the pinned sid and challenge. The campaign report records coverage per target.
- **Nightly breakage.** The pinned date is bumped deliberately, never floating, and each bump reruns the fuzz deny check.
- **Overlap with M4.** Moving the test builders into a feature-gated module touches `vpn-ipsec` files that M4 phase 5 may still edit. Keep the move mechanical and merge it early.

# OpenVPN tls-crypt and tls-auth: implementation report

Date: 2026-12-11. Phase: [phase-04-openvpn-tls-crypt-and-tls-auth](../261211-1127-m7-production-openvpn-ipsec/phase-04-openvpn-tls-crypt-and-tls-auth.md). Branch `feat/m7-openvpn-tls-crypt`.

## Outcome

Control packets can now be protected with a pre-shared "OpenVPN Static key V1": tls-crypt v1 (HMAC-SHA256 plus AES-256-CTR) or tls-auth (HMAC with SHA1, SHA256 or SHA512). Every phase step is implemented and covered by offline tests. The live check against the lab server is still open.

## Step 1: tls-auth layout confirmed

The layout was checked against OpenVPN `release/2.6` at `d242e41` (2.6.23), the same commit the researcher used.

- **Wire:** `ssl_pkt.c:120-137` with `swap_hmac` at `ssl_pkt.c:60-107` gives `op | session id | hmac | packet id 4 | time 4 | rest`.
- **HMAC input:** `crypto.c:247-277`, the no-cipher path of `openvpn_encrypt_v1`, gives `packet id | time | op | session id | rest`.
- **Receive side:** `crypto.c:505-523` checks the HMAC first, then `crypto.c:614-630` checks the packet id for replay.
- **HMAC key:** the first digest-length bytes of `keys[i].hmac`. The `EVP_MD_size` key length is at `crypto_openssl.c:1257`.
- **Key direction:** `key-direction 1` maps to `KEY_DIRECTION_INVERSE` (`crypto.c:1464-1466`), which sends with `keys[1]` and receives with `keys[0]` (`crypto.c:1517-1521`).
- **Vector:** the upstream `client_reset_v2_tls_auth` vector (`test_pkt.c:102-107`) verifies with `keys[1]`, SHA1, and fails with `keys[0]`. I checked this with Python `hmac` before writing any code.

The `[UNVERIFIED]` tag is gone from the phase file, and `control_auth.rs` records the layout with these references.

## Design

- **`static_key.rs`**
  - `StaticKey::from_pem` requires exactly 256 bytes of hex between the V1 header and footer lines. It ignores whitespace and any text outside those two lines, such as the `#` comments that `--genkey` writes.
  - It refuses anything else with `VpnError::Config`, and the error never quotes the file.
  - The key is stored in `Zeroizing<Vec<u8>>` and its `Debug` output is redacted.
- **`control_auth.rs`**
  - `ControlAuth` holds the mode, the outgoing packet id (counting from 1, with a fixed session start time) and a 64-entry replay window that follows OpenVPN's backtrack mode (a later time restarts the window; an earlier time is refused).
  - **tls-crypt unwrap:** decrypts into the caller's zeroized scratch buffer, checks the tag over `op | sid | packet id | plaintext` with `ring::hmac::verify` (constant time), and only then checks the replay window.
  - **tls-auth unwrap:** checks the HMAC first, then the replay window.
  - Nothing is recorded for a datagram that fails authentication.
  - The client always sends with `keys[1]` and receives with `keys[0]`.
- **`ControlChannel`**
  - It owns one `ControlAuth` for the whole session.
  - `handle_datagram` unwraps before decoding. A failure is dropped and counted in the new `ControlDrops::{unauthenticated, replayed}`, or under `malformed` when the datagram is too short. It never returns an error.
  - `poll_transmit` wraps every packet of every key slot, including `SOFT_RESET_V1`, the resets and `ACK_V1`. So one packet id sequence runs across renegotiations.
  - Each `KeySlot` takes the wrapping overhead out of its TLS payload per message (`max_payload = 1100 - overhead`), so wrapped datagrams are no larger than before.
  - The driver logs the two new counters.
- **Config**
  - New `OpenVpnConfig::control_auth: ControlAuthConfig`, one of:
    - `None` (the default);
    - `TlsAuth { key, digest: TlsAuthDigest }`;
    - `TlsCrypt(StaticKey)`.
  - Exported: `StaticKey`, `ControlAuthConfig` and `TlsAuthDigest`.
  - The engine builds a `ControlAuth` on every connect, with the current Unix time truncated to 32 bits, as OpenVPN does.
- **IV_PROTO** is unchanged: bits 1 and 3 only. Bit 9 (dynamic tls-crypt) is not advertised.
- **Dependency:** `ctr` 0.10.1 with its `zeroize` feature, as the phase file names. `aes` was already in the workspace. `cargo deny check` passes with no new exception.

## Files

- **New:**
  - `crates/vpn-openvpn/src/static_key.rs`
  - `crates/vpn-openvpn/src/control_auth.rs`
  - `crates/vpn-openvpn/src/control/tests/wrap.rs`
  - `fuzz/fuzz_targets/openvpn_control_auth.rs`
  - `fuzz/fuzz_targets/openvpn_static_key.rs`
  - seeds in `fuzz/corpus/openvpn_control_auth/` (4) and `fuzz/corpus/openvpn_static_key/` (1)
- **Modified in `crates/vpn-openvpn`:**
  - `Cargo.toml`
  - `src/{config.rs, control.rs, control/rekey.rs, control/tests.rs, driver.rs, engine.rs, engine/tests.rs, lib.rs}`
  - `src/testing/{fixtures.rs, fuzz.rs, mod.rs}`
  - `tests/live_openvpn_steps.rs`
- **Modified at the workspace root:** `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, `fuzz/Cargo.lock` (only the `ctr` entries; the unrelated `rustix` churn was reverted), `docs/PROTOCOL_MATRIX.md`, `docs/SECURITY_MODEL.md`, `docs/ARCHITECTURE.md` and `CHANGELOG.md`.
- **Outside the crate:** `crates/vpn-client/tests/live_openvpn.rs` gains `control_auth: Default::default()`. The new public field breaks struct literals, and `vpn_client` does not re-export `ControlAuthConfig`. `vpn-client` source is untouched.

## Tests

- **Known-answer tests** (`control_auth.rs`), none of which use the crate's own output as the expected value:
  - The upstream `client_reset_v2_tls_crypt` and `client_reset_v2_tls_auth` vectors are reproduced byte for byte by the client's `wrap`.
  - The upstream dynamic-key vector (`test_tls_crypt.c` `test_tls_crypt_secure_reneg_key`, every key byte 0xba) is reproduced by the tls-crypt seal.
  - Server-direction vectors (`keys[0]`), computed with Python `hmac` and `openssl enc -aes-256-ctr`, cover tls-crypt and tls-auth with SHA1, SHA256 and SHA512 on the unwrap path.
  - Every flipped byte, every truncation, the wrong direction, the wrong digest and a replay are each refused. Failures leave the replay window untouched.
- **Independent fixture server** (`testing/fixtures.rs`):
  - `ServerWrap` implements both wrappings from the OpenVPN sources with ring, `aes` and `ctr` directly. It shares no code with `control_auth`.
  - It enforces the wrapping: datagrams that fail authentication or repeat a packet id are dropped and counted.
- **Phase step 5** (`control/tests/wrap.rs`; each test runs under tls-crypt and tls-auth with all three digests):
  - `handshake_and_renegotiations_share_one_packet_id_sequence`: a server-started renegotiation, then a client-started one. The server sees ids 1..n with no restart, and sends one unbroken sequence that the client accepts.
  - `wrapped_handshake_survives_loss`.
  - `forged_resets_without_the_static_key_are_dropped`: a forged `HARD_RESET_SERVER_V2` before pinning and a forged `SOFT_RESET_V1` after establishment, each sent unwrapped and wrapped with another key, are dropped. The genuine soft reset is accepted.
  - `tampered_datagrams_reach_neither_the_replay_window_nor_the_reliability_layer`: a tampered datagram gets no ACK, and the genuine one with the same packet id is still accepted afterwards. A replay is dropped and not re-acknowledged.
  - `mismatched_wrapping_times_out_the_handshake`: a reversed direction, the wrong digest or the wrong mode.
  - `wrapping_overhead_comes_out_of_the_control_payload`.
- **Engine over UDP:**
  - `tls_crypt_and_tls_auth_tunnels_carry_traffic`.
  - `wrong_tls_auth_key_direction_times_out_the_connect` returns `VpnError::Timeout { operation: "openvpn handshake" }`, which sessions retry.
- **Static key file errors** (`static_key.rs`): missing header or footer, V2 header, non-hex characters, an odd number of digits, too few or too many bytes, and another PEM type. No error message quotes the file.
- **Fuzzing:**
  - `fuzz.rs` tests replay the seeds and garbage, and check that each control-auth seed authenticates under exactly one wrapping.
  - `cargo fuzz run … -runs=0` replays the seeds.
  - A 60 s run of each new target (520 k and 1.5 M executions) found no crash.

Commands:

- `ak host gate -- cargo test -p vpn-openvpn --all-features`: 147 lib tests pass.
- `ak host gate -- cargo clippy --workspace --all-targets --all-features -- -D warnings`: clean.
- `cargo fmt --all --check`: clean.
- `ak host gate -- cargo test --workspace --all-features --no-fail-fast`: all pass.
  - The first, fail-fast run hit `token_login_tcp_echo_and_clean_disconnect` (Fortinet, unrelated to this change) under host load. It passed alone and in the full rerun.
- `cargo deny check`: advisories, bans, licenses and sources all ok.
- In `fuzz/`: `ak host gate -- cargo build --bins` builds.

## Concerns and follow-ups

- **tls-auth supports `key-direction 1` only**, as the phase file and the `.ovpn` import phase specify. A server configured without a key direction (bidirectional, `keys[0]` both ways) does not interoperate; the connect times out. The `ControlAuthConfig::TlsAuth` docs and the protocol matrix say so. Supporting it would add one more variant.
- **Stale docs outside this phase's files:** `docs/ROADMAP.md`, `docs/adr/0006-openvpn-rust-native.md` and `docs/adr/README.md` still list tls-auth/tls-crypt as unsupported or future work. I left them alone to respect file ownership.
- **Live check:** a lab `tls-crypt` / `tls-auth` variant has not been run. `tests/live_openvpn_steps.rs` still connects without a static key.
- Phase status was not changed; plan status belongs to the orchestrator (`ak plan`).

## Review fixes

An independent review of PR #34 checked the wire format against OpenVPN `release/2.6` and recomputed the vectors, and confirmed both. It found one high-severity issue and one hardening gap. Both are fixed on the branch.

1. **The replay window was updated before the session checks.**
   - **What went wrong:** `unwrap` recorded the packet id as soon as the HMAC or tag verified, before the ACK session id, pinned server session and key id checks.
   - **The attack:** an authentic packet of another server session could move the window to a later time. Such a packet comes from the real server answering a replayed client reset, or from any holder of the shared key (time `0xFFFFFFFF`). Every genuine packet would then be refused as a replay.
   - **The fix:** it now mirrors OpenVPN, where `tls_pre_decrypt` (`ssl.c:3803-3834`) matches the session before the replay state changes.
     - `ControlAuth::verify` authenticates and decrypts, and tests the id with `packet_id_test` semantics without changing anything.
     - `ControlAuth::commit` records the id with `packet_id_add` semantics.
     - `ControlChannel::handle_datagram` commits only after these pass: decode, the ACK session id is ours, the server session is pinned and equal (or this is the legitimate pin), and the key id is known or this is an accepted soft reset.
     - The combined `unwrap` remains only for tests and the fuzz entry point.
   - **Tests** (`control/tests/wrap.rs`, every wrapping):
     - `authentic_packets_of_another_session_leave_the_replay_window_alone`: after the pin, authentic packets with time `u32::MAX` arrive from another session id, and one on an unknown key id. The next genuine packet is still accepted, and a replay of it is still refused.
     - `authentic_packets_before_the_pin_leave_the_replay_window_alone`: before the pin, three authentic packets arrive with a later time: a reset acknowledging another session, a reset that is not message 0, and a `CONTROL_V1`. The real handshake then completes with no replay drops.
2. **AES round keys are now wiped.** The workspace `aes` dependency enables `aes`'s own `zeroize` feature, so the AES-256 round keys expanded for each packet in `CryptKey::ctr` are zeroized on drop. `Cargo.lock` and `fuzz/Cargo.lock` list `zeroize` under `aes`, and `cargo deny check` passes. The vpn-ipsec AES-CBC key schedules gain the same wipe. That is a side effect of the shared workspace dependency; no vpn-ipsec code changed.

Reruns:

- `ak host gate -- cargo test -p vpn-openvpn --all-features`: 149 tests pass.
- Workspace `clippy -D warnings`, `cargo fmt --check`, `cargo deny check` and the `fuzz/` bin build all pass.

## Unresolved questions

None.

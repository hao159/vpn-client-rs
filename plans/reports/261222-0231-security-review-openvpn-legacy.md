# Security review: OpenVPN, legacy data-key derivation and TLS 1.2 without EMS

Commit reviewed: 1f4f696, against `main` (2026-12-22). Paths are relative to the repository root; `ovpn/` means `crates/vpn-openvpn/src/`.
References read for this review: OpenVPN `release/2.6` (a8ec266), `release/2.4` (3381ae4) and `master` (730aacb); RFC 7627; rustls 0.23.48, rustls-webpki 0.103.17 and ring sources (the versions in `Cargo.lock`).

## Verdict

**No Critical, High or Medium finding. The two opt-ins do not block the merge from a security point of view.**

- The legacy derivation is correct. I computed a full 256-byte vector with distinct inputs in Python and again with `openssl kdf TLS1-PRF`; the code reproduces it.
- Nobody outside the authenticated TLS session can choose the legacy path. Without the opt-in it is refused.
- Fix before or soon after merge: L1 (the committed known-answer test cannot detect swapped randoms) and L2 (security documentation that the branch made untrue). Both are small.

## Findings

### L1. The committed tests cannot detect swapped `random1`/`random2`
- **Severity / confidence:** Low (test gap; the code is correct today) / high. **Introduced on this branch.**
- **Where:** `ovpn/legacy_keys.rs:164` (`the_key_block_follows_openvpn`), `:179` (`every_input_changes_the_keys`), `ovpn/testing/fixtures.rs:663`.
- **Problem:** the only end-to-end vector uses `[1; 112]` and `[2; 64]`, so `random1 == random2` on both sides. It also compares only bytes 0..16 and 240..256. The fixture server calls the same `legacy_keys::derive`, so client and server agree on any mistake.
- **Proven by a mutation:** I swapped `client1`/`client2` and `server1`/`server2` in `derive`. All 205 existing library tests still passed; only my new test failed.
- **Attacker model:** none. The effect is a future regression that produces keys no real server has, found only in a live lab.
- **Reference:** `ssl.c` `generate_key_expansion_openvpn_prf`: `random1` seeds the master secret, `random2` the key expansion.
- **Fix:** add this test. It passes on the branch as is.

```rust
#[test]
fn the_key_block_follows_openvpn_for_distinct_inputs() {
    let c: [u8; CLIENT_RANDOM_LEN] = std::array::from_fn(|i| i as u8);
    let s: [u8; SERVER_RANDOM_LEN] = std::array::from_fn(|i| 128 + i as u8);
    let cs = std::array::from_fn(|i| 200 + i as u8);
    let ss = std::array::from_fn(|i| 210 + i as u8);
    // Two `openssl kdf -kdfopt digest:MD5-SHA1 ... TLS1-PRF` calls; Python agrees.
    assert_eq!(derive(&c, &s, cs, ss).to_vec(), hex(concat!(
        "732a7b64083e665b492f2c1b22830a6d6ef7d1d1995f04d9d0b7629f2a8ac089",
        "312b8eff43a5c665f2d5262e6e3cf2685f376c6ae7d123fb0fc1ebf74b5c1a28",
        "86c8e3bf5d59f9dda6db10b0c79a2f259fa56dfefd99283a5e660263228051b8",
        "f6b75858eb440157570e6e8131ef10e9837adc4f99466a8f75f08718163b0af3",
        "636d1611ad3066766e171ceabeb8eb1da040240895739af1b7fabdd5d017e855",
        "dbd9c5cc30d508e91c36fbb8a305b66768acabe5f3dccc7acc665569416c7585",
        "cdd608061d599ff3a6523dedf8937333408e1183b1a0db5572e0d54148961c22",
        "72c58502949933007f8426c9202c174da6dd9e56f8d9bbec2fdd95d0cc86261c"))));
}
```

### L2. Security documentation no longer matches the code
- **Severity / confidence:** Low / high. **Introduced on this branch.**
- `docs/SECURITY_MODEL.md:41` says the session id is pinned "only from a reset that is message 0". `ovpn/control.rs:899-905` now also pins from a separate `ACK_V1`.
- `docs/SECURITY_MODEL.md:64` says "No custom primitives" and lists what is written here. It omits the hand-written HMAC-MD5 and TLS 1.0 PRF in `legacy_keys.rs`.
- `docs/adr/0013-secure-by-default-compatibility-by-opt-in.md:43` says "MD5 or SHA-1 integrity ... are not implemented". tls-auth with HMAC-SHA1 is implemented, is the default digest, and needs no opt-in. HMAC-SHA1 is not known to be broken; the sentence is what is wrong.
- **Fix:** correct the three statements.

### L3. With the EMS opt-in, the RFC 5705 exporter is still used, which RFC 7627 forbids
- **Severity / confidence:** Low (I found no working attack) / high on the non-conformance. **Introduced on this branch.**
- **Where:** `ovpn/tls.rs:242`, `ovpn/control.rs` `derive_keys` and `export_keys`.
- **When it applies:** `openvpn-tls12-without-ems` is allowed, the server uses TLS 1.2 without EMS, and it pushes `tls-ekm`.
- **Reference:** RFC 7627 section 5.4: without EMS a peer "MUST NOT export any key material based on the new master secret for any subsequent application-level authentication. In particular, it MUST disable [RFC5705]".
- **Attacker model:** a malicious server with a certificate this client accepts, relaying to an honest server so that both sessions share one master secret.
- **Why it is not exploitable here:**
  - The ring provider offers only ECDHE suites. RFC 7627 section 1 limits the ECDHE case to explicit curves or curves with small subgroups; ring rejects an all-zero X25519 result, and the P-curves have prime order.
  - Resumption is disabled and rustls refuses renegotiation, so the second and third handshakes of the attack do not exist.
  - The exported keys encrypt data. They do not authenticate anyone.
- OpenVPN 2.6 and master have no EMS check either (searched for `extms`, "extended master" and `ems_support`).
- **Fix:** record this as an accepted deviation, with those three reasons, in ADR 0006 or 0013. Do not switch to the PRF in this case: a relaying server sees the randoms, so the PRF is no stronger.

### L4. A legacy mechanism that first appears on a renegotiation is not reported
- **Severity / confidence:** Low / high, by inspection (no test; the fixtures cannot produce a TLS 1.2 server without EMS). **Introduced on this branch.**
- **Where:** `KeySlot::legacy()` (`ovpn/control.rs:524`) has one caller, the first `PUSH_REPLY` (`:573`). Renegotiated keys never call it.
- **Scenario:** key 0 uses TLS 1.3 or has EMS; a later key uses TLS 1.2 without EMS. With the opt-in the client accepts it, and no `SecurityWarning` is sent. ADR 0006 says the session reports each one it used.
- **Attacker model:** only the authenticated server can cause it. A man in the middle cannot strip EMS, because Finished covers the ServerHello.
- The PRF is not affected: its use is settled at key 0 and inherited.
- **Fix:** evaluate `legacy()` on promotion too, and emit mechanisms not yet reported.

### L5. No AES-GCM usage limit, only a packet-id limit
- **Severity / confidence:** Low / high. **Pre-existing on main.**
- **Where:** `ovpn/data.rs:41`, `:143`.
- **Problem:** only packet id 0xFF000000 triggers a renegotiation. At 1400-byte packets that is about 2^38.5 blocks per key. OpenVPN 2.7 and master renegotiate at 2^36 - 1 blocks plus packets (`cipher_get_aead_limits`, `should_trigger_renegotiation`), and also after 2^35 failed decryptions. OpenVPN 2.6 has neither limit.
- **Scenario:** 2^36 blocks is about 1.1 TB. The default `reneg_sec` of 3600 stays below it up to roughly 2.4 Gbit/s; `reneg_sec = 0` with a server that never renegotiates exceeds it. The security margin shrinks; no practical attack follows.
- **Fix:** count plaintext blocks in both directions, and call `request_renegotiation` at 2^36 - 1.

### L6. An expired CA certificate is accepted
- **Severity / confidence:** Low / high. **Pre-existing on main.**
- **Where:** `ovpn/tls.rs:84`. A webpki `TrustAnchor` carries no validity period. The leaf's validity is still checked.
- **Proven by a throwaway test:** a CA that expired 10 days ago and a valid leaf give `Ok` from `verify_chain`.
- **Scenario:** an operator retires a CA by letting it expire, and its key leaks later. OpenVPN with OpenSSL checks the CA's validity by default; this client does not.
- **Fix:** check the validity of each configured CA at connect time, or list this as a known limit beside revocation.

### Info
- **I1. An observer can pin a false session id with one packet.** Anyone who sees the client reset can answer first; the real server is then dropped as foreign until the attempt ends. Proven for a forged `ACK_V1` and equally for a forged `HARD_RESET_SERVER_V2`, so the branch adds no new capability. Details under question 6. Pre-existing class.
- **I2. After an ACK pin, `CONTROL_V1` with message id 0 counts as the server's reset** and its payload is discarded (proven). There is no security effect, but requiring the reset opcode for message 0 in `handle_datagram` would be stricter. New for key id 0; renegotiation slots already behaved this way.
- **I3. Small unwiped copies.** `hmac_md5` leaves its digests and MD5 state unwiped. `key_method_2` starts with 512 bytes (`ovpn/control.rs:252`), so a username plus password or token over about 180 bytes reallocates and leaves a copy of the pre-master and possibly the password in freed memory. Reserve the exact size. The unwiped plaintext buffer (`:177`, `:498`) is already documented.
- **I4. `SecurityWarning` is sent with `try_send`.** A full event channel loses it; `tracing::warn!` remains. The default capacity is 64.
- **I5. Fuzz gaps.** `openvpn_control` reaches the new ServerHello parser. No target covers `options_name_our_cipher`, `legacy_keys::derive`, or a control channel with the opt-ins set (all targets use `STRICT`).
- **I6. No key-usage check.** OpenVPN's `remote-cert-tls server` also checks KU; this verifier checks EKU only. Pre-existing.

## The ten questions

| # | Answer |
| --- | --- |
| 1. Legacy derivation | Correct in every listed detail (table below). The existing vectors are independent of the implementation but too weak (L1). Secrets are zeroized except as in I3. |
| 2. PRF or EKM | The opt-in is a permit, not a force. The client always advertises EKM (`IV_PROTO` bit 3) and uses it when pushed. The choice arrives in `PUSH_REPLY`, inside authenticated TLS, so a man in the middle cannot influence it. Without the opt-in the result is `Rejected`. With it, the server alone can choose the PRF, and that is reported. Renegotiations inherit the choice, as in OpenVPN, so derivations do not mix. |
| 3. TLS 1.2 without EMS | `require_ems` is true unless this one opt-in is set. rustls still offers EMS and uses it when the server agrees. TLS 1.0 and 1.1 are impossible: only 1.2 and 1.3 are configured. The 1.2 suites are ECDHE with AES-GCM or ChaCha20-Poly1305. For the triple handshake see L3. |
| 4. Certificates | Chain to the configured CA, leaf validity, serverAuth EKU and a CA-flagged leaf are always checked; the exact CN when configured. No path skips the verifier, renegotiations included. Handshake signatures use ring's algorithms, without SHA-1. Limits: no revocation (documented), L6, I6. `verify_x509_name` is optional, but required with a password unless explicitly waived. |
| 5. Data channel | Sound: the nonce is packet id plus implicit IV, ids never repeat under a key, and the replay window moves only after authentication. Only AES-256-GCM is accepted: no ChaCha20 data channel, `cipher none`, static key or compression. Limit: L5. |
| 6. Control channel | HMAC and tag checks are constant time and come before the replay check. Off-path: the ACK pin needs our random 64-bit session id, so blind pinning is not practical. On-path without a static key: a false pin costs one attempt, no key or credential leaks because TLS still authenticates the server, and repeating it each attempt is a lasting denial of service, as dropping packets would be. With tls-auth or tls-crypt it needs the static key. OpenVPN itself pins from any server hard reset without checking the acknowledgement (`tls_pre_decrypt`), so this client is stricter. Reordering is limited to 8 messages per key and 3 keys. |
| 7. PUSH_REPLY | Accepted only inside TLS, at most 4096 bytes. Duplicates of address, topology, cipher, peer id, MTU and token are refused. `redirect-gateway`, compression, foreign ciphers and challenges are refused; unknown options are ignored and logged by name. After setup only the token changes. Tokens are redacted in Debug. |
| 8. Key lifecycle | The old key opens inbound packets until `tran-window` (3600 s from the start of renegotiation), sending moves after at most 60 s, and expiry without a successor ends the tunnel. This matches OpenVPN. No secret found in Debug, logs or errors. |
| 9. Randomness | Session id and key method 2 randoms come from `getrandom`, fresh for every key. rustls uses ring's `SystemRandom`. The data IV is derived, never random. A failed RNG call is an error. |
| 10. State machine | Key method 2 is sent and parsed only after the TLS handshake. Data packets are ignored until the session is established. A repeated key method 2 is read as unknown text and ignored. I found no panic or integer overflow reachable from the network. |

## Checked and found correct

| Item | Evidence |
| --- | --- |
| PRF: odd secret halves share the middle byte, MD5 xor SHA-1 | Code against RFC 2246 section 5; committed OpenSSL vectors for 47 and 48 bytes |
| Labels, seed order, session ids only in the expansion, pre-master from the client | `ssl.c` `openvpn_PRF` and `generate_key_expansion_openvpn_prf`; my 256-byte vector |
| Client sends with `keys[0]`, receives with `keys[1]`; cipher 64 then HMAC 64 | `crypto.c` `init_key_ctx_bi`, `key_direction_state_init`; `data.rs` `DirectionKey::new`, `for_key` |
| Implicit IV is the first 8 bytes of the HMAC part | `ssl.c` `init_key_contexts`, `crypto.c` `key_ctx_update_implicit_iv` |
| Key method 2 field order and fresh randoms | `ssl.c` `key_method_2_write`, `key_source2_randomize_write` |
| Opt-ins are independent; a modern server keeps EKM with both set | Existing tests, one of them against `openssl s_server -no_ems` |
| A cipher named only in the options string needs the PRF path and must be AES-256-GCM | `control.rs` `handle_text`; existing test |
| The EMS observer fails safe | An unreadable ServerHello is reported as "without EMS"; Finished protects the value; memory is bounded |
| `.ovpn` import never sets an opt-in; unknown names are errors | `profile/ovpn.rs`, `profile.rs:397`, `SecurityPolicy::only` |
| Packet-id exhaustion | `seal` fails before the id wraps; the 0xFF000000 trigger equals OpenVPN's |
| Reuse of a key id | `fresh_key_id` skips live ids; each slot has a new TLS session, randoms and replay window |

## Not verified

- No live run against OpenVPN 2.4, 2.6 or RouterOS in this review. The repository's RouterOS reports were not re-checked.
- Fuzz targets were read, not run.
- L4 has no test. Side channels in ring, rustls and the `md-5` crate were not examined.
- The wire-protocol draft was not compared separately; the OpenVPN sources were used instead.

## Test method

Throwaway tests ran in the review worktree with `cargo test -p vpn-openvpn --all-features --lib` and were removed afterwards. They covered the full key vector, the expired CA, the false pin by ACK and by reset, and message 0 after an ACK pin. All four passed, which confirms L6, I1 and I2. The mutation run for L1 ended with 205 passed and 1 failed.

## Open questions for the owner

1. L3: is a documented deviation acceptable, or should the client refuse EKM over TLS 1.2 without EMS? RouterOS 7.24.8 needs both opt-ins according to ADR 0006, so it would not be affected by a refusal.
2. L6: check CA expiry, or document it as a limit?

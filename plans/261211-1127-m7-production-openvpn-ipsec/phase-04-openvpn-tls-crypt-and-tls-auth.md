---
phase: 4
title: "OpenVPN tls-crypt and tls-auth"
status: completed
priority: P1
effort: "12h"
dependencies: [3]
---

# Phase 4: OpenVPN tls-crypt and tls-auth

## Goal

Authenticate every control packet with a pre-shared static key (tls-auth) or authenticate and encrypt it (tls-crypt v1), so forged control packets are dropped before TLS sees them.

## Context

- Control packets are decoded at `crates/vpn-openvpn/src/control.rs:254-262` (`ControlPacket::decode`, `wire.rs:103`) and encoded through `wire.rs:84`. The wrap and unwrap layer goes between the datagram and those calls, on both paths.
- tls-crypt v1, from [research](../reports/researcher-261211-0236-openvpn-production.md) §2:
  - The key file is an "OpenVPN Static key V1" PEM with 256 hex bytes. The client encrypts with key 1 (cipher at bytes 128–160, HMAC at 192–224) and decrypts with key 0.
  - Each packet carries the opcode/key id byte and the session id, then packet id and time (8 bytes) and an HMAC-SHA256 tag (32 bytes). The rest is AES-256-CTR, with the IV taken from the tag.
  - One packet-id counter per direction, starting at 1 and kept across renegotiations; ACK-only packets use it too.
  - Test vectors: `test_pkt.c:76-118` and `test_tls_crypt.c:257-321` (both reproduced by the researcher).
- tls-auth: the same static key file with `key-direction 1`, an HMAC (digest from `auth`, default SHA1) plus packet id and time, and no encryption. Step 1 confirmed the layout against 2.6.23 `ssl_pkt.c:60-243` and `crypto.c:247-277`, `505-523` and `1506-1532`, and the `client_reset_v2_tls_auth` vector of `test_pkt.c`: the wire is `op | session id | hmac | packet id | time | rest`, the HMAC covers `packet id | time | op | session id | rest`, its key is the first digest-length bytes of the HMAC key, and with `key-direction 1` the client sends with `keys[1]` and receives with `keys[0]` (recorded in `control_auth.rs`).
- Do not advertise IV_PROTO bit 9 (dynamic tls-crypt); the client sends bits 1 and 3 only.
- New dependency: `ctr` 0.10 (MIT OR Apache-2.0); `aes` 0.9 is already in the workspace (vpn-ipsec). HMAC comes from ring.

## Files

- Create: `crates/vpn-openvpn/src/static_key.rs` (parse the "OpenVPN Static key V1" PEM into a zeroized 256-byte key; `Debug` redacted)
- Create: `crates/vpn-openvpn/src/control_auth.rs` (`ControlAuth::{None, TlsAuth{..}, TlsCrypt{..}}` with `wrap`/`unwrap` and a replay window per direction. tls-crypt v1 authenticates the plaintext and takes its IV from the tag, so unwrap decrypts into a zeroized scratch buffer, compares the HMAC in constant time, and only then passes the bytes to the replay check and the reliability layer. tls-auth has no encryption and checks the HMAC first) <!-- Red Team: unwrap order -->
- Modify: `config.rs` (`control_auth: ControlAuthConfig`, default `None`), `control.rs` and `reliable.rs` (wrap and unwrap on both paths; the reset packets wrapped too; the per-packet overhead counted in the MTU)
- Modify: `crates/vpn-openvpn/Cargo.toml`, root `Cargo.toml` (`ctr`), `deny.toml` only if `cargo deny` requires it
- Create: `fuzz/fuzz_targets/openvpn_control_auth.rs`, `openvpn_static_key.rs`, and their `[[bin]]` entries in `fuzz/Cargo.toml`, plus seeds from the test vectors
- Modify: `docs/PROTOCOL_MATRIX.md`, `CHANGELOG.md`

## Steps

1. Confirm the tls-auth layout and the key direction from OpenVPN 2.6.23 source, and record them with file and line references in the module docs. Remove the `[UNVERIFIED]` tag from this phase when that is done.
2. Implement `static_key.rs`. Refuse any length or header other than V1, and reject non-hex content without echoing the file text.
3. Implement tls-crypt and tls-auth wrap and unwrap. Known-answer tests use the two tls-crypt vectors and one tls-auth vector from the OpenVPN unit tests.
4. Wire them into the control path. A packet that fails authentication or replay is dropped silently and counted. It never reaches TLS, and it never ends the session.
5. Offline tests with the scripted server:
   - a tls-crypt handshake and a renegotiation that keeps the packet-id counters;
   - a tls-auth handshake;
   - a forged `SOFT_RESET_V1` and a forged `HARD_RESET`, both dropped;
   - a packet with a bad tag never reaching the replay window or `Reliable`;
   - a wrong key direction failing the connect as a retryable handshake timeout;
   - static key file errors.

## Verification

- `ak host gate -- cargo test -p vpn-openvpn`
- `cargo deny check` passes with no new exception.
- The new fuzz targets build and replay their seeds.

## Risk

- The tls-auth layout is unconfirmed. Step 1 gates it; if a vector cannot be found, generate one with a stock `openvpn` client in the lab and commit it with its provenance.

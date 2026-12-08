---
phase: 3
title: "IKE wire format and keys"
status: completed
priority: P1
effort: 21h
dependencies: [1, 2]
---

# Phase 3: IKE wire format and keys

## Goal

Create the `vpn-ipsec` crate with a strictly bounded IKEv2 message codec, the key schedule and SK payload protection on ring. Prove them with RFC vectors and the pinned strongSwan known-answer capture from phase 2.

## Context

- Message set, payload list and key derivation: [Rust-native research §3](../reports/researcher-261208-0510-ikev2-rust-native.md). RFC 7296 §2.13–2.14 and §2.17 (prf+, SKEYSEED, KEYMAT), RFC 5282 §5 and §7.1 (SK payload with AES-GCM, key‖4-byte salt), RFC 5903 §7–§9 (ECP KE payload as `X‖Y` without `0x04`; the shared secret is the x coordinate).
- Pattern: `crates/vpn-openvpn/src/wire.rs` (strict parsers, typed errors) and its crate layout (`lib.rs` docs naming the ADR, `#[cfg(test)] mod testing`).
- ring 0.17 provides X25519, ECDH P-256/P-384 (`agree_ephemeral`), HMAC-SHA2 and AES-GCM. There is no AES-192-GCM and no ECP-521, so neither is offered.

## Files

- Create:
  - `crates/vpn-ipsec/Cargo.toml` (workspace lints; deps `vpn-core`, `ring`, `bytes`, `getrandom`, `zeroize`, `secrecy`, `thiserror`, `tracing`).
  - `crates/vpn-ipsec/src/lib.rs`.
  - `src/wire.rs` (header and payload codec).
  - `src/proposal.rs` (our offer, selection check).
  - `src/keys.rs` (prf, prf+, SKEYSEED, SK_*, CHILD KEYMAT, ECDH wrapper).
  - `src/sk.rs` (`IkeSaCrypto`: SK payload seal/open and the outbound IV counter).
  - `crates/vpn-ipsec/tests/fixtures/kat-strongswan-6.0.1.txt`.
- Modify: root `Cargo.toml` (`vpn-ipsec` workspace dependency).

## Tasks

<!-- Red team: KAT pinned to the GCM suite with a fixed schema, IV counter owned by one IkeSaCrypto and independent of message ids -->

- [x] Codec for the IKE header (SPIs, next payload, version 2.0, exchange type, flags, message id, length) and the payloads SA (proposals and transforms with the key-length attribute), KE, Ni/Nr, N, D, ID, CERT, CERTREQ, AUTH, CP, TSi/TSr, SK and EAP. Parsers are strict:
  - lengths are checked against the remaining buffer;
  - the maximum message size is 64 KiB;
  - unknown non-critical payloads are skipped;
  - unknown critical payloads become `UNSUPPORTED_CRITICAL_PAYLOAD`;
  - nesting and counts are bounded;
  - no panics on any input.
- [x] Proposal handling: build the fixed offer from the ADR. Accept a responder SA only if it is one proposal with exactly one transform per type, each from our offer, and no ESN in IKE. For ESP, accept only `NO_ESN` and a 4-byte SPI. Anything else is a protocol error, classified per the ADR (unauthenticated in IKE_SA_INIT, therefore retryable; terminal inside IKE_AUTH).
- [x] Keys:
  - ECDH for groups 19, 20 and 31 via ring: add or strip the `0x04` prefix and return the x coordinate for ECP.
  - prf/prf+ for HMAC-SHA2-256, -384 and -512.
  - SKEYSEED and the seven SK_* values (empty SK_a* for GCM; SK_e* = key‖salt).
  - CHILD KEYMAT (initiator→responder first, 36 bytes per AES-256-GCM direction, 20 for AES-128-GCM).

  Secret values live in `Zeroizing` buffers. `Debug` never prints them.
- [x] `IkeSaCrypto` owns SK_ei, SK_er and the outbound IV counter for the whole IKE SA. The IV is that counter, strictly increasing, independent of every message id (ours and the gateway's), never random and never reset. The type is created once by the handshake and moved, never rebuilt, so the driver keeps the same counter. It refuses to seal before the counter wraps.
  - SK layout: IV(8) ‖ ciphertext ‖ ICV(16); AAD = IKE header through the SK generic header.
  - Padding is checked on open, and a failed ICV discards the message without changing state.
- [x] Known-answer tests:
  - RFC 4231 (HMAC-SHA2) through prf;
  - RFC 7748 §5.2 (X25519);
  - RFC 5903 §8 (ECP-256 and ECP-384 KE encoding and shared secret);
  - the pinned strongSwan capture (AES-256-GCM, PRF-HMAC-SHA2-256, ECP-256): the logged shared secret, nonces and SPIs reproduce SKEYSEED, SK_d/ei/er/pi/pr and both CHILD keys byte for byte.

  If the capture lacks a value, the test documents which, and phase 4's live smoke covers it.
- [x] KAT fixture: copy `kat.txt` into the fixture path with a header comment saying the values are ephemeral session values from a torn-down lab run, and naming the strongSwan version and pinned suite. A test parses the fixture and fails on any key outside the phase 2 schema, so nothing else can be committed in that file.
- [x] Round-trip and negative tests: every payload encodes and decodes; truncated, oversized and wrong-length inputs; a tampered SK ICV; a wrong AAD; no (key, IV) pair repeats across a sequence of seals.
- [x] Fuzz-readiness: the parser entry points take `&[u8]` and return `Result`, so M5 can attach fuzz targets without refactoring. No fuzz harness is added now.

## Verification

- `ak host gate --max-wait 0 -- cargo test -p vpn-ipsec`
- `ak host gate --max-wait 0 -- cargo clippy -p vpn-ipsec --all-targets -- -D warnings`
- `cargo deny check` (no new license, no advisory).
- `cargo tree -p vpn-ipsec -e normal` shows ring as the only AEAD/DH backend.

## Risk

If the pinned capture disagrees with our derivation, compare against RFC 7296 §2.14 step by step before changing code. The known-answer test is the only independent evidence before the live smoke. A disagreement that cannot be explained by the end of phase 4 is stop condition 2.

## Implementation notes (2026-12-08)

`cargo test -p vpn-ipsec` passes 27 tests, and clippy (`-D warnings`) and `cargo deny check` are clean. `cargo tree -p vpn-ipsec -e normal` shows ring, thiserror and zeroize only.

- **The pinned capture reproduces every key.** The strongSwan 6.0.1 capture (AES-256-GCM, PRF-HMAC-SHA2-256, ECP-256) reproduces SKEYSEED, `SK_d`, `SK_ei`, `SK_er`, `SK_pi`, `SK_pr` and both child keys byte for byte. `SK_e*` and the child keys are 36 bytes each (key and salt).
- **The fixture has a 14th key.** It also holds the EAP-MSCHAPv2 MSK, which phase 4 uses as its independent vector. A Rust-side schema check (`src/testing.rs`) mirrors `m3-kat-check.py`.
- **RFC ECDH shared secrets are not reproduced.** ring 0.17 cannot import a fixed private scalar, so the RFC 7748 §5.2 and RFC 5903 §8 values cannot be computed. What runs instead:
  - The RFC 5903 KE payloads for groups 19 and 20 encode byte for byte, and ring accepts the RFC public values as points.
  - Key shares agree in both directions for 19, 20 and 31.
  - Malformed and off-curve values are rejected.

  The phase 4 live smoke is the end-to-end ECDH evidence; the KAT's logged secret covers everything after ECDH.
- **No workspace dependency entry yet.** The root `[workspace.dependencies]` entry for `vpn-ipsec` waits for the façade in phase 5, because cargo warns about an unused workspace dependency until then. The crate is already a workspace member through `crates/*`.
- **Dependencies are minimal.** The crate depends only on what this phase uses: ring, thiserror and zeroize. The others listed in Files arrive with the code that needs them.

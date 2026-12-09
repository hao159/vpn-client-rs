---
phase: 1
title: "ADR and license review"
status: completed
priority: P1
effort: 5h
dependencies: []
---

# Phase 1: ADR and license review

## Goal

Record the IKEv2/IPsec decision as ADR 0007 (status Proposed) with the alternatives, license review, prototype envelope and stop conditions, before any code exists.

## Context

- Evidence: [Rust-native research](../reports/researcher-261208-0510-ikev2-rust-native.md) §1–§6 and [FFI and lab research](../reports/researcher-261208-0510-ikev2-ffi-and-lab.md) §1. Follow the structure of [ADR 0006](../../docs/adr/0006-openvpn-rust-native.md): Status, Context, Decision, Consequences, Alternatives considered, then a Result section added in phase 6. Index: [docs/adr/README.md](../../docs/adr/README.md).
- License policy: [`deny.toml`](../../deny.toml) checks all features; GPL is not on the allow list.
- The session treats `VpnError::Rejected` as terminal and never retries it (`crates/vpn-core/src/session.rs:297`).

## Files

- Create: `docs/adr/0007-ipsec-rust-native.md`.
- Modify: `docs/adr/README.md` (index row).

## Tasks

<!-- Red team: client DPD, typed IDi and its disclosure, refusal classification, NAT-D limits, MSK half order, KAT fixture deviation, ECDSA only -->

- [x] Context: no adoptable crate exists.
  - `ryke` 0.3.0: single author, blocking sockets, no ESP replay window, depends on `rsa` 0.9 (RUSTSEC-2023-0071).
  - `fynx-proto`: alpha; strongSwan tests ignored.
  - `jkipsec`: responder only.
  - Parsers and VICI/XFRM crates: wrong role.
  - Omnitun `vpn-ipsec`: reference reading only; no code is copied.
- [x] Decision:
  - New crate `vpn-ipsec` behind the non-default `ipsec` feature of `vpn-client-rs`.
  - ring 0.17 for ECDH, AEAD, HMAC and signatures; rustls-webpki 0.103 for certificate paths; RustCrypto `md4` and `des` only for EAP-MSCHAPv2.
  - Envelope:
    - UDP to the gateway's port from the first packet, with the non-ESP marker and no float to 500/4500.
    - A deliberately wrong `NAT_DETECTION_SOURCE_IP`, to ask any gateway for UDP encapsulation. The client does not check the gateway's NAT-D values.
    - IKE proposal `aes256gcm16-aes128gcm16-prfsha256-prfsha384-prfsha512-ecp256-x25519-ecp384` with the ECP-256 KE sent first; ESP `aes256gcm16-aes128gcm16`, no ESN.
    - Gateway auth by RFC 7427 certificate signature with ECDSA P-256 or P-384 only; RSA (PSS and PKCS#1) is an M4 delta. The certificate chains to the profile CA, and the configured gateway identity is bound to both IDr and the certificate.
    - Client auth by EAP-MSCHAPv2; its MSK, `MasterReceiveKey‖MasterSendKey` from the peer's view with the half order stated in the ADR, binds the final AUTH.
    - IDi is `ID_RFC822_ADDR` equal to the EAP identity, for example `vpnrs-proto@vpnrs-m3.test`. The same string answers the EAP Identity request.
    - CP request for `INTERNAL_IP4_ADDRESS` and `INTERNAL_IP4_DNS`; one CHILD SA in tunnel mode with TSi/TSr = 0.0.0.0/0, narrowed by the gateway.
    - A 64-packet replay window and NAT keepalives every 20 s.
    - Gateway INFORMATIONAL requests are answered. The client sends its own liveness check (an empty INFORMATIONAL) after `IpsecConfig.dpd_interval` (default 30 s) without authenticated inbound traffic, <!-- Updated: Validation Session 1 - configurable liveness interval --> and declares the tunnel lost only when that request runs out of retransmits. DELETE ends the session.
- [x] Error classification:
  - Terminal `VpnError::Rejected` (the variant M2 added in `crates/vpn-core/src/error.rs`) covers refusals carried inside the authenticated SK exchange: `AUTHENTICATION_FAILED`, an EAP failure, a refused CHILD transform, `TS_UNACCEPTABLE`, `FAILED_CP_REQUIRED`, `INTERNAL_ADDRESS_FAILURE`. It also covers this client's own verdicts on authenticated data: an untrusted gateway certificate, an identity mismatch, a non-signature AUTH method, and a configuration the client refuses.
  - Unauthenticated IKE_SA_INIT notifies (`NO_PROPOSAL_CHOSEN`, `INVALID_KE_PAYLOAD` after the one retry, `INVALID_SYNTAX`) and every timeout are retryable `Handshake` or `Timeout` errors. A spoofed reply must not stop future retries.
- [x] Consequences:
  - The gateway verifier and the credential firewall are security-critical and go on the M5 review list. No EAP response is sent before the gateway AUTH is verified.
  - The username in IDi is sent under keys shared with a gateway that has not yet proven its identity. An active attacker posing as the gateway learns the username, but not the password.
  - MSCHAPv2 is only as strong as the IKE SA that wraps it (a 2^56 DES search recovers the NT hash).
  - Without rekeying, the tunnel ends when the gateway rekeys the CHILD SA, about 54–66 min with strongSwan defaults.
  - Gateways that need MODP, AES-CBC, RSA signatures or IKE fragmentation cannot connect.
  - A gateway that ignores the forged NAT-D and sends raw ESP cannot be served. The lab gateway forces encapsulation on its own (`encap = yes` and `kernel-libipsec`), so M3 does not prove that the client's NAT-D forcing works.
  - Unauthenticated IKE_SA_INIT notifies allow transient denial of service only.
  - Key zeroization is partial, as in M2.
  - Deviation from M2: the committed known-answer fixture holds real ephemeral session values from a torn-down lab run. It has a fixed schema, and a test enforces that schema.
- [x] Alternatives:
  - Embedding strongSwan `libcharon` + `libipsec`: technically viable, but GPL-2.0-or-later and its `LICENSE` says linking covers the whole program. A commercial license is a business decision that does not carry to downstream users.
  - `strongswan-sys`: GPL; repository returns 404.
  - A strongSwan sidecar with a custom GPL packet-bridge plugin: a C plugin to maintain, a weak Windows story.
  - libreswan, Linux XFRM, Windows RAS, Apple Personal VPN: packets go into the OS and need privileges, so they are not Mode A.
  - Depending on `ryke`: advisory and maturity.

  Label every license statement as a reading of license text, not legal advice.
- [x] License review: run `cargo deny check licenses` against a scratch manifest with `md4` and `des` (or read their `Cargo.toml` license fields) and confirm both are MIT OR Apache-2.0. Name any transitive crate they add.
- [x] Stop conditions: copy the four conditions from the [plan](./plan.md#stop-conditions).
- [x] Status: Proposed. It moves to Accepted in phase 6 on a passing live echo, or the ADR records the stop reason.

## Verification

- The ADR links resolve: `grep -o '](\.\./[^)]*)' docs/adr/0007-ipsec-rust-native.md`, and check each path exists.
- The ADR index lists 0007.
- No code changes in this phase.

## Risk

If `md4` or `des` pulls a crate outside the allow list, record it and use an alternative crate with an allowed license. Never add an exception to `deny.toml`.

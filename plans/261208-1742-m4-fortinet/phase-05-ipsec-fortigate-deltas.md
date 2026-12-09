---
phase: 5
title: "IPsec FortiGate deltas"
status: in-progress
priority: P1
effort: "28h (+8h if fragmentation is needed)"
dependencies: [3, 4]
---

# Phase 5: IPsec FortiGate deltas

## Goal

Extend the M3 IKEv2 envelope so a certificate-authenticated FortiGate dial-up tunnel connects:
- legacy signature AUTH;
- AES-CBC/HMAC-SHA2 behind a `fortigate_compat` opt-in;
- RFC 7383 reassembly, only if phase 3's measurement requires it;
- CP subnet routes that keep pushed DNS servers;
- MFA by an appended OTP and by a bounded wait for a push.

The gateway is never authenticated by PSK, and a profile without the opt-in negotiates exactly as in M3.

## Context

- `crates/vpn-ipsec/src/verifier.rs`:
  - only `AUTH_DIGITAL_SIGNATURE` (14) is accepted (`:20`), with ECDSA via webpki `verify_signature` (`:297-318`);
  - the leaf is `certs.split_first()` (`:250`);
  - `GatewayId` is `Dns | Ip` only (`:155-161`).
- webpki 0.103 has no SHA-1 RSA and no fixed-length ECDSA algorithm. ring has both as raw-key APIs: `RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY` (ring 0.17.14 `signature.rs:290`) and `ECDSA_P256_SHA256_FIXED`.
- `crates/vpn-ipsec/src/proposal.rs:11-19`: AES-GCM only; groups ECP-256, X25519, ECP-384. `keys.rs:12,78-88` already uses `ring::hmac` for SHA-256/384/512.
- `crates/vpn-ipsec/src/handshake.rs:813-855`: routes come only from the narrowed TSr; CP requests only the address and DNS (`:544-551`). `crates/vpn-client/src/dns.rs:103-107` keeps a DNS server only if a route covers it.
- `handshake.rs:916-921`: before the gateway is authenticated, a round waits `FIRST_AUTH_WAIT` (5 s, `:52`); after that, it waits until the connect deadline. The MSCHAPv2 response that a RADIUS push holds is therefore bounded by the connect deadline, not by `FIRST_AUTH_WAIT`.
- `IpsecConfig` is a public struct with no `Default`. It has three literals: `vpn-ipsec/src/config.rs:126`, `vpn-ipsec/tests/live_ipsec_steps.rs:29` and `vpn-client/tests/live_ipsec.rs:57`.

## Files to Create / Modify

- Modify: `crates/vpn-ipsec/src/{verifier.rs,proposal.rs,keys.rs,sk.rs,esp.rs,handshake.rs,config.rs,eap.rs,engine.rs}` and their test modules, and the three `IpsecConfig` literals above
- Create: `crates/vpn-ipsec/src/legacy_sig.rs` (webpki `SignatureVerificationAlgorithm` adapters over ring for AUTH method 1)
- Modify: `crates/vpn-ipsec/Cargo.toml` and `Cargo.toml` (`aes`, `cbc`)
- Create: `crates/vpn-ipsec/tests/fixtures/fortigate-*.bin`. These are captures from phase 3 with throwaway keys, schema-checked like the M3 KAT.

## Tasks & Steps

1. **Capture first.** Using the phase 3 oracle against both gateway configurations, record:
   - the AUTH method and hash for the ECDSA and RSA certificates;
   - the IDr ID type;
   - the CERT payload order;
   - the CP attributes, the SA proposals and the IKE_AUTH response sizes.

   Commit one full method 1 exchange and one ECDSA exchange as known-answer fixtures: the signed octets, the throwaway public keys and the AUTH payload. Like the M3 KAT, these protect nothing after teardown, and the schema test rejects any extra field.
2. **Verifier.** <!-- Red Team: verifier adapter, leaf rule -->
   - **Method 1:** a small `SignatureVerificationAlgorithm` implementation over ring's SHA-1 RSA constant, so webpki keeps doing SPKI parsing and the key-algorithm pairing. There is no hand-written key parsing. Accepted only with `fortigate_compat`.
   - **Methods 9 and 10:** re-encode the fixed r‖s as DER and call webpki's ECDSA P-256/SHA-256 or P-384/SHA-384 `verify_signature`, which enforces the curve. Method 11 is refused (no P-521 in ring).
   - **RFC 7427 (method 14)** stays ECDSA only. RSA/PSS is not added.
   - **Leaf rule:** exactly one CERT payload whose subjectAltName matches the configured `gateway_id` and that chains to the profile CA. If none or more than one qualifies, refuse. Extra self-signed roots that aren't the configured CA are ignored.
   - **IDr DN:** if the capture shows `ID_DER_ASN1_DN`, add `GatewayId::Dn` and match it against the certificate subject exactly; otherwise record that it isn't needed.
   - **Negative tests:** a method/curve mismatch, method 11, method 1 without the opt-in, a SHA-1 RSA key under 2048 bits, PSK method 2, two matching leaves, and no matching leaf. Errors name the method, without key material.
3. **Proposals, behind `IpsecConfig.fortigate_compat: bool` (default false).** <!-- Red Team: downgrade -->
   - **Off:** the offer and the INVALID_KE acceptance set are exactly M3's. An INVALID_KE naming any other group is a retryable handshake error, as today.
   - **On:**
     - add AES-CBC-256/128 with HMAC-SHA2-256/384/512 (IKE integrity and ESP), offered after GCM;
     - SK protection encrypt-then-MAC per RFC 7296 §3.14, and ESP per RFC 4303 with a truncated ICV;
     - integrity uses `ring::hmac`, with constant-time verification of the truncated tag;
     - AES-CBC uses RustCrypto `aes` and `cbc`;
     - vectors from RFC 3602 and RFC 4868.
   - **MODP-2048 is not offered** <!-- Updated: Validation Session 1 - MODP deferred -->. An INVALID_KE asking for group 14 is a retryable handshake error whose message names the group and the admin workaround (add DH group 20).
4. **CP subnets.** <!-- Red Team: DNS survives routes -->
   - Request and parse `INTERNAL_IP4_NETMASK` (2) and `INTERNAL_IP4_SUBNET` (13).
   - Routes are the CP subnets intersected with TSr (fail closed). With no CP subnets, keep the TSr behaviour.
   - A pushed DNS server outside every route is still kept: add a host route for it when TSr covers it, otherwise emit `SessionEvent::Warning` naming the dropped server.
   - Tests:
     - a FortiGate full tunnel (`0.0.0.0/0`);
     - a split include with an inside DNS server and an outside DNS server;
     - a subnet outside TSr dropped;
     - `dns.rs` still resolving through the kept server.
5. **MFA.** <!-- Red Team: auth_wait timer -->
   - **`IpsecConfig.otp: vpn_core::prompt::OtpMode` (default `None`).**
     - With `Append`, the engine calls `ctx.prompt(Otp)` before `Exchanger::connect`, so the prompt is paused time and opens no IKE SA.
     - It then sends `password ‖ otp` as the MSCHAPv2 secret, zeroized, and never cached across attempts.
   - **`FIRST_AUTH_WAIT` stays 5 s.** It guards the round before the gateway is authenticated.
   - **`IpsecConfig.push_wait`**, an `Option<Duration>` bounded 5–120 s. After the MSCHAPv2 response is sent, which happens only once the gateway is authenticated, the round waits up to `push_wait` beyond the connect deadline:
     - it is an explicit extension of the deadline handle, not paused time;
     - it emits `SessionEvent::PushPending` after 5 s;
     - retransmits of that request keep the existing schedule, and the gateway's duplicate handling is checked in the phase 3 capture;
     - a timeout in that round is `Rejected`, never retried, so a push the user ignores is not re-sent.
   - `push_wait` is validated in `IpsecConfig::validate` (bounds only). No cross-check with `connect_timeout` is needed, because the extension is separate from it.
   - Tests against the in-repo test gateway:
     - a 60 s OTP prompt connects;
     - a 20 s delayed EAP success with `push_wait` = 30 s connects and emits `PushPending`;
     - the same delay with `push_wait` unset fails `Rejected` with `attempts == 1`;
     - silence after INIT still restarts within 5 s (the existing test stays green).
6. **IKE fragmentation (conditional).** <!-- Updated: Validation Session 1 - fragmentation -->
   - If phase 3 measured an RSA-chain IKE_AUTH reply over 1280 bytes:
     - send `IKEV2_FRAGMENTATION_SUPPORTED` in IKE_SA_INIT;
     - reassemble RFC 7383 Encrypted Fragment payloads, with each fragment authenticated before it is buffered;
     - bound the fragment count and the total size;
     - drop incomplete sets at the round's deadline.
   - Requests from the client stay unfragmented.
   - Tests: in-order and out-of-order fragments, a forged fragment, an overflow, and a missing fragment.
   - If the reply fits in 1280 bytes, record the measurement and the known limit in ADR 0008, and skip this step.
7. **Config and capabilities.**
   - Add `Default` to `IpsecConfig`, migrate the three literals to `..Default::default()`, and record the source-compatibility break in the crate docs and in ADR 0008.
   - `static_capabilities()` returns `interactive_auth: true` ("may require").
   - `needs_prompter()` is true when `otp == Append`.

## Verification

- `ak host gate --max-wait 0 -- cargo test -p vpn-ipsec --all-features`, including the new KATs, negative cases and the M3 strongSwan known-answer test, which must stay green.
- `run-m3.sh all` still passes against strongSwan with `fortigate_compat` off, so there is no regression or downgrade surface for the M3 envelope.
- Live smoke against the phase 3 FortiGate:
  - the ECDSA and RSA configurations with GCM;
  - then, with `fortigate_compat`, the gateway restricted to `aes256-sha256` and DH 20.

## Security

- The legacy signature adapters (and the fragment reassembly, if added) are security-critical and join the independent-review list in SECURITY_MODEL.
- SHA-1 RSA AUTH is opt-in, never used for certificate chains (webpki policy unchanged), and documented as a weakness in ADR 0008.
- The credential firewall rule from M3 holds for every new method: no EAP response is sent before the gateway AUTH is verified.

## Progress (2026-12-08)

Done offline, verified by `cargo test -p vpn-ipsec --all-features` and `run-m3.sh all` against strongSwan with `fortigate_compat` off:
- step 2 (verifier): methods 9/10 and compat-only method 1; method 11 and PSK refused; the leaf rule; negative tests. The method 1 known answer is an OpenSSL-made RSA-2048/1024 chain under `crates/vpn-ipsec/tests/fixtures/legacy-rsa/` (no private keys), standing in until the FortiGate capture.
- step 3 (proposals): CBC/HMAC as proposal 2 behind `fortigate_compat`; RFC 3602 and RFC 4868 vectors; end to end against the test gateway with each integrity; MODP-2048 message.
- steps 4, 5 and 7: CP subnets with DNS host routes or warnings; OTP append and `push_wait`; `Default`, `interactive_auth: true`, `needs_prompter()`.

Step 1 done on 2026-12-09 against the FortiOS 7.4.14 trial through a DES strongSwan oracle (`scripts/interop/m4-capture.sh`); the known answers are in `crates/vpn-ipsec/tests/fixtures/fortigate-7.4/` and verified by the verifier tests. The capture found that FortiGate signs RFC 7427 AUTH with the first hash of its list the client offers (SHA-512 by default), so the client now offers SHA-256 and SHA-384 only and accepts either on P-256 and P-384.

Step 6 done on 2026-12-09: an RSA-4096 leaf alone gave a 1744-byte reply (known answer `rsa4096-nofrag`), so the condition held. The client offers `FRAGMENTATION_SUPPORTED` and reassembles `IKE_AUTH` responses in `sk.rs` and `handshake.rs`; tests cover in-order and reversed sets, a forged fragment, a lost fragment recovered by the retransmission, fragments without negotiation, the count and size bounds, and tampering with every byte of a fragment. FortiGate sent two fragments to a strongSwan initiator that offered fragmentation; our client's live run waits for a full licence.

The IDr DN decision (user, 2026-12-09): instead of `GatewayId::Dn`, the verifier accepts an `ID_DER_ASN1_DN` IDr equal to the verified leaf's own subject, the leaf still being named by `gateway_id`. The FortiGate DN capture verifies, and a unit test refuses another certificate's DN and the CA's DN.

Open:
- the `INTERNAL_IP4_SUBNET` reply and the live smoke, which need a licence without the low-encryption limit.

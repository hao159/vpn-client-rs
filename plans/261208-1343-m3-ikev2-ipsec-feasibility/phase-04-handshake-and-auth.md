---
phase: 4
title: "Handshake and authentication"
status: pending
priority: P1
effort: 32h
dependencies: [2, 3]
---

# Phase 4: Handshake and authentication

## Goal

Implement the IKEv2 initiator: IKE_SA_INIT, a certificate-verified IKE_AUTH, an EAP-MSCHAPv2 login, and receipt of the virtual IP and one CHILD SA. The state machine is sans-I/O, with a reusable UDP exchange loop and an outbound INFORMATIONAL path. Prove it live against the stock gateway before any data plane exists.

## Context

- Message flow, COOKIE and INVALID_KE handling, EAP rounds: [Rust-native research §3–§4](../reports/researcher-261208-0510-ikev2-rust-native.md). Security rules: same report §6. Error classification and envelope: ADR 0007 (phase 1).
- Pattern: `crates/vpn-openvpn/src/control.rs` (sans-I/O state machine, `Rejected` versus retryable errors, bounded rounds, the printable-ASCII sanitizer at `control.rs:124-131`) and `crates/vpn-openvpn/src/tls.rs` (hand-written verifier with time-injected tests, rcgen test PKI with the `ring` feature only).
- Connect budget: `SessionOptions::default()` gives `connect_timeout` 15 s (`crates/vpn-core/src/session.rs:89`), enforced around `engine.connect`.
- Secrets follow [ADR 0005](../../docs/adr/0005-profiles-and-credentials.md): the EAP password is a `secrecy` value the caller loads from a 0600 file, never from an environment variable or argument.

## Files

- Create:
  - `crates/vpn-ipsec/src/config.rs`: `IpsecConfig` with `gateway: SocketAddr`, `ca_pem`, `gateway_id`, `eap_identity` (an RFC 822 address), `eap_password: EapPassword`, `mtu` (default 1400), `dpd_interval: Duration` (default 30 s; `validate()` rejects values outside 10 s–3600 s), and `validate()`. <!-- Updated: Validation Session 1 - configurable liveness interval -->
  - `src/handshake.rs` (state machine).
  - `src/exchange.rs`: the UDP request/response loop with the non-ESP marker, budget-based retransmits, and outbound INFORMATIONAL (DELETE, liveness) requests over `IkeSaCrypto`. Library code that phase 5 reuses.
  - `src/auth.rs` (RFC 7427 verify, signed octets, MSK AUTH).
  - `src/verifier.rs` (webpki chain, identity binding, EKU policy).
  - `src/eap.rs` (EAP framing, MSCHAPv2, MSK).
  - `crates/vpn-ipsec/tests/live_ipsec_steps.rs` (ignored live steps).
- Modify: root `Cargo.toml` (workspace deps `md4`, `des`; `rustls-webpki` is already present), `crates/vpn-ipsec/Cargo.toml` (adds `tokio` and `socket2`).

## Tasks

<!-- Red team: unauthenticated refusals retryable, no NAT-D assertion, typed IDi, I/O loop and DELETE as library code, budget-based retransmit, IkeSaCrypto handoff, EAP-binding negative tests, live retry variant, independent MSK vector, ECDSA only -->

- [ ] IKE_SA_INIT request: SA, KE (ECP-256 first), Ni (32 bytes), `NAT_DETECTION_SOURCE_IP` set to random bytes, `NAT_DETECTION_DESTINATION_IP` = SHA-1(SPIi‖SPIr=0‖IP‖port) of the configured gateway, and `SIGNATURE_HASH_ALGORITHMS`.
  - COOKIE: resend with the cookie first, at most twice.
  - INVALID_KE_PAYLOAD: retry once with the requested group, only if we offered it.
  - The response must select from our offer (phase 3 check). The client does not compare the gateway's NAT-D values; encapsulation is confirmed from received traffic in phase 5.
- [ ] Unauthenticated replies: every IKE_SA_INIT response and error notify is unauthenticated. The exchange keeps collecting responses to the same request until the retransmit budget ends (RFC 7296 §2.21.1). It continues with each well-formed full response in turn until one completes a verified IKE_AUTH. Failure based only on unauthenticated data is a retryable `Handshake` error, never `Rejected`.
- [ ] IKE_AUTH request: SK{IDi = `ID_RFC822_ADDR(eap_identity)`, IDr = `gateway_id`, CERTREQ for the CA, CP(CFG_REQUEST: INTERNAL_IP4_ADDRESS, INTERNAL_IP4_DNS), SAi2 (ESP offer, random 4-byte SPI), TSi = TSr = 0.0.0.0/0, N(INITIAL_CONTACT)}, with no AUTH (EAP).
- [ ] Gateway verification (`verifier.rs`, `auth.rs`), in this order, before any EAP data leaves the client:
  1. Chain the CERT to the profile CA only; system roots are never used.
  2. If an EKU is present it must include serverAuth or `id-kp-ipsecIKE` (a custom `ExtendedKeyUsageValidator`).
  3. The configured `gateway_id` must match both IDr and the certificate (`verify_is_valid_for_subject_name` for a DNS or IP SAN).
  4. AUTH must be method 14 (RFC 7427) with ECDSA P-256/SHA-256 or P-384/SHA-384, verified over the responder's signed octets.

  Any other AUTH method or algorithm (RSA and PSK included), a missing CERT or an EAP-only response is `Rejected`.
- [ ] Credential firewall: the state machine has no transition that emits an EAP response before the gateway AUTH verified. A test drives a response that carries EAP without a valid AUTH and asserts that nothing is sent and the result is `Rejected`.
- [ ] EAP: answer the Identity request with `eap_identity`, then MSCHAPv2 per RFC 2759 (NT-Response using `md4` and `des`, peer challenge from `getrandom`). Verify the Authenticator Response before sending the success response, then derive the MSK per RFC 3079, using the half order recorded in ADR 0007.
  - `EAP-Failure` and an authenticator mismatch are `Rejected`.
  - Rounds are bounded at 8.
  - Any EAP method other than MSCHAPv2 is refused, including a switch after Identity.
  - The password, NT hash and MSK are zeroized.
- [ ] Final AUTH exchange: our AUTH = prf(prf(MSK, "Key Pad for IKEv2"), RealMessage1 ‖ Nr ‖ prf(SK_pi, IDi')). RealMessage1 is the IKE_SA_INIT request that was finally answered (after any COOKIE or INVALID_KE retry), not the first one sent. Verify the gateway's AUTH with the MSK and SK_pr. No CP, SAr2 or TS is accepted before that AUTH verifies.
- [ ] Final response:
  - CP(CFG_REPLY) supplies the address (required) and DNS (optional).
  - SAr2 is checked by phase 3's ESP rule.
  - TSi must contain the assigned address; TSr becomes the routes.
  - `AUTHENTICATION_FAILED`, `NO_PROPOSAL_CHOSEN`, `TS_UNACCEPTABLE`, `FAILED_CP_REQUIRED` and `INTERNAL_ADDRESS_FAILURE` inside SK are `Rejected`.

  Output: an `IkeSa` that owns the `IkeSaCrypto` from phase 3 (moved, never rebuilt, with its IV counter), the SPIs, both message-id counters, SK_d, the CHILD keys and SPIs, and the tunnel parameters.
- [ ] `exchange.rs`, the UDP loop:
  - Each request's wait is derived from the remaining connect budget: start at 1 s, double, and cap at the time left. The connect fails with its own `Timeout` before `connect_timeout` minus a margin.
  - A retransmitted request is byte-identical.
  - A response is matched on message id and SPIs; late duplicates are ignored.
  - Outbound INFORMATIONAL requests (DELETE, an empty liveness check) use the same loop and `IkeSaCrypto`.
  - Datagrams from any address other than the gateway's are dropped.
- [ ] Server-supplied text (notify data, EAP messages) is length-limited and stripped of control characters before it enters errors or logs. Use the shared sanitizer moved to `vpn-core` in phase 5, or define it there now if this phase lands first. Secret values never reach `tracing`.
- [ ] Offline tests:
  - Vectors: RFC 2759 §9.2 (NT-Response, Authenticator Response). For the MSK: the strongSwan MSK from the phase 2 capture if logged, otherwise a vector from an independent EAP-MSCHAPv2 implementation's test suite, cited by source and license. A test that only compares our output with itself does not count.
  - Verifier with rcgen (ring feature) and time injection:
    - a valid gateway;
    - another CA; expired; a CA-flagged leaf; a wrong EKU;
    - a SAN mismatch; an IDr mismatch with a valid SAN; a certificate from the same CA with another identity;
    - a bad AUTH signature; an RSA or PSK AUTH method.
  - State machine against an in-test responder harness (`#[cfg(test)] mod testing`) built from the phase 3 codec:
    - happy path;
    - COOKIE; INVALID_KE once, then a second one refused;
    - AUTH covering the final IKE_SA_INIT request bytes after a retry;
    - a spoofed `NO_PROPOSAL_CHOSEN` followed by a genuine response, which still connects;
    - a forged full response that fails AUTH while the genuine one succeeds;
    - a lost response, then a retransmit;
    - EAP failure; a wrong authenticator response; a bad final gateway AUTH; `EAP-Success` without an MSCHAPv2 Success request; a final response without AUTH; an EAP method switch. Each of these ends in `Rejected` with no `TunnelConfig`.
  - One loss on each of the six exchanges under the default 15 s `SessionOptions` still connects.
- [ ] Mandatory live smoke (ignored test `live_ipsec_handshake`, case `run-m3.sh smoke`): our client completes IKE_AUTH against `rw-proto` with one connect attempt. The gateway log shows `IKE_SA … established`, `CHILD_SA … established` for `vpnrs-proto@vpnrs-m3.test`, and a virtual IP of `10.209.0.2`. The client then sends DELETE through `exchange.rs`, and `m3-fixture.sh sas` shows no SA left for the user.
- [ ] Live retry case (ignored test `live_ipsec_retry`, case `run-m3.sh retry` under `VPNRS_M3_VARIANT=retry`): as `vpnrs-retry@vpnrs-m3.test`, the client handles `COOKIE` and `INVALID_KE_PAYLOAD` (ECP-384), then completes IKE_AUTH. The gateway log shows both.

## Verification

- `ak host gate --max-wait 0 -- cargo test -p vpn-ipsec`
- `cargo deny check` with `md4` and `des` (no new license, no advisory).
- `bash scripts/interop/run-m3.sh smoke` and `bash scripts/interop/run-m3.sh retry` with `VPNRS_VM` set: exactly one test passed per case, the host snapshot is unchanged, VM modules are unchanged.

## Risk

The in-test responder is our own code and cannot catch interop errors, which is why both live cases are mandatory in this phase rather than deferred to phase 6. If strongSwan rejects the IDi type or the EAP identity form, fix it in the client and the fixture together, record the choice in the ADR and add a regression test.

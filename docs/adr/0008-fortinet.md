# ADR 0008: Fortinet gateways (IKEv2 deltas, SSL VPN, interactive auth)

## Status

Accepted with the live tests blocked, 2026-12-16 (Proposed 2026-12-08). See the [2026-12-16 amendment](#amendment-2026-12-16-live-tests-blocked-milestone-closed).

The status moves to Accepted when one `VpnClient` session completes certificate-authenticated IKEv2 with EAP-MSCHAPv2 against a FortiOS 8.0.x FortiGate-VM and runs one verified TCP echo, or this ADR records the stop reason. The SSL VPN live test is recorded as blocked (see Consequences). Either result is added to this ADR as an amendment; the decision and its alternatives are not rewritten.

## Context

The roadmap's Fortinet milestone asks for FortiGate IPsec deltas, SSL VPN and SAML/MFA ([ROADMAP](../ROADMAP.md)). Two research records collected the evidence on 2026-12-08: the [Fortinet protocol surface](../../plans/reports/researcher-261208-0924-fortinet-protocols.md) and the [FortiGate test gateway](../../plans/reports/researcher-261208-0924-fortigate-lab.md). The plan is [M4 — Fortinet](../../plans/261208-1742-m4-fortinet/plan.md). The protocol details this ADR relies on are in the [Fortinet protocol notes](../research/fortinet-protocol-notes.md).

- **IKEv2.** FortiGate dial-up IKEv2 differs from the [ADR 0007](0007-ipsec-rust-native.md) envelope in five places:
  - the FortiClient wizard authenticates the gateway with a pre-shared key plus EAP, which RFC 7296 §2.16 forbids;
  - `digital-signature-auth` (RFC 7427) is off by default, so a certificate gateway signs with the legacy AUTH methods;
  - hand-written configurations often offer only AES-CBC with HMAC-SHA2, and pre-7.6.5 CLI tunnels default to MODP-2048;
  - split tunnels are pushed as CP `INTERNAL_IP4_SUBNET` attributes;
  - MFA for non-FortiClient clients works only by appending an OTP to the password or by an out-of-band push from the RADIUS backend while IKE_AUTH waits.
- **IKEv2 SAML and in-band IKEv2 OTP** use proprietary Fortinet extensions, which Fortinet documents as FortiClient-only.
- **SSL VPN tunnel mode** is HTTPS login, an XML configuration, then PPP with a 6-byte header over TLS. Fortinet does not publish it; the behaviour is known from openconnect (LGPL-2.1) and openfortivpn (GPL-3.0). Fortinet removed tunnel mode from every model in FortiOS 7.6.3. It survives on 7.4.x until end of support on 2028-11-11, and on 7.6.0–7.6.2 for models with more than 2 GB of RAM.
- **Test gateway.** The FortiGate-VM permanent trial is limited to DES before FortiOS 8.0.1, and our engines negotiate only AES. FortiOS 8.0.1 and later trials drop that limit, but 8.0 has no SSL VPN tunnel mode. No full-encryption gateway at 7.6.2 or earlier is available to this project.
- **Interactive auth.** `Capabilities::interactive_auth` is a bare flag that nothing reads. `EngineContext` carries a fixed `connect_timeout` that each engine turns into its own deadline, and the session retries every error except `Cancelled` and `Rejected` ([ADR 0004](0004-engine-contract.md)).

## Decision

### IPsec

- **Certificates only.** The gateway authenticates with a certificate signature. PSK gateway authentication is rejected: RFC 7296 §2.16 requires a public-key signature from the responder when EAP is used, and anyone holding a group PSK could impersonate the gateway and capture MSCHAPv2 for offline cracking. The stock PSK wizard configuration is documented as unsupported; the admin sets `authmethod signature`.
- **AUTH methods.** Next to RFC 7427 ECDSA (method 14), the verifier accepts:
  - RFC 4754 ECDSA methods 9 (P-256/SHA-256) and 10 (P-384/SHA-384), with the fixed `r‖s` signature re-encoded as DER and verified through webpki, which enforces the curve;
  - legacy RSA method 1 (PKCS#1 v1.5 with SHA-1), through a webpki `SignatureVerificationAlgorithm` adapter over ring's `RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY`. Only with `fortigate_compat`.

  Method 11 (P-521) is refused, because ring has no P-521. RFC 7427 RSA and RSA-PSS are not added: they are not FortiGate's default, and strongSwan reports a Fortinet RSA-PSS trailer-field quirk.
- **Leaf rule.** Exactly one CERT payload must have a subjectAltName matching the configured `gateway_id` and chain to the profile CA. If none or more than one qualifies, the gateway is refused. Extra self-signed CERT payloads that are not the configured CA are ignored.
- **`fortigate_compat`.** A per-profile opt-in, off by default, adds AES-CBC-256/128 with HMAC-SHA2-256/384/512 for IKE and ESP (offered after AES-GCM) and AUTH method 1. With it off, the offer and the INVALID_KE acceptance set are exactly M3's, so an unauthenticated INVALID_KE cannot downgrade a profile.
  - Integrity uses `ring::hmac`, with constant-time verification of the truncated tag. No second HMAC crate is added. The truncated tag is compared with `subtle` (already in the dependency tree through the RustCrypto crates), because ring's `constant_time` module is deprecated.
  - AES-CBC uses RustCrypto `aes` and `cbc`. The IV is random for every SK payload and ESP packet; a packet whose IV cannot be drawn is dropped, never sent with a predictable IV.
  - The CBC suites travel as a second proposal (number 2) after the unchanged GCM proposal 1, since an AEAD and a non-AEAD cipher cannot share a proposal. A reply naming proposal 2 is refused unless the profile offered it.
- **MODP-2048 is deferred.** ADR 0007's rule that no crypto primitive is implemented in this repository stays, and ring has no finite-field Diffie-Hellman. FortiOS 7.6.5+ and the wizard default to groups 20 and 21. An INVALID_KE asking for group 14 is a retryable handshake error whose message names the admin workaround: add DH group 20 to the tunnel. Because the notify is unauthenticated, the client keeps waiting for a genuine reply and reports the error only when the round times out.
- **IKE fragmentation (RFC 7383).** Receive-side reassembly is added only if the RSA-chain IKE_AUTH reply measured on the lab gateway exceeds 1280 bytes. Otherwise this ADR records the measurement and the limit.
- **Routes.** The CP request adds `INTERNAL_IP4_NETMASK` and `INTERNAL_IP4_SUBNET`. Routes are the CP subnets (`INTERNAL_IP4_SUBNET` only: a netmask describes the address pool and never narrows a full tunnel) intersected with the narrowed TSr, which fails closed; with no CP subnets, the TSr behaviour is unchanged. A pushed DNS server outside every route gets a host route when TSr covers it; otherwise a warning event names the dropped server.
- **MFA.**
  - `IpsecConfig.otp = Append` prompts for an OTP before the IKE SA is opened and sends `password ‖ otp` as the MSCHAPv2 secret. The answer is never cached across attempts.
  - `IpsecConfig.push_wait` (5–120 s) extends the deadline of the round after the MSCHAPv2 response, which is sent only after the gateway is authenticated, so an out-of-band push can complete. A timeout in that round is `Rejected` and never retried, so the user is not pushed twice. `FIRST_AUTH_WAIT` keeps guarding the round before gateway authentication.
- **Blocked:** IKEv2 SAML and in-band IKEv2 OTP. Both are proprietary and FortiClient-only.

### SSL VPN

- A new crate, `vpn-fortissl`, compiled only with a new, non-default `fortissl` feature of `vpn-client-rs`.
- Built on `tokio-rustls` (its own `rustls::ClientConfig`: ring provider, the profile CA as the only root, standard hostname verification, TLS 1.2 and 1.3), `httparse` with hand-written requests, and `roxmltree` for the tunnel configuration. LCP and IPCP are written by hand, because `ppproto` keeps its state machines private.
- TLS only. DTLS and the non-PPP `tun` wire mode are out of scope.
- Login covers a password, the token challenges (OTP, FortiToken push, HTML form), SAML through a browser event and a hardened localhost callback or a pasted id, and an injected `SVPNCOOKIE`.
- The cookie lives for one connect attempt. Every attempt that logged in also logs out, on failure as on disconnect; an injected cookie is never logged out by a failed attempt, because the caller owns it.
- Targets FortiOS 7.4.x and 7.6.0–7.6.2. The live test is blocked for lack of a full-encryption gateway; the crate is tested offline against an in-repo protocol fixture, which proves nothing about FortiGate interop.

### Interactive auth

This amends the [ADR 0004](0004-engine-contract.md) engine contract; its decision is unchanged.

- `vpn_core::prompt` defines `PromptRequest` (`Secret`, `Otp`), `PromptAnswer` (`Text`, `Dismissed`) and an async `Prompter` trait with a per-request `PromptId` and a `cancel` hook. `OtpMode { None, Append }` is defined once there.
- Browser logins and push approvals are not prompts. They are new `SessionEvent` variants, `OpenBrowser { url }` and `PushPending { message }`.
- `EngineContext.connect_timeout` is replaced by a `ConnectDeadline` handle shared by the session's outer wait and the engine. Time spent in `ctx.interactive(..)`, which includes every prompt, pauses the deadline, bounded by `SessionOptions.interactive_timeout` (default 5 minutes per attempt). Engines read the deadline through the handle on every wait.
- `SessionOptions.prompter` routes the application's prompter. `VpnClient::connect` refuses a configuration that needs a prompter when none is set, before any attempt. A one-time answer (an OTP, a browser login, a cookie derived from them) is never replayed: each attempt prompts again, and a refusal after one was used is `Rejected`. `Dismissed` maps to `Cancelled`.

### Dependencies and licenses

Checked on 2026-12-08 with `cargo deny check` on a scratch workspace that added all five crates; `deny.toml` is unchanged and no exception is added.

| Crate | Version | License | Transitive additions |
| --- | --- | --- | --- |
| `tokio-rustls` | 0.26.6 | MIT OR Apache-2.0 | none (`rustls` is already locked) |
| `httparse` | 1.10.1 | MIT OR Apache-2.0 | none |
| `roxmltree` | 0.21.2 | MIT OR Apache-2.0 | none |
| `aes` | 0.9.4 | MIT OR Apache-2.0 | `cpubits` 0.1.1 (MIT OR Apache-2.0) |
| `cbc` | 0.2.1 | MIT OR Apache-2.0 | `block-padding` 0.4.2 (MIT OR Apache-2.0) |

`aes` and `cbc` share `cipher` 0.5 with `des`, already locked for EAP-MSCHAPv2.

## Consequences

- **Security-critical code.** The legacy AUTH adapters, the `fortigate_compat` downgrade boundary, the fragment reassembly if added, the localhost SAML listener, and cookie handling with logout on failure join the independent review list ([SECURITY_MODEL](../SECURITY_MODEL.md)).
- **SHA-1.** AUTH method 1 signs with SHA-1. It is opt-in, applies only to the AUTH payload, and never to certificate chains, whose webpki policy is unchanged.
- **SAML callback.** The callback carries no `state` value that binds it to this login, so a local process could fix a session id that is valid on the same gateway. The listener binds IPv4 loopback only, checks `Host` and `Sec-Fetch-Dest`, and has size and time limits.
- **Shrinking SSL VPN target.** SSL VPN tunnel mode is gone from FortiOS 7.6.3 and 8.0, and 7.4.x reaches end of support on 2028-11-11. The engine stays experimental, offline only, until a live run exists.
- **Incompatible FortiGate configurations:** PSK gateway authentication, MODP-only phase 1 proposals, `eap-cert-auth` or EMS serial checks, host-check posture, IKEv2 SAML and in-band IKEv2 OTP.
- **Source compatibility.** `IpsecConfig` gains fields and a `Default`; struct literals must add `..Default::default()`. `EngineContext` and `SessionOptions` change shape (see Interactive auth).
- **Stop conditions.** Record the reason here and stop the affected track, not the milestone, if:
  - the 8.0.x trial does not negotiate AES with this client, even after nested virtualization is enabled;
  - the FortiGate-VM cannot boot on the lab VM under TCG or nested KVM within the lab budget (restore failures fall back to a cold boot first);
  - the trial license shows invalid after a restored or cold boot of the activated disk with outbound access closed (a license refusal, recorded separately from QEMU failures);
  - FortiGate's certificate AUTH cannot be verified with ring and webpki.

## Alternatives considered

License statements below are a reading of license text, not legal advice. The decision does not depend on them, because the chosen path adds no license outside the allow list.

- **openconnect through FFI.** It implements Fortinet SSL VPN with SAML and DTLS. Not chosen: LGPL-2.1 linking on three operating systems, a C build with GnuTLS or OpenSSL, and its own TUN-oriented I/O model.
- **openfortivpn.** Not chosen: GPL-3.0 is incompatible with the workspace license, and it drives pppd and the OS network stack. Its behaviour is reference reading only; no code is taken.
- **PSK gateway authentication behind an opt-in.** Not chosen: it would break RFC 7296 §2.16 and the ADR 0007 stance that gateway certificate verification is not optional.
- **Reverse-engineering IKEv2 SAML.** Not chosen: proprietary, undocumented, with EULA and interop risk.
- **MODP-2048 in this repository on a big-integer crate.** Deferred: it would implement a crypto primitive here, against ADR 0007, for a case that one admin setting removes.

## Amendment, 2026-12-09: FortiOS 7.4.14 permanent-trial capture

The lab gateway is a FortiGate-VM running FortiOS 7.4.14 on a permanent-trial licence. That licence offers DES only for IKE and ESP. Its built-in EAP proxy fails to start its TLS context, so local users cannot authenticate over EAP and a RADIUS server is needed. It runs no SSL VPN daemon, and its CA store refuses RSA CAs and intermediates. Our client therefore cannot connect to it. A stock strongSwan 6.0.1 initiator negotiated DES-CBC/HMAC-SHA2-256 instead and recorded what does not depend on the cipher ([`m4-capture.sh`](../../scripts/interop/m4-capture.sh); known answers in `crates/vpn-ipsec/tests/fixtures/fortigate-7.4/`). Status stays Proposed: the live test needs a licence without the low-encryption limit.

- **AUTH method.** With `digital-signature-auth disable`, the default, an ECDSA P-256 gateway signs with method 9 and an RSA-2048 gateway with method 1. With it enabled, both sign with method 14, and FortiGate uses the first hash of its own list that the initiator offers; its default list starts with SHA-512. The client advertised SHA-512 without being able to verify ECDSA with it. It now advertises SHA-256 and SHA-384 only, and accepts either hash on P-256 and P-384 keys (FortiGate signed a P-256 key with SHA-384). RSA under method 14 (PKCS#1 v1.5 with SHA-2) stays refused, as decided above: an RSA gateway keeps the default and the profile sets `fortigate_compat`.
- **IDr.** With `localid-type fqdn` the IDr is `ID_FQDN`. By default it is `ID_DER_ASN1_DN`, the leaf's subject. Decided on 2026-12-09: for any `gateway_id`, the verifier also accepts an `ID_DER_ASN1_DN` IDr equal, byte for byte, to the subject of the leaf it verified. That IDr adds no identity claim, because the leaf's subject alternative names must still name `gateway_id`; a `GatewayId::Dn` setting is not needed.
- **CERT payloads.** The leaf, then the issuing root when FortiGate holds it. An intermediate imported together with the leaf is not sent.
- **IKE_AUTH response size**, with an initiator that does not support fragmentation: 1048–1072 bytes for an ECDSA leaf and its root, 1232–1248 bytes for an RSA-2048 leaf alone, and 1744 bytes for an RSA-4096 leaf alone. This licence could not hold an RSA root, so an RSA chain was not measured; the RSA-4096 leaf alone already exceeds 1280 bytes.
- **IKE fragmentation.** To an initiator that does not offer it, FortiGate sends the 1744-byte reply as one UDP datagram, which IP fragments on a 1500-byte path; it arrived on the lab path, but a path that drops IP fragments loses it. To one that offers `FRAGMENTATION_SUPPORTED`, FortiGate answers it and sends the reply in two Encrypted Fragments (1124 and 684 bytes on the wire). FortiGate fragmented that reply although the initiator's request was not fragmented. Decided: the client offers fragmentation and reassembles `IKE_AUTH` responses (RFC 7383); its own requests stay unfragmented, and a fragment after the handshake, where the gateway's messages are small, is dropped and logged.
- **Configuration reply.** TSr is `0.0.0.0/0` even with `ipv4-split-include`. FortiGate returns only the attributes the initiator requests: DNS only when asked for. The `INTERNAL_IP4_SUBNET` reply was not observed, because strongSwan does not request it.
- **Push approval.** While the RADIUS verdict is pending, FortiGate drops retransmitted requests ("detected retransmit; waiting for RADIUS response") and answers once the verdict arrives; a 20 s hold connected. The RADIUS server's `timeout` and the global `remoteauthtimeout` (both 5 s by default) must exceed the approval time. Otherwise FortiGate deletes the SA without notifying the client, which then times out.

SSL VPN decisions taken the same day, without a capture:

- **Push wait.** When the gateway answers the login with an `ftm_push` challenge, the connect deadline is extended once by `FortiSslConfig::push_wait` (default 60 s, 5–120 s). Unlike IPsec, where a push cannot be told apart from a slow gateway and `push_wait` is opt-in, the portal announces the push, so a default is safe.
- **An unsent code.** A failure to reach the gateway before the login form is sent stays retryable even with an appended OTP: the code never left the client, and the next attempt prompts for a fresh one. Once the form is being sent, any failure after a code is final, as before.

## Amendment, 2026-12-16: live tests blocked, milestone closed

Decided by the user on 2026-12-16: M4 closes with its live steps recorded as blocked, so that `0.1.0` can be tagged without them. This uses the exit clause in this ADR's Status ("or this ADR records the stop reason") and in the [roadmap](../ROADMAP.md#m4--fortinet).

- **Stop reason.** No full-encryption FortiGate licence is available. The only gateway at hand is the FortiOS 7.4.14 permanent trial described in the 2026-12-09 amendment: DES-only IKE and ESP, an EAP proxy that cannot start, no SSL VPN daemon and a CA store that refuses RSA chains. The client refuses DES, so no `VpnClient` session can run against it. The stop condition "the trial does not negotiate AES with this client" therefore holds for both tunnel types.
- **What stands.** The IPsec deltas (legacy AUTH methods 1, 9 and 10 behind `fortigate_compat`, the `ID_DER_ASN1_DN` IDr rule, IKE_AUTH fragment reassembly, CP subnets intersected with TSr, appended OTP and push tolerance) and the SSL VPN engine (password, OTP and push, browser and SAML login, cookie login and fresh-cookie recovery) are implemented and pass their offline tests and the capture known answers. Nothing here is gateway interoperability.
- **What stays unproven.** A live IPsec session through `VpnClient` with one verified TCP echo; the `INTERNAL_IP4_SUBNET` reply from a real gateway; any SSL VPN tunnel on a real gateway; token, push and SAML policies on real firmware. A strongSwan result cannot close any of these rows.
- **Release status.** `fortissl` and the Fortinet IPsec options stay experimental and off by default in `0.1.0`. The [protocol matrix](../PROTOCOL_MATRIX.md) keeps both rows at "no live FortiGate session".
- **Reopening.** A licensed, isolated FortiGate reopens the live track as new work: run phase 8 of the [M4 plan](../../plans/261208-1742-m4-fortinet/plan.md) and add a Result amendment here. This decision is not rewritten.

## Amendment, 2026-12-21: `fortigate_compat` covers RSA-SHA1 only

AES-CBC with HMAC-SHA2 is now in the default IKEv2 offer, so `fortigate_compat` no longer changes the offer. It is shorthand for allowing `ike-rsa-sha1-auth` ([ADR 0013](0013-secure-by-default-compatibility-by-opt-in.md)). Pre-shared keys, out of scope above, exist as a separate opt-in; MODP groups remain unsupported in IKEv2.

## Amendment, 2026-12-23: a password without an answer is retried unless a person was asked

The rule above for the round after the MSCHAPv2 response also applied without a push: a network that failed in that moment ended the session for good. By user decision on 2026-12-23, a timeout there is `Rejected` only with `push_wait` or a one-time code. Otherwise it is a `Handshake` error, which the reconnect policies retry. A gateway that pushes while `push_wait` is not set may therefore push once for each attempt of the policy: up to 3 by default, 10 with the default `RecoveryPolicy`.

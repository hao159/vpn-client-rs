# ADR 0007: IKEv2/IPsec as a Rust-native engine

## Status

Accepted, 2026-12-08 (proposed the same day). The prototype passed the live handshake and TCP echo; see the Result section.

The status moves to Accepted when the prototype completes the handshake and one verified TCP echo against a stock strongSwan gateway, or this ADR records the stop reason. Either result is added to this ADR as an amendment; the decision and its alternatives are not rewritten.

## Context

The roadmap asks for a userspace IKEv2 engine with ESP in UDP encapsulation, covering library selection, NAT-T, EAP options and packet I/O without kernel XFRM ([ROADMAP](../ROADMAP.md)). Decrypted IP packets must reach the packet channel of [ADR 0004](0004-engine-contract.md) with no TUN device. Two research records collected the evidence on 2026-12-08: the [Rust-native path](../../plans/reports/researcher-261208-0510-ikev2-rust-native.md) and the [FFI, licensing and lab path](../../plans/reports/researcher-261208-0510-ikev2-ffi-and-lab.md). The scope and acceptance criteria of the prototype are in the [IKEv2/IPsec feasibility plan](../../plans/261208-1343-m3-ikev2-ipsec-feasibility/plan.md).

- No IKEv2 crate can be adopted as a dependency:
  - [`ryke`](https://github.com/excitoon/ryke) 0.3.0 (MIT) is the only Rust initiator with ESP on crates.io. It has a single author and blocking `std` sockets, and its ESP keeps no replay window. Its dependency `rsa` 0.9 is affected by [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071).
  - `fynx-proto` is an alpha whose strongSwan interop tests are marked ignored.
  - `jkipsec` is a responder.
  - `ipsec-parser`, `sawp-ike` and the `packet-dissector-*` crates are parsers.
  - The VICI and XFRM crates drive a privileged daemon or the kernel.
- Omnitun's `vpn-ipsec` ([Omnitun](https://github.com/GarageDeveloper/omnitun), Apache-2.0) is reference reading only; this repository copies no Omnitun code ([omnitun.md](../research/omnitun.md)).
- The protocol surface is specified by RFC 7296 (IKEv2), RFC 4303 (ESP), RFC 4106 and RFC 5282 (AES-GCM in ESP and IKE), RFC 3948 (UDP encapsulation), RFC 7427 (signature authentication), RFC 5903 (ECP groups), RFC 2759 (MSCHAPv2) and RFC 3079 (its key derivation).
- ring 0.17.14 (already in `Cargo.lock` through boringtun) covers AES-128/256-GCM, HMAC-SHA2, X25519, ephemeral ECDH on P-256 and P-384, and ECDSA verification. rustls-webpki 0.103 (already a workspace dependency) covers certificate paths, name checks and custom EKU policies. MD4 and DES, which MSCHAPv2 needs, come from RustCrypto `md4` 0.11 and `des` 0.9. All of these pass the allow list in [`deny.toml`](../../deny.toml).
- RFC 7296 §2.23 lets a responder send raw ESP (IP protocol 50) unless it detects a NAT, and receiving raw ESP needs a privileged socket. A userspace client must therefore make the gateway encapsulate.

## Decision

- Implement IKEv2/IPsec as a new engine crate, `vpn-ipsec`, written in Rust against the RFCs above. It is compiled only with a new, non-default `ipsec` cargo feature of `vpn-client-rs` while it is experimental.
- ring 0.17 provides ECDH, AEAD, HMAC and signature verification; rustls-webpki 0.103 provides certificate paths; RustCrypto `md4` and `des` are used only inside EAP-MSCHAPv2. No crypto primitive is implemented in this repository.
- `deny.toml` is unchanged; no new license or license exception is added.
- The prototype implements this envelope and nothing more:
  - **Transport.** One UDP socket to the gateway's configured port from the first packet, with the 4-byte non-ESP marker on every IKE message and no float to port 500 or 4500.
  - **NAT detection.** The client sends a deliberately wrong `NAT_DETECTION_SOURCE_IP` to ask any gateway for UDP encapsulation. It does not check the gateway's NAT-D values; encapsulation is confirmed from received ESP-in-UDP traffic.
  - **Proposals.** IKE `aes256gcm16-aes128gcm16-prfsha256-prfsha384-prfsha512-ecp256-x25519-ecp384`, sending the ECP-256 KE first. ESP `aes256gcm16-aes128gcm16` with no ESN.
  - **Gateway authentication.** RFC 7427 certificate signatures with ECDSA P-256/SHA-256 or P-384/SHA-384 only. The certificate chains to the profile CA, and if it has an EKU, that EKU must include serverAuth or `id-kp-ipsecIKE`. The configured gateway identity must match both IDr and the certificate.
  - **Client authentication.** EAP-MSCHAPv2. IDi is an `ID_RFC822_ADDR` equal to the EAP identity, and the same string answers the EAP Identity request. The final AUTH is keyed with the MSK derived from the MSCHAPv2 master keys (RFC 3079). The order of the send and receive halves and the MSK length are fixed by an independent test vector during implementation, not by our own output, and recorded in the Result section.
  - **Configuration and traffic selectors.** A CP request for `INTERNAL_IP4_ADDRESS` and `INTERNAL_IP4_DNS`; one CHILD SA in tunnel mode with TSi and TSr of 0.0.0.0/0, narrowed by the gateway.
  - **Data plane.** A 64-packet replay window, and NAT keepalives every 20 s without outbound traffic.
  - **Liveness.** The client answers every gateway INFORMATIONAL request. After `IpsecConfig.dpd_interval` (default 30 s, bounded 10 s to 3600 s) without authenticated inbound traffic, it sends an empty INFORMATIONAL request. It declares the tunnel lost only when that request runs out of retransmits. A DELETE from the gateway ends the session, and disconnect sends a DELETE of the IKE SA.
- **Error classification.**
  - Terminal `VpnError::Rejected` (`crates/vpn-core/src/error.rs`) covers two cases:
    - refusals carried inside the authenticated SK exchange: `AUTHENTICATION_FAILED`, an EAP failure, a refused CHILD transform, `TS_UNACCEPTABLE`, `FAILED_CP_REQUIRED` and `INTERNAL_ADDRESS_FAILURE`;
    - this client's own verdicts on authenticated data: an untrusted gateway certificate, an identity mismatch, an AUTH method or algorithm outside the envelope, and an EAP method other than MSCHAPv2.
  - Unauthenticated IKE_SA_INIT notifies, such as `NO_PROPOSAL_CHOSEN`, a second `INVALID_KE_PAYLOAD` or `INVALID_SYNTAX`, are retryable `Handshake` errors. So is every timeout.
  - The reason is that the session never retries `Rejected` (`crates/vpn-core/src/session.rs`). Retrying cannot change an authenticated refusal, but a spoofed unauthenticated reply must not stop future retries.

## Consequences

- **Security-critical code.** The gateway verifier and the credential firewall are hand-written and security-critical. The firewall's rule is that no EAP response leaves the client before the gateway's certificate, identity and AUTH signature have verified. Both go on the independent security review list of the hardening milestone ([ROADMAP](../ROADMAP.md), [SECURITY_MODEL](../SECURITY_MODEL.md)).
- **Username disclosure.** The username in IDi is encrypted under keys shared with a gateway that has not yet proven its identity. An active attacker posing as the gateway learns the username, but not the password.
- **MSCHAPv2 strength.** MSCHAPv2 is only as strong as the IKE SA that wraps it: a 2^56 DES search over a captured exchange recovers the NT hash. Gateway certificate verification is therefore not optional.
- **Session length.** Without rekeying, the tunnel ends when the gateway rekeys the CHILD SA, about 54 to 66 minutes with strongSwan defaults. A gateway rekey request is answered with `NO_ADDITIONAL_SAS`, and the tunnel ends with `TunnelLost`.
- **Incompatible gateways.** Some gateways cannot connect:
  - gateways that require MODP groups, AES-CBC or AES-CTR, RSA signatures, or IKE fragmentation;
  - gateways that ignore the forced NAT detection and send raw ESP.
- **NAT-D forcing is unproven.** The lab gateway forces UDP encapsulation on its own (`encap = yes` and `kernel-libipsec`), so the prototype does not prove that the client's NAT-D forcing works against a gateway that does not.
- **Denial of service.** IKE_SA_INIT responses and notifies are unauthenticated. An on-path attacker can delay or disrupt an attempt, but under the classification above it cannot make the session give up for good.
- **Partial zeroization.** The EAP password, NT hash, MSK, SK_* keys and CHILD keys are zeroized on drop; copies held inside ring are not. This is the same limit as [ADR 0006](0006-openvpn-rust-native.md).
- **Committed key fixture.** Unlike M2, one committed known-answer fixture holds real ephemeral session values from a torn-down lab run of the reference strongSwan client. Its fields are fixed and a test enforces them. These values protect nothing after the run, and an exact-value leak check blocks every other run secret from the tree.
- **Shared helpers.** The replay window, IPv4 packet filters and text sanitizer move from `vpn-openvpn` into `vpn-core` and serve both engines. The WireGuard filter (`crates/vpn-wireguard/src/filter.rs`) and the M1 and M2 lab scripts keep their own copies for now; moving them onto the shared code is follow-up work.
- **Build cost.** Builds that enable `ipsec` add `md4`, `des` and their RustCrypto support crates (`cipher`, `digest`, `crypto-common`, `hybrid-array`, `typenum`, `inout`, `block-buffer`, `const-oid`). They need no new C toolchain.
- **Production follow-ups**, not part of the prototype:
  - CHILD SA and IKE SA rekeying, and IKE fragmentation (RFC 7383);
  - MODP-2048 and AES-CBC with HMAC-SHA2;
  - RSA signatures, client certificates, PSK, EAP-TLS and EAP-TTLS;
  - IPv6 inner traffic, MOBIKE or session rebinding, profile loading and CLI support;
  - fuzzing of the IKE and ESP parsers.

  FortiGate-specific deltas belong to the Fortinet milestone.
- **Stop conditions.** Work stops and the reason is recorded in this ADR, which the roadmap accepts as a documented reason to stop, if:
  - the gateway sends raw ESP despite the forced NAT detection;
  - the stock gateway rejects an RFC-following initiator after the reference strongSwan client passed, and `ike 4` logs cannot isolate the cause within the prototype budget;
  - strongSwan's RFC 7427 signatures cannot be verified with ring and webpki;
  - the lab cannot host the gateway with userspace ESP under the seccomp profile and an unchanged host snapshot.

## Result (amendment, 2026-12-08)

The prototype met the acceptance criterion. One `VpnClient` session completed IKEv2 with EAP-MSCHAPv2 against stock strongSwan 6.0.1 in Docker, which used userspace ESP (`kernel-libipsec`). The session echoed a TCP marker byte for byte through ESP in UDP and the unchanged netstack, with one connect attempt. The runner's host snapshot and the VM's kernel modules were unchanged. Evidence: [IKEv2/IPsec M3 interop](../reports/interop-ipsec-m3-2026-12.md). None of the stop conditions occurred.

- **Proven live against one gateway:**
  - The handshake and the gateway certificate check (ECDSA P-256).
  - EAP-MSCHAPv2 with the MSK-keyed AUTH.
  - The CP-assigned address and DNS, and narrowed traffic selectors becoming routes.
  - AES-GCM ESP in UDP in both directions.
  - COOKIE and INVALID_KE retries (the retry fixture negotiated ECP-384).
  - A clean DELETE on disconnect, with no SA left on the gateway.
- **Proven offline:**
  - The key schedule against a strongSwan capture (`strongswan_capture_reproduces_every_key`).
  - The verifier, the credential firewall, EAP binding, error classification, and the ESP and driver behaviour (see the report).
- **Not proven:**
  - That the deliberately wrong `NAT_DETECTION_SOURCE_IP` makes a gateway encapsulate. The lab gateway forces encapsulation on its own.
  - Interop with any gateway other than strongSwan 6.0.1, and live runs on macOS and Windows.
- **MSK half order.** The 64-byte MSK is the client's send start key (Magic2), then the client's receive start key (Magic3, which is the server's send key), each 16 bytes per RFC 3079, then 32 zero bytes. This is strongSwan's layout in `eap_mschapv2.c`, which names the same halves from the server's side, MasterReceiveKey then MasterSendKey.
  - The RFC 3079 §3.5.3 vector confirms the second half, the server's send key (Magic3).
  - No published vector exists for the first half (Magic2).
  - The whole MSK is confirmed by strongSwan accepting the MSK-keyed AUTH in every live case.
  - The strongSwan capture holds an MSK but not the MSCHAPv2 challenges, so it checks only the length.
- **Deviations from the decision above:**
  - The handshake restarts with fresh state, at most 3 attempts, after an unauthenticated failure, because ring's ephemeral key shares are single-use.
  - A certificate or AUTH failure that persists through all attempts is `Rejected`. IKE_SA_INIT refusals and timeouts stay retryable.
  - A DELETE goes out on every exit that leaves an IKE SA on the gateway, including authenticated handshake failures.
  - ICMP-caused UDP errors are transient in both the IPsec and OpenVPN drivers (`vpn_core::is_transient_udp_error`).
  - Protocol and port limits in traffic selectors are ignored. This fails closed, because the gateway drops traffic outside them.
- **Effort.** The estimate was 2 to 3 weeks. The prototype took one agent-assisted working day, 2026-12-08:
  - research and plan from about 05:10 Pacific;
  - the live echo passed at 08:33;
  - two independent code reviews in between.

  Treat this as the cost of a narrow, well-specified envelope against one gateway. It is not a production estimate.
- **Recommendation for the production milestone**, in order:
  1. CHILD SA and IKE SA rekeying, because the session currently ends at about an hour.
  2. IKE fragmentation (RFC 7383).
  3. MODP-2048 and AES-CBC with HMAC-SHA2, RSA signatures, then client certificates and EAP-TLS/TTLS.
  4. Fuzzing of the IKE, EAP and ESP parsers, and an independent review of the verifier and the credential firewall.
  5. Interop with a second gateway that does not force encapsulation, to prove or drop the NAT-D forcing.
  6. Moving the WireGuard filter and the M1 and M2 lab scripts onto the shared `vpn-core` helpers.

  FortiGate-specific deltas stay with the Fortinet milestone.

## Alternatives considered

License statements below are a reading of license text, not legal advice. The decision does not depend on them, because the chosen path adds no license outside the allow list.

- **Embedding strongSwan's `libcharon` with its userspace ESP library `libipsec`.** This is technically viable: `src/libipsec/ipsec_processor.h` exposes plaintext packet callbacks, and the strongSwan Android app uses them in place of an OS IPsec stack. Not chosen because:
  - strongSwan is GPL-2.0-or-later, and its `LICENSE` states that linking it makes a combined work covered by the GPL;
  - a commercial non-GPL license from secunet is a business decision and would not carry over to downstream users of an MIT/Apache crate;
  - it adds a C, autotools and OpenSSL build on three operating systems, and process-global daemon state.
- **The `strongswan` / `strongswan-sys` crates.** Not chosen: they are GPL-2.0-or-later FFI to the same code, have a single maintainer, and their repository URL returned 404 on 2026-12-08.
- **strongSwan as a separate process with a custom packet-bridge plugin.** Not chosen: without the plugin the data plane is kernel XFRM or a TUN device. With it, we would maintain a C plugin under the GPL and ship charon per operating system, and the Windows story is weak.
- **libreswan, Linux XFRM directly, Windows RAS IKEv2, and Apple Personal VPN (`NEVPNProtocolIKEv2`).** Not chosen: each places packets in the operating system's network stack and needs privileges or a system tunnel, so none satisfies Mode A.
- **Depending on `ryke`.** Not chosen because of RUSTSEC-2023-0071 through `rsa` 0.9, blocking I/O, the missing replay window and the project's maturity. Its documented interop lessons are reference reading.

## Amendment, 2026-12-11: rekeying and profiles

[ADR 0011](0011-production-openvpn-and-ipsec.md) takes up CHILD SA and IKE SA rekeying (as responder and initiator), the `AUTH_LIFETIME` reconnect, a prompted EAP password, a gateway given by host name, TOML profiles, CLI support and session rebinding in M7. A gateway `CREATE_CHILD_SA` is no longer answered with `NO_ADDITIONAL_SAS`. The decisions above stay as the record of the prototype.

## Amendment, 2026-12-21: default offer, EAP-TLS and pre-shared keys

Decided in [ADR 0013](0013-secure-by-default-compatibility-by-opt-in.md):

- AES-CBC with HMAC-SHA2 joins the default IKE and ESP offers after AES-GCM.
- The client may authenticate with EAP-TLS (TLS 1.2 or 1.3) instead of EAP-MSCHAPv2. The authentication server has its own name and CA, separate from the gateway's.
- Pre-shared keys are available as the opt-in `ike-preshared-key`.

## Amendment, 2026-12-30: IPv6 inside the tunnel

`IpsecConfig::ipv6` asks the gateway for IPv6 beside IPv4, in the same CHILD SA.

- It is off by default, unlike OpenVPN, where the server pushes IPv6 without being asked. Here the client has to ask first, and a gateway may answer an offer of both families with `TS_UNACCEPTABLE` instead of narrowing it (RFC 7296 §2.9). Without the setting the request is byte for byte what it was.
- There is no second try without IPv6. A refusal that can come from the IPv6 part names the setting.
- A gateway that narrows the offer to IPv4, or gives no IPv6 address or network, leaves the session with IPv4 and a warning. An IPv4 address stays required.
- The rules for IPv4 hold for each family: the assigned address must be a host inside TSi, and the selectors are narrowed by `INTERNAL_IP6_SUBNET`.
- A rekey must still carry each address of the tunnel. One that loses a family is refused with `TS_UNACCEPTABLE`, or our own is dropped and the new SA deleted: otherwise the tunnel would look up while one family goes nowhere.
- ESP names IPv6 with next header 41. A packet whose version differs from its next header is dropped, and so is every IPv6 packet when none was negotiated. L2TP transport mode still takes only UDP.
- `fortigate_compat` and L2TP/IPsec refuse the setting: IPv6 was never tested with a FortiGate, and L2TP here carries only IPv4.

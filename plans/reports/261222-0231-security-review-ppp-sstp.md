# Security review: PPP authentication and SSTP

- Commit `1f4f696`, compared with `main`, 2026-12-22. Independent review; product files were not changed.
- Scope: `vpn-ppp-eap`, `vpn-sstp`, PPP and IPCP in `vpn-l2tp`, their profile and engine surface, `vpn_core::SecurityPolicy`, and the related fuzz entry points.
- Not in scope: L2TP control, IPsec and IKE internals (other reviewer).

## Verdict

**No Critical, High or Medium finding. Nothing in this scope blocks the merge.**

The MS-CHAPv2 arithmetic, the MPPE key direction, the SSTP crypto binding, the method pinning and the EAP-TLS state machine match the RFCs, MS-SSTP and the reference implementations. I found no path that lets a server:

- choose a weaker PPP method;
- skip authentication or reach IPCP before it;
- skip the crypto binding, or bind with a zero key.

There are three Low findings from this branch, all about warnings or documentation, two Low items that also exist on `main`, and some Info notes.

## Findings

### F1. Low: no `SecurityWarning` when the MS-CHAPv2 response was sent but the connect failed

- **Confidence:** high, proven by a test. **Introduced:** this branch.
- **Where:** `crates/vpn-sstp/src/link/engine.rs:236-238` (warns after IPCP); `crates/vpn-ipsec/src/l2tp_engine.rs:530-532` (warns after the tunnel is published). SSTP is proven by the test; L2TP is by reading.
- **Attacker:** a gateway that passes the outer authentication but is hostile or compromised. For L2TP with a pre-shared key, this is any on-path holder of that key.
- **Scenario:**
  1. The client sends its NT-Response, which is enough for an offline attack on the NT hash.
  2. The gateway closes the connection.
  3. The attempt ends as `Handshake("SSTP negotiation interrupted")`, which a managed session retries, sending a new response each time.
  4. Neither the application nor the log ever sees a `SecurityWarning`.
- **Contradicts:**
  - `crates/vpn-core/src/state.rs:83-84`: "Emitted for each mechanism in use on every connect attempt that reaches it".
  - `docs/guide/library.md:224-225`: the session "reports each mechanism the server made it use".
  - ADR 0013: "the application is told".
- **Fix:** emit the warning immediately before the first CHAP Response is sent, or when LCP agrees on MS-CHAPv2, once per attempt. For L2TP, also emit the IKE warnings when the mechanism is used, not after IPCP. If the current timing is intended, correct the three texts instead; that is the weaker choice.

Test, added temporarily to `crates/vpn-sstp/tests/`. `attempt` is the helper of `tests/mschapv2.rs`, extended to take the authentication method:

```rust
#[tokio::test]
async fn review_response_disclosed_without_a_security_warning() {
    let (r, ev) = attempt(true, |mut io| async move {
        open_lcp(&mut io, true).await;                 // LCP agrees on 3,5,c2,23,81
        send(&mut io, CHAP, &ChapServer::new("x", "y").challenge(4)).await;
        assert_eq!(read(&mut io, CHAP).await.len(), 4 + 1 + 49 + 8); // the response
        io.shutdown().await.unwrap();
    }).await;
    assert!(ev.iter().any(|e| matches!(e, SessionEvent::SecurityWarning(_))), "NO WARNING");
}
```

Output:

```text
result Some(Handshake("SSTP negotiation interrupted"))
events [RemoteSelected { remote: 127.0.0.1:45263 }]
panicked: NO WARNING
```

### F2. Low (documentation): the combined risk of a shared IKE key and PPP authentication is not stated

- **Confidence:** high, by reading. **Introduced:** this branch.
- **Where:** `docs/guide/profiles.md:229-242` gives the profile `allow_legacy = ["ikev1", "ike-preshared-key", "ppp-mschapv2"]`. `docs/SECURITY_MODEL.md:46` covers offline attacks on MS-CHAPv2 only for IKE. `crates/vpn-l2tp/src/ppp.rs:638-639,663-664` discards the PPP keys.
- **Attacker:** on-path, and knows the pre-shared key. With a group key, that is every other user.
- **Scenario A, MS-CHAPv2:** the attacker poses as the gateway and gets a valid NT-Response. A dictionary attack, or a DES search of at most 2^56, recovers the NT hash. That is usually the user's directory credential, not only the VPN login. The client's check of the authenticator response comes too late to prevent it.
- **Scenario B, EAP-TLS:** the attacker terminates IPsec on both sides and relays the inner EAP-TLS unchanged. Both ends authenticate, and the attacker still reads and changes all traffic. L2TP/IPsec has no equivalent of the SSTP crypto binding.
- **Reference:** RFC 3748 §7.4 (tunnelled EAP without binding); RFC 2759 §8.5 (three DES keys from the NT hash, the third with only 16 unknown bits).
- **Assessment:** this is inherent in the protocol, and the maintainer accepted the mechanisms. The code is right to require three opt-ins. Each warning is accurate alone, but none says that together the shared key exposes the user's password hash.
- **Fix:** state both scenarios beside the example profile and in `SECURITY_MODEL`. Say that PPP authentication, EAP-TLS included, does not make up for a pre-shared key that others hold. Extend row 46 to PPP.

### F3. Low (documentation): `SECURITY_MODEL` says EAP-TLS is TLS 1.3 only

- **Confidence:** high, by reading. **Introduced:** this branch.
- **Where:** `docs/SECURITY_MODEL.md:94`: "TLS 1.3 only ... the commitment byte is required before success".
- **Actual behaviour:** true for SSTP only. L2TP (`crates/vpn-ipsec/src/l2tp_session.rs:91-94`) and IKEv2 (`crates/vpn-ipsec/src/config.rs:59-62`) always allow TLS 1.2, without a commitment byte, an opt-in or a warning.
- **Impact:** the TLS 1.2 profile itself is sound: ECDHE with AEAD only, Extended Master Secret required, no resumption, and a client certificate must be requested. What the user loses is client certificate privacy: whoever terminates the outer tunnel sees the certificate in clear. RFC 9190 §2.1.8 and §5.1 describe the difference.
- **Fix:** correct the row and list the TLS 1.2 tolerance per protocol. ADR 0012 already records the L2TP decision.

### F4. Low: certificate revocation is not checked, and the SSTP and EAP-TLS rows do not say so

- **Confidence:** high, by reading. **Pre-existing** for SSTP; this branch extends it to IKEv2 EAP-TLS.
- **Where:** `crates/vpn-ppp-eap/src/lib.rs:211-214`; `crates/vpn-sstp/src/https.rs:30-40`.
- **Attacker:** holds the key of a revoked but unexpired server certificate.
- **Reference:** RFC 9190 §5.4: with TLS 1.3, revocation status "MUST be checked" for the whole chain except the trust anchor. The crate header cites RFC 9190.
- **Fix:** document the limit in rows 92 and 94, as rows 38 and 44 already do for OpenVPN and IKEv2. Later, accept caller-supplied CRLs through `WebPkiServerVerifier::with_crls`.

### F5. Low: garbage during the outer TLS handshake ends a managed SSTP session

- **Confidence:** high, by reading. **Pre-existing**, and documented as a limit in `SECURITY_MODEL.md:98`.
- **Where:** `crates/vpn-sstp/src/https.rs:146-149`; `crates/vpn-sstp/src/link/engine.rs:206-215`.
- **Scenario:** an on-path attacker injects one bad record while the client reconnects. The error maps to `Rejected`, which is terminal, so the session stops retrying. This is denial of service only.
- **Fix:** map TLS handshake errors other than certificate errors to `Handshake`.

### Info

| # | Where | Note |
|---|---|---|
| I1 | `crates/vpn-sstp/src/https.rs:35-39` | The outer SSTP TLS 1.2 accepts a server without Extended Master Secret (rustls 0.23.48 defaults `require_ems` to false), silently, while OpenVPN needs an opt-in for that. I see no practical attack: the certificate is verified and the binding covers its hash. Pre-existing. Setting `require_ems` could break old gateways, so document it or decide. |
| I2 | `crates/vpn-ppp-eap/src/testing/fuzz.rs`, `crates/vpn-sstp/src/testing/fuzz.rs:100`, `crates/vpn-l2tp/src/testing/fuzz.rs:105` | No fuzz target reaches `ChapPeer`, the SSTP negotiation loops or the TLS 1.2 policy. `eap_mschapv2` covers only the shared Success parser. Add a `ChapPeer` target. My 300,000 random conversations found no panic and no false success. |
| I3 | `crates/vpn-l2tp/src/ppp.rs:660`, `crates/vpn-ppp-eap/src/mschapv2.rs:166-167` | The pending CHAP Response is a plain `Vec`, and `Des::new(&(*key).into())` leaves a stack copy of a DES key. The hash, HLAK and start keys themselves are `Zeroizing`. |
| I4 | `crates/vpn-ppp-eap/src/mschapv2.rs:72-77` | The domain is cut at the first backslash, as in hostap `mschapv2_remove_domain`. pppd `ChallengeHash` cuts at the last (`strrchr`). They differ only for names with two backslashes, and the login then fails closed. |
| I5 | `crates/vpn-ppp-eap/src/mschapv2.rs:128-143` | Unicode noncharacters are dropped from the password, as the code says strongSwan does. RFC 2759 §8.3 does not do this. A password containing one fails closed on other servers. |
| I6 | `crates/vpn-l2tp/src/ppp.rs:204-216` | `PppSetup` accepts `PppAuth::Mschapv2` without a policy, although the `PppAuth` documentation says links refuse it. Only `L2tpConfig::validate` checks. The crate is internal (`publish = false`) and the engine always validates. |
| I7 | `crates/vpn-core/src/engine.rs:36-40` | The warning event uses `try_send`, so a full event queue drops it. The log line remains. |

## Answers to the nine questions

1. **MS-CHAPv2: correct.** The authenticator response is mandatory, compared without branching on content, and checked before IPCP or binding. The peer challenge comes from the system generator and is fresh for each link. A Failure is terminal, including `R=1` with a new challenge; there is no password change. A different second challenge is refused, and an identical one gets the identical response. Reflection does not apply: the client never acts as an authenticator, and the proof needs MD4 of the NT hash.
2. **Key derivation: correct.** The HLAK is client send key, then client receive key, 32 bytes, no padding needed. For EAP-TLS it is MSK[0..32], the client's send key.
3. **Crypto binding: correct.** SHA-256 only; a SHA-1-only server is refused. The hash is of the leaf on the same TLS stream. The binding is written before IPCP, and a zero key is refused. TLS, the CA, the host name and an explicit serverAuth usage are all checked before the HTTP request, so before any PPP.
4. **Downgrade: none found.** The link pins one LCP authentication option. Everything else, including no authentication, is never acknowledged. Allowing `ppp-mschapv2` on an EAP-TLS connection still does not let the server choose it. LCP renegotiation after authentication ends the link. See F1 for the warning.
5. **EAP-TLS: sound.** The repeated length field must equal the first one; the total is capped at 64 KiB, and memory grows only with received data. Success needs a finished handshake, a selected client certificate and, for TLS 1.3, the protected indication. No resumption. The outer identity is the caller's choice. See F3 and F4.
6. **State machine: no wrong-phase acceptance, unbounded negotiation or panic found.** Limits: 16 LCP, 8 CHAP, 256 EAP and 24 IPCP packets for SSTP within 60 s; 512 packets for L2TP.
7. **Secrets and logs: good.** `Debug` redacts the hash and keys. Server text is reduced to 128 printable ASCII characters, so it cannot inject lines or escapes. Residual copies: I3.
8. **Randomness:** `getrandom` for the peer challenge, the correlation id and the L2TP ids; TLS uses ring. Failures are errors, never a fallback.
9. **Documentation:** honest about MS-CHAPv2 itself (the module header, the risk text and the ADR all say the outer tunnel is the only protection). Gaps: F1, F2 and F3.

## Checked and found correct

"Probe" is a test I wrote for this review and then removed.

| Property | Evidence |
|---|---|
| NtPasswordHash, ChallengeHash, NT-Response, authenticator response | RFC 2759 §9.2 vectors in `rfc2759_hash_example`; I compared the constants with the RFC text |
| DES key expansion and parity | RFC 2759 §9.3 vector in `rfc2759_des_key_generation` |
| Non-BMP passwords | Encoded as surrogate pairs (`unicode_password_is_hashed_as_utf16le`); hostap's `utf8_to_ucs2` has no four-byte case |
| Master key and server-send direction | RFC 3079 §3.5.3 vector in `rfc3079_master_and_start_keys` |
| Client send, then client receive order | Probe with the vector of sstp-client `src/sstp-chap.c` (`__SSTP_UNIT_TEST_CHAP`): both halves match. accel-ppp `sstp.c:2940-2941` builds the server's mirror image |
| HLAK definition | MS-SSTP §3.2.5.2.4: client HLAK is `MasterSendKey \| MasterReceiveKey`; for EAP-TLS, the client MasterSendKey. RFC 5216 §2.3: the first MSK half is peer to authenticator |
| CMK and compound MAC | MS-SSTP §4.7 example compared with Microsoft's page; `microsoft_sha256_binding_is_byte_exact` passes. accel-ppp computes and compares the same MAC (`sstp.c:1777-1792`) |
| SHA-1-only and keyless binding refused | `no_sha1_only_or_keyless_fallback`; `crates/vpn-sstp/src/lib.rs:142,212` |
| No binding for a server without the password | `a_gateway_that_does_not_know_the_password_gets_no_binding`; RFC 2759 §5 requires ending the session |
| No PPP before a verified certificate | `tls_must_match_gateway_ca_hostname_and_explicit_server_auth_before_post` |
| LCP without authentication is never acknowledged | Probe, both methods: 15 requests, 15 Naks, then `Rejected`. L2TP: `an_mschapv2_link_acks_no_other_authentication` |
| IPCP, IPv4, early Success or renegotiation before authentication | Probe: 6 packets for each method; the client sends nothing more and closes |
| LCP renegotiation after authentication | Probe with MS-CHAPv2 on SSTP: closed. L2TP: `ppp.rs:521-528`, `ppp/link.rs:226-227` |
| Allowed policy with EAP-TLS configured | Probe: a server asking for MS-CHAPv2 gets a Nak naming EAP |
| Changed or repeated EAP-TLS length | `a_length_repeated_in_every_fragment_is_accepted_but_not_a_changed_one`; FreeRADIUS `eap_tls.c:364-367` writes the same total each time |
| Spoofed or early EAP-Success, wrong id | `l2tp_policy_rejects_success_before_tls_completes`, `..._plus_two`, `default_policy_rejects_success_id_plus_one` |
| TLS 1.3 without the protected indication | `tls13_without_protected_success_is_rejected_under_any_policy`; RFC 9190 §2.1.1 |
| TLS 1.2 server that asks for no client certificate | `l2tp_policy_rejects_tls12_server_without_client_certificate_request` |
| TLS 1.2 exporter | RFC 5216 §2.3 label with no context; Extended Master Secret required (`lib.rs:229`) |
| L2TP MS-CHAPv2 needs its opt-in | `L2tpConfig::validate`, called by both engine constructors |
| Profile cannot mix methods | `crates/vpn-client/src/profile/ppp.rs:35-79` |

Test runs, all with `--all-features`: `vpn-ppp-eap` 27 passed (2 probes); `vpn-l2tp` 58 passed; `vpn-sstp` 32 existing tests passed, 4 of 5 probes passed, and the fifth is the F1 proof.

## Not verified

- **Windows RRAS.** I ran no live server. The RouterOS report shows a working tunnel, but not that RouterOS checks the compound MAC.
- **EAP-TLS over SSTP** against an independent server that checks the MAC. The derivation matches the specification only by text and by the project's own peer.
- **Long fuzzing.** I ran only the seed tests and my random CHAP probe.
- **Timing and wiping in the compiled binary.** I did not inspect assembly. `constant_time_eq` is used once per exchange, so a timing difference would give an attacker nothing to repeat.
- **rustls, ring and webpki internals**, beyond the `require_ems` default and its check.
- **strongSwan's** password and user name conversion, which the code comments cite.
- **L2TP failure paths** for F1: read, not run.

## Suggested order

1. F1: emit the warning when the mechanism is used.
2. F2 and F3: documentation, before the merge if possible, because the merge decision relies on these texts.
3. F4, I1 and I2 as follow-ups. F5 is a known limit.

## Sources

- RFC [1661](https://www.rfc-editor.org/rfc/rfc1661.txt), [1994](https://www.rfc-editor.org/rfc/rfc1994.txt), [2759](https://www.rfc-editor.org/rfc/rfc2759.txt), [3079](https://www.rfc-editor.org/rfc/rfc3079.txt), [3748](https://www.rfc-editor.org/rfc/rfc3748.txt), [5216](https://www.rfc-editor.org/rfc/rfc5216.txt), [9190](https://www.rfc-editor.org/rfc/rfc9190.txt)
- MS-SSTP [§3.2.5.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/89a68310-0b1e-451b-af9c-0c9ce500bb2e), [§3.2.5.2.3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/223b3d7d-f130-4fa4-bba0-ecdfc79fb3ae), [§3.2.5.2.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/75cb037c-caf5-4364-9897-a8638c1f74ac), [§4.7](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/251f37d7-0261-4086-92bc-30761c4ce8f7)
- [pppd `chap_ms.c`](https://raw.githubusercontent.com/ppp-project/ppp/master/pppd/chap_ms.c), [hostap `ms_funcs.c`](https://w1.fi/cgit/hostap/plain/src/crypto/ms_funcs.c), [hostap `mschapv2.c`](https://w1.fi/cgit/hostap/plain/src/eap_peer/mschapv2.c), [sstp-client `sstp-chap.c`](https://gitlab.com/sstp-project/sstp-client/-/raw/master/src/sstp-chap.c), [accel-ppp `sstp.c`](https://raw.githubusercontent.com/accel-ppp/accel-ppp/master/accel-pppd/ctrl/sstp/sstp.c), [FreeRADIUS `eap_tls.c`](https://raw.githubusercontent.com/FreeRADIUS/freeradius-server/v3.2.x/src/modules/rlm_eap/libeap/eap_tls.c)

# Security re-review: fixes for the three reviews of 2026-12-22

**This is an AI review, not a professional audit.** The reviewer did not write the code.

- **Code:** `138ddae..83ee546`, `crates` and `docs`, detached worktree.
- **Method:** source reading (also rustls 0.23.48 and rustls-webpki 0.103.17), throwaway probes, and 28 mutations of the fixes. Probes and mutations were removed. "Probe" below means a test that was run.
- **Baseline:** the offline tests of `vpn-trust`, `vpn-core`, `vpn-openvpn`, `vpn-ipsec`, `vpn-sstp`, `vpn-anyconnect`, `vpn-fortissl` and `vpn-client-rs` pass with all features.

## Result

No critical or high finding. The two earlier high findings are fixed, and their regression tests fail without the fix. One medium and six low findings remain, plus notes.

| # | Severity | New or remaining finding |
| --- | --- | --- |
| R1 | Medium | A revocation list under some labels or a damaged marker is still ignored silently, although ADR 0014 says never |
| R2 | Low | Three temporary IKE refusals in a row now end a recovery as a failed authentication |
| R3 | Low | With some accepted policies, a second loss ends the session without any attempt |
| R4 | Low | A forged alert after the ServerHello still counts as a refusal of our certificate, before we sent it |
| R5 | Low | The first connect of a session with a `RecoveryPolicy` does retry `AuthenticationFailed`; two documents say otherwise |
| R6 | Low | With several OpenVPN remotes, their order decides whether `AuthenticationFailed` survives |
| R7 | Low | CSTP 503, and server closes during setup, still end a recovery; this is not documented |
| R8 | Info | New false refusals of the revocation check, incompletely documented |
| R9 | Info | Fixes without a test that would notice their loss, and small document gaps |

## Status of the earlier findings

### Trust store

| # | Earlier severity | Status | Note |
| --- | --- | --- | --- |
| 1 Profile drops a list | High | Fixed | All three joined forms are refused. The test fails with the old line-start count. See R1 for a damaged marker |
| 2 Revoked intermediate in the bundle | Medium | Fixed | `RevokedCa`, a configuration error. Mutation caught |
| 3 Newer partition hides a revocation | Medium | Fixed | Both verifier paths. Mutation caught for the leaf, not for intermediates (R9) |
| 4 FortiSSL resumes TLS | Low | Fixed | Now set for every `ClientConfig`. The `vpn-fortissl` tests do not notice its removal (R9) |
| 5 Unsanitised names in FortiSSL | Low | Fixed | Printable, at most 300 bytes. Mutation caught |
| 6 Forged record ends managed recovery | Low | Not fixed, documented | SECURITY_MODEL now names CSTP too |
| 7 `cRLSign` of the configured CA | Low | Not fixed, documented | ADR 0014 now states the real behaviour, with the reason |
| 8 Info items | Info | Partly fixed | Equal or future `thisUpdate`: fixed by checking every list. Labels: partly (R1). Error text of CSTP and SSTP: unchanged and not documented. Clock: cannot be fixed |

### Reconnecting

| # | Earlier severity | Status | Note |
| --- | --- | --- | --- |
| 1 IKEv2 retries failed checks | Medium | Fixed for recoveries | Final if all three tries were refused. Two refusals and a timeout still count as retryable. The rule is too broad (R2) |
| 2 `after_server_close` scope | Medium | Not fixed, documented | Consistent in rustdoc, `library.md`, SECURITY_MODEL and ADR 0004 |
| 3 OpenVPN `AUTH_FAILED` on a live session | Medium | Fixed for recoveries | A refused token still reconnects, as intended |
| 4 Gateway answers 503 | Medium | Partly fixed | SSTP only. CSTP: R7 |
| 5 UDP socket error | Medium | Fixed | Only under a `RecoveryPolicy`; documented |
| 6 `max_backoff = 0` | Medium | Fixed | Minimum lifetime of 30 s. Mutation caught. Side effect: R3 |
| 7 Huge durations panic | Low | Fixed | Both mutations caught |
| 8 Time limit below the first delay | Low | Fixed for the first loss | Refused by `validate`. A later loss can still end that way (R3) |
| 9 Server closes during setup | Low | Not fixed, not documented | R7 |
| 10 Transient TCP errors | Low | Fixed for the three kinds named | SSTP, CSTP, FortiSSL. The SSTP mutation survived; the other two were not mutated |
| 11 Unsupported L2TP message | Low | Fixed | Not tested |
| 12 Wrong limit in the reason | Info | Fixed | The earlier, more useful error is still lost |
| 13 `Cancelled` from a driver | Info | Not fixed, not documented | The earlier review found no engine that does it |
| 14 Stop cause lost on a full queue | Info | Not fixed | `library.md` says that events can be dropped, not that the cause then is unavailable |
| 15 "Cannot hold it in a loop" | Info | Fixed | ADR 0004 corrected |

### OpenVPN over TCP

| # | Earlier severity | Status | Note |
| --- | --- | --- | --- |
| 1 Flooding peer | High | Fixed | Budget and outbound turn are each needed, and each has a test that fails without it |
| 2 One forged alert ends a session | Medium | Partly fixed, rest documented | An alert before the ServerHello is retryable, and failover goes on. Later alerts: R4. Forged certificates and `PeerIncompatible` stay final by decision; SECURITY_MODEL names the attack |
| 3 Inbound key limits | Low | Fixed | Documents match. The tunnel's end at the limit has no test (R9) |

## Findings

### R1. Medium: some revocation lists are still ignored silently

- **Where:** `crates/vpn-trust/src/lib.rs:136-144` (`from_pem`); `pem_blocks` in `crates/vpn-client/src/profile/files.rs` for the damaged marker.
- **Problem:** only labels that contain the exact text `CRL` count as a supplied list. ADR 0014 says a list "is never ignored", including a block whose "label is not `X509 CRL`".
- **Evidence:** probe with a CA and a list that revokes the server's certificate.

  | Second block | Revoked certificate |
  | --- | --- |
  | `BEGIN CERTIFICATE REVOCATION LIST` | **Accepted** |
  | `BEGIN PKCS7`, the label `openssl crl2pkcs7` writes (the probe relabelled a plain list) | **Accepted** |
  | `BEGIN x509 crl` | **Accepted** |
  | `----BEGIN X509 CRL-----` (four dashes) | **Accepted** |
  | `BEGIN X509 CRL ` (extra space) | Bundle refused |

- **Affected:** `ca_pem` of OpenVPN, IPsec and FortiSSL. The CA files of SSTP and EAP-TLS refuse any other label, but from the source they share the four-dash case.
- **Exploitability:** needs such a file, and an attacker on the path with the key of a revoked certificate. The user gets no sign that revocation is off.
- **Fix:** in `from_pem`, refuse every block that is neither a certificate nor a list, as the profile loader does. If other blocks must stay allowed, list their labels. Also refuse text that contains `BEGIN X509 CRL` more often than lists were read, whatever the dashes.

### R2. Low: temporary IKE refusals end a recovery

- **Where:** `crates/vpn-ipsec/src/handshake.rs:1526` and `:1566`.
- **Problem:** `refused` counts every `Rejected` before the gateway authenticated. That includes any error notification, not only failed proofs. The three tries follow each other without a pause.
- **Evidence:** probe. A gateway that answers the first IKE_AUTH with `TEMPORARY_FAILURE`, `INTERNAL_ADDRESS_FAILURE` or `NO_ADDITIONAL_SAS` gives `AuthenticationFailed`. Before the fix this was the retryable `Handshake`.
- **Impact:** an always-on session with a `RecoveryPolicy` stops for good because of a short-lived state of the gateway. Availability only.
- **Fix:** count failed certificate, identity and AUTH checks and `AUTHENTICATION_FAILED`; leave other notifications retryable.

### R3. Low: a second loss can end the session without an attempt

- **Where:** `crates/vpn-core/src/recovery.rs:83` and `:159`, `crates/vpn-core/src/session.rs:1062`.
- **Problem:** the time limit runs from the first loss until a tunnel has lasted `lasting()`. If the limit is shorter than that, it can pass while a healthy tunnel is up. The next loss then gives up at once.
- **Evidence:** probe, second loss after a successful reconnect:

  | `timeout` | `max_backoff` | Tunnel lived | Result |
  | --- | --- | --- | --- |
  | 15 s | 5 s | 20 s | `TimedOut`, no attempt |
  | 15 s | 5 s | 31 s | Reconnected |
  | 300 s | 3600 s | 30 min | `TimedOut`, no attempt |

- **Introduced by the fix?** The first row, yes: the new 30 s minimum. The last row follows from the older rule. The default policy has a limit well above its minimum lifetime (300 s against 30 s).
- **Fix:** refuse `timeout < lasting()` in `validate`, or count only time without a tunnel against the limit.

### R4. Low: an alert after the ServerHello is taken as a refusal of our certificate

- **Where:** `crates/vpn-openvpn/src/control.rs:210` (`TlsStage::of`) and `:251`.
- **Problem:** `protocol_version()` is a sound sign that the ServerHello arrived. It does not show that our certificate was sent. In TLS 1.3 the client sends it only as its handshake completes, so no alert in the `Handshaking` stage can be about it. rustls accepts a plaintext alert there until it has decrypted a first record. In TLS 1.2 the same holds until the client's second flight.
- **Evidence:** probe. A genuine ServerHello followed by the plaintext alert `certificate_revoked` gives `AuthenticationFailed` with TLS 1.3 and with TLS 1.2.
- **Exploitability:** an attacker on the path without the static key can end a recovery. A forged certificate does that too and is documented as final, so this adds little.
- **Fix:** treat TLS 1.3 in this stage as `Opening`. For TLS 1.2, require that the client's certificate flight was written.
- **Sound:** once the handshake is done, rustls takes no more plaintext alerts in TLS 1.3, so such an alert is authenticated and final. A renegotiation failure keeps the current key.

### R5. Low: the first connect retries `AuthenticationFailed`

- **Where:** `crates/vpn-core/src/session.rs:752` uses the rules of `opts.reconnect` for the first connect.
- **Problem:** the rustdoc of `VpnError::AuthenticationFailed` and the SECURITY_MODEL row on spoofed IKE_SA_INIT replies say that a session with a `RecoveryPolicy` does not retry it. During the first connect it does, up to three attempts by default. For IKEv2 with a wrong key that is up to nine handshakes.
- **Evidence:** probe: `connect_managed_with` connected after two `AuthenticationFailed`.
- **Assessment:** this matches the statement that `opts.reconnect` governs the first connect. Whether the product rule covers the first connect is an owner decision.
- **Fix:** say "during a recovery" in both places, or use the bounded rule for the first connect too.

### R6. Low: the order of the remotes decides the outcome

- **Where:** `crates/vpn-openvpn/src/engine.rs:211`, `:331` and `:337`. Read from source, not run.
- **Problem:** `last` keeps only the last remote's error.
  - The first remote refuses our certificate and the second is silent: the result is a retryable error, so the recovery goes on and offers the refused certificate again.
  - The first is silent for a moment and the second refuses: the result is `AuthenticationFailed`, and the recovery ends although the first might return.
- **Impact:** bounded by the policy's limits. The cause the application sees can be wrong.
- **Fix:** choose one rule. For example, report `AuthenticationFailed` only if every remote that was tried gave it.

### R7. Low: two causes still end a recovery and are not documented

- **CSTP 502 to 504** (`crates/vpn-anyconnect/src/metadata.rs`, `parse`): still `Rejected`. The rustdoc of `after_server_close` says CSTP gateways close when they restart, which is exactly this case. The changelog names SSTP only.
- **Closes during setup:** L2TP StopCCN, CDN and PPP terminate (`crates/vpn-ipsec/src/l2tp_session.rs:396`, `:489`, `:494`), OpenVPN `RESTART` before the push (`crates/vpn-openvpn/src/control.rs:681`) and a deleted ISAKMP SA in quick mode (`crates/vpn-ipsec/src/ikev1/mod.rs:284`) are still `Rejected`. The new text says that a closed L2TP call and a restart notice "count as a lost tunnel", which is true only once the tunnel is up.
- **Fix:** return `Handshake` for them, or document the limit.

### R8. Info: false refusals of the revocation check

All fail closed, and all need a supplied list. Probes:

| Case | Result |
| --- | --- |
| The server sends an extra certificate that is revoked but not used by the chain | Refused; documented |
| The server sends an extra certificate that cannot be parsed | Refused as `BadDer`; accepted without a list; not documented |
| Two CAs with one name and different keys, where the old key's list names the serial of a good certificate | Refused; ADR 0014 gives another reason for such refusals (the newest list's signature) |
| An unrelated extra certificate | Accepted |

The check costs one hash lookup per certificate and matching list.

### R9. Info: gaps in the tests and documents

These mutations survived the tests I ran for them:

| Mutation | Tests run |
| --- | --- |
| Only the leaf, not the intermediates, is checked against every list | `vpn-trust` |
| `Io` is a loss for sessions without a `RecoveryPolicy` too | `vpn-core` |
| A spent inbound key does not end the OpenVPN tunnel | `vpn-openvpn` |
| One IKE refusal instead of three is enough for `AuthenticationFailed` | `vpn-ipsec`, handshake |
| The unsupported L2TP message is `Handshake` again | `vpn-ipsec`, L2TP |
| The new network error kinds are refusals again | `vpn-sstp` |
| FortiSSL resumes TLS sessions again | `vpn-fortissl`; the tests in `vpn-client-rs` were not run with it |
| No deadline check at the top of the OpenVPN handshake loop | Flood tests; the budget fix alone is enough for them |

The other 20 mutations were caught.

Documents:

- The rustdoc of `AuthenticationFailed` and the SECURITY_MODEL row on reconnecting omit the OpenVPN alert, which ADR 0004 names.
- IKEv1 with a wrong key is still retried within the policy's limits: a bad proof from the gateway is ignored until a timeout (`crates/vpn-ipsec/src/ikev1/phase1.rs`, `on_identity`). The new documents say "IKEv2", but the general sentence in the rustdoc of `RecoveryPolicy` does not exclude IKEv1.

## Checked and found sound

- **`AuthenticationFailed` paths:** three places create it: two in `control.rs`, one in `handshake.rs`. From the source, L2TP passes it on unchanged. `connect_rebinding` treats it as the former `Handshake` or `TunnelLost`; both directions are tested. `connect` retries it like any other failed attempt (source). A recovery stops as `Refused`. Only the choice of the last remote's error can hide it (R6).
- **Validity, chain, name and usage checks:** unchanged. The new check runs after webpki has accepted and can only refuse.
- **Driver fairness:** inbound keeps priority, and the outbound turn is limited to 32 packets and stops without room. Packets come from one queue, so their order stays. The turn runs outside `select!`, so no packet is lost to cancellation.
- **`consume_budget` in `select!`:** it runs before any packet is taken, so dropping the future loses nothing. Cancellation and the driver's timers are still tested on every pass.
- **Inbound limits with several keys:** only the newest key ends the tunnel. An older spent key just stops opening packets. Usage counts only after authentication, so forged packets cannot use it up.
- **Recovery arithmetic:** delays are at most 24 h, and an overflowing time limit means none. For `connect_rebinding` only delays above 24 h changed.
- **`Io` as a loss:** the UDP drivers return it for socket errors that are not transient, and the limits apply.
- **SSTP 502 to 504:** read after the TLS and certificate checks and before the PPP login. Plain `connect` still makes one attempt.
- **Public API:** within this diff, one new variant on the `#[non_exhaustive]` `VpnError`. The changed `TrustStore::verify` belongs to a crate that is internal to the workspace.
- **Secrets and text:** I found no new message with a secret or raw server text.

## Not checked

- Live servers, lab machines, Docker, Windows and macOS.
- Fuzz targets, clippy and `cargo-semver-checks`.
- R6, R7 and the four-dash case in a profile file were read from source, not run.
- Flood behaviour was judged by the committed tests; throughput was not measured.
- Code outside `138ddae..83ee546`, except where a fix depends on it.

## Questions for the owner

1. R5: should the rule "never retries a failed authentication" also cover the first connect of a session with a `RecoveryPolicy`?
2. R1: may `ca_pem` contain blocks other than certificates and lists? If not, refusing them all is the simplest fix.
3. R7: should CSTP treat 502 to 504 as SSTP does? Each retry asks for a fresh cookie.

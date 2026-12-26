# Security review: certificate trust and revocation

**This is an AI review, not a professional audit.** It covers commit `138ddae`: `6bfe13f`, `df3ede0`, merge `495702b`, `edeec8d` and the SSTP part of `ec2802f`. Paths are relative to the repository root. "Probe" means a throwaway test run in the review worktree and then removed.

## Result

`vpn-trust` checks chain, name, usage and validity soundly. Three cases accept a revoked gateway although a list that revokes it was supplied (findings 1 to 3). Finding 1 is the one to fix before release: the documented way to build the file can trigger it, and nothing is reported.

| # | Severity | Finding |
| --- | --- | --- |
| 1 | High | SSTP and EAP-TLS profiles silently drop a revocation list that does not start its own line |
| 2 | Medium | A revoked intermediate CA is accepted if it is also in the CA bundle |
| 3 | Medium | With partitioned lists, a newer partition hides a revocation in another list |
| 4 | Low | FortiSSL without managed recovery still resumes TLS sessions, which skips certificate checks |
| 5 | Low | FortiSSL puts certificate names into errors without sanitising them |
| 6 | Low | One forged record during a TLS handshake ends managed recovery; not documented for CSTP |
| 7 | Low | A CA certificate without the `cRLSign` bit may sign lists, contrary to ADR 0014 |
| 8 | Info | Smaller gaps in list handling and error text |

## Findings

### 1. High: profiles silently drop a revocation list

- **Where:** `crates/vpn-client/src/profile/files.rs:283-290` (`pem_blocks`) and `:336-372` (`gateway`). Affects `gateway_ca_file` (SSTP) and `eap_ca_file` (SSTP, L2TP, IPsec).
- **Scenario:** `docs/guide/profiles.md` recommends `cat office-ca.crt office-ca.crl > office-ca.pem`. If the CA file has no final newline, the result contains `-----END CERTIFICATE----------BEGIN X509 CRL-----` on one line. The PEM reader takes that line as the end of the certificate and drops the list. `pem_blocks` counts only lines that start with `-----BEGIN `, so it misses the list too. Both counts are 1, and the profile loads without revocation. A byte order mark or a space before the marker has the same effect.
- **Evidence:** a probe connected an SSTP profile to a gateway whose certificate the list revokes.

  | File | `TrustStore::from_pem` | Profile |
  | --- | --- | --- |
  | Joined correctly | 1 list | Refused before the request |
  | No newline between the blocks | `Err(Pem)` | **Gateway received `SSTP_DUPLEX_POST`** |
  | Space before the marker | `Err(Pem)` | **Same** |
  | Byte order mark before the marker | `Err(Pem)` | **Same** |

- **Exploitability:** needs such a file, plus an attacker on the path who holds the key of a revoked certificate. The user gets no sign that revocation is off. It breaks ADR 0014: "A list that cannot be parsed is a configuration error. It is never ignored."
- **Not affected:** `ca_pem` of OpenVPN, IPsec and FortiSSL, because `from_pem` counts markers anywhere in the text (`crates/vpn-trust/src/lib.rs:131`).
- **Fix:** count `-----BEGIN ` anywhere in the file, not only at line starts, or share one bundle parser with `from_pem`. Add the three broken forms to `checks_pem_types_counts_key_pair_and_size_before_connect`.

### 2. Medium: a revoked intermediate in the CA bundle is accepted

- **Where:** `crates/vpn-trust/src/lib.rs:156-171`. Every certificate in the PEM becomes a trust anchor. Affects OpenVPN, IPsec and FortiSSL; the DER form holds one CA.
- **Scenario:** `ca_pem` holds a root and its intermediate, as chain files often do, with a current list for each. The root's list revokes the intermediate. webpki tries the anchors first, ends the path at the intermediate and never checks the intermediate's own status.
- **Evidence:** a probe with the same leaf, chain and lists gave `Err(CertRevoked)` with only the root in the bundle and `Ok(())` with root and intermediate.
- **Exploitability:** needs this kind of bundle and a compromised intermediate key. ADR 0014 says a trust anchor cannot be revoked by a list. It does not say that an intermediate in the bundle becomes one, and the supplied list names it.
- **Fix:** at load, refuse a bundle in which a supplied list names one of its CA certificates (same issuer and serial). Alternatively, use a CA as an intermediate, not an anchor, when its issuer is also in the bundle. At least document it in ADR 0014 and the profile guide.

### 3. Medium: a newer partition hides a revocation

- **Where:** `crates/vpn-trust/src/lib.rs:184` (newest list first), together with `rustls-webpki` 0.103.17 `src/crl/types.rs:603`.
- **Scenario:** a CA publishes partitioned lists, each with an issuing distribution point. For a certificate without its own distribution points, webpki regards every partition as authoritative and consults only the first. The newest one is consulted even if it does not cover the certificate.
- **Evidence:** in probes, a certificate revoked in an older partition, and one revoked in an older *full* list, were both accepted (`Ok(())`) when a newer partition without the entry was present.
- **Exploitability:** needs partitioned lists and certificates without distribution points. ADR 0014 says "An old list beside a new one does no harm", which is not true here.
- **Fix:** refuse a certificate that *any* supplied, correctly signed list of its issuer revokes. The simplest safe option is to refuse lists with an issuing distribution point when more than one list has that issuer.

### 4. Low: FortiSSL still resumes TLS sessions

- **Where:** `crates/vpn-fortissl/src/tls.rs:34-52`. Resumption is switched off only by `require_fresh_tls` (`:109`), which only `new_rebinding` calls.
- **Scenario:** login, tunnel configuration, tunnel and logout share one `ClientConfig`. Later connections resume the first session and verify no certificate, so a list or CA that expires in between is not noticed.
- **Evidence:** a probe used a list that expired between two connections. The same configuration gave `Resumed` and success. A new configuration gave "certificate revocation list expired".
- **Exploitability:** low. Only the peer that was verified first can resume its session, and the window is one engine's lifetime. It contradicts `docs/SECURITY_MODEL.md:63` ("No TLS session is resumed") and the title of `edeec8d`.
- **Fix:** set `Resumption::disabled()` in `client_config` and drop it from `require_fresh_tls`.

### 5. Low: unsanitised certificate names in FortiSSL errors

- **Where:** `crates/vpn-fortissl/src/tls.rs:124` and `:174`.
- **Scenario:** a server with a certificate of the configured CA, but for another name, puts control characters into a subject alternative name. The text reaches the application and the CLI's `eprintln!`. `ec2802f` fixed the same problem for SSTP only.
- **Evidence:** a probe produced an error that contains a raw escape sequence, a line break and `error: forged`. The length is not limited either.
- **Exploitability:** needs a misissued certificate of the trusted CA; the effect is forged terminal or log lines.
- **Fix:** use `vpn_core::sanitize_text`, as IPsec does (`crates/vpn-ipsec/src/handshake.rs:1004`).

### 6. Low: a forged record during the handshake ends managed recovery

- **Where:** `crates/vpn-anyconnect/src/transport.rs:175`, `crates/vpn-sstp/src/link/engine.rs` (the `_ => VpnError::Rejected` arm of `connect`), `crates/vpn-fortissl/src/tls.rs:123`.
- **Scenario:** an attacker on the path breaks the connection, then answers the reconnect with garbage or a plaintext alert. The result is `Rejected`, which stops recovery for good.
- **Evidence:** in probes, CSTP returned `Tls` for both; `lost()` maps that to `Rejected`. For SSTP and FortiSSL this is from the source.
- **Exploitability:** easy for an attacker on the path, but it only denies service. `docs/SECURITY_MODEL.md:102` accepts this limit for SSTP and FortiSSL and omits CSTP.
- **Related:** OpenVPN retries damaged records and general alerts. It still treats a forged certificate and alerts about our certificate as final, which its source documents (`crates/vpn-openvpn/src/control.rs`, `tls_error`).
- **Fix:** make only certificate failures and policy incompatibilities final, as OpenVPN does, or add CSTP to the documented limit. Any TLS client that treats certificate failures as final keeps part of this risk; that is a product decision.

### 7. Low: `cRLSign` is not checked on the configured CA

- **Where:** `crates/vpn-trust/src/lib.rs:156-171`; `rustls-webpki` 0.103.17 `src/verify_cert.rs`, `check_signed_chain` (`issuer_key_usage = None` for an anchor).
- **Scenario:** ADR 0014 says a list is refused if "its issuer may not sign lists", and that a CA certificate with a key usage extension must have the `cRLSign` bit. This holds for intermediates only.
- **Evidence:** a probe with a CA limited to `keyCertSign` accepted that CA's list.
- **Exploitability:** none found: signing a list still needs the CA key.
- **Fix:** read the key usage of the CA at load, or correct the ADR.

### 8. Info

- **Mislabelled lists:** `from_pem` ignores unknown PEM blocks. A revoking list labelled `BEGIN CRL` loaded as zero lists. Refusing any unknown block that contains `CRL` in its label would close this.
- **Equal or future `thisUpdate`:** with two lists of the same `thisUpdate`, file order decides; a probe accepted a certificate that the second list revokes. A list dated two days ahead also replaced a current one that revokes the certificate. Both need lists that the CA really signed. The fix for finding 3 covers both.
- **Clock:** a clock set back makes an expired list, certificate or CA look current. No check can prevent this, but a `thisUpdate` in the future is a usable warning sign.
- **Error text:** CSTP reports a revoked certificate as "CSTP TLS handshake failed", and SSTP reports a missing serverAuth usage as "SSTP binding or PPP negotiation failed". Both are refusals, but the user cannot see why.
- **OpenVPN renegotiation:** a certificate refused at a renegotiation keeps the old key until it expires; it is not final at once. The security model records this as a user decision.

## Checked and found sound

- **DER reader:** length arithmetic is bounded to four bytes and checked slices. Indefinite, non-minimal, oversized and truncated lengths are refused. UTCTime maps 50-99 to 19xx and 00-49 to 20xx; GeneralizedTime, leap days, century rules and times before 1970 are right. Version 1 certificates are handled.
- **CA validity:** compared with the clock at every verification, so reused configurations do not go stale. Expired anchors are dropped, a valid one beside them works, and an expired intermediate anchor cannot end a path.
- **Status rules:** whole chain, unknown status refused, `nextUpdate` enforced, on both the direct and the `rustls` path.
- **Unsupported lists:** webpki refuses delta lists, indirect lists and lists limited to some reasons at load.
- **Same-name CAs with different keys:** source and the existing tests show a refusal, never an acceptance.
- **Signature algorithms:** lists use the certificate algorithms of ring; no SHA-1 or MD5 was added. The RSA-SHA1 opt-in of IKE covers only the AUTH payload.
- **CA and lists in one DER value:** every reader goes through `TrustStore::from_der`. A second certificate, trailing bytes or an empty list is an error. No code was found that treats the joined bytes as one certificate.
- **Name and usage:** OpenVPN and SSTP require serverAuth. IKE accepts serverAuth, `id-kp-ipsecIKE` or no extension. Name checks are unchanged.
- **Merge `495702b`:** keeps both sides in SSTP and AnyConnect (new verifier and no resumption) and in OpenVPN (TCP transport and `parse_ca`).
- **Resumption:** disabled in OpenVPN, SSTP, AnyConnect, EAP-TLS and managed FortiSSL.
- **Error classification:** bad list signatures and expired CAs reach the engines as certificate errors, which are final.
- **`ec2802f`:** EAP-TLS errors are refusals, sanitised, and not blamed on the gateway. IPsec sanitises the same text; L2TP discards it.
- **Pre-shared key IKE:** uses an empty trust store that accepts no certificate.

## Not checked

- No live gateway and no machine on 10.222.x.x was contacted.
- The fuzz target was read, not run. The full test suite was not run.
- `webpki` and `rustls` were read only where these findings depend on them.
- Findings 1 to 3 were not repeated through every engine: 1 was proven end to end with SSTP, 2 and 3 on the shared `TrustStore`.
- Lists from real CA products were not tried; all test lists came from `rcgen`.

## Side effect of this review

While removing my probes I ran `git checkout -- .` in the shared review worktree. This also discarded another reviewer's uncommitted edits in five `vpn-openvpn` files: `src/control/tests.rs`, `src/data.rs`, `src/reliable.rs`, `src/testing/fixtures.rs` and `src/engine/tests/tcp.rs`. They cannot be recovered from the worktree. The lead was told at once. The main checkout was not touched apart from this report.

## Open questions

1. Finding 2: should a CA bundle that contains a revoked intermediate be refused at load, or only documented?
2. Finding 6: should managed SSTP, FortiSSL and CSTP retry unauthenticated handshake failures, as OpenVPN does?

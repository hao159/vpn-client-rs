# ADR 0014: Certificate revocation by supplied CRLs, and no expired CA

## Status

Accepted (2026-12-22).

## Context

Every engine that authenticates a peer by certificate trusts only the CA the caller configures: OpenVPN, IKEv2, Fortinet SSL VPN, SSTP, AnyConnect, and the EAP-TLS server inside SSTP, L2TP and IKEv2. Two gaps remained:

- **Revocation was not checked.** Whoever stole a gateway's key could pose as that gateway until its certificate expired, even after the CA had revoked it.
- **An expired CA certificate still worked.** `rustls-webpki` reduces a CA certificate to a trust anchor (name, key and name constraints) and drops its validity, so the verifiers checked the validity of every certificate except the configured CA itself.

## Decision

### The caller supplies the revocation lists

- PEM text that holds a CA may also hold `-----BEGIN X509 CRL-----` blocks. This applies to `ca_pem` of OpenVPN, IPsec and Fortinet SSL VPN and to every CA file of a TOML profile.
- Where the API takes one DER certificate, a new method adds DER lists: `Gateway::with_crls` in `vpn-ppp-eap` (also `SstpGateway`, `IpsecEapTlsServer` and `L2tpGateway`) and `AnyConnectConfig::with_crls`.
- A list that cannot be parsed is a configuration error. It is not ignored. That includes a PEM block that the reader would skip because its marker is damaged or does not start a line, or its label is not `X509 CRL`. Outside complete blocks, Base64, the label of a list and bytes that no text holds (DER, UTF-16) are refused, and so is a list under a label that is otherwise ignored, or beside a client certificate. Text that was changed beyond that, for example Base64 broken up by blanks and without its markers, cannot be told from a comment. The other way round, a comment with one unbroken word of 32 or more letters, digits or slashes is refused, unless it is hexadecimal. Beside certificates and lists, a bundle may hold only keys, parameters and certificates in another form, which are ignored; any other block is refused.
- With a list, everything the server sends is held against it, also what the chain does not use. A certificate that cannot be read is then refused, and so is one whose serial number stands in the list of another CA with the same name.
- There is no option to weaken any of this.

`Gateway` is a public struct that applications build with a literal, so a new field would break them. `with_crls` therefore stores the lists behind the CA certificate in the same `ca` bytes. DER values carry their length, so the parts stay unambiguous, and code that expects one certificate refuses the longer value instead of overlooking the lists.

### With at least one list, a missing answer refuses

| Situation | Without a CRL | With at least one CRL |
| --- | --- | --- |
| The server certificate or an intermediate CA is listed as revoked | Not noticed | Refused |
| No list covers a certificate of the chain | Not noticed | Refused: unknown status |
| The list is past its `nextUpdate` | Not applicable | Refused |
| The signature of the list is wrong, or its issuer is an intermediate CA that may not sign lists | Not applicable | Refused |
| Any list of the issuer names the certificate, even if another list is newer | Not noticed | Refused |
| No configured CA certificate is valid now | Refused | Refused |

The whole chain below the trust anchor is checked. A chain with an intermediate CA thus needs a list of the root and one of the intermediate. The trust anchor itself is not checked by `webpki`. A bundle in which a list revokes one of the CA certificates beside it is therefore a configuration error; this also covers an intermediate CA that the bundle holds next to its root.

Lists are verified with the algorithms that are accepted for certificates, never with MD5 or SHA-1. Chain, host name, common name and key usage checks are unchanged.

### An expired CA is refused

Each verification compares the validity of the configured CA certificates with the clock. Those that have expired or are not valid yet are ignored, so a bundle can hold the old and the new CA during a change. If none is left, the error says that the CA certificate has expired or is not valid yet. Creating a configuration with such a CA succeeds; connecting does not.

### One implementation

The internal crate `vpn-trust` parses the CA and its lists and passes both to `webpki`, either directly or behind the `rustls` verifier interface. No engine builds its own trust anchors. The crate reads three things that `webpki` does not expose, with a strict DER reader: the validity of a certificate, the split between concatenated DER values, and the `thisUpdate` of a list.

## Behaviour when lists are stale or unusual

- Lists are read when the engine is created and are not refreshed. A long session and its reconnects keep using them until `nextUpdate`; after that, a new handshake is refused. The application then disconnects and connects with a new file. A certificate revoked while a tunnel is up does not end that tunnel. The next handshake that verifies the certificate against a newer list refuses it.
- `webpki` consults only the first list that covers a certificate, so `vpn-trust` offers the newest list first (by `thisUpdate`). That list alone may be one partition of several that says nothing about the certificate, so `vpn-trust` then refuses a certificate that any list of its issuer names, among the server's certificate and all it sent with it. An old list beside a new one can therefore only refuse more, for example a certificate whose suspension was lifted since: remove old lists.
- Lists are matched to a CA by its name. Two CAs with the same name and different keys in one bundle can make a good certificate be refused, because the newest list may carry the other key's signature. It is never the other way round.
- `webpki` accepts only version 2 lists with a `nextUpdate`, and no delta lists. `openssl ca -gencrl` writes version 1 if its configuration sets neither `crlnumber` nor `crl_extensions`. Such a list is a configuration error.
- An intermediate CA certificate with a key usage extension must have the `cRLSign` bit to sign a list. The configured CA is not checked for it: only its key can sign such a list.

## Why nothing is fetched

Fetching a CRL or asking an OCSP responder happens before the tunnel is up, so the request would leave through the local network. It would tell that network and the CA which gateway is about to be used. The library also promises that an engine contacts only the configured gateway ([security model](../SECURITY_MODEL.md)). A failed request would have to be either ignored, which an attacker on the path can force, or fatal, which makes the CA's web server a condition for every connect. The caller can choose a channel and a schedule that suit the deployment.

## Why stapled OCSP responses are not evaluated

- `rustls` 0.23 requests a stapled response and hands it to the certificate verifier, but does not validate it: its `WebPkiServerVerifier` only logs that it is unvalidated.
- `rustls-webpki` 0.103 has no OCSP support, and neither has any other crate in our dependency tree. Parsing and verifying the response would be new hand-written code at a security boundary.
- A missing response proves nothing unless the certificate demands one (must-staple). An attacker with a stolen key would leave it out.
- IKEv2 would need its own mechanism, RFC 4806.

This can be revisited when a maintained verifier for the ring provider exists. It would complement the supplied lists, not replace them.

## Consequences

- A deployment that revokes certificates can now enforce it, if it also distributes its lists. Without a list, revocation is still not checked, and the security model says so.
- A forgotten list stops new connections at its `nextUpdate`. This is intended: a stale list could hide a revocation.
- A connection that worked with an expired CA certificate stops working. Renew the CA certificate and distribute it.
- Certificate files of a profile are limited to 64 KiB, which holds a list of roughly a thousand entries. The library API has no such limit.
- `vpn-client profiles import` still refuses `crl-verify` in an `.ovpn` file, as it does every security directive it does not implement. Append the list to the imported CA file instead.
- A revocation refusal is classified like any other certificate refusal of that engine.

## Alternatives considered

- **Refuse only on a positive revocation (soft fail).** Rejected: an expired or foreign list would then silently switch the check off.
- **A separate `crl_file` field.** Rejected: new public fields break struct literals, and a list belongs to its CA.
- **Check the CA validity once, when the configuration is created.** Rejected: a session can outlive its CA.

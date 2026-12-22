# ADR 0013: Secure by default, compatibility by opt-in

## Status

Accepted (2026-12-21). The maintainer made these decisions after the [RouterOS interop report](../reports/interop-routeros-2026-12.md) showed that a common gateway cannot meet the library's defaults.

## Context

The earlier ADRs refuse every mechanism with a known weakness. That is the right default, but RouterOS 7.24.8 has no TLS Extended Master Secret for OpenVPN, no EAP for PPP and no AES-GCM for an IKE SA. A library that only works with ideal servers is not usable against the gateways people have. The first answer to such a gap, `fortigate_compat` ([ADR 0008](0008-fortinet.md)), tied an algorithm choice (AES-CBC) and a weak signature (RSA-SHA1) to one vendor's name.

## Decision

### One policy per connection

- `vpn_core::SecurityPolicy` holds the legacy mechanisms one connection may use. The default allows none. Profiles write it as `allow_legacy = ["name", ...]`.
- A mechanism is named by what it is, never by a vendor. Each has its own name, so allowing one never allows another:

| Name | Applies to | What the user gives up |
| --- | --- | --- |
| `openvpn-tls12-without-ems` | OpenVPN | The binding of the TLS 1.2 session secret to the whole handshake |
| `openvpn-tls1-prf-data-keys` | OpenVPN | Data keys from the TLS exporter; MD5 and SHA-1 derive them instead |
| `ike-rsa-sha1-auth` | IPsec, L2TP | A gateway signature over a hash without known collisions |
| `ike-preshared-key` | IPsec, L2TP | Gateway authentication by certificate |
| `ikev1` | L2TP | The maintained IKE version |
| `ppp-mschapv2` | SSTP, L2TP | PPP authentication that is safe outside a tunnel |

- An opt-in that does not apply to the protocol is a configuration error, not a no-op.
- There is no global switch and no fallback. An engine never tries a weaker mechanism because a stronger one failed. It only stops refusing what the policy allows.
- When a peer makes the client use an allowed mechanism, the session emits `SessionEvent::SecurityWarning` with the mechanism and its risk in one sentence, for the application to show.

### Algorithms are not legacy mechanisms

AES-CBC with HMAC-SHA2 is a sound algorithm that RFC 8247 requires of every IKEv2 implementation. It is in the default IKEv2 offer after AES-GCM and needs no opt-in. `fortigate_compat` remains as shorthand for `ike-rsa-sha1-auth` and changes nothing else.

### What each mechanism may do

- **PPP MS-CHAPv2** runs only inside the tunnel, after the outer layer authenticated the gateway: HTTPS with a verified certificate and SSTP crypto binding, or ESP. EAP-TLS stays the preferred method.
- **IKE pre-shared keys** authenticate both sides. `gateway_id` stays required, and the identity the gateway proves must match it.
- **IKEv1** exists for L2TP/IPsec only: main mode with a pre-shared key, and quick mode in UDP-encapsulated transport mode. It needs both `ikev1` and `ike-preshared-key`. The offer is AES-CBC with HMAC-SHA2 and ECP-256, ECP-384 or MODP-2048 for IKE, and AES-GCM or AES-CBC with HMAC-SHA2 for ESP.

### What no policy allows

There is no option that turns off certificate or identity checks. DES, 3DES, RC4, MD5 or SHA-1 integrity, MODP groups below 2048 bits, IKEv1 aggressive mode, XAuth, MS-CHAPv1 and PPTP are not implemented.

## Consequences

- RouterOS 7.24.8 is reachable over all five protocols. OpenVPN, SSTP and L2TP need opt-ins there; WireGuard and IKEv2 with EAP do not.
- A gateway administrator can downgrade a connection only as far as that connection's policy allows, and the application is told.
- A pre-shared key that many users share lets each of them pose as the gateway. The warning says so, and the documentation recommends certificates.
- IKEv1 main mode with a pre-shared key identifies the client by address on many gateways, so all clients behind unknown addresses share one key there.
- IKEv1 does not send `INITIAL-CONTACT`: with a shared key, a gateway would drop another client that shows the same private address. A session that ends without a DELETE stays on the gateway until its dead peer detection removes it.
- `crypto-bigint` joins the dependency tree of the `l2tp` feature for constant-time MODP-2048 arithmetic. It is part of the RustCrypto project, under Apache-2.0 or MIT.

## Alternatives considered

- **Vendor presets** (`routeros_compat`). Rejected: a preset hides which protections it removes, and grows with every firmware.
- **Negotiate down automatically and warn.** Rejected by the maintainer: an active attacker could then choose the weaker mechanism.
- **Leave RouterOS unsupported.** Rejected by the maintainer: the goal is a library that works with the gateways people run.
- **IKEv1 aggressive mode.** Rejected: it hands an attacker who merely asks for it a hash of the key to guess against.

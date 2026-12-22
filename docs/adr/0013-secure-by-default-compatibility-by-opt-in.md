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
- When a connection uses an allowed mechanism, the session emits `SessionEvent::SecurityWarning` with the mechanism and its risk in one sentence, for the application to show. The engine reports it at the point of use, for example as an MS-CHAPv2 response or a pre-shared key proof is sent, once per attempt. A peer that takes the proof and then breaks the connection off therefore does not go unnoticed.
- The event queue is bounded, so the session also keeps the set: `Session::legacy_mechanisms()`. A first connect that fails returns no session. `connect_with_events` delivers its warnings, and the log has them.

### Algorithms are not legacy mechanisms

AES-CBC with HMAC-SHA2 is a sound algorithm that RFC 8247 requires of every IKEv2 implementation. It is in the default IKEv2 offer after AES-GCM and needs no opt-in. `fortigate_compat` remains as shorthand for `ike-rsa-sha1-auth` and changes nothing else.

### What each mechanism may do

- **PPP MS-CHAPv2** runs only inside the tunnel, after the outer layer authenticated the gateway: HTTPS with a verified certificate and SSTP crypto binding, or ESP. EAP-TLS stays the preferred method.
- **IKE pre-shared keys** authenticate both sides. `gateway_id` stays required, and the identity the gateway proves must match it.
- **IKEv1** exists for L2TP/IPsec only: main mode with a pre-shared key, and quick mode in UDP-encapsulated transport mode. It needs both `ikev1` and `ike-preshared-key`. The offer is AES-CBC with HMAC-SHA2 and ECP-256, ECP-384 or MODP-2048 for IKE, and AES-GCM or AES-CBC with HMAC-SHA2 for ESP.

### What no policy allows

There is no option that turns off certificate or identity checks. DES, 3DES, RC4, MD5 or SHA-1 integrity for IPsec or for tunnel data, MODP groups below 2048 bits, IKEv1 aggressive mode, XAuth, MS-CHAPv1 and PPTP are not implemented. OpenVPN's `tls-auth` with HMAC-SHA1 exists since [ADR 0011](0011-production-openvpn-and-ipsec.md): it filters control packets in front of TLS and protects no data.

### TLS-EKM without the Extended Master Secret

RFC 7627 §5.4 says that a client which completes a handshake without the Extended Master Secret must not use the session for exported keying material. With `openvpn-tls12-without-ems` and a server that offers TLS-EKM, the client does use it. This departs from the RFC on purpose:

- The attack behind the rule needs a server that the client authenticates and that is itself malicious. Such a server already ends the tunnel and sees its traffic.
- OpenVPN uses the exporter for data keys only. No credential is bound to it, so there is nothing to relay.
- The alternative there is the TLS 1.0 PRF, which is weaker and has the same gap.

The opt-in's warning names the loss.

### IKE pre-shared keys and `INITIAL_CONTACT`

RFC 7296 §2.4 forbids `INITIAL_CONTACT` where the same identity may be in use more than once, and a pre-shared key is often shared. The client does not send it with a pre-shared key, in IKEv1 or IKEv2. It still does with EAP.

### IKEv1 behaviour against forged and replayed messages

- Until main mode is authenticated, a message that is reflected, incomplete or carries other cookies is passed over and the genuine one can still arrive. An attacker on the path who answers first can make an attempt fail, as in any IKEv1 implementation, but not succeed. One who wins this race for every replacement ends the tunnel when the ISAKMP SA expires.
- Quick mode and INFORMATIONAL messages count once per ISAKMP SA, in either direction: IKEv1 protects both directions with the same keys, so the client also remembers the message ids it chose. A replayed or reflected message changes no state and does not count as a sign of life; at most it draws the same answer again.
- The last message of the client's own quick mode is repeated until ESP arrives on the new SA pair, for at most 31 seconds.
- The answer to a quick mode of the gateway is repeated until the gateway confirms it, for at most 31 seconds, because a gateway that has confirmed already uses the new SA pair.
- A replacement of the ISAKMP SA that fails leaves the ESP SAs in use and is tried again until the old one expires. A gateway that proves the key with another identity ends the tunnel at once. One that stays silent and does not support dead peer detection ends it when the attempt gives up, after 31 seconds. An error message in main mode is not authenticated and is ignored.
- Main mode does not authenticate its address translation detection either, so a replacement that reports a different result is used and the difference ignored: the tunnel keeps what the first main mode found.
- The answer to quick mode must match its authentication hash, without exception. RouterOS breaks this with one non-default setting ([report](../reports/interop-routeros-2026-12.md#ikev1-limitation-proposal-checkclaim)).

## Consequences

- RouterOS 7.24.8 is reachable over all five protocols. OpenVPN, SSTP and L2TP need opt-ins there; WireGuard and IKEv2 with EAP do not.
- A gateway administrator can downgrade a connection only as far as that connection's policy allows, and the application is told.
- A pre-shared key that many users share lets each of them pose as the gateway. The warning says so, and the documentation recommends certificates.
- IKEv1 main mode with a pre-shared key identifies the client by address on many gateways, so all clients behind unknown addresses share one key there.
- Without `INITIAL_CONTACT`, a session that ends without a DELETE stays on the gateway until its dead peer detection removes it.
- `crypto-bigint` joins the dependency tree of the `l2tp` feature for constant-time MODP-2048 arithmetic. It is part of the RustCrypto project, under Apache-2.0 or MIT.

## Alternatives considered

- **Vendor presets** (`routeros_compat`). Rejected: a preset hides which protections it removes, and grows with every firmware.
- **Negotiate down automatically and warn.** Rejected by the maintainer: an active attacker could then choose the weaker mechanism.
- **Leave RouterOS unsupported.** Rejected by the maintainer: the goal is a library that works with the gateways people run.
- **IKEv1 aggressive mode.** Rejected: it hands an attacker who merely asks for it a hash of the key to guess against.

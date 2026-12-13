# L2TPv2 over protected UDP: offline behavior

**Scope: offline, in memory, Linux only. Not a connectable VPN.** The
[protected call](../../crates/vpn-l2tp/src/protected.rs) takes ownership of a
previously authenticated datagram provider. There is no plaintext fallback or
automatic provider replacement. All transmissions, including acknowledgements,
retries and shutdown, require a fresh seal. A provider failure retires the call.

The [integration fixture](../../crates/vpn-ipsec/src/esp/l2tp.rs) uses the
workspace's AES-GCM ESP code and smoltcp UDP framing with two synthetic security
associations and fixed IPv4 selectors. It selects UDP (next header 17) only in
tests; the regular IPsec engine still selects inner IPv4 (next header 4).
See [RFC 4303 §3.1.1](https://www.rfc-editor.org/rfc/rfc4303.html#section-3.1.1)
for the difference. No outer IP or NAT traversal path is simulated.

Run from the repository root with the pinned Rust toolchain and dependencies cached:

```sh
cargo test --locked --offline -p vpn-l2tp --lib
cargo test --locked --offline -p vpn-ipsec --lib esp::l2tp::
```

On 2026-12-13 the eight call/framing tests, three IPCP tests and all five
transport cases passed:

| Transport case | Observed in the fixture |
| --- | --- |
| `transport_mode_carries_control_ppp_and_shutdown_without_plaintext_fallback` | Tunnel and call negotiation, independent ESP sequence on the same L2TP retry, PPP LCP request/ack in both directions, duplicate filtering and StopCCN/ACK |
| `only_authenticated_udp_on_the_configured_selectors_reaches_the_call` | An unprotected control frame, another port and an IPv4 tunnel packet did not start the call; a properly sealed UDP reply did |
| `sequence_exhaustion_retires_the_call_instead_of_releasing_a_retry` | No transmission once protection is unavailable |
| `existing_tunnel_mode_still_rejects_transport_datagrams` | A transport-mode datagram was not accepted as an IP tunnel packet |
| `address_only_ipcp_negotiates_both_endpoints_over_protected_ppp` | Address requests, Nak, new request and two distinct endpoint addresses over synthetic ESP; no LCP/authentication in this case |

The [IPCP subset](../../crates/vpn-l2tp/src/ipcp.rs) exercises only the
[IP-Address option](https://www.rfc-editor.org/rfc/rfc1332.html#section-3.3).
A local assignment needs a matching identifier and
[exact Ack](https://www.rfc-editor.org/rfc/rfc1661.html#section-5.2), plus our
Ack of a distinct peer address. Unit tests cover local-first completion,
identifier wrap, stale/mismatched replies, unusable or rejected addresses,
truncation and a 24-frame limit. This does not establish a PPP user identity.
The fixture starts directly at IPCP; a real driver must finish LCP and the
configured PPP authentication first, send the last Ack successfully, enforce
timeouts and discard all negotiation state on SA/link loss.

## Initial IKEv2 child policy (separate offline check)

The [private policy](../../crates/vpn-ipsec/src/l2tp_policy.rs) offers
`USE_TRANSPORT_MODE` (16391), an ESP AES-GCM proposal and two single-host
UDP selectors. The caller supplies the actual IPv4 IKE endpoint addresses and
the local L2TP port. The remote L2TP port is fixed at 1701. The caller must
already have verified the gateway certificate and signature and completed
EAP. The policy checks the protected final IKE_AUTH response against the
outstanding request, verifies the responder's MSK-based AUTH and then checks
the mode, ESP selection and selectors. It returns **parameters only**, not
keys, an installed SA or a usable tunnel. See
[RFC 7296 §1.3.1](https://www.rfc-editor.org/rfc/rfc7296.html#section-1.3.1)
and [§2.16](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.16).

```sh
cargo test --locked --offline --all-features -p vpn-ipsec --lib l2tp_policy::
```

Five [tests](../../crates/vpn-ipsec/src/l2tp_policy/tests.rs) passed on
2026-12-13: local proposal inputs, encrypted offer shape, authenticated
agreement, mode refusal or port change, and missing final AUTH. They use
in-memory SK messages, a throwaway test CA, RFC EAP fixtures and a synthetic
IKE transcript. Offer and final-answer checks are separate fixtures. They do
not run an end-to-end IKE exchange or provision the ESP fixtures above.
The existing live tunnel profile and its rekey path do not use this code.

**Not run:** any independent L2TP server or IPsec gateway. The driver does
not yet negotiate IKE transport mode, install or refresh selectors, schedule retries,
authenticate PPP, negotiate DNS, or deliver application IP. L2TP must stay out of
the public engine list until the [remaining gates](../PROTOCOL_EXPANSION.md)
have a working implementation.

**Next gate:** choose and record each peer's actual IKE and PPP policy. For
IKEv2, require authenticated [USE_TRANSPORT_MODE agreement](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.23)
and narrow UDP address/port selectors at initial CHILD_SA creation and rekey.
Delete a declined child and stop on loss of protection. For NAT, address
substitution and UDP checksum handling require separate evidence; the
fixed-address tests do not cover this. Prove this first in an isolated strongSwan + xl2tpd lab.
Windows RRAS and strongSwan + xl2tpd compatibility with this profile are both
unknown. A target requiring [deprecated IKEv1](https://www.rfc-editor.org/rfc/rfc9395.html)
is unsupported, not an automatic downgrade or an IKEv2 test result.

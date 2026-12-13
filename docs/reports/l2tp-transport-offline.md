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

**Not run:** any independent L2TP server or IPsec gateway. This does not yet
negotiate IKE transport mode, install or refresh selectors, schedule retries,
authenticate PPP, negotiate DNS, or deliver application IP. L2TP must stay out of
the public engine list until the [remaining gates](../PROTOCOL_EXPANSION.md)
have a working implementation.

**Next gate:** choose and record each peer's actual IKE and PPP policy. For
IKEv2, require authenticated [USE_TRANSPORT_MODE agreement](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.23)
and narrow UDP address/port selectors at initial CHILD_SA creation and rekey.
Stop on missing confirmation or loss of protection, before any unprotected
L2TP could leave. Prove this first in an isolated strongSwan + xl2tpd lab.
Windows RRAS and strongSwan + xl2tpd compatibility with this profile are both
unknown. A target requiring [deprecated IKEv1](https://www.rfc-editor.org/rfc/rfc9395.html)
is unsupported, not an automatic downgrade or an IKEv2 test result.

# L2TPv2 over protected UDP: offline behavior

**Scope: offline, in memory, Linux only. Not a connectable VPN.** The
[protected call](../../crates/vpn-l2tp/src/protected.rs) takes ownership of a
previously authenticated datagram provider. There is no plaintext fallback or
automatic provider replacement. All transmissions, including acknowledgements,
retries and shutdown, require a fresh seal. A provider failure retires the call.

The [integration fixture](../../crates/vpn-ipsec/src/esp/l2tp.rs) uses the
workspace's AES-GCM ESP code and smoltcp UDP framing with two synthetic security
associations and fixed IPv4 selectors. The [provider](../../crates/vpn-ipsec/src/esp/transport.rs) selects UDP
(next header 17) only in tests or the private `l2tp-transport` feature;
the regular IPsec engine still selects inner IPv4 (next header 4).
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

## Shared IKE_AUTH review (not a live transport path)

The [review adapter](../../crates/vpn-ipsec/src/handshake/transport.rs)
is private and built for tests, `testing` or `l2tp-transport`. A caller must
explicitly give it a fresh, non-legacy IKE session, a local L2TP endpoint and
the IKE destination. It checks the latter against our own INIT request. This
is a consistency check, not authentication or proof of socket ownership.
The ordinary tunnel profile remains the only driver path. Both paths use
the same identity prefix, certificate and signature verification, EAP peer,
responder signed octets and MSK-based AUTH comparison.

The [review tests](../../crates/vpn-ipsec/src/handshake/tests/transport_review.rs)
carry one in-memory IKE_SA_INIT exchange through encrypted IKE_AUTH and the
final child decision, rather than joining the two independent fixtures above.
The responder is scripted and uses this crate's crypto and codec. No gateway
or external credentials were used.

- The normal first request retains its ordered identities, configuration
  request, ESP proposals and wildcard IPv4 selectors with compatibility on/off.
- Opt-in refuses an already started tunnel, legacy compatibility or another
  IKE destination. Both EAP identity variants confirm only fixed UDP endpoints
  and ESP parameters, not an installed SA.
- An unverified identity receives neither EAP nor DELETE. On an authenticated
  refusal (no mode confirmation, different port, or no final AUTH), the
  fixture sends and acknowledges one protected IKE DELETE. It never retries
  in tunnel mode. The cleanup exchange belongs to the harness, not a driver.

Commands from the workspace root (cached dependencies, Linux, 2026-12-13):

```sh
cargo test --locked --offline -p vpn-ipsec --lib handshake::tests::
cargo test --locked --offline --all-features --lib -p vpn-ipsec -p vpn-l2tp
cargo check --locked --offline --no-default-features --lib -p vpn-ipsec
cargo fmt -p vpn-ipsec --check
cargo clippy --offline --locked -p vpn-ipsec --all-features --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --offline --locked -p vpn-ipsec --all-features --no-deps
```

At `c184050`, the first two runs passed 22 handshake tests and 260 IPsec +
11 L2TP tests. The review adds five: 27 handshake tests and 265 IPsec + 11
L2TP tests passed with none ignored. The handshake subset is not additive.
All four remaining checks passed at the review checkpoint. Final transport
replies are unfragmented.

## One transcript through protected control (after `792fc83`)

The [private control driver](../../crates/vpn-ipsec/src/handshake/transport/control.rs)
is built for tests or explicitly via `vpn-ipsec/l2tp-transport`. It consumes a
confirmed transport agreement **once**, derives the first child from that
session's SK_d and both INIT nonces, and uses only the negotiated SPIs, cipher
and fixed UDP endpoints. The caller cannot provide keys or selectors at call
start. No public configuration, registry entry, socket or fallback was added.

The [six additional cases](../../crates/vpn-ipsec/src/handshake/tests/transport_review/control.rs)
reuse the disposable IKE responder's independently derived ESP state and the
scripted LNS messages. They exercise:

- Protected SCCRQ through ICCN and StopCCN/ACK before a protected IKE DELETE.
- Fresh ESP sequences on retries, starting at 1 s with exponential backoff,
  reset on flight progress only. The monotonic 30 s deadline starts at child
  confirmation and never moves. The caller must poll or cancel on link loss.
- Session separation, replay drops, cancellation, rejection of stale or reused
  confirmations, and refusal of a requested reauthentication lifetime.
- No PPP data or IP access merely because the protected call opens. Without
  a bound authentication handler, an inbound PPP frame retires this call.

Additional checks (Linux in memory, 2026-12-13):

```sh
cargo test --offline --locked -p vpn-ipsec --lib --no-default-features handshake::tests::
cargo test --offline --locked -p vpn-ipsec --lib --all-features transport_review
cargo check --offline --locked -p vpn-ipsec --lib --no-default-features --features l2tp-transport
cargo check --offline --locked -p vpn-ipsec --lib --features testing
```

At `f61ee52`, 33 default handshake tests and 11 transport review tests passed (overlap).
The combined all-feature library run above passed 271 IPsec + 11 L2TP tests,
none ignored. Default/opt-in builds, fmt, clippy and rustdoc passed.

## Encrypted handoff into mutual PPP authentication

After `f61ee52` and `bda5daf`, the private `vpn-ipsec/l2tp-eap-tls` feature
[consumes that control call](../../crates/vpn-ipsec/src/handshake/transport/control/ppp.rs)
for [LCP, EAP-TLS 1.3 and IPCP](../../crates/vpn-l2tp/src/ppp.rs). This
requires **both** the outer IKE gateway authentication and a separate inner
TLS identity and client certificate. Neither layer substitutes for the other.
A caller must report submission of every protected PPP response before it
can proceed and cancel on send failure, parent loss or rekey. The original
30 s deadline, ESP sequence counters and replay window remain in effect.

The [three combined tests](../../crates/vpn-ipsec/src/handshake/tests/transport_review/control/ppp.rs)
run one disposable IKE transcript per case/variant. A scripted LNS opens
and seals each control and PPP exchange on its own responder SA. It uses the
[same test authenticator](../../crates/vpn-l2tp/tests/common/eap_tls.rs)
as the PPP-only tests, with fresh certificates and a real rustls server.

- Negotiation reaches protected EAP success, matching EAP-Success and IPCP
  address exchange, then **only** address diagnostics and protected teardown.
  Failure to submit the last IPCP ACK blocks even this result.
- Wrong inner TLS identity or lack of mutual TLS retires the call despite
  successful IKE authentication.
- LCP retry uses a fresh ESP sequence; changing stages cannot reset the
  original deadline or start a second child.

Linux, in memory, 2026-12-13:

```sh
cargo test --offline --locked -p vpn-ipsec --lib --features l2tp-eap-tls transport_review::control::ppp
cargo test --offline --locked --all-features --lib -p vpn-ipsec -p vpn-l2tp
cargo fmt -p vpn-ipsec -p vpn-l2tp --check
cargo clippy --offline --locked -p vpn-ipsec -p vpn-l2tp --all-features --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --offline --locked --all-features -p vpn-ipsec -p vpn-l2tp --no-deps
```

At `eec5c60`, all three combined cases passed. The all-feature run **includes** them:
274 IPsec + 19 L2TP tests, none ignored. Default/feature checks, formatting,
clippy and rustdoc passed. No public VPN mode was enabled.

## Bounded IPv4 between the IPCP endpoints

The additional private [`vpn-ipsec/l2tp-ipv4` handoff](../../crates/vpn-ipsec/src/handshake/transport/control/ppp/ipv4.rs)
requires that ICCN has been acknowledged and the outer call and inner
authentication remain intact. The caller must submit every protected response,
including the last IPCP ACK. Both negotiated addresses must match the requested
point-to-point pair. The optional address handoff never adds subnets or default
routes. The same ESP associations, replay state, parent borrow and original
30-second deadline are retained.

Only IPv4 TCP/UDP between those two hosts is accepted. The driver checks both
directions using the shared packet policy with a single /32, the negotiated
MRU capped at 1,400 bytes, lengths and checksums. IP options, fragments and
absent UDP checksums are not accepted. Up to 1,024 accepted data packets total
across both directions are permitted. A different PPP protocol after setup
(even LCP echo or renegotiation) retires this restricted exchange. Cancel on
send failure, loss of parent or rekey. This is **not** a sustained connection.

[Four cases](../../crates/vpn-ipsec/src/handshake/tests/transport_review/control/ppp/ipv4.rs)
passed in memory on Linux, 2026-12-13. Two separate userspace stacks echoed
a 996-byte UDP payload and a segmented 4,096-byte TCP payload through one
fresh IKE → ESP → L2TP → mutual EAP-TLS → IPCP session (1,024-byte MRU).
No host socket, TUN, gateway or machine route was used. Checks cover
unacknowledged ICCN or IPCP, early handoff, endpoint mismatch, wrong source
or destination, lengths, checksum, fragment, replay, peer and local stop,
deadline and packet limits.

```sh
cargo test --offline --locked -p vpn-ipsec --lib --features l2tp-ipv4 transport_review::control::ppp::ipv4
cargo test --offline --locked --all-features --lib -p vpn-ipsec -p vpn-l2tp
```

At the IPv4 checkpoint, the all-feature run passed 278 IPsec + 19 L2TP, none
ignored. Feature builds and the fmt, clippy and rustdoc checks above passed.

## One private, client-initiated transport child renewal

From the workspace root, with the pinned toolchain and dependencies cached,
run the complete in-memory IPv4 and renewal group. This command uses no
endpoint, machine routing, external account, appliance or CI service:

```sh
cargo test --offline --locked -p vpn-ipsec --lib --features l2tp-rekey transport_review::control::ppp::ipv4
```

**Observed on Linux:** 7 passed, 0 failed (the 4 IPv4 cases plus
[3 renewal cases](../../crates/vpn-ipsec/src/handshake/tests/transport_review/control/ppp/ipv4/renewal.rs)).
The all-feature library run included these: 281 IPsec + 19 L2TP, no ignores.
Default, IPv4-only and rekey builds, formatting, clippy and rustdoc passed.

The [opt-in renewal](../../crates/vpn-ipsec/src/handshake/transport/control/ppp/ipv4/renewal.rs)
consumes the data handle until a protected CREATE_CHILD_SA and an explicit
old-child DELETE round trip succeed. The client's and scripted responder's
new ESP state come from the existing IKE key schedule and their own fresh
key shares. The response must confirm the same transport mode, exact outer
UDP selectors, original cipher, current KE group (PFS) and fresh SPIs.
A retry reuses the original sealed IKE datagram. A wrong message ID cannot
advance the exchange; an authenticated refusal cannot be retried as success.

After the exact DELETE acknowledgement, the same PPP call can exchange
packets on the replacement child. Delayed old-SA data and replays drop.
The IPv4 endpoints, MRU, remaining packet allowance and 30-second absolute
deadline do not reset. Only one such rotation is allowed. This is a controlled
pause, not lossless cutover. No background scheduling, overlap window,
peer-driven or simultaneous rotation, parent IKE rekey, DPD or live listener.
Any parent loss, unexpected peer rekey, cancellation or send failure still
requires the harness to discard the call and clean up its authenticated parent.

**Not run:** independent L2TP server, IPsec gateway, live address binding,
NAT or platform networking. No DNS, generalized routing or public session in
this path. L2TP stays out of the public engine list until
the [remaining gates](../PROTOCOL_EXPANSION.md) have a working implementation.

**Next gate:** choose and record each peer's actual IKE and PPP policy. For
IKEv2, require authenticated [USE_TRANSPORT_MODE agreement](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.23)
and narrow UDP address/port selectors at initial CHILD_SA creation and rekey.
Delete a declined child and stop on loss of protection. For NAT, address
substitution and UDP checksum handling require separate evidence; the
fixed-address tests do not cover this. Prove this first in an isolated strongSwan + xl2tpd lab.
Windows RRAS and strongSwan + xl2tpd compatibility with this profile are both
unknown. A target requiring [deprecated IKEv1](https://www.rfc-editor.org/rfc/rfc9395.html)
is unsupported, not an automatic downgrade or an IKEv2 test result.

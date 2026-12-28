# Extending the application-scoped protocol matrix

This is a development and acceptance plan, **not** a list of working clients.
The baseline is [M1–M7](ROADMAP.md) at `f3152e6`; use the [protocol matrix](PROTOCOL_MATRIX.md)
and dated interop reports for actual results. The target is every protocol family
in that matrix, not every historic algorithm or every vendor appliance.

## Current implementation

[CI by revision](reports/ci-matrix-2026-12.md) separates the pre-expansion
baseline, guarded IKE work and independent desktop loopback. The following
Linux fixture results extend the [first library adapters](reports/interop-adapters-2026-12.md).
These are source checkpoints, not a single workspace count.

| Path | Exercised | Still required |
| --- | --- | --- |
| [SSTP](research/sstp-transport.md), `6e66d10` | 15 crate tests and 3 consumer tests, including IPv4 DNS with A/AAAA, TCP fallback, unrouted resolver refusal, idle probes and remote close; later [RRAS](reports/interop-windows-rras-2026-12.md) | Timed soak and host audit |
| [CSTP](../crates/vpn-anyconnect/README.md), `f7dfb03` | 23 crate and 5 consumer tests, including explicit dual-stack policy, IPv6 DNS and TCP, simultaneous UDP and refusal of a disjoint IPv6 policy | Native login, idle/rekey, stock IPv6, distinct Cisco tests and host audit; [one ocserv IPv4 trial](../scripts/interop/ocserv/README.md) passed separately |
| [L2TP/IPsec](reports/l2tp-transport-offline.md), `eec5c60` | Three combined cases within 274 IPsec + 19 L2TP tests. Private `vpn-ipsec/l2tp-eap-tls`: IKEv2-derived ESP, L2TP call, LCP, mutual EAP-TLS, address-only IPCP and protected teardown in memory. Missing ACK submission, invalid inner identity, missing mutual auth or expiry block completion. | Address diagnostics are not an application session. See the later private handoff below. |
| [L2TP IPv4 handoff](reports/l2tp-transport-offline.md#bounded-ipv4-between-the-ipcp-endpoints), `6c279c3` | Four cases within 278 IPsec + 19 L2TP tests, not additional to the previous total. Private `vpn-ipsec/l2tp-ipv4`: 996-byte UDP and segmented 4,096-byte TCP echoes between the two IPCP hosts over the protected child. | Two in-memory stacks only; 30 s and 1,024 accepted packets total. No runtime I/O, general routes, DNS, rekey, NAT handling or independent gateway. |

Before release, account for the experimental `sstp` and `anyconnect` features
and private L2TP flags in the [feature policy](adr/0009-versioning-and-releases.md#stability-promise).
No new feature is enabled by default.

## Earlier offline checkpoint

Linux x86_64, Rust 1.100.1, 2026-12-13, code revision `81dc706`. These are
standalone tests, not VPN client profiles. No independent or vendor gateway
was contacted for these three protocols.

| Area | Cases passed | Evidence | Missing before a usable client |
| --- | ---: | --- | --- |
| SSTP | 12 | [HTTPS duplex, PPP, mutual EAP-TLS, binding, IPCP and IPv4](research/sstp-transport.md) | Full-duplex client integration, policy, liveness and independent server interop |
| L2TP/IPsec | 8 + 4 | [Single-call framing plus four ESP transport fixtures](reports/l2tp-transport-offline.md) | IKE transport negotiation, live associations, PPP authentication, address assignment and client integration |
| AnyConnect-compatible CSTP | 8 + 9 | [Stream messages plus nine verified-TLS fixtures](../crates/vpn-anyconnect/README.md) | Login, client integration, real tunnel policy, independent and vendor interop |

Run from the repository root with dependencies cached:

```sh
cargo test --locked --offline -p vpn-sstp -p vpn-l2tp -p vpn-anyconnect
cargo test --locked --offline --all-features -p vpn-ipsec --lib esp::l2tp::
```

The four L2TP/ESP cases live in the IPsec crate and count once only.
With the [same workspace command](reports/interop-behavior-2026-12.md#workspace)
the result was **942 passed, 21 failed, 41 ignored**: 41 additional passes and
exactly the same Unix-socket failures as before. Formatting, workspace Clippy
and rustdoc passed. No ignored test was counted as a pass.
No independent SSTP, CSTP or L2TP peer was tested at that checkpoint.
Check compatibility with a named gateway only after a working flow exists;
the references are acceptance criteria, not working lab scripts.

## What counts as support

Track one row per **client revision + OS + peer/version + transport + auth method + inner
address family + API/CLI entry point**. Record the exact check, outcome, and evidence
link or missing prerequisite. Do not replace a prior live result with a mock result.

| Evidence | Minimum proof | Does not prove |
| --- | --- | --- |
| Planned / not run | Design or runnable case and its missing prerequisite | That the feature works |
| Offline | Named passing test of a codec, state machine or same-project peer | That an independent peer agrees |
| Loopback interop | Independent implementation, handshake and payload verified on one host | A routed path, NAT or a particular appliance |
| Lab interop | Independent, versioned, isolated peer; report with host invariants and payload checks | Other platforms, peer versions or auth modes |
| Vendor verified | Same lab criteria against the named product and firmware | That a different product in the same family works |

Record failures separately. A skipped test, a filter matching zero tests, or a successful
build is never a passing interop result. Keep client and server output free of tokens,
profile contents and private keys. Run only controlled fixtures; this plan does not
authorize access to an existing VM, gateway or user account.

**Mode A** is the target: a non-privileged client using the shared [engine
contract](adr/0004-engine-contract.md) and in-process packet channel. A lab *server*
may need a tunnel device; the *client* must not. **Mode B** (system TUN, routes, DNS)
is a separate opt-in product decision. Do not advertise `OperatingMode::System`, or
substitute a native client or host routing change to get a passing test.

## First: complete evidence for existing engines

| Track | Baseline | Next independent check | Feature work beyond that check |
| --- | --- | --- | --- |
| WireGuard | [M6](reports/interop-wireguard-m6-2026-12.md); CLI and overlapping sessions on Linux | [Dual-stack and foreground CLI recovery passed on Linux loopback](reports/interop-behavior-2026-12.md) and [daemon recovery](reports/ci-matrix-2026-12.md#linux-daemon-recovery) passed with peer pause/resume, and [after a peer process restart](reports/ci-matrix-2026-12.md#linux-peer-process-restart). | Separate single-peer sessions from any future multi-peer configuration. Require deterministic destination and inbound source policy before adding the latter. |
| OpenVPN | [M7](reports/interop-openvpn-ipsec-m7-2026-12.md); UDP, certificates and certificate plus password | [Stock 2.6.14 password-only login, echo and renewal passed](PROTOCOL_MATRIX.md#feature-matrix-openvpn). Test token expiry and re-prompt separately on an independent peer. | Add TCP as a separate transport with stream framing, partial writes, loss/close semantics and profile import. Test IPv6 routes and each challenge mode separately, not as generic `.ovpn` compatibility. |
| IKEv2/IPsec | [M7](reports/interop-openvpn-ipsec-m7-2026-12.md); EAP-MSCHAPv2, ESP tunnel mode and rekeys | [Neutral strongSwan verified client-requested UDP encapsulation](reports/ci-matrix-2026-12.md#stock-linux-peers). Next test an actual translator and mapping changes without treating them as direct-path results. | EAP-TLS and pre-shared keys are done. Add certificate-based client authentication in IKE AUTH; test selector narrowing, IPv6 and rekey per suite. Do not enable vendor compatibility globally. |
| Fortinet IPsec and SSL VPN | [M4](adr/0008-fortinet.md); distinct IPsec options and legacy SSL engine | [Offline fixtures passed](reports/interop-behavior-2026-12.md) for interactive events, cancellation, login completion and cleanup. Actual FortiGate runs are **not run** pending a licensed isolated peer; record firmware, enabled services, auth policy and test each tunnel independently. | Confirm assigned subnets, per-session DNS, token/push and SAML policies where available. A strongSwan result cannot close the FortiGate IPsec row; SSL tunnel mode must actually be available on the tested firmware. |

Run the library and daemon paths on Linux, Windows and macOS separately. For OpenVPN
and IKEv2, desktop offline CI is not desktop interop. An independent stock peer must
be reachable from the client runner in a private test environment. Add peer-specific
fixtures before enabling a live job; do not reuse a WireGuard-only peer or assume a
hosted runner can reach a lab. For leak-test coverage use the exact scenarios in the
[leak report](reports/leak-audit-0.1.0.md), not a general claim about reconnection.

## Next: three independent protocol tracks

These are acceptance criteria, not a list of missing codecs. Compare each
step with the [implementation table](#current-implementation) above. Require
an isolated Rust session and an independent peer before claiming interoperability.

### SSTP: PPP with a bound HTTPS session

1. Implement [MS-SSTP call establishment](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/af2129e4-9ed4-45d1-8e45-8090d5916637)
   over verified HTTPS, including framed control/data, request/ack, echo, orderly
   disconnect and abort. Exercise fragmented reads and multiple frames per read.
2. Separate reusable [PPP](https://www.rfc-editor.org/rfc/rfc1661.html) negotiation
   from the [Fortinet framing and portal](../crates/vpn-fortissl/src/lib.rs).
   Its LCP/IPCP machinery does **not** supply SSTP's PPP authentication keys.
   Require an authenticated PPP method yielding key material and the
   [MS-SSTP crypto binding](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/89a68310-0b1e-451b-af9c-0c9ce500bb2e)
   to the actual TLS peer certificate and server nonce. Deliver IP only after binding
   and address negotiation. No unbound fallback.
3. Prove PPP/IPCP, payload and disconnect against an isolated SSTP server. Reserve a
   separate row for Windows RRAS with exact auth policy and server version:
   [done for MS-CHAPv2](reports/interop-windows-rras-2026-12.md), not for EAP-TLS.

### L2TP/IPsec: secure transport before network I/O

Done; the [RouterOS report](reports/interop-routeros-2026-12.md) has the first complete
sessions with a stock server. The steps below are the plan as it was.

1. In memory, implement [RFC 2661](https://www.rfc-editor.org/rfc/rfc2661.html)
   L2TPv2 header/AVP framing and a single incoming-call exchange. Distinguish local
   from remote tunnel/session identifiers, reliable control from PPP data, sequence
   acknowledgements from zero-length-body ACKs, and teardown from data delivery.
2. Before any socket-driven L2TP, implement protected UDP in ESP **transport mode**.
   [RFC 3193 §3](https://www.rfc-editor.org/rfc/rfc3193.html#section-3) requires it
   for control and data. The current [ESP code](../crates/vpn-ipsec/src/esp.rs)
   encapsulates inner IPv4 packets in tunnel mode. Neither that code alone nor
   NAT-T is a transport-mode SA. Negotiate and confirm
   [IKEv2 transport mode](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.23),
   constrain selectors to the authorized UDP endpoints, maintain protection through
   rekey and stop if it is lost. Never fall back to cleartext L2TP.
3. Integrate reliable control timers, PPP authentication and IPCP. Use a controlled
   IPsec + L2TP network server to verify the negotiated mode, PPP exchange, tunnel
   DNS, session close and SA teardown. State which key exchange the peer accepts:
   IKEv2 evidence says nothing about legacy IKEv1-only gateways. Do not silently
   downgrade to [deprecated IKEv1](https://www.rfc-editor.org/rfc/rfc9395.html).

### AnyConnect-compatible TLS: prefer a testable CSTP subset first

1. Independently of PPP, parse a bounded successful CONNECT response, validate
   assigned address, MTU, routes and DNS, and decode the CSTP stream including
   coalesced/partial frames. Test keepalive, peer disconnect and backpressure before
   adding authentication. [Cisco's connection flow](https://www.cisco.com/c/en/us/support/docs/security/anyconnect-secure-mobility-client-v4x/222430-understanding-the-anyconnect-ssl-vpn-con.html)
   describes negotiation; it is not a complete normative wire specification.
2. Connect verified TLS to interactive login and a single-session, in-memory cookie
   lifecycle. Keep certificate identity, group selection and challenge handling
   explicit. Reject unsupported mandatory authentication or posture requirements.
   No script execution, replay across sessions or silent fallback to weaker auth.
3. Verify TLS-only IPv4, idle keepalive, payload and logout against a pinned
   [ocserv](https://www.infradead.org/ocserv/manual.html) lab fixture. Retain separate
   rows for Cisco ASA/FTD, DTLS, client certificates, SAML and IPv6. No Cisco claim
   based only on ocserv. DTLS requires a reviewed compatible provider and an
   independent loss/fallback test; TLS support alone cannot establish it.

## Shared merge and release checks

- Keep codecs outside `protocols()`. Only add `ProtocolKind`, `ConnectConfig`,
  `VpnEngine`, a non-default feature and matching capabilities when there is a real
  connection path. Preserve the [public API policy](adr/0009-versioning-and-releases.md).
- No custom cryptography. Review sources and licences under [deny.toml](../deny.toml).
  Test-server programs remain separate from the shipped library.
- Run [workspace checks](../CONTRIBUTING.md), isolated feature builds and a parser
  test for each new format. Check both successful and cancelled interactive auth,
  timeouts, exact payload equality, concurrent isolated sessions, clean task shutdown
  and the absence of resolver, routing and interface changes.
- For each supported CLI profile: load using checked test files, connect, inspect
  `status --json`, relay a loopback connection, disconnect, confirm cleanup.
  For managed rebinding, retire old handles and verify a new stream; a changed
  tunnel configuration must not inherit the previous network generation.
- Document any skipped cell and the exact hardware, policy or licence needed to
  rerun it. M4 and the [M5 release gate](../plans/261209-0421-m5-hardening-and-release/phase-07-release-0-1-0.md)
  remain separate; this plan grants no release or publishing approval.

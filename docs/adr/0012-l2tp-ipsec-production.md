# ADR 0012: L2TP/IPsec production I/O

## Status

Accepted (2026-12-20). The maintainer confirmed the text after the phase 1 spike.

## Context

The second expansion gate in the [roadmap](../ROADMAP.md) and the [protocol expansion table](../PROTOCOL_EXPANSION.md) asks for L2TP/IPsec with production I/O, stock PPP, lifecycle and rekey. Today the path is a private lab:
- It sits behind the `l2tp-lab` feature as `VpnClient::connect_l2tp_lab`.
- It has a 30 s absolute deadline, a 1,024-packet cap and fixed guest addresses.
- It allows one caller-initiated CHILD rotation and has no IKE rekey, gateway rekey or DPD.
- It refuses stock xl2tpd and stock pppd.

The plan is [L2TP/IPsec production I/O](../../plans/261221-0455-l2tp-ipsec-production-io/plan.md). The maintainer made the decisions below on 2026-12-20. A spike then tested them in the offline L2TP guest, against stock strongSwan 6.0.1, xl2tpd 1.3.18 and pppd 2.5.2 on Debian trixie ([spike report](../../plans/reports/261220-2243-spike-l2tp-stock-probes.md)). It found:

- **Driver.** The M7 tunnel driver ran with a transport-mode child for 120 s, and 480 of 481 UDP echoes returned. The last one was still in flight at stop. That run covered six gateway CHILD rekeys, two gateway IKE rekeys and a clean IKE DELETE. The spike changed three things:
  - the ESP payload type (UDP, next header 17);
  - a bypass of the driver's IP packet filters;
  - `USE_TRANSPORT_MODE` in CREATE_CHILD_SA requests and answers.

  The IKE SA and first child came from the lab handshake, not the production one. A second run with client lifetimes of 15 s and 40 s covered seven client CHILD rekeys and two client IKE rekeys, with the same echo result. Rekey collisions, DPD and the production IKE_AUTH handshake were not exercised.
- **Stock PPP.** With the three tolerances below, the unmodified xl2tpd and pppd binaries reached every stage: SCCRP, ICCN, LCP, EAP-TLS, EAP-Success, IPCP, UDP and TCP echo, DNS after idle, StopCCN and IKE DELETE.
  - **pppd options.** pppd ran with `noccp nobsdcomp nodeflate novj` and `mtu/mru 1024`, so CCP rejection and the default MRU were not observed.
  - **Workarounds.** Two standard behaviors were missing from the client:
    - Configure-Reject (RFC 1661 §5.4) of the IPCP VJ compression option (RFC 1332 §3.2), worked around with `novj`;
    - Protocol-Reject (RFC 1661 §5.7) of IPV6CP, which the spike client dropped instead.
- **TLS 1.3.** pppd negotiates TLS 1.2 by default. When configured for TLS 1.3, it sends no protected success indication.

## Decision

### Architecture

- **Driver.** L2TP/IPsec reuses the M7 IKEv2 driver (`crates/vpn-ipsec/src/driver.rs`, `rekey.rs`). The driver gains a transport-mode child:
  - ESP carries UDP (next header 17) on single-host selectors, from a local UDP port to the gateway's UDP/1701.
  - Every CREATE_CHILD_SA request and answer for that child carries `USE_TRANSPORT_MODE`.
  - CHILD and IKE rekey in both roles, collisions and DPD must work as they do in tunnel mode. The spike covered both rekey roles for CHILD and IKE SAs. Phase 2 tests and the stock guest lab cover collisions and DPD.
  - A gateway rekey answer must carry `USE_TRANSPORT_MODE` and the negotiated selectors. If it does not, the new child is deleted.
  - `AUTH_LIFETIME` ends the tunnel, and the session re-establishes IKE, L2TP and PPP in full.
  - The driver never parses L2TP.
- **Session layer.** A separate L2TP/PPP session task sits between the driver's datagram channel and the userspace netstack. It owns L2TP control, LCP, EAP-TLS, IPCP, LCP echo and teardown, and it publishes the `TunnelConfig`.
- **PPP.**
  - LCP answers unsupported options with Configure-Reject, and unknown protocols such as CCP and IPV6CP with Protocol-Reject. Neither ends the call.
  - IPCP negotiates the address and DNS (RFC 1877 options 129 and 131). It answers every other option, VJ compression included, with Configure-Reject.

### Stock PPP tolerances, on the L2TP path only

The SSTP path and the defaults of `vpn-ppp-eap` stay strict.

1. **UDP checksum 0.** A zero IPv4 UDP checksum is accepted only inside authenticated ESP transport: RFC 768 allows zero for IPv4, and the ESP integrity check already covers the datagram. A non-zero checksum that does not verify is still dropped.
2. **EAP-Success identifier.** The Success id may equal the last response id or that id plus 1, modulo 256. This is accepted only after mutual TLS has completed: the handshake has finished, the server requested a client certificate and the client sent one. These stay refused:
   - last + 2 or any other id;
   - a Success before the TLS handshake completes.
3. **EAP-TLS 1.2 beside 1.3.** TLS 1.2 (RFC 5246) is allowed with AEAD ECDHE suites only, without session resumption. Its keys come from the RFC 5216 §2.3 label `client EAP encryption`. TLS 1.3 still requires the RFC 9190 protected success indication. A TLS 1.3 handshake without it is refused under any policy, which means a pppd configured for TLS 1.3 stays refused.

### Scope

- **Authentication.** PPP uses EAP-TLS only. No MSCHAPv2, PAP or CHAP.
- **NAT.** ESP is always UDP-encapsulated on port 4500, because the client forges its NAT detection source hash. Address translation between the client and the gateway is refused:
  - The gateway's `NAT_DETECTION_DESTINATION_IP` must match the client's local address, and its `NAT_DETECTION_SOURCE_IP` must match the configured gateway address.
  - The check runs after IKE_SA_INIT and before IKE_AUTH, so no credential is sent.
  - A missing or mismatching hash fails closed with an unsupported error.
  - This refuses a client behind an ordinary home or office NAT.
- **Entry point.** The entry point is the library plus a TOML profile, behind a non-default `l2tp` feature, as with SSTP:
  - `ConnectConfig::L2tp`, `ProtocolKind::L2tp`;
  - `connect_rebinding` accepts L2TP;
  - no CLI or daemon support.
- **Lab path.** The lab path (`connect_l2tp_lab` and the `l2tp-*` lab features) is removed once the public engine passes the stock guest lab.
- **Fallback.** If the stock guest lab finds a blocker these tolerances do not cover, the library engine still ships against stock strongSwan, stock xl2tpd control and the scripted PPP peer. In that case:
  - the stock PPP row is recorded as failed, with the exact stage and reason;
  - the roadmap item stays open;
  - the maintainer is asked before going further.

### Out of scope

IKEv1, PSK, Windows RRAS, transport mode through address translation, IPv6 inner traffic, CLI and daemon support, enabling `l2tp` by default.

## Consequences

- `l2tp` is experimental under [ADR 0009](0009-versioning-and-releases.md).
- One driver serves both child modes, so a fix to rekey or DPD reaches both. The tunnel-mode driver tests must stay unchanged and green.
- Each tolerance is a policy object on the L2TP path, with tests that prove the negatives above stay refused and that SSTP stays strict.
- Some setups cannot be used, and the error names the reason:
  - any path with address translation between client and gateway, which rules out most home and office networks;
  - gateways whose PPP offers only MSCHAPv2 (the outer IKE EAP-MSCHAPv2 is unaffected);
  - gateways that use TLS 1.3 without protected success.
- The stock guest lab must run pppd with its default compression, VJ, CCP, IPV6CP and MRU settings, so the reject paths are exercised against the real peer.

## Alternatives considered

- **Keep extending the private lab path** (one transport control loop with its own rekey). Rejected: it would duplicate the M7 driver's rekey, collision and DPD logic, which the spike showed already works in transport mode.
- **Keep the client strict** (non-zero checksum, Success id equal to the response id, TLS 1.3 only). Rejected by the maintainer because stock xl2tpd and pppd fail all three:
  - pppd's incremented Success id violates RFC 3748 §4.2;
  - a zero UDP checksum is legal for IPv4, and ESP already authenticates the datagram;
  - TLS 1.2 is legal EAP-TLS and is pppd's default.
- **Add MSCHAPv2 for PPP.** Rejected by the maintainer: it would add a weak method to a path that already has EAP-TLS.
- **Transport mode through address translation.** Deferred: it needs selector handling and the transport-mode checksum fix-up of RFC 3948 §3.1.2 under real translation, which the offline lab cannot test.

## Amendment, 2026-12-21: address translation, MS-CHAPv2, pre-shared keys and IKEv1

The maintainer reversed four limits above, on the evidence of the [RouterOS interop report](../reports/interop-routeros-2026-12.md). [ADR 0013](0013-secure-by-default-compatibility-by-opt-in.md) has the policy.

- **Address translation is supported** on either side or both. The check that failed closed on a mismatching NAT detection hash is gone. Each side's address in the agreed selectors may differ from ours only where NAT detection found a translator, and the UDP port and protocol must still match (RFC 7296 §2.23.1). Across a translator the client sends no inner UDP checksum and ignores the received one (RFC 3948 §3.1.2); the ESP integrity check covers the datagram. A gateway that does not support NAT detection is still refused.
- **PPP MS-CHAPv2** is the opt-in `ppp-mschapv2`.
- **IKE pre-shared keys** are the opt-in `ike-preshared-key`.
- **IKEv1** is the opt-in `ikev1`, chosen with `ike_version = 1`. It has its own driver, because its exchanges, SA lifetimes and message protection share nothing with IKEv2; the L2TP/PPP session above it and the ESP layer below it are the same.

Two clients behind the same translator cannot both protect UDP port 1701 to one gateway: it sees two SAs for one flow. Give each its own `local_port`.

## Amendment, 2026-12-28: the CLI

The daemon and `vpn-client` load L2TP and SSTP profiles, and their cargo features are on by default in `vpn-cli`, as those of OpenVPN and IPsec are. In the library both stay off by default. The PPP password comes from a file only.

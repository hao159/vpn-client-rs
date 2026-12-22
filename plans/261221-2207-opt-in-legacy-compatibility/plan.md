---
title: "Secure by default, compatibility by opt-in"
description: "A shared per-connection security policy, the legacy mechanisms RouterOS needs behind it, IKEv2 EAP-TLS, and an interop matrix rerun."
status: in-progress
priority: P1
branch: test/routeros-interop-lab
tags: [feature, security, interop, routeros]
created: 2026-12-21
---

# Secure by default, compatibility by opt-in

Follows the [RouterOS interop report](../../docs/reports/interop-routeros-2026-12.md).

## User decisions (2026-12-21)

1. **IKEv2:** AES-CBC with HMAC-SHA2 joins the default offer after AES-GCM. RSA-SHA1 AUTH stays a separate opt-in.
2. **OpenVPN:** per-profile opt-ins for TLS 1.2 without EMS and, separately, for the TLS 1.0 PRF data keys. ADR 0006 defaults stay.
3. **PPP MS-CHAPv2:** opt-in for SSTP and L2TP, only inside the protected tunnel. EAP-TLS stays preferred. No MS-CHAPv1, PPTP or weak ciphers.
4. **Roadmap work:** L2TP/IPsec, IKEv1 PSK, IKEv2 PSK, NAT-T for transport mode. IKEv2 EAP-TLS is added too.
5. **Policy:** one shared security policy, per connection, no automatic fallback, structured warnings when a legacy mechanism is used.
6. **Branch:** pushed; no merge to `main`, no release.

## Constraints

No secrets in Git; no change outside the VPN lab; no certificate check disabled; no PASS without data through the tunnel.

## Work

| # | Item | Status |
|---|------|--------|
| 1 | `vpn-core` security policy and structured warning event | Pending |
| 2 | IKEv2 default AES-CBC/HMAC-SHA2, vendor flag reduced to RSA-SHA1 | Pending |
| 3 | OpenVPN EMS and PRF opt-ins | Pending |
| 4 | Shared MS-CHAPv2, PPP CHAP peer, SSTP and L2TP | Pending |
| 5 | IKEv2 EAP-TLS and PSK | Pending |
| 6 | Transport mode through NAT | Pending |
| 7 | IKEv1 PSK for L2TP/IPsec | Pending |
| 8 | UDP-at-MTU failure: cause and fix | Pending |
| 9 | Fragmentation, PMTU, loss, rekey, DPD, NAT-T and reconnect runs | Pending |
| 10 | Full matrix rerun, docs, ADRs, checks | Pending |

Each item carries unit, integration and negative tests: the mechanism works with its opt-in, is refused without it, and warns when used.

---
title: "IPv6 inside the tunnel for OpenVPN and IKEv2"
description: "Carry IPv6 beside IPv4 in OpenVPN and IKEv2 sessions"
status: completed
priority: P1
tags: [openvpn, ikev2, ipv6]
created: 2026-12-30
---

# IPv6 inside the tunnel for OpenVPN and IKEv2

## Overview

WireGuard and AnyConnect sessions carry IPv6; OpenVPN and IKEv2 drop it. The netstack is ready, so the work is in the packet checks, the negotiation of both protocols and the lab.

**Outcome:** `tcp_connect`, `udp_bind` and the tunnel DNS reach IPv6 destinations through an OpenVPN or IKEv2 server that offers them.

**Constraints:** the host's network is never touched; no relaxed check; no breaking change of the public API (new fields only); an unchanged configuration sends the same IKEv2 messages.

## Not included

| Left out | Reason |
|---|---|
| SSTP and L2TP | PPP's IPV6CP (RFC 5072) agrees only on a link-local interface identifier. A usable address then needs router advertisements or DHCPv6 inside the tunnel: a protocol client of its own |
| Tunnels with IPv6 only | Every engine and lab server assigns IPv4; no known need |
| Fortinet | No licence to test with |
| MOBIKE, system-wide VPN | Separate features |

## Phases

| # | Phase | Status |
|---|-------|--------|
| 1 | [Packet policy for two address families](./phase-01-packet-policy.md) | Completed |
| 2 | [OpenVPN](./phase-02-openvpn.md) | Completed |
| 3 | [IKEv2](./phase-03-ikev2.md) | Completed |
| 4 | [Live lab](./phase-04-live-lab.md) | Completed |
| 5 | [Documentation and stability](./phase-05-documentation-and-stability.md) | Completed; the soak waits for the next release |

Phases 2 and 3 touch different crates and can run side by side. Each phase is one PR.

## Decisions

The user chose both on 2026-12-30:

1. OpenVPN takes IPv6 by itself when the server pushes it, as the stock client does.
2. IKEv2 asks for IPv6 only with `ipv6 = true`: the request changes on the wire, and some gateways may refuse it.

## Success criteria

- [x] IPv6 TCP, UDP and DNS pass against stock OpenVPN and strongSwan, also across rekeys and a server restart
- [x] An unrouted or spoofed IPv6 packet is dropped in both directions
- [x] Every present test passes; only tests that assert "IPv6 is ignored" change
- [x] The host's routes, addresses and DNS are the same before and after

<!-- slug: ipv6-inside-the-tunnel -->

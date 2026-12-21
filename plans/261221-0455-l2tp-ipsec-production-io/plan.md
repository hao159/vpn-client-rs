---
title: "L2TP/IPsec production I/O"
description: "Turn the private, 30-second L2TP/IPsec lab path into an experimental library engine on the M7 IKEv2 driver, with sustained I/O, rekey, lifecycle, IPCP DNS and stock xl2tpd + pppd interop."
status: in-progress
priority: P1
effort: 120h
branch: plan/l2tp-production-io
tags: [feature, ipsec, l2tp, experimental, security]
blockedBy: []
blocks: []
created: 2026-12-21
---

# L2TP/IPsec production I/O

## Overview

Roadmap gate 2 asks for L2TP/IPsec production I/O, stock PPP, lifecycle and rekey ([ROADMAP](../../docs/ROADMAP.md), [expansion gates](../../docs/PROTOCOL_EXPANSION.md)). Today the path is private (`l2tp-lab` feature, `VpnClient::connect_l2tp_lab`). It has a 30 s absolute deadline (`crates/vpn-ipsec/src/handshake/transport/control.rs` `BUDGET`) and a 1,024 packet cap (`control/ppp/ipv4.rs` `MAX_PACKETS`), and it uses fixed addresses (`handshake/transport/socket/engine.rs`). It allows one caller-initiated CHILD rotation and has no IKE rekey, peer rekey or DPD. With stock xl2tpd the client refuses SCCRP because the UDP checksum is zero. With stock pppd it refuses EAP-Success because pppd increments the identifier ([L2TP lab](../../scripts/interop/l2tp/README.md)).

The core design reuses the M7 tunnel-mode driver (`crates/vpn-ipsec/src/driver.rs`, `rekey.rs`), which already does CHILD and IKE rekey in both roles, collisions, DPD and `AUTH_LIFETIME`. The driver gets a transport-mode child that carries L2TP datagrams. A separate L2TP/PPP session task sits between the driver channel and the netstack. The driver never learns L2TP.

**User decisions (2026-12-20):**
- **Stock PPP tolerances, on the L2TP path only:**
  - accept IPv4 UDP checksum 0 inside authenticated ESP transport;
  - accept an EAP-Success identifier equal to the last response id or last+1, only after mutual TLS completed;
  - allow EAP-TLS 1.2 (RFC 5216, AEAD ECDHE suites) beside 1.3.
  - SSTP and `vpn-ppp-eap` defaults stay strict.
- **PPP MSCHAPv2:** not added. EAP-TLS only.
- **NAT:** out of scope. When IKE NAT detection reports a translator, the connection fails closed with a clear unsupported error.
- **Entry point:** library plus TOML profile behind a non-default `l2tp` feature, like SSTP. No CLI or daemon support.

**Non-goals:** IKEv1, PSK, Windows RRAS rows, NAT-T for transport mode, IPv6 inner traffic, MSCHAPv2/PAP/CHAP, CLI/daemon, enabling `l2tp` by default, a second transport-mode IKE path after phase 6.

**Fallback outcome:** if the phase 1 spike finds a stock blocker the three tolerances do not cover, phases 2–4 still ship. In that case phase 5 runs stock strongSwan + stock xl2tpd control + the scripted PPP peer, and the stock PPP row is recorded as failed with the exact stage and reason. The roadmap item stays open and the user is asked before going further.

```mermaid
flowchart LR
    P1["1 Spike + ADR 0012"] --> P2["2 Driver transport child"] --> P3["3 L2TP/PPP session"] --> P4["4 Public engine"] --> P5["5 Stock guest interop"] --> P6["6 Retire lab path + docs"]
```

## Phases

| # | Phase | Status |
|---|-------|--------|
| 1 | [Spike and ADR 0012](./phase-01-spike-and-adr.md) | Completed |
| 2 | [Driver transport child](./phase-02-driver-transport-child.md) | Completed |
| 3 | [L2TP/PPP session layer](./phase-03-l2tp-ppp-session-layer.md) | Completed |
| 4 | [Public L2TP engine](./phase-04-public-l2tp-engine.md) | Completed |
| 5 | [Stock guest interop](./phase-05-stock-guest-interop.md) | Pending |
| 6 | [Retire lab path and docs](./phase-06-retire-lab-path-and-docs.md) | Pending |

## Success Criteria

- [x] ADR 0012 Accepted, with the spike's per-stage results.
- [x] `crates/vpn-ipsec/src/driver/tests.rs` unchanged and green after phase 2; the `Linux peer lab` workflow stays green.
- [x] A paused-time test carries more than 1,024 packets over 10 virtual minutes across a CHILD and an IKE rekey.
- [x] `ConnectConfig::L2tp`, the engine and a TOML profile exist behind `l2tp` only. `ProtocolKind::L2tp` is ungated and documented as experimental, like `Sstp`, in a `#[non_exhaustive]` enum. `connect_rebinding` accepts L2TP, and a detected NAT fails closed.
- [ ] The guest lab passes against unmodified strongSwan, xl2tpd and pppd. The run covers echo, IPCP DNS, idle, disconnect, gateway- and client-initiated CHILD rekey, IKE rekey and rebinding, with cleanup and an unchanged host snapshot. Otherwise the fallback outcome is recorded.
- [ ] `connect_l2tp_lab` and the `l2tp-*` lab features are removed. The matrix, roadmap, expansion table and ADR 0009 feature policy are updated.

## Handover

Written for execution by a lower-capability model (`--advice`). Every phase lists tasks with exact files, steps, success criteria and a mechanical Verify. Every phase carries a Failure Protocol: on a failed Verify, stop and ask `kongming`, never improvise. Repo rules apply throughout:
- heavy commands go through `ak host gate --`;
- commits use conventional format with the session's Co-Authored-By line;
- no plan IDs or phase numbers in code, tests or commits;
- never print secrets.

## Validation Log

### Session 1 — 2026-12-20
Questions came from the advisory checkpoint and were asked before the phase details were written. They are recorded in **User decisions** above:
- **Stock PPP tolerances:** all three accepted, on the L2TP path only.
- **MSCHAPv2:** not added.
- **NAT:** fail closed with an unsupported error.
- **Entry point:** library and TOML profile only, no CLI.

Claims to settle in phase 1, marked `[UNVERIFIED]`: pppd's Success-id increment, its maximum TLS version, and whether it sends a TLS 1.3 protected-success byte. These come from reading upstream source and were not run.

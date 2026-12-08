---
title: "M1 — WireGuard multi-session hardening"
description: "Verify overlapping WireGuard sessions live and deliver session-scoped UDP, tunnel DNS, and bounded rebinding on the same Session."
status: completed
priority: P1
effort: 36h
branch: main
tags: [feature, networking, experimental]
blockedBy: []
blocks: []
created: 2026-12-07
---

# M1 — WireGuard multi-session hardening

## Outcome

Verify overlapping WireGuard sessions live and deliver session-scoped UDP, tunnel DNS, and bounded rebinding on the same `Session`. Sources: [roadmap M1](../../docs/ROADMAP.md) · [master brief §4 and Phase 3](../../docs/master-prompt.md) · [completed bootstrap](../261207-1110-vpn-client-rs-bootstrap/plan.md).

**Hold scope · Hard mode.** Reuse the per-session smoltcp stack, packet channel, profile DNS configuration, kernel peer VM, and retry policy. Four phases separate four independently observable gates; crates, fixtures, and docs change only where those contracts are owned. No M2/OpenVPN work, system VPN mode, host-network changes, new CLI interface, TCP listener in the façade, DNS cache/forwarder, or transparent continuation of old sockets.

```mermaid
flowchart LR
    A["Session A: TCP / UDP / DNS"] --> SA["Stack A"]
    B["Session B: TCP / UDP / DNS"] --> SB["Stack B"]
    SA -->|"WireGuard endpoint A"| PA["Peer A: 10.99.0.1"]
    SB -->|"WireGuard endpoint B"| PB["Peer B: 10.99.0.1"]
    R["A's rebind supervisor"] -. "replaces A's stack and tunnel together" .-> SA
```

## Phases

| # | Phase | Status |
|---|-------|--------|
| 1 | [Live overlapping CIDRs](./phase-01-live-overlapping-cidrs.md) | Completed |
| 2 | [Session UDP](./phase-02-session-udp.md) | Completed |
| 3 | [Tunnel DNS](./phase-03-tunnel-dns.md) | Completed |
| 4 | [Session rebinding](./phase-04-session-rebinding.md) | Completed |

Execution order: 1 → 2 → 3 → 4. The live fixture is reused; DNS needs UDP; rebinding must fence TCP, UDP and DNS together.

## Success Criteria

- [x] Two concurrent sessions in one `VpnClient` reach the same inner TCP endpoint; both peers show no cross-delivery, and disconnecting one does not disturb the other.
- [x] Session UDP echo preserves data and source endpoint live; socket limits, datagram boundaries and cleanup hold offline.
- [x] A/AAAA resolution uses only session DNS transports; UDP and TCP fallback are evidenced, and the host network snapshot is unchanged.
- [x] The same rebind-enabled `Session` and ID recover after a real peer restart; old sockets and lookups cannot use the new tunnel.
- [x] Focused and local offline checks pass. The Linux `all` run (including rekey and idle baselines) passed; see [M1 interop evidence](../../docs/reports/interop-wireguard-m1-2026-12.md).
- [x] Existing Linux/macOS/Windows check matrix plus deny job passed on reviewed implementation commit `ab844ec` ([CI run](https://github.com/hao159/vpn-client-rs/actions/runs/48005537708)).

## Execution gates

- Run focused commands first, then the local offline commands from [CI](../../.github/workflows/ci.yml) after Phase 4. Run heavy Cargo commands via `ak host gate --max-wait 0 -- …`, using the existing bootstrap host-pressure convention. The local run does not establish remote CI status.
- Live runs are non-root on the client, with the shared Linux WireGuard/Docker lab and two client-reachable UDP endpoints acquired by the fixture. Never mutate client routes/interfaces/resolver settings; VM changes are confined to this run’s labeled containers and bridge. Missing live prerequisites are blockers, not passes.
- Keep private keys and live captures under ignored `target/` storage, with restricted permissions; record sanitized evidence only. Product docs move only when verified; the M1 plan and journal are not product authority.

## Red Team Review

User approved applying all 15 evidence-backed groups (27 raw observations; 10 High, 5 Medium after deduplication).

| Phase | High-priority changes | Medium-priority changes |
|---|---|---|
| 1 | Run-owned, reachable fixture and exactly-one-test proof; capture both peers to detect duplicate delivery | — |
| 2 | Both channel closure directions and teardown boundary; listen-pool wakeup when the mixed socket cap is full | UDP wrap-padding semantics |
| 3 | Prompt DNS/TCP socket release on every exit | Complete parse and RCODE handling; routed unicast eligibility independent of query type; preserve completed results at the deadline |
| 4 | Fresh peer confirmation; atomic admission/teardown; release rejected and retired generations; injectable façade tests; latched live gate for failed rekey | Local and CI evidence separated |

## Validation Log

Standard tier. Forty current repository claims checked across 28 files: 40 verified, 0 failed, 0 unresolved. Upstream smoltcp, Hickory and boringtun findings are linked from their owning phases. No additional product question: the opt-in path preserves existing behavior, and the user approved the review amendments. Build, CI and live interop are implementation gates, not claims of this plan.

Whole-plan sweep: check the index and all four phase files against the approved review deltas, including fixture ownership, shutdown cutoff, DNS bounds, generation proof and CI evidence. The phase order did not change; no unresolved design contradiction.

<!-- slug: wireguard-multi-session-hardening -->
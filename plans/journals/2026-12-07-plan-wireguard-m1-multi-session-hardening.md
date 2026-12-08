---
title: Plan WireGuard M1 multi-session hardening
date: 2026-12-07
summary: "Four reviewed phases cover live overlapping peers, UDP, tunnel DNS and opt-in rebinding."
---

# Plan WireGuard M1 multi-session hardening

## What happened

Created and validated [the M1 execution plan](../261207-2359-wireguard-multi-session-hardening/plan.md). Repository and upstream source review separated existing in-driver recovery from managed session rebinding. The user approved applying the adversarial review amendments.

## Decision

Keep existing `connect` behavior; opt-in rebinding preserves the `Session` identity, not its old sockets. Use independent, run-owned peers for live evidence and only session sockets for DNS.

## Next step

Wait for implementation approval. Start with the overlapping-CIDR WireGuard fixture and its live proof; no production code or lab state changed during planning.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

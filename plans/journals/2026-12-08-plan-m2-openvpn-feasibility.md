---
title: Plan M2 OpenVPN feasibility
date: 2026-12-08
summary: "Five reviewed phases: ADR, lab fixture, Rust-native control and data channels, live echo against stock OpenVPN 2.6."
---

# Plan M2 OpenVPN feasibility

## What happened

Created, red-teamed and validated [the M2 plan](../261208-0741-m2-openvpn-feasibility/plan.md). Two research reports compared a Rust-native client with FFI to the OpenVPN 3 core library (MPL-2.0 or AGPL-3.0, which needs a `deny.toml` exception and a C++ toolchain) and with the openvpn 2.7 subprocess route (no Windows). Three adversarial reviewers produced 15 finding groups, and the user approved all of them.

## Decision

The user chose a Rust-native client on rustls and ring with UDP only, TLS-EKM keys only, AES-256-GCM only, and refusal of any pushed compression. `deny.toml` stays unchanged. ADR 0006 starts as Proposed and becomes Accepted only after the live echo passes. Server and policy refusals become a terminal `VpnError::Rejected` instead of being retried. The checks against the stock lab server in phases 3 and 4 are mandatory, because tests that run our code against itself cannot catch interop errors.

## Next step

Wait for implementation approval. Start with ADR 0006 and the run-owned lab fixture. No production code or lab state changed during planning.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

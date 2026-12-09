---
title: Planned M5 hardening and release while M4 waits for a licence
date: 2026-12-09
summary: "Created the M5 plan to run in parallel with M4's FortiGate licence wait; no code changed"
---

# Planned M5 hardening and release while M4 waits for a licence

## What happened
M4 is merged (PR #7, CI green on three OSes) except its live FortiGate steps, which need a full-encryption licence. To use the wait, planned roadmap M5 in plans/261209-0421-m5-hardening-and-release (7 phases, 98h).

## Decision
- M5 runs in parallel with M4 (user decision, overrides the roadmap's strict ordering for M5 only).
- 0.1.0 is a git tag plus a GitHub Release; publish = false stays. Tag only after M4 closes and the user approves.
- Windows key-file ACL check uses a safe-wrapper crate; forbid(unsafe_code) stays; stop and ask if no crate qualifies.
- Fuzzing with cargo-fuzz in a separate fuzz/ crate on a pinned nightly, with a CI job; parsers reached through a hidden `internal-api` feature.
- Security review by four parallel agent reviews plus a scope packet for a human reviewer.
- Found while scouting: the smoltcp git patch blocks any future crates.io publish; recorded for ADR 0009.

## Next steps
Phase 1 (ADR 0009 and roadmap update), then phases 2–4 in parallel.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

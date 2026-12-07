---
title: "vpn-client-rs bootstrap plan: red team and advice checkpoint"
date: 2026-12-07
summary: 8-phase plan for the Rust VPN client bootstrap hardened by 4 red-team reviewers and two kongming gates; ready for cook
---

# vpn-client-rs bootstrap plan: red team and advice checkpoint

## What happened
- Planned `plans/261207-1110-vpn-client-rs-bootstrap/` (8 phases, 48h) from the accepted brainstorm contract: research/ADRs, workspace, core session model + mock engine, smoltcp netstack, boringtun WireGuard engine, façade/CLI, live interop against a kernel WireGuard peer in Docker on the test VM, docs.
- Probed real crate APIs from registry sources (boringtun 0.7.1, smoltcp 0.14.0, secrecy 0.10.3, getrandom 0.4.4, tokio-util 0.7.20, toml 1.2.3) before writing exact steps.
- Red team (security, assumptions, failure modes, scope) + kongming plan gate: 40 findings → 19 deduplicated, all accepted.

## Notable findings (source-verified)
- Rekey soak would pass without any rekey: driver re-reported the first handshake (`time_since_last_handshake` is Some once a session exists).
- smoltcp has no listen backlog; concurrent SYNs get RST → pool of 16 listening sockets, re-armed in place (slot indices are reused, so remove+add makes stale handles).
- `directories` → `dirs-sys` → `option-ext` is MPL-2.0 → dropped; std-only config dir.
- smoltcp `random_seed` defaults to 0 → predictable ISNs; seed from getrandom.
- boringtun re-handshakes 120 s after a handshake if any data was sent since, so an idle-expiry test must send no data before idling (expiry otherwise moves to ~660 s).
- `ConnectionExpired` is returned every tick until the next initiation → one-event-per-episode flag.

## Decisions (user, validation session 1)
- `TcpListener` stays netstack-only; no `Session::tcp_listen`.
- 100 MiB verified bulk at MTU 1420, 1280 and 1% loss.
- Protocol registry = `ConnectConfig` enum + cargo features + `vpn_client::protocols()`.

## Next steps
- `/ak-cook plans/261207-1110-vpn-client-rs-bootstrap/plan.md --advice` when the user chooses.
- Open questions carried: Docker-published ports vs ufw; smoltcp lacks PMTUD/SACK.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

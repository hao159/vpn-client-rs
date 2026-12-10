---
title: "Plan M6: CLI daemon, docs and profiling"
date: 2026-12-10
summary: "Planned M6 after M5; red team reshaped the daemon IPC, CI interop and profiling phases before any code"
---

# Plan M6: CLI daemon, docs and profiling

## What happened

The roadmap ended at M5. Every open item is blocked outside the repo:
- M4's live steps need a FortiGate licence.
- The `v0.1.0` tag waits on M4 and on user approval.

The user picked M6 next: CLI, docs and profiling, taken from the master prompt's Phase 7 leftovers. The lab VM is available again, so M5's live leak re-runs moved into M6.

Plan: `plans/261210-0715-m6-cli-docs-profiling/plan.md`. It has 8 phases, 104h, one PR per phase.

## Decisions

- **CLI shape.** A per-user daemon with local IPC backs `connect`, `status` and `disconnect`. `proxy` goes through the daemon by default; `--foreground` keeps the standalone mode.
- **Profiles.** The CLI covers WireGuard profiles only, so there is no prompt relay. Profile files support only WireGuard today (`crates/vpn-client/src/profile.rs:131`).
- **Windows IPC.** Uses `interprocess` 2.4.11 with a DACL for the user SID and SYSTEM. The client opens the pipe with identification-only QoS.
- **Daemon identity.** An HMAC proof over a secret file runs on all three OSes (user choice). Unix did not strictly need it.
- **macOS/Windows interop.** CI uses a wireguard-go netstack peer built from source. A native-peer spike runs alongside but does not block.
- **dhat.** Accepted as a dev-only dependency, even though its last release is 2024-02.

## Red team

39 findings were merged into 15, and all 15 were accepted. The plan would have failed in these places:
- **Phase 6 test selection.** It ran all of `live_wireguard.rs`, which needs the M1 two-peer fixture.
- **dhat in CI.** The profiler panics in CI's parallel `cargo test --all-features` on 3 OSes.
- **PROTOCOL_MATRIX rows.** Lines 57 and 76 are the IPsec and OpenVPN rows, so WireGuard evidence must not change them.
- **Weak reused checks.** The reused profile-directory checks (symlinks, root owner, `0o022`) are too weak for a runtime directory.
- **Pipe name.** The Windows pipe name ignored the test runtime directory, so test daemons would collide.
- **Mock engine.** It cannot serve a daemon in another process; `TestPeer` profiles are used instead.

## Next steps

- `/ak-cook` phase 1 (ADR 0010, roadmap M6).
- Phase 2 step 1 must confirm the Windows pipe behaviour on a runner before any daemon code builds on it.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

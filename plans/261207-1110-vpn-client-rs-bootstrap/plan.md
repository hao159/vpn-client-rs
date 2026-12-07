---
title: "vpn-client-rs bootstrap: research, core, WireGuard userspace slice"
description: "Bootstrap vpn-client-rs: Phase 0 research and ADRs, a compiling core with a mock engine, and one verified in-process WireGuard TCP path over boringtun and smoltcp."
status: completed
priority: P1
effort: 48h
branch: main
tags: [feature, infra, critical, experimental]
blockedBy: []
blocks: []
created: 2026-12-07
---

# vpn-client-rs bootstrap

## Overview

Bootstrap vpn-client-rs: Phase 0 research and ADRs, a compiling core with a mock engine, and one verified in-process WireGuard TCP path over boringtun and smoltcp. Source brief: `docs/master-prompt.md`. Accepted contract, trade-offs and risk decisions: `plans/reports/brainstorm-261207-vpn-client-rs-bootstrap.md`.

Scope Challenge: existing code none (empty repo); requested scope = master prompt §13 (Phase 0, Phase 1, smallest Phase 2 slice), delivered in full; complexity 5 crates / 8 phases, justified by the master prompt's deliverable list (§14); selected mode HOLD SCOPE.

## Phases

| # | Phase | Status |
|---|-------|--------|
| 1 | [Research and decisions](./phase-01-research-and-decisions.md) | Completed |
| 2 | [Workspace foundation](./phase-02-workspace-foundation.md) | Completed |
| 3 | [Core session model and mock engine](./phase-03-core-session-model.md) | Completed |
| 4 | [Userspace netstack](./phase-04-userspace-netstack.md) | Completed |
| 5 | [WireGuard engine](./phase-05-wireguard-engine.md) | Completed |
| 6 | [Client façade, CLI, examples](./phase-06-client-facade-cli.md) | Completed |
| 7 | [Live interop on the test VM](./phase-07-live-interop.md) | Completed |
| 8 | [Docs and final report](./phase-08-docs-and-report.md) | Completed |

Dependencies: 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8 (strictly sequential; each phase compiles on the previous).

## Rules every phase follows

- Shell setup for every command: `export PATH=$HOME/.cargo/bin:$PATH`, cwd = repo root `/home/hao/projects/vpn-client-rs`.
- Heavy commands (`cargo build|test|clippy|deny`) run as `ak host gate --max-wait 0 -- <cmd>` from the repo root. The gate always reports "space clean" because `/tmp` is a 2.9 GB tmpfs (below its 25 GB threshold), so any non-zero `--max-wait` just sleeps that long; CPU and memory are checked by `ak host status` before fan-out. Never run cargo with a cwd under `/tmp`. Phase files that still say `--max-wait 2m` mean the same command with `--max-wait 0`.
- Crate versions are pinned in phase 2 task 2.1 from crates.io data checked 2026-12-07. Do not change versions or add dependencies not listed in a task. If a listed API does not compile, that is a Verify failure → Failure Protocol.
- Never print, log, commit or paste private keys, preshared keys, or the VM password. Test keys live only under `target/` (gitignored).
- Test VM: `hao@10.222.1.115`, ssh key `~/.ssh/vpn_testvm`, Docker access via the `docker` group, no sudo. Only touch containers and networks named `vpnrs-*`. WireGuard kernel module is already loaded by the owner.
- Commit at the end of each phase after its Verify passes, using the eval `commit` namespace (`d = await commit.draft()`, `await d.commit("<conventional subject>", ["- body line"])`). No AI references, no plan IDs in messages.
- A test that needs the VM is `#[ignore]` and panics with a clear message when its env var is missing; never let it pass vacuously.

## Success Criteria

- [x] `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`, `cargo build -p vpn-client-rs --no-default-features --features mock`, and `cargo deny check licenses bans sources` (offline) all exit 0; `cargo deny check advisories` exits 0 once the RustSec DB is fetched (needs network).
- [x] Mock-engine tests: lifecycle, cancel mid-connect, parent-cancel and drop reach `Disconnected`, shutdown timeout aborts the driver, retry with backoff, bounded backpressure, two sessions on the same CIDR isolated.
- [x] Netstack pipe tests: TCP echo, 8 MiB verified transfer, 16 concurrent accepts (listen backlog), half-open SYN does not block the listener, randomized ISN, malformed packets survive, socket reuse.
- [x] Offline WireGuard tests: handshake + TCP echo against an in-process boringtun peer over loopback UDP; timers keep running under an inbound flood; peer restart recovers.
- [x] Live: kernel WireGuard peer in Docker on the VM; echo, 100 MiB verified bulk each direction at MTU 1420, 1280 and under 1% netem loss, 200 s rekey soak with a handshake observed after 115 s on both sides, stalled-reader run, 545 s idle-then-connect; dev host network snapshot unchanged; run as non-root; no tun device.
- [x] `vpn-client proxy` and the `wireguard_tcp` example work end to end against the VM peer; non-loopback listeners are refused.
- [x] No key material in errors, `Debug` output, events or git (`git grep` leak checks empty). Events: by construction only, no test (listed under Verification gaps in `docs/reports/final-engineering-report.md`).
- [x] Docs in `docs/` (architecture, protocol matrix, security model, roadmap, research incl. feasibility and risks, ADRs, final report) with every claim marked verified or unverified.

## Red Team Review

Session 2026-12-07: four reviewers (security, assumptions, failure modes, scope) and a kongming plan gate. 40 raw findings, deduplicated to 19; all accepted by the user. Kongming verdict before fixes: NO-GO until the first three rows are patched.

<!-- Advice checkpoint: idle row disposition (table row 18) - 2026-12-07 -->
| # | Finding | Severity | Disposition | Applied in |
| --- | --- | --- | --- | --- |
| 1 | Rekey soak passes without a rekey: first handshake reported twice | Critical | Accept: seed `last_handshake`, count handshakes > 115 s, VM `latest-handshakes` check | Phase 5, 7 |
| 2 | Single listening socket: smoltcp has no backlog, concurrent connects reset | Critical | Accept: `LISTEN_BACKLOG = 16`, 10 s listener timeout | Phase 4 |
| 3 | `directories` → `option-ext` is MPL-2.0; cargo-deny fails | High | Accept: std-only default dir | Phase 1, 2, 6 |
| 4 | Timer arm last in biased select starves under load | High | Accept: tick second + overdue check; flood test | Phase 5 |
| 5 | Parent cancel/drop leave state `Connected`; shutdown timeout detaches driver | High | Accept: Disconnecting→Disconnected, `send_if_modified`, AbortHandle | Phase 3 |
| 6 | TOML parse error echoes source text (inline key leak) | High | Accept: span-only error, redaction tests | Phase 6 |
| 7 | `random_seed = 0`: predictable ISN and ports | High | Accept: getrandom seed, random port start | Phase 2, 4 |
| 8 | Netstack busy-spins on full channel; smoltcp vs std Duration | High | Accept: `tx_blocked` + `reserve()` arm, 1 ms floor, explicit conversions | Phase 4 |
| 9 | Phase 7 has no teardown trap, racy proxy readiness, no preflights, example never run live | High | Accept: `run-matrix.sh` with trap, readiness wait, lsmod/netem/route preflights | Phase 7 |
| 10 | Self-contradicting Verify commands (`compatible` grep, table counts, `FAIL` header, YAML parser absent) | High | Accept: fixed commands; YAML marked unverified | Phase 1, 2, 7, 8 |
| 11 | ECONNREFUSED on connected UDP kills the driver | Medium | Accept: transient error kinds; peer-restart test | Phase 5 |
| 12 | Key file stat/read race, symlinks, PSK unchecked, writable profile dir | Medium | Accept: open-then-fstat, symlink reject, 0o022 dir check | Phase 6 |
| 13 | `ConnectConfig` derives `Debug`; no redaction tests | Medium | Accept: manual redacted `Debug`, error/event tests | Phase 6 |
| 14 | Hard-coded private key literal in plan; weak leak grep | Medium | Accept: runtime keys, regex + `git grep -F -f` | Phase 5, 7 |
| 15 | RSTs queued at disconnect never sent | Medium | Accept: bounded drain in cancel arm | Phase 4, 5 |
| 16 | Duplicate drop counters; live test reads only driver drops | Medium | Accept: counters in `Shared`, `Session::netstack_drops()` | Phase 4, 6, 7 |
| 17 | `decapsulate(None, …)` returns `UnderLoad` under rate limit | Medium | Accept: `Some(endpoint.ip())`, Warning event | Phase 5 |
| 18 | 545 s idle test never exercises expiry with an open stream dropped | Medium | Accept: no traffic before idle (boringtun rekeys 120 s after any data), offsets from before connect, expiry window 540–560 s | Phase 7 |
| 19 | CI actions unpinned, default token permissions | Medium | Accept: SHA pins, `permissions: contents: read`, mock-only build | Phase 2 |

## Validation Log

Session 1 (2026-12-07), answers from the user:

| Question | Decision | Propagated to |
| --- | --- | --- |
| Expose `Session::tcp_listen` in the façade? | No. `TcpListener` stays in `vpn-netstack` for tests only | Phase 4, 6, 8 |
| Bulk size at MTU 1280 and under loss | 100 MiB each direction (no reduction) | Phase 7, 8 |
| What counts as the "protocol registry"? | `ConnectConfig` enum + cargo features + `vpn_client::protocols() -> Vec<Capabilities>`; ADR 0004; no dynamic registry | Phase 1, 3, 5, 6, 8 |
| Red-team findings | Apply all 19 | All phases |

Planner decisions recorded without a question (no material trade-off): keep the `tcp_proxy` example with one shared `vpn_client::proxy::ensure_loopback`; drop the unused `test-util` dev feature; add `docs/research/feasibility-and-risks.md` to phase 1 (master prompt §13 step 3).

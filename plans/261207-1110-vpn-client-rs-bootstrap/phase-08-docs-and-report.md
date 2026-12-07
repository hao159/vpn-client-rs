---
phase: 8
title: "Docs and final report"
status: completed
priority: P1
effort: "4h"
dependencies: [7]
---

# Phase 8: Docs and final report

## Goal
Complete the master prompt §14 deliverables as documents that match the code and the recorded test runs. Each capability claim is marked **verified** (cite the test or report) or **unverified**.

## Context
- Inputs: ADRs and research from phase 1; test names from phases 3–6; `docs/reports/interop-wireguard-2026-12.md` from phase 7; brainstorm report risk table.
- Rule: a claim without a test name, report section or command output is written as `unverified`. Never write "production-ready", "secure", "compatible with all WireGuard peers", or "keys are zeroized".

## Files to Create / Modify
- Create: `docs/ARCHITECTURE.md`, `docs/PROTOCOL_MATRIX.md`, `docs/SECURITY_MODEL.md`, `docs/ROADMAP.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/reports/final-engineering-report.md`
- Modify: `README.md`, `docs/research/dependencies.md`

## Tasks

### Task 8.1 — Architecture
- Goal: `docs/ARCHITECTURE.md` describes the system as built.
- Target files: `docs/ARCHITECTURE.md`.
- Steps:
<!-- Red Team: Protocol registry named - 2026-12-07 -->
  1. Sections: `Overview`, `Crates` (table: crate, responsibility, depends on), `Data path` (a mermaid `flowchart LR`: App → `Session::tcp_connect` → `vpn-netstack` (smoltcp) → packet channel → `vpn-wireguard` driver (boringtun) → UDP socket → peer), `Control path` (mermaid `stateDiagram-v2` of `SessionState` with exactly the phase 3 transitions), `Concurrency and backpressure` (stack task + mutex rule, driver task, bounded channel sizes, drop counters, 250 ms tick), `Operating modes` (Mode A only; Mode B not implemented), `Adding a protocol` (implement `VpnEngine` with an associated `static_capabilities()`, add a `ConnectConfig` variant and a cargo feature; the registry is `vpn_client::protocols() -> Vec<Capabilities>`, no dynamic plugin registry; OpenVPN as worked example from ADR 0004), `Known limitations`.
  2. Every type and function named in the doc exists: check each with `grep -rn '<name>' crates/`.
- Success criteria: two mermaid blocks; no names that are missing from the code.
- Verify: `grep -c '```mermaid' docs/ARCHITECTURE.md` prints `2`.

### Task 8.2 — Protocol matrix and roadmap
- Goal: honest status tables and milestones.
- Target files: `docs/PROTOCOL_MATRIX.md`, `docs/ROADMAP.md`.
- Steps:
<!-- Red Team: AnyConnect row name - 2026-12-07 -->
  1. Matrix columns: `Protocol | Status | Mode A (userspace) | Mode B (system) | Auth | Verified against | Evidence`. Rows: WireGuard (`experimental`, Mode A yes, Mode B no, static keys + optional PSK, "Linux kernel WireGuard 5.15 (Docker)", link to the interop report), OpenVPN, IPsec/IKEv2, Fortinet IPsec, Fortinet SSL VPN, SSTP, L2TP/IPsec, `AnyConnect (Cisco SSL VPN protocol)`: all `not started`, with evidence `docs/research/protocol-landscape.md`.
<!-- Red Team: Feature matrix evidence - 2026-12-07 -->
  2. A second table `Feature matrix (WireGuard)`: TCP connect (verified), TCP listen (netstack-only, verified offline; not exposed in the `vpn_client` façade), UDP sockets (not implemented), tunnel DNS (not implemented), IPv6 inner traffic (implemented, unverified live), multiple peers (not supported), session-level reconnect after drop (not supported), rekey (verified by `live_rekey_soak_200s`: handshake received > 115 s after connect, plus VM `wg show wg0 latest-handshakes` advanced ≥ 100 s), bulk transfer (verified: 100 MiB each direction at MTU 1420, MTU 1280 and under 1% loss, `live_bulk_verified`), proxy CLI (verified).
  3. ROADMAP milestones, each with goal, scope, exit criteria. M1 is multi-session hardening and Phase 3 of the master prompt: overlapping CIDRs live on two VM peers, UDP sockets, tunnel DNS via hickory-proto 0.26, and session rebinding after a tunnel drop. Then M2 OpenVPN feasibility (Rust-native vs FFI, packet I/O without TUN), M3 IKEv2/IPsec, M4 Fortinet (IPsec vendor deltas, SSL VPN PPP-over-TLS, SAML/MFA), and M5 hardening (cross-platform CI green, fuzzing of the packet parsers, leak tests, benchmarks, releases).
- Success criteria: no row claims more than the evidence column supports.
<!-- Red Team: Compatibility claim grep - 2026-12-07 -->
- Verify: `grep -ciE 'is compatible|compatible with' docs/PROTOCOL_MATRIX.md` prints `0`.

### Task 8.3 — Security model
- Goal: `docs/SECURITY_MODEL.md` with the threat model and honest limits.
- Target files: `docs/SECURITY_MODEL.md`, `SECURITY.md`.
- Steps:
  1. Sections: `Assets` (keys, tunnel traffic, profiles), `Trust boundaries` (app ↔ library, library ↔ OS UDP, tunnel ↔ peer, loopback proxy ↔ local users), `Threats and mitigations` (table: threat, mitigation, verified-by). Rows: spoofed inner source (allowed-IPs check, unit test name); malformed packets (validation + test names); unbounded memory (bounded channels, socket limits, test names); DNS leak (no tunnel DNS; endpoint resolved by the OS resolver; destinations are IP-only); traffic fallback (no direct-network fallback in the API: `tcp_connect` only goes through the session); LAN exposure (proxy loopback check, CLI test name); secrets in args/logs (key files only, redacted Debug, test names); key file permissions (unix 0600 check; Windows not checked).
<!-- Red Team: Extra threat rows - 2026-12-07 -->
  1b. Add these rows to the threats table:
     - Local processes and browser pages connecting to the loopback proxy: unmitigated; the proxy has no authentication; documented as a known limit; verified-by `unverified`.
     - Inbound listener exposure: `tcp_listen` is not exposed in the `vpn_client` façade (netstack-only, used by tests); verified-by the netstack listener test names.
     - Predictable TCP ISN: mitigated by seeding smoltcp `Config::random_seed` from `getrandom`; verified-by the phase 4 seed test name.
  2. `Zeroization`: copy the three statements from the brainstorm report risk table (wiped / not wiped / out of scope).
  3. `Needs independent review before production`: boringtun integration (index handling, timer driver), smoltcp exposure to hostile peers, profile parsing, the proxy.
  4. `SECURITY.md`: how to report a vulnerability. No contact address exists yet, so say "open a private GitHub security advisory once the repository is public". Supported versions: none released.
- Success criteria: every `verified-by` cell names an existing test (`grep -rn 'fn <name>' crates/` finds it) or says `unverified`.
- Verify: `grep -ci 'keys are zeroized\|production-ready' docs/SECURITY_MODEL.md` prints `0`.

### Task 8.4 — README, CHANGELOG, CONTRIBUTING, dependency refresh
- Goal: user-facing entry points.
- Target files: `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `docs/research/dependencies.md`.
- Steps:
  1. README sections:
     - `Status`: experimental; Linux verified; macOS and Windows unverified.
     - `What works`: link to the matrix.
     - `Quick start`: profile example, `vpn-client proxy` usage, and the library snippet from `examples/wireguard_tcp.rs`.
     - `Building`: rustup, plus `build-essential` because ring needs a C compiler.
     - `Testing`: offline `cargo test --workspace --all-features`; live tests via `scripts/interop/*` and the env vars.
     - `License`.
  2. `CHANGELOG.md`: Keep a Changelog format, `## [Unreleased]` listing added crates and features.
  3. `CONTRIBUTING.md`:
     - The checks: fmt, clippy `-D warnings`, test, deny.
     - The `ak host gate` and `/tmp` note.
     - Conventional commits.
     - No custom crypto.
     - Live tests require your own peer.
  4. Run `cargo deny list -f tsv` (if `-f tsv` is not accepted, use plain `cargo deny list`). Append a section `Resolved graph (cargo deny list, <date>)` to `dependencies.md` with the license summary counts.
- Success criteria: README commands exist in the code (CLI flags, example names, scripts).
- Verify: `cargo run -q -p vpn-cli -- proxy --help` output contains `--listen`, `--remote` and `--profile`; `ls scripts/interop/up.sh crates/vpn-client/examples/wireguard_tcp.rs` exits 0.

### Task 8.5 — Final engineering report
- Goal: `docs/reports/final-engineering-report.md` with the six sections required by master prompt §14.
- Target files: `docs/reports/final-engineering-report.md`.
- Steps:
  1. Run the full offline gate and paste the summary lines:
     - `cargo fmt --all --check`
     - `ak host gate --max-wait 2m -- cargo clippy --workspace --all-targets --all-features -- -D warnings`
     - `ak host gate --max-wait 2m -- cargo test --workspace --all-features 2>&1 | grep 'test result'`
     - `ak host gate --max-wait 2m -- cargo deny check`
  2. Sections:
     - `What was implemented` (include the protocol registry `vpn_client::protocols()`)
     - `What was tested`: offline test counts per crate, plus the live results from the interop report.
     - `What is still experimental`
     - `What is not yet supported`
     - `Security concerns`: from the SECURITY_MODEL review list, plus partial zeroization.
     - `Recommended next milestone`: M1 from the roadmap.
  3. Add `Verification gaps`:
     - CI workflow never ran (no remote).
     - macOS and Windows never built.
     - Interop covered only kernel WireGuard 5.15.
     - Windows key-file permissions are not checked.
<!-- Red Team: Additional verification gaps - 2026-12-07 -->
     - CI YAML was not machine-validated locally (no yaml parser on the host).
     - `cargo deny check advisories` needs network access to the advisory DB.
     - smoltcp has no PMTUD and no SACK.
     - Whether Docker-published ports bypass the VM's ufw rules was not investigated.
     - The loopback proxy has no authentication.
- Success criteria: all numbers come from commands run in step 1 or from the phase 7 report.
<!-- Red Team: Results grep uses FAILED - 2026-12-07 -->
- Interop results check: `grep -c 'FAILED' docs/reports/interop-wireguard-2026-12.md` prints `0`.
- Verify: `grep -c '^## ' docs/reports/final-engineering-report.md` ≥ 7.

## Failure Protocol
If any Verify step does not meet its stated pass condition, STOP this phase.
Do not improvise a fix, retry blindly, or reason around the failure.
Spawn the `kongming` subagent for next-step counsel and pass:
- the phase and task id,
- what you attempted (the steps you ran),
- the exact command and its full output,
- the pass condition it failed to meet.
Apply kongming's guidance, then re-run the Verify step.
If `kongming` cannot be spawned in this environment, STOP and report the same
failure evidence to the user. Never continue by self-reasoning.

## Phase Verification
- Offline gate from task 8.5 step 1 all exit 0.
- Every relative link in `README.md` and `docs/**/*.md` resolves. Check each target path with `ls`. Use this command to list links: `grep -rhoE '\]\(\.{0,2}/?[^)#:]+' README.md docs | sed 's/^](//' | sort -u`.
- Commit: `docs: add architecture, protocol matrix, security model, roadmap and engineering report`.

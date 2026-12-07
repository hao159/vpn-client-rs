---
phase: 1
title: "Research and decisions"
status: completed
priority: P1
effort: "3h"
dependencies: []
---

# Phase 1: Research and decisions

## Goal
Record the Phase 0 research (Omnitun, dependencies, protocol landscape) and the architecture decisions as files under `docs/research/` and `docs/adr/`, using only evidence fetched in this phase or listed in the brainstorm report.

## Context
- Read first: `docs/master-prompt.md` §3, §4, §6, §9; `plans/reports/brainstorm-261207-vpn-client-rs-bootstrap.md` (all sections).
- Facts already verified there (crate versions, licenses, Omnitun layout, kongming risk decisions) may be copied with their date. Anything new must come from a command you ran in this phase; put the command in the doc's "Sources" list.

## Files to Create
- `docs/research/omnitun.md`
- `docs/research/dependencies.md`
- `docs/research/protocol-landscape.md`
<!-- Updated: Validation Session 1 - Phase 1 also writes feasibility-and-risks.md -->
- `docs/research/feasibility-and-risks.md`
- `docs/adr/README.md`
- `docs/adr/0001-workspace-layout.md`
- `docs/adr/0002-wireguard-boringtun.md`
- `docs/adr/0003-smoltcp-userspace-stack.md`
- `docs/adr/0004-engine-contract.md`
- `docs/adr/0005-profiles-and-credentials.md`

## Tasks

### Task 1.1 — Omnitun research report
- Goal: `docs/research/omnitun.md` evaluates Omnitun against the master prompt §3 checklist.
- Target files: `docs/research/omnitun.md`.
- Steps:
  1. Fetch these files (raw.githubusercontent.com, branch `HEAD`) with `curl -sf` into memory, not into the repo: `README.md`, `Cargo.toml`, `crates/vpn-core/src/engine.rs`, `crates/vpn-core/src/profile.rs`, `crates/vpn-core/src/failure.rs`, `crates/vpn-wireguard/src/lib.rs`, `crates/vpn-platform/src/tun.rs`, `crates/vpn-platform/src/netconfig.rs`, `crates/daemon/src/manager.rs`. Example: `curl -sf https://raw.githubusercontent.com/GarageDeveloper/omnitun/HEAD/crates/vpn-core/src/engine.rs | head -200`.
  2. Write sections with exactly these headings: `Summary`, `Workspace and crate boundaries`, `Engine abstraction`, `Protocol implementations`, `Auth and session lifecycle`, `Packet exchange`, `Protocol vs platform separation`, `Configuration`, `Error handling`, `Security assumptions and limits`, `Tests and docs`, `Reuse verdict`, `Sources`.
  3. `Reuse verdict` is a table with columns `Area | Reuse / Redesign / Unsuitable | Reason`. It must state that Omnitun is a system VPN (daemon, TUN, OS netconfig) and that its TUN/netconfig/daemon layers are unsuitable for application-scoped mode, while its boringtun usage (`default-features = false`) and per-protocol crate split are reusable as ideas. No code is copied.
  4. Note the license (repo Apache-2.0, workspace `MIT OR Apache-2.0`), creation date 2026-10-27, and maturity (3 stars at 2026-12-07).
- Success criteria: all 13 headings present; every factual claim traceable to a fetched file listed under `Sources`.
- Verify: `grep -c '^## ' docs/research/omnitun.md` prints `13`.

### Task 1.2 — Dependency and license review
- Goal: `docs/research/dependencies.md` lists every direct dependency planned in phase 2 with version, license, last update, purpose, and verdict.
- Target files: `docs/research/dependencies.md`.
- Steps:
<!-- Red Team: Drop directories crate (MPL-2.0 transitive) - 2026-12-07 -->
  1. For each crate in this list (18 crates), run `curl -s -A vpn-client-rs-research https://crates.io/api/v1/crates/<name> | jq -r '.crate.max_stable_version, .crate.updated_at, .versions[0].license, .crate.repository'`: `boringtun smoltcp tokio tokio-util bytes thiserror tracing tracing-subscriber secrecy zeroize base64 clap serde toml ipnet async-trait getrandom tempfile`. Do NOT add `directories`: it is excluded (see step 5).
<!-- Red Team: Robust table-row counting - 2026-12-07 -->
  2. Write one table: `Crate | Version | License | Updated | Purpose | Verdict`. Verdict is `adopt` for all of the above. Every table line (header, separator, data) MUST start with the two characters `| `. Write separator rows exactly as `| --- | --- | --- | --- | --- | --- |` (one `--- |` per column), never `|---|`.
  3. Add a second table `Rejected / deferred` (columns `Crate | Reason`, separator exactly `| --- | --- |`) with: `gotatun` (MPL-2.0, different API, deferred), `defguard_boringtun` (fallback if boringtun stalls), `tokio-wireguard` (stale since 2024-08), `onetun` (binary, pattern reference only), `x25519-dalek` direct dependency (not needed: use `boringtun::x25519` re-export so key types match boringtun's x25519-dalek 2.0.1).
  4. Add a section `Transitive notes`: boringtun 0.7.1 pulls `ring` 0.17 (C build, license `Apache-2.0 AND ISC`), `nix` (unix only), and builds as `staticlib`/`cdylib`/`rlib`. Phase 8 refreshes this file from `cargo deny list`.
<!-- Red Team: MPL-2.0 ban and directories exclusion - 2026-12-07 -->
  5. Add `License policy`: workspace is `MIT OR Apache-2.0`; allowed dependency licenses are MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD, Unicode-3.0, Zlib; MPL-2.0 and any GPL family are banned (direct or transitive). State explicitly: `directories` 6 is excluded because its chain `directories 6 → dirs-sys 0.5 → option-ext 0.2.0` contains `option-ext` licensed MPL-2.0; the default profile directory is computed with std only (phase 6). Write this as prose, not as a table row.
  6. `cargo deny` usage note (prose): `cargo deny check licenses bans sources` runs offline; `cargo deny check advisories` needs network once to fetch the RustSec advisory DB.
- Success criteria: 18 data rows in the first table and 5 in the second; versions match crates.io output from step 1; no other Markdown tables in the file; `directories` appears only in the License policy prose.
- Verify: `grep -c '^| ' docs/research/dependencies.md` prints `27` (table 1: header + separator + 18; table 2: header + separator + 5), and `grep -c '^| directories' docs/research/dependencies.md` prints `0`.

### Task 1.3 — Protocol landscape note
- Goal: `docs/research/protocol-landscape.md` records candidate Rust options for OpenVPN, IKEv2/IPsec, Fortinet SSL, without compatibility claims.
- Target files: `docs/research/protocol-landscape.md`.
- Steps:
  1. Run `curl -s -A vpn-client-rs-research "https://crates.io/api/v1/crates?q=<term>&per_page=10&sort=recent-downloads" | jq -r '.crates[] | "\(.name) \(.max_stable_version // .max_version) \(.updated_at[:10]) \(.recent_downloads)"'` for terms `openvpn`, `ikev2`, `ipsec`, `esp`, `fortinet`, `ppp`, `sstp`.
  2. For each term write a table of the results (name, version, updated, recent downloads) and one line of assessment marked `[UNVERIFIED]` unless you read the crate's source.
  3. Add a section `Packet-based observation`: OpenVPN, IKEv2/ESP and Fortinet SSL (PPP-over-TLS, after PPP decapsulation) all carry IP packets, so the packet-channel engine contract (ADR 0004) covers them; userspace TCP over smoltcp is shared.
  4. Add the reference to `https://github.com/adrienverge/openfortivpn` (GPL-3.0: study protocol behaviour only, never copy code).
- Success criteria: seven term sections present; no sentence says a protocol "works" or "is compatible".
- Verify: `grep -ciE 'is compatible|works with' docs/research/protocol-landscape.md` prints `0`.

### Task 1.4 — ADRs
- Goal: five ADRs record the accepted decisions.
- Target files: `docs/adr/README.md`, `docs/adr/0001-*.md` … `0005-*.md`.
- Steps:
  1. Each ADR uses headings `Status` (value `Accepted, 2026-12-07`), `Context`, `Decision`, `Consequences`, `Alternatives considered`.
  2. 0001 workspace layout: 5 crates `vpn-core`, `vpn-netstack`, `vpn-wireguard`, `vpn-client` (directory `crates/vpn-client`, package `vpn-client-rs`, lib `vpn_client`, because `vpn-client` is taken on crates.io at 0.0.7), `vpn-cli` (binary `vpn-client`). Examples live in `crates/vpn-client/examples/`; integration tests live in each crate's `tests/`. No empty protocol crates. Alternatives: single crate, the 9-crate proposal.
  3. 0002 WireGuard via boringtun 0.7.1 `default-features = false`, sans-IO `noise::Tunn`; no boringtun or x25519 types in public signatures; switch trigger: RUSTSEC advisory unfixed 30 days or fix only in a fork → defguard_boringtun.
  4. 0003 smoltcp 0.14 with features `std, async, medium-ip, proto-ipv4, proto-ipv6, socket-tcp, socket-tcp-cubic`; one stack task per session; shared `Arc<std::sync::Mutex<…>>` state, never held across `.await`; UDP sockets deferred.
<!-- Updated: Validation Session 1 - Protocol registry = enum + features + protocols() -->
  5. 0004 engine contract: `VpnEngine::connect(&self, EngineContext) -> Result<EstablishedTunnel>` returning `TunnelConfig` + bounded `Bytes` IP-packet channel + driver task; events via bounded mpsc with `try_send`; cancellation via `tokio_util::sync::CancellationToken`; session-level retry with exponential backoff covers connect failures only; mid-session re-establishment is engine-internal (WireGuard re-handshakes) and session-level rebinding is not supported yet. Add a `Protocol registry` paragraph under `Decision`: the registry is the `ConnectConfig` enum (one variant per compiled-in protocol) + cargo features (`wireguard`, `mock`) + `pub fn protocols() -> Vec<Capabilities>` in `vpn_client`, which lists the capabilities of compiled-in engines; each engine exposes an associated `pub fn static_capabilities() -> Capabilities` so no instance is needed. No dynamic plugin registry (list it under `Alternatives considered`).
  6. 0005 profiles: TOML profile with public metadata; private and preshared keys only in separate files referenced by path, required mode `0600` on unix; never in CLI args or env vars.
  7. `docs/adr/README.md` lists the five ADRs with one-line summaries.
- Success criteria: six files exist; each ADR has the five headings; ADR 0004 contains `protocols()` and `connect failures only`.
- Verify: `for f in docs/adr/000*.md; do grep -c '^## ' "$f"; done` prints `5` five times; `grep -c 'protocols()' docs/adr/0004-engine-contract.md` prints a number ≥ `1`; `grep -c 'connect failures only' docs/adr/0004-engine-contract.md` prints a number ≥ `1`.

<!-- Updated: Validation Session 1 - Phase 1 also writes feasibility-and-risks.md -->
### Task 1.5 — Feasibility and risks
- Goal: `docs/research/feasibility-and-risks.md` records feasibility per protocol tier and the risk table (master prompt §13 step 3).
- Target files: `docs/research/feasibility-and-risks.md`.
- Steps:
  1. Write exactly these `## ` headings in this order: `Feasibility`, `Risks`, `Sources`.
  2. `## Feasibility`: one `### ` subsection per tier: `Tier 1: WireGuard` (feasible now: boringtun + smoltcp, implemented in this plan), `Tier 2: OpenVPN, IKEv2/IPsec` (packet-based, fits ADR 0004; no mature pure-Rust client found — cite `protocol-landscape.md`; mark anything beyond that `[UNVERIFIED]`), `Tier 3: Fortinet SSL, AnyConnect (Cisco SSL VPN protocol)` (PPP-over-TLS / proprietary; research only). Never write "is compatible" or "works with".
  3. `## Risks`: one table with columns `Risk | Decision | Proof / gate`, every line starting with `| `, separator exactly `| --- | --- | --- |`. Copy all 6 rows from the `Risks — resolved under --advice` table of `plans/reports/brainstorm-261207-vpn-client-rs-bootstrap.md` (smoltcp throughput/MTU, boringtun timers, UDP dev host → VM, shared VM privilege, zeroization, engine dependency), then add row 7: `Transitive copyleft license | directories excluded (option-ext is MPL-2.0); cargo deny license gate | cargo deny check licenses bans sources exits 0`.
  4. `## Sources`: the brainstorm report path and the phase-1 research docs.
- Success criteria: file exists with the three headings and a risk table of 7 data rows.
- Verify: `grep -c '^## ' docs/research/feasibility-and-risks.md` prints `3`; `grep -cE '^## (Feasibility|Risks)$' docs/research/feasibility-and-risks.md` prints `2`; `grep -c '^| ' docs/research/feasibility-and-risks.md` prints `9` (header + separator + 7); `grep -ciE 'is compatible|works with' docs/research/feasibility-and-risks.md` prints `0`.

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
- All five task Verify commands pass.
- Commit: `docs: add research notes and architecture decision records`.

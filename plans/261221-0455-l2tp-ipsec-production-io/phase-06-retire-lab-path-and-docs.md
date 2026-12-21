---
phase: 6
title: "Retire lab path and docs"
status: pending
priority: P2
effort: "8h"
dependencies: [5]
---

# Phase 6: Retire lab path and docs

## Goal

Leave exactly one transport-mode IKE path. Remove `connect_l2tp_lab`, `L2tpLabEngine` and the `l2tp-transport` / `l2tp-eap-tls` / `l2tp-ipv4` / `l2tp-rekey` / `l2tp-lab` feature chain, but only after the stock guest reproduces every lab pass. Then update the user-facing docs to the new evidence.

## Context

- Lab code: `crates/vpn-ipsec/src/handshake/transport/` (including `socket/engine.rs`, `socket/lab.rs`, `control/ppp/ipv4/renewal.rs`), `crates/vpn-ipsec/src/l2tp_policy.rs`, `crates/vpn-client/src/client.rs` (`connect_l2tp_lab`, `L2tpLabSession`), `crates/vpn-client/tests/l2tp_lab.rs`.
- Features: `crates/vpn-ipsec/Cargo.toml` lines 18–23 and `crates/vpn-client/Cargo.toml` (`l2tp-lab`).
- Some lab tests (`handshake/tests/transport_review/**`) hold the scripted LNS that phases 3–4 reuse. Keep what those tests need; move it under `#[cfg(test)]` or the `testing` feature rather than deleting it.
- Docs:
  - `docs/PROTOCOL_MATRIX.md` (L2TP rows and long-lived row);
  - `docs/ROADMAP.md` (gate 2 and current scope);
  - `docs/PROTOCOL_EXPANSION.md` (implementation table and L2TP track);
  - `docs/reports/l2tp-transport-offline.md` (mark as historical, link the new evidence);
  - `docs/adr/0009-versioning-and-releases.md` (feature policy: `l2tp` experimental);
  - `docs/guide/library.md` and `docs/guide/profiles.md` (L2TP section);
  - `docs/guide/kiem-thu-cuc-bo.md` (Vietnamese lab row);
  - `scripts/interop/l2tp/README.md`;
  - `README.md` and `CHANGELOG.md`.

## Tasks

### Task 6.1 — Parity check before deletion
- Goal: every lab guarantee has a production counterpart.
- Steps:
  1. List every `#[test]` and `#[tokio::test]` name under `crates/vpn-ipsec/src/handshake/tests/transport_review/` and in `crates/vpn-client/tests/l2tp_lab.rs`.
  2. For each one, write in `plans/reports/<yymmdd-hhmm>-l2tp-lab-parity.md` either the production test that covers the same guarantee, or `dropped: <reason>`. Only the 30 s, 1,024-packet and single-rotation limits may be dropped.
  3. If a guarantee has no counterpart and is not one of those limits, STOP and follow the Failure Protocol.
- Verify: `grep -c "^| " plans/reports/*-l2tp-lab-parity.md` is at least the number of listed tests, and `grep -c "MISSING" plans/reports/*-l2tp-lab-parity.md` prints `0`.

### Task 6.2 — Remove the lab path
- Target files: as listed in Context.
- Steps:
  1. Delete `connect_l2tp_lab`, `L2tpLabSession`, `L2tpLabEngine`, `L2tpLabControl` and the lab socket and renewal modules.
  2. Remove the five lab features. Fold anything still needed into `l2tp` or `testing`.
  3. Remove the scripted-LNS guest passes from `run.sh --guest`, or turn `--guest` into an alias of `--stock`, and update `l2tp-lab.yml` to match.
- Verify:
  - `grep -rn "l2tp-lab\|l2tp-transport\|l2tp-eap-tls\|l2tp-ipv4\|l2tp-rekey\|connect_l2tp_lab\|L2tpLab" crates scripts .github` prints nothing.
  - `ak host gate -- cargo test --locked --offline --workspace --all-features` exits 0 (same known-failure rule as phase 4).
  - `bash scripts/interop/check-features.sh` exits 0.

### Task 6.3 — Docs
- Goal: each document in Context states what passed, against which exact peer versions, and what did not, with links to the phase 5 report and hosted run.
- Rules:
  - keep the "stock means strongSwan + xl2tpd + pppd over IKEv2; most deployed L2TP/IPsec gateways are IKEv1/PSK and are not supported" sentence in the matrix and the guide;
  - state the NAT refusal, EAP-TLS only, IPv4 only, library only;
  - in ROADMAP gate 2, mark L2TP done only if phase 5 passed with stock PPP; otherwise state the fallback result.
- Verify: the PR's `docs` CI check (rustdoc with `-D warnings`, plus lychee `--offline --include-fragments` over `README.md docs/guide/`) passes. Locally, `RUSTDOCFLAGS="-D warnings" ak host gate -- cargo doc --locked --offline --workspace --all-features --no-deps` exits 0, and every relative link changed in this task resolves: `ls` each linked path.

### Task 6.4 — Final gates and review
- Steps:
  1. Run the phase 4 regression gate commands again.
  2. Open the PR, then spawn `kongming` once CI is green to review the whole implementation (forward-carried `--advice`). Post its assessment on the PR.
  3. Ask the user before merging.
- Verify: `gh pr checks <number>` shows no failing check, and the PR has the kongming review comment.

## Risk Assessment

- **A lab-only guarantee silently disappears.** Task 6.1 guards against this.
- **Docs overclaim.** Signal: a doc says "stock PPP" while phase 5 ran the fallback. Response: correct it before the PR.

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

---
phase: 1
title: "macOS timing tests"
status: pending
priority: P1
effort: "2h"
dependencies: []
---

# Phase 1: macOS timing tests

## Goal

Make CI green on macOS again by removing wall-clock assumptions from two `vpn-ipsec` tests. This must happen before any M4 code lands.

## Branch

<!-- Updated: Validation Session 1 - branch -->
Commit on `feat/ipsec-prototype` and push to M3's open PR. M4 work starts on `feat/fortinet` from `main` only after that PR merges.

## Context

CI run 48117863328 on `d659660` (feat/ipsec-prototype) failed on `macos-latest` only:

- `exchange::tests::retransmits_identically_and_doubles_the_wait` (`crates/vpn-ipsec/src/exchange.rs:262`). Sends were at [0, 1, 4] s; the test expected [0, 1, 3].
- `handshake::tests::silence_after_the_init_reply_restarts_within_the_budget` (`crates/vpn-ipsec/src/handshake/tests.rs:772`). It ran 6.912 s against a bound of `FIRST_AUTH_WAIT + 1 s`.

Root cause: the comment at `handshake/tests.rs:795` already records it. Paused tokio time auto-advances while real socket I/O is in flight, so a slow runner adds whole retransmit rounds. Both tests still assert exact elapsed seconds.

## Files to Create / Modify

- Modify: `crates/vpn-ipsec/src/exchange.rs` (test module only)
- Modify: `crates/vpn-ipsec/src/handshake/tests.rs`

## Tasks & Steps

1. Reproduce the drift locally first. Add a sleep to the gateway task so the socket I/O runs slower than the paused clock advances. Confirm both tests fail the way CI did.
2. In the retransmit test, assert the protocol property, not the absolute times:
   - three byte-identical sends;
   - each gap at least the scheduled wait (≥ 1 s, then ≥ 2 s);
   - the gaps non-decreasing.
3. In the silence test, keep the lower bound (`elapsed >= FIRST_AUTH_WAIT`). Replace the upper bound with one tied to the budget the test protects: the restart happens before the connect deadline. Then add `init_count == 2`, which the test already checks.
4. Search for other tests with exact or tight elapsed-time upper bounds under `start_paused` in `vpn-ipsec` and `vpn-openvpn` (`grep -n "elapsed\|as_secs()" crates/*/src/**/tests.rs`), and apply the same rule.

## Verification

- `ak host gate --max-wait 0 -- cargo test -p vpn-ipsec --lib` passes, including with the injected slowdown from step 1, which is then removed.
- Push, then confirm the `check (macos-latest)` job is green. A local pass alone does not count.

## Risk

- Loosening an assertion can hide a real regression. Each new assertion must still fail if the retransmit doubling or the restart within the budget broke. Check this by temporarily breaking the doubling.

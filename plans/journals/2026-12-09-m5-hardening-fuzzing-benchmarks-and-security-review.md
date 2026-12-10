---
title: "M5 hardening: fuzzing, benchmarks and security review"
date: 2026-12-09
summary: "22 fuzz targets clean for 30 min each, criterion baselines recorded, agent security review fixed session-kill and retry bugs; release 0.1.0 still blocked on M4."
---

# M5 hardening: fuzzing, benchmarks and security review

# M5 hardening: fuzzing, benchmarks and security review

**Date**: 2026-12-09 13:30 (America/Los_Angeles)
**Severity**: Medium
**Component**: all engines (WireGuard, OpenVPN, IKEv2/IPsec, SSL VPN), netstack, key and profile loading, CI
**Status**: Ongoing (PRs #9, #11, #12, #13 open; release blocked)

## What happened

- **Fuzzing, PR #11.** 22 cargo-fuzz targets, every parser plus a new netstack ingress target, each ran 30 minutes locally. No crash, timeout or OOM. Report: `plans/reports/261209-fuzz-campaign.md`.
- **Benchmarks, PR #12 stacked on #11.** Criterion benches for ESP, the OpenVPN data channel, SSL VPN framing and end-to-end sessions. The median of three runs is in `docs/reports/benchmarks-0.1.0.md`: WireGuard loopback 149 MiB/s each way, AES-GCM about 1.8 GiB/s at 1400 B, CBC+HMAC about 8x slower.
- **Security review, PR #13 plus #9.** Agents reviewed four areas. Fixes:
  - A spoofed ICMP error could kill a WireGuard session. EACCES is now treated as transient in every engine.
  - A netstack panic now closes the stack and ends the engine packet channel.
  - Pre-authentication handshake failures in OpenVPN and IKEv2 are now retryable (user decision), so a forged refusal can no longer stop retries.
  - Replayed IKE requests no longer refresh IPsec liveness.
  - Windows key paths that point to shares or devices are refused. Unix gets owner checks. Windows opens key files with a read-only share mode.
  - The remaining Low findings are recorded as known limits. The packet for human review is `docs/security-review-scope.md`.

## The Brutal Truth

The panic fix was wrong the first time. The first version closed the stack but left the session reporting `Connected` over a dead netstack. That is a zombie tunnel: it looks healthy and moves no packets. Only a fresh re-review by a separate agent caught it, after both the original reviewer and the fixer had signed off. That stings, because "status says Connected, traffic goes nowhere" is exactly the failure a VPN user cannot see.

The two CI failures were plain wasted time. Neither was a real bug.

## Technical Details

- **macOS clippy failure.** A `vec.push` sat behind a Linux-only `cfg`. On macOS the `let mut` binding was never mutated, so clippy failed with `unused_mut` on that OS only. Linux CI was green.
- **IPsec liveness test flake.** A pre-existing timing test flaked on a slow macOS runner. The client sent a correct retransmit, and the test mistook it for the start of the next liveness round.
- **Benchmark hash trap.** `benchmarks-0.1.0.md` cites the commit it measured. Rebasing #12 onto an updated #11 would rewrite that commit and leave the report pointing at an unreachable hash.

## Decisions

- Pre-authentication refusals are retryable in OpenVPN and IKEv2. The user chose this over terminal `Rejected` because anyone on the path can forge an unauthenticated refusal.
- Low findings are documented as known limits, not fixed in this milestone.
- #12 stays stacked. It gets merged, never rebased, now that its measured hash is recorded.

## Lessons Learned

1. A `mut` binding that is only mutated under `cfg` needs the same `cfg` on the binding, or a scoped `cfg_attr` allow. Run clippy for every target OS before pushing.
2. Liveness tests must tell a retransmit apart from a new round by message ID or sequence number, not by elapsed time.
3. Once a report cites a measured commit hash, do not rebase that branch.
4. For any fix that changes lifecycle state, have a fresh reviewer check the externally visible status, not just the internal teardown.

## Next Steps

- Live leak-audit runs need `VPNRS_VM` set up (owner: user).
- Release 0.1.0 is blocked on M4 and on user approval.
- Product decision for the user: should OpenVPN restart on its own when the server pushes no `ping-restart`?
- A human must review `docs/security-review-scope.md` before 0.1.0.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

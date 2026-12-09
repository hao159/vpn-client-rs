---
title: Plan M4 Fortinet
date: 2026-12-09
summary: "M4 plan written: FortiGate IPsec deltas proven live on a FortiOS 8.0.x trial VM, SSL VPN built and tested offline with its live test blocked, and a shared interactive-auth contract."
---

# Plan M4 Fortinet

## What happened

- Planned M4 (Fortinet) at `plans/261208-1742-m4-fortinet/`: 8 phases, 156h (+8h if IKE fragmentation proves necessary).
- Research findings:
  - **The FortiGate-VM permanent trial is DES-only before FortiOS 8.0.1.** Our IPsec engine is AES-GCM only, so the lab must run 8.0.x.
  - **SSL VPN tunnel mode was removed from every model in FortiOS 7.6.3.** It survives on 7.4.x until end of support on 2028-11-11. No free gateway can run it.
  - **A stock FortiGate remote-access setup authenticates the gateway with a PSK and the user with EAP.** RFC 7296 §2.16 and ADR 0007 rule out PSK with EAP.
  - **IKEv2 SAML and in-band IKEv2 OTP are proprietary to FortiClient.**
- The lab VM (Proxmox guest) and this workstation (VMware guest) both lack nested virtualization. Phase 3 therefore starts with a QEMU TCG spike; the fallback is the user enabling nested virtualization.
- While waiting on research, an old CI watcher showed macOS failing on `d659660`. Two `vpn-ipsec` tests assert exact elapsed seconds under paused tokio time. That time auto-advances while real socket I/O is in flight, so slow runners add whole seconds. This became phase 1.

## Decision

- **Gateway auth:** certificates only, plus the legacy RSA AUTH method 1 and RFC 4754 ECDSA methods 9/10. Method 1 and AES-CBC/HMAC sit behind a `fortigate_compat` opt-in. Without it, the offer equals M3's, so no INVALID_KE downgrade is possible.
- **SSL VPN:** a new `vpn-fortissl` crate, tested offline against an in-repo fixture. Its live test is recorded as blocked.
- **SAML/OTP:** on SSL VPN. IPsec MFA works by an appended OTP and a `push_wait` that is never retried.
- **MODP-2048:** deferred, keeping ADR 0007's "no crypto primitive in the repo".
- **IKE fragmentation (RFC 7383):** added only if the measured RSA-chain IKE_AUTH reply exceeds 1280 bytes.
- **Branches:** phase 1 lands on `feat/ipsec-prototype`; phases 2–8 go on `feat/fortinet` after M3 merges.

## Red team lessons

- 39 findings were merged into 15, and all were accepted. Three reviewers independently found the two critical flaws:
  - pausing only the session's `timeout` never reaches the engines' own fixed deadlines (`vpn-ipsec/src/engine.rs:96-101`). The fix is a shared `ConnectDeadline` handle in `EngineContext`;
  - `FIRST_AUTH_WAIT` only bounds the round before the gateway is authenticated, so stretching it weakens the restart defence and does nothing for a RADIUS push.
- Also caught:
  - the session retries `Config` errors;
  - a trial activation written to a throwaway overlay burns the license;
  - `-loadvm` cannot see the base image's snapshot;
  - the FortiCloud password can leak into docker json logs;
  - route narrowing silently drops pushed DNS servers.
- Lesson: trace each timeout claim through the real engines, not only through `MockEngine`.

## Next steps

1. Implement phase 1 (macOS timing tests) on `feat/ipsec-prototype` and get M3's PR green.
2. The user prepares a FortiCloud account and the FGVM64 KVM 8.0.x image for phase 3.
3. `/ak-cook /home/hao/projects/vpn-client-rs/plans/261208-1742-m4-fortinet/plan.md`

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

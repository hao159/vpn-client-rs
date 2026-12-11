---
title: "Plan M7: production OpenVPN and IPsec"
date: 2026-12-11
summary: "Planned M7 after M6; the red team found no reconnect path for OpenVPN and IPsec, which added a rebinding phase"
---

# Plan M7: production OpenVPN and IPsec

## What happened

M6 closed on 2026-12-10, and M4 and the `v0.1.0` tag still wait for a FortiGate licence. The user chose production OpenVPN and IPsec as M7. Both prototypes end after about an hour:
- OpenVPN treats the server's `SOFT_RESET_V1` as fatal.
- IPsec answers a gateway `CREATE_CHILD_SA` with `NO_ADDITIONAL_SAS`.

Neither engine is reachable from profiles or the CLI.

Two research reports set the protocol details:
- **OpenVPN** (renegotiation, tls-crypt, auth-user-pass, `.ovpn`). The client has no reneg jitter, the server keeps sending on the old key until `min(hand-window, reneg-sec/2)`, and two tls-crypt vectors reproduce.
- **IKEv2 rekey.** strongSwan starts every rekey by default and does not use PFS on a CHILD rekey with the lab's proposals. With EAP it sends `AUTH_LIFETIME` instead of reauthenticating.

The plan has 12 phases and about 178 h: [plan](../261211-1127-m7-production-openvpn-ipsec/plan.md).

## Red team

Four reviewers raised 38 findings, merged into 15, all accepted. The largest:

- **No reconnect path.** The plan assumed `TunnelLost` reconnects. For OpenVPN and IPsec, a raw session goes `Failed` (`session.rs:638-668`). Only WireGuard rebinds, and the daemon uses raw connect. The user chose to extend rebinding to both engines, as a new phase 2.
- **Re-prompts.** The prompt relay was tied to the `connect` stream, so every later reconnect prompt had no terminal. The user chose: the daemon keeps a relayed password, and an OTP reconnect ends with `reauthentication needed`.
- **Security fixes.**
  - tls-crypt v1 must decrypt before it checks the HMAC.
  - The importer must refuse paths outside the `.ovpn`'s directory and never copy a password file.
  - Password profiles must pin the server name unless they opt out (user decision).
- **IPsec driver shape.** The driver has one window-1 request slot shared with DPD, so a client rekey goes through it, and DPD answers must survive an IKE rekey.

## Decisions

- `.ovpn` is an import format only. tls-auth and remote failover are in scope.
- Client IPsec lifetimes are fixed, with a hidden `IpsecEngine::with_test_lifetimes` for the live test.
- The CLI rebinds every protocol, WireGuard included.
- `rpassword` reads passwords without echo.
- The OpenVPN and IPsec tracks run in parallel worktrees.

## Next steps

- Implement with `/ak-cook plans/261211-1127-m7-production-openvpn-ipsec/plan.md`, one PR per phase, each merged on green CI.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

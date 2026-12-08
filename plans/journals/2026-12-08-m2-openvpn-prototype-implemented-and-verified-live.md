---
title: M2 OpenVPN prototype implemented and verified live
date: 2026-12-08
---

# M2 OpenVPN prototype implemented and verified live

## What happened

The M2 feasibility plan was implemented in one session. The new `vpn-openvpn` crate, behind the non-default `openvpn` feature, is a Rust-native OpenVPN 2.6 client on rustls (ring) and ring. It supports UDP, client-certificate auth, TLS-EKM data keys and AES-256-GCM `DATA_V2`. Against a stock OpenVPN 2.6.23 server in Docker it completed the handshake (TLS 1.3, and TLS 1.2 with Extended Master Secret), carried an ICMP echo, and echoed a TCP marker through `VpnClient` with one connect attempt. The host snapshot was unchanged. ADR 0006 is now Accepted.

## Decisions and why

- `VpnError::Rejected` is a new terminal error so that server refusals (AUTH_FAILED, HALT, a refused push) are never retried. This was the only change to a shared contract.
- Known-answer vectors were dropped in favour of the live steps, because `verb 7` prints neither the EKM output nor the implicit IVs.
- The control channel is sans-I/O, so the control logic is tested against a rustls test server without sockets.

## What went wrong

- A deferred PUSH_REQUEST left `next_timeout` in the past, causing a busy loop. It was caught by an offline test and fixed by deferring the retry by 2 s.
- The live run found a missing exit notification. `Session::disconnect` closes the netstack before cancelling, so the driver left through a branch that did not notify the server. Both shutdown paths now notify.
- The code review found that the session pin accepted a server reset that acknowledged nothing, so a blind spoofer could take over the session and force a terminal `Rejected`. The pin now requires message 0 and an acknowledgement of our reset, which a stock server always sends. The live suite was rerun and passed.

## Open

- Should TLS alerts that arrive before the server is authenticated stay terminal? This is a policy question for the user.
- `redirect-gateway` is ignored silently.
- CI green on Linux, macOS and Windows still needs a push.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

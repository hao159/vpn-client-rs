---
title: M3 IKEv2/IPsec prototype delivered
date: 2026-12-08
summary: Rust-native IKEv2 + ESP-in-UDP prototype passed the live TCP echo against strongSwan 6.0.1; ADR 0007 accepted.
---

# M3 IKEv2/IPsec prototype delivered

## What happened

The M3 plan's six phases were implemented on `feat/ipsec-prototype` in one day. They added `vpn-ipsec` with these parts:

- IKEv2 codec and key schedule, checked against a strongSwan capture.
- A gateway verifier.
- EAP-MSCHAPv2 behind a credential firewall.
- AES-GCM ESP in UDP and a tunnel driver.
- `IpsecEngine`, exposed through the opt-in `ipsec` feature.

`run-m3.sh all` passes: oracle, probe, smoke, data, echo, and the retry case with COOKIE and INVALID_KE. The host snapshot and VM modules were unchanged in every run.

## Failures worth remembering

- **The exit DELETE never left the socket.** tokio `UdpSocket::try_send` returns WouldBlock without a syscall until the socket has been polled writable, so a fire-and-forget DELETE was silently dropped. The runner's no-SA-left check caught it. The fix is a direct socket2 send; OpenVPN's exit notify had the same bug.
- **Linux ICMP errnos ended the tunnel.** ENOPROTOOPT, EHOSTDOWN and ENONET arrive as `ErrorKind::Uncategorized`, so a single spoofed ICMP packet could end either driver. Classification is now shared in `vpn_core::is_transient_udp_error`.
- **The starvation test passed for the wrong reason.** Under paused tokio time it passed whatever the loop's structure, because an idle runtime advances the clock. It was replaced by a real-time replayed-ESP flood.

## Decisions

- **Retries.** Restart the handshake with fresh state, at most 3 attempts, because ring's ECDH keys are single-use.
- **Error classes.** Unauthenticated refusals are retryable. Authenticated refusals and persistent certificate or AUTH failures are `Rejected`; the user confirmed this.
- **DELETE.** One goes out on every exit that leaves an IKE SA behind.

## Next steps

- CI must be green on all three OSes, then open the PR.
- Production follow-ups are listed in the ADR 0007 Result: rekeying, fragmentation, MODP/CBC/RSA, fuzzing, a second gateway to prove NAT-D forcing, and moving WireGuard onto the shared helpers.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

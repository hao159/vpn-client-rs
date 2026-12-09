---
title: Plan M3 IKEv2/IPsec feasibility
date: 2026-12-08
summary: "Six reviewed phases: ADR, strongSwan libipsec lab, Rust-native IKEv2 codec and keys, cert + EAP-MSCHAPv2 handshake, ESP engine, live echo."
---

# Plan M3 IKEv2/IPsec feasibility

## What happened

Created, red-teamed and validated [the M3 plan](../261208-1343-m3-ikev2-ipsec-feasibility/plan.md). Two research reports found no adoptable IKEv2 initiator crate. `ryke` is immature and pulls `rsa` 0.9, which has RUSTSEC-2023-0071, and every strongSwan route is GPL. The OS-native options need privileges, so none of them fits Mode A. Four adversarial reviewers produced 36 findings, merged into 15 groups (8 High, 7 Medium), and the user approved all of them.

Problems the review caught before any code was written:

- The known-answer capture would have negotiated AES-CBC instead of the client's AES-GCM suite.
- The log sanitizer was keyed on a strongSwan dump header that does not exist (the real one is `=> N bytes @ 0x…`).
- The phase 6 hex-regex leak gate already fails on `main`.
- The IKE SK IV counter would have been reset when the driver took over, which reuses a GCM nonce.
- The DELETE would never go out on the real disconnect path, where the netstack retires before cancel.
- Debian ships the EAP-MSCHAPv2 plugin only in `libcharon-extauth-plugins`.
- A kernel-module diff detects an XFRM autoload only after it has happened.

## Decision

- **Engine:** a Rust-native `vpn-ipsec` crate behind a non-default `ipsec` feature, on ring and rustls-webpki, plus `md4` and `des` for MSCHAPv2.
- **Authentication:** the gateway proves itself with an ECDSA certificate (RFC 7427); RSA moves to M4. The client logs in with EAP-MSCHAPv2. IDi is `ID_RFC822_ADDR`, and the gateway has one connection per user.
- **Algorithms:** AES-GCM with ECP-256, X25519 or ECP-384. MODP and AES-CBC move to M4.
- **Lab:** strongSwan 6.0.1 on `debian:trixie-slim` with `kernel-libipsec`. A seccomp profile blocks XFRM and PF_KEY sockets, so the lab cannot load kernel modules, and a positive check proves ESP runs in userspace.
- **Error classification:** refusals inside the authenticated exchange are terminal `Rejected`. Unauthenticated IKE_SA_INIT failures stay retryable.
- **Liveness:** the client sends its own liveness check after `IpsecConfig.dpd_interval` (default 30 s).
- **Shared code:** the replay window, filters and sanitizer move to `vpn-core`, and OpenVPN migrates onto them in M3. A new `lib-fixture.sh` serves the M3 scripts.
- **Key fixture:** one schema-checked known-answer file with ephemeral strongSwan session keys is committed, a deviation from M2. An exact-value leak check replaces the hex grep.

## Next steps

Wait for implementation approval, then start with ADR 0007 and the lab fixture. The lab VM address (`VPNRS_VM`) is not recorded anywhere and must be supplied before phase 2. No production code or lab state changed during planning.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.

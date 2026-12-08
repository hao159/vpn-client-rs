---
phase: 1
title: "ADR and license review"
status: completed
priority: P1
effort: 4h
dependencies: []
---

# Phase 1: ADR and license review

## Goal

Record the OpenVPN implementation decision, its alternatives and the license review as ADR 0006 before any code lands.

## Context

- [Rust-native research](../reports/researcher-261207-2324-openvpn-rust-native.md): no adoptable Rust crate; rustls (ring provider) + ring cover TLS, EKM and AEAD with licenses already allowed; prototype estimate 7–10 days.
- [FFI and lab research](../reports/researcher-261207-2324-openvpn-ffi-and-lab.md): OpenVPN 3 core is `MPL-2.0 OR AGPL-3.0-only` with an external-tun hook; needs MPL-2.0 and BSL-1.0 (asio) exceptions plus a C++17/CMake toolchain. openvpn 2.x is GPL-2.0 and not a library; `--dev-node unix:` exists only from 2.7.0 and not on Windows.
- `deny.toml` allow list: MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2/3-Clause, ISC, 0BSD, Unicode-3.0, Zlib.

## Files

- Create: `docs/adr/0006-openvpn-rust-native.md`
- Modify: `docs/adr/README.md` (index row)

## Tasks

<!-- Red team: EMS, partial zeroization, spoofable control packets, hourly renegotiation limit, terminal refusals -->

- [x] Write ADR 0006 in the house format (Status, Context, Decision, Consequences, Alternatives considered), status `Proposed, 2026-12-08`; phase 5 moves it to `Accepted` when the live echo passes, or records the stop reason. <!-- Updated: Validation Session 1 - ADR starts Proposed -->
- [x] Decision: Rust-native engine crate `vpn-openvpn` on rustls 0.23 (`default-features = false`, ring provider, `tls12`) and ring 0.17 for AEAD; behind a non-default `openvpn` cargo feature in `vpn-client-rs` while experimental. No new license exception.
- [x] Prototype envelope: UDP, certificate auth, TLS 1.2 (Extended Master Secret required) and 1.3, TLS-EKM keys only (abort when the server does not agree to EKM), AES-256-GCM only (CHACHA20-POLY1305 deferred to production), <!-- Updated: Validation Session 1 - single cipher --> DATA_V2 with peer-id, 64-packet replay window, ping/ping-restart, compression refused (any `comp-lzo` or `compress` push fails the connect). Server and policy refusals are terminal (`VpnError::Rejected`), never retried.
- [x] Alternatives with their evidence and the reason each was not chosen: OpenVPN 3 core FFI under MPL-2.0 (license exception, C++ toolchain in all three CI OSes, in-process C++ surface); `openvpn-connect` crate (MPL-2.0, single maintainer, no repository link); openvpn 2.7 subprocess with `--dev-node unix:` (no Windows, needs 2.7+ on hosts, process lifecycle); OpenVPN 2.x linked (GPL-2.0); AGPL option (would bind every embedding app).
- [x] Consequences: hand-written server certificate verifier is security-critical (EKU serverAuth enforced by default, chain to the profile CA, no hostname check) and goes on the M5 review list; servers limited to non-ECDHE TLS suites, pre-2.5 servers, servers without EMS and compression-only configs are unsupported; without tls-auth/tls-crypt an on-path or spoofing attacker can tear the tunnel down with unauthenticated control packets; without renegotiation the tunnel ends at the server's `reneg-sec` (default 3600 s); key zeroization is partial (EKM buffer and config key are zeroized, copies inside ring and rustls are not), stated like `crates/vpn-wireguard/src/keys.rs`; listed production follow-ups (non-goals of this plan).
- [x] State the stop conditions from [plan.md](./plan.md) and that the ADR is amended, not rewritten, with phase 5's result.
- [x] Mark licence statements that are readings of license texts, not legal advice, as such.

## Verification

- Every claim about upstream code or licenses links to a file or URL from the research reports; nothing marked `[UNVERIFIED]` there is stated as fact.
- `docs/adr/README.md` row links resolve.

## Risk

The license reading is not legal advice; the decision does not depend on it because the chosen path adds no new license.

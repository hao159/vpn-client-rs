---
phase: 1
title: "ADRs and roadmap"
status: completed
priority: P1
effort: "4h"
dependencies: []
---

# Phase 1: ADRs and roadmap

## Goal

Record the M7 envelope and the user's decisions before any code changes, so later phases implement a written contract.

## Context

- ADR 0006 and ADR 0007 list production follow-ups and refusals that M7 changes (`docs/adr/0006-openvpn-rust-native.md:20-48`, `docs/adr/0007-ipsec-rust-native.md:58-90`).
- ADR 0010 says the CLI handles WireGuard only and that interactive prompts "would be a new protocol version" (`docs/adr/0010-cli-control-daemon.md`, Secrets).
- ADR 0005 covers WireGuard key files only.

## Files

- Create: `docs/adr/0011-production-openvpn-and-ipsec.md` (Proposed)
- Modify: `docs/adr/0005-profiles-and-credentials.md`, `0006-openvpn-rust-native.md`, `0007-ipsec-rust-native.md`, `0010-cli-control-daemon.md` (dated amendments that point to ADR 0011), `docs/adr/README.md`. ADR 0009 is unchanged; M7 adds no `unsafe`.
- Modify: `docs/ROADMAP.md` (M7 entry), `CHANGELOG.md` (Unreleased: ADR 0011)

## Steps

1. ADR 0011 records:
   - **OpenVPN envelope:** renegotiation by either side (`SOFT_RESET_V1`, key ids 1..7 wrapping to 1, up to three key slots, the stock send-key switch rule `min(hand-window, reneg-sec/2)`), a client `reneg-sec` default of 3600 s with the packet-id trigger at `0xFF000000`; tls-crypt v1, and tls-auth with the HMAC digest named by `auth` (SHA1, SHA256 or SHA512; anything else refused); `auth-user-pass` with `auth-token`; an ordered list of remotes tried in turn.
   - **IPsec envelope:** CHILD and IKE SA rekey as responder and initiator; fixed client lifetimes (CHILD 72 min ± 3 min jitter or 2^31 outbound packets, IKE 4.5 h ± 10 min); two ESP proposals on client rekey (IKE group with KE, and no group); collision rule of RFC 7296 §2.8.1; `AUTH_LIFETIME` schedules a reconnect at 90 % of the lifetime.
   - **Reconnect:** session rebinding covers OpenVPN and IPsec, and the daemon and `proxy` use it for every protocol. A reconnect whose negotiated address or routes differ ends the session, as for WireGuard (user decision, after the red team found no reconnect path).
   - **Rekey failure:** old keys keep working until they expire or are deleted; the tunnel then ends with `TunnelLost`, and the session rebinds (user decision).
   - **OpenVPN credentials:** the client certificate is optional when `user_auth` is set. A profile that sends a password must set `verify_x509_name` unless it sets `insecure_any_server_name = true` (user decision). Remotes are `host:port` strings resolved on each attempt, as are the IPsec gateway and WireGuard endpoints.
   - **Test lifetimes:** client IPsec lifetimes can be shortened only through `IpsecEngine::with_test_lifetimes`, `#[doc(hidden)]` behind the `testing` feature (user decision); `IpsecConfig` gets no field.
   - **Profiles:** TOML for OpenVPN and IPsec; secrets (client key, static key, password) in separate checked files; a missing password file means the password is prompted. `.ovpn` is an import format only.
   - **Prompt relay:** control protocol version 2; the daemon forwards a `PromptRequest` to the attached client that issued `connect`/`proxy`, and the client answers from its terminal without echo, after a fixed prefix the server cannot control. Without a terminal the connect fails with a clear error. The relayed answer is the only secret on the control channel. The daemon keeps a relayed password, zeroized, for the session and reuses it on reconnect. A reconnect that needs a fresh OTP ends the session with `reauthentication needed` (user decision).
2. Amend ADRs 0005, 0006, 0007 and 0010 with one dated paragraph each, pointing to ADR 0011, and leave their decision text unchanged.
3. ROADMAP: add M7 with goal, scope, exit criteria (from plan Success Criteria) and status "in progress"; record the user decision that M7 starts while M4 and the M5 tag wait.

## Verification

- The docs link check from the CI `docs` job passes locally.
- Every decision listed under "User decisions" in `plan.md` appears in ADR 0011.

## Risk

- Wording that contradicts the old ADRs. Response: amendments only add; the original decisions stay readable as history.

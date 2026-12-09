---
phase: 7
title: "SSL VPN tunnel and engine"
status: pending
priority: P1
effort: "30h"
dependencies: [6]
---

# Phase 7: SSL VPN tunnel and engine

## Goal

Complete `vpn-fortissl` as an ADR 0004 engine:
- the tunnel upgrade (`GET /remote/sslvpn-tunnel`);
- the 6-byte `0x5050` frame codec;
- hand-written LCP and IPCP;
- keepalives and liveness;
- a driver bridging PPP IPv4 packets to the packet channel;
- `FortiSslEngine` wired into `VpnClient` behind the `fortissl` feature;
- a gateway session that is always logged out, on success and on failure.

A TCP echo through the unchanged netstack must pass against the fixture.

## Wire behaviour

- After the upgrade request, a successful tunnel sends no HTTP response, and PPP frames follow at once. A failed upgrade sends an HTTP response.
- Frame: `len_total:u16be` (including the header), `0x5050`, `len_ppp:u16be`, then the PPP packet (optional `FF 03`, then the protocol). There is no HDLC stuffing and no FCS. A TLS record may hold several frames, and a frame may span records.
- LCP:
  - request MRU (from config, default 1354 [UNVERIFIED], fixed by the notes) and a Magic-Number;
  - never ACCM, ACFC or PFC;
  - reject unknown options;
  - Echo-Request and Echo-Reply for liveness, Discard-Request as a keepalive, Terminate on disconnect.
- IPCP: request 0.0.0.0, DNS1 (129) and DNS2 (131); accept the gateway's Nak values. The address must equal the XML `assigned-addr`; refuse a mismatch.
- No PPP authentication. An LCP Auth option from the gateway is refused.

## Files to Create / Modify

- Create: `crates/vpn-fortissl/src/{frame.rs,ppp.rs,lcp.rs,ipcp.rs,driver.rs,engine.rs,logout.rs}` and test modules
- Modify: `crates/vpn-fortissl/src/testing/gateway.rs` (a PPP peer with scripted LCP/IPCP and an IPv4 echo responder on the inner address)
- Modify, for the `ConnectConfig::FortiSsl` and `ProtocolKind::FortiSsl` consumers: <!-- Red Team: consumer list -->
  - `crates/vpn-core/src/capabilities.rs`: the `ProtocolKind::FortiSsl` variant (the enum is `#[non_exhaustive]`);
  - `crates/vpn-client/src/client.rs`:
    - the enum at `:28`;
    - the manual `Debug` at `:43-76`;
    - `connect` at `:108-117`, including the `needs_prompter()` pre-check from phase 4;
    - `connect_rebinding` at `:155-183`;
  - `crates/vpn-client/src/lib.rs`: the feature-gated `FortiSslConfig` re-export at `:57-63` and `protocols()` at `:68-79`;
  - `crates/vpn-client/tests/registry.rs:8-16`: the expected protocol list;
  - `crates/vpn-client/Cargo.toml`;
  - `.github/workflows/ci.yml`: a fortissl-only build next to the ipsec-only build at `:27-28`.
- Create: `crates/vpn-client/tests/fortissl_offline.rs` (end to end through `VpnClient` against the fixture)

## Tasks & Steps

1. **Frame codec.** A bounded decoder: the total length must equal the PPP length + 6, the magic must match, the PPP length must be ≤ MRU + 4 (else drop and count), and partial frames are buffered up to one maximum frame.
2. **LCP and IPCP** as RFC 1661 option-negotiation automata, reduced to the states a client needs:
   - restart timer and max-configure/max-failure counters;
   - every wait reads the phase 4 deadline handle.

   Use the RFC 1661/1332/1877 examples and fixture scripts as tests.
3. **Cookie scope and logout.** <!-- Red Team: session leak, shutdown budget -->
   - The cookie lives for one attempt. `connect` holds it in a guard.
   - On any error or drop after login, the guard spawns a best-effort `GET /remote/logout` on a fresh TLS connection, capped at 3 s and detached from the dropped future.
   - Once the tunnel is established, ownership moves to the driver.
   - An injected `Auth::Cookie` is never logged out by a failed attempt, because the caller owns it.
4. **Driver.**
   - Read TLS, deframe, dispatch by PPP protocol:
     - 0x0021 IPv4 goes to the channel after the shared `vpn-core` inner-packet filters;
     - 0xC021 LCP;
     - 0x8021 IPCP;
     - others get a Protocol-Reject.
   - Write packets from the channel as frames.
   - An LCP echo goes out after `idle` (config, default 30 s); after 3 missed echoes the tunnel is lost (`TunnelLost`).
   - The XML `idle-timeout` and `auth-timeout` are honoured (end with `TunnelLost` and a clear event).
   - Disconnect fits within `SessionOptions.shutdown_timeout` (default 5 s, `crates/vpn-core/src/session.rs:90`):
     1. LCP Terminate-Request with up to 1 s for the Ack;
     2. a TLS close_notify;
     3. the logout with the remaining budget minus 0.5 s.

     The driver returns before the abort at `session.rs:186-192`. The gateway's idle timeout is the backstop when the logout cannot complete.
5. **Engine.**
   - `connect` = login (phase 6) → XML → the tunnel upgrade on a fresh TLS connection → LCP/IPCP → `EstablishedTunnel`.
   - `static_capabilities`: `OperatingMode::Userspace`, IPv4 only, `interactive_auth: true`.
   - Errors are classified as in phase 6:
     - a refused upgrade is a retryable `Handshake` error, unless an OTP or push was used or the HTTP status shows an expired cookie;
     - an injected cookie that has expired is `Rejected`.
6. **End-to-end and lifecycle tests:**
   - `VpnClient` with `ConnectConfig::FortiSsl` against the fixture: a password with an OTP prompt completes, and one TCP echo is verified byte for byte through the netstack.
   - Disconnect: assert the fixture saw LCP Terminate and a logout, and that disconnect returned within `shutdown_timeout`.
   - Failures and limits:
     - a failed upgrade still logs out, and the fixture counts logins equal to logouts;
     - an unreachable gateway at disconnect still returns within `shutdown_timeout`;
     - a missing prompter fails with the engine never called.

## Verification

- `ak host gate --max-wait 0 -- cargo test --workspace --all-features`, including `registry.rs`
- `cargo build -p vpn-client-rs --no-default-features --features fortissl`
- CI green on three OSes, including the fortissl-only job.

## Risk

- The fixture encodes our reading of the protocol. A misread would make both sides agree and still fail against a real FortiGate. Mitigations:
  - keep every fixture behaviour traceable to a line in the protocol notes;
  - mark SSL VPN `experimental (offline only)` in PROTOCOL_MATRIX until a live run exists.

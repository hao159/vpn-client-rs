# Roadmap

Current state: experimental WireGuard, plus experimental OpenVPN and IKEv2/IPsec prototypes (non-default features), Mode A. See [PROTOCOL_MATRIX.md](PROTOCOL_MATRIX.md) for feature verification and platform limits.

Milestones are ordered; each starts only after the previous one meets its exit criteria. None has a date. One exception: by user decision on 2026-12-09, M5 runs in parallel with M4 while M4's live steps wait for a FortiGate licence.

## M1 — Multi-session hardening (master prompt Phase 3)

- **Goal:** many concurrent sessions that behave like independent networks, with the socket types applications need.
- **Scope:**
  - Overlapping CIDRs verified live: two sessions to two WireGuard peers on the VM that use the same tunnel subnet.
  - UDP sockets through the session netstack.
  - Tunnel DNS: resolve names through the tunnel's DNS servers with hickory-proto 0.26 over the session's UDP/TCP sockets.
  - Session rebinding after a tunnel drop (re-establish the tunnel without invalidating the `Session`).
- **Exit criteria:** overlapping sessions, UDP, tunnel DNS and peer restart recovery verified live, host snapshot unchanged, offline checks and cross-platform CI green.
- **Status:** completed. [M1 interop and CI evidence](reports/interop-wireguard-m1-2026-12.md).

## M2 — OpenVPN feasibility

- **Goal:** decide whether and how to support OpenVPN.
- **Scope:** compare a Rust-native implementation with FFI to an existing library; prove packet I/O without a TUN device (decrypted IP packets into the packet channel); license review.
- **Exit criteria:** an ADR with the decision and a prototype that completes a handshake and one TCP echo against an OpenVPN server in Docker, or a documented reason to stop.
- **Status:** completed. Decision: [ADR 0006](adr/0006-openvpn-rust-native.md) (Rust-native on rustls and ring). [OpenVPN M2 interop evidence](reports/interop-openvpn-m2-2026-12.md).

## M3 — IKEv2/IPsec

- **Goal:** a userspace IKEv2 engine with ESP in UDP encapsulation.
- **Scope:** library selection or implementation plan (no custom crypto), NAT-T, EAP options, packet I/O without kernel XFRM.
- **Exit criteria:** ADR, then a live echo against strongSwan in Docker with the host snapshot unchanged.
- **Status:** completed. Decision: [ADR 0007](adr/0007-ipsec-rust-native.md) (Rust-native on ring and rustls-webpki). [IKEv2/IPsec M3 interop evidence](reports/interop-ipsec-m3-2026-12.md).

## M4 — Fortinet

- **Goal:** reach FortiGate gateways.
- **Scope:** IPsec vendor deltas on top of M3; SSL VPN (PPP over TLS); SAML and MFA flows (`Capabilities::interactive_auth`).
- **Exit criteria:** documented protocol notes and a live test against an available FortiGate, or a recorded reason the milestone is blocked (no test gateway).
- **Status:** implemented and merged; the live steps are blocked until a full-encryption FortiGate licence is available. Decision: [ADR 0008](adr/0008-fortinet.md).

## M5 — Hardening and releases

- **Goal:** a first release.
- **Scope:** cross-platform CI green on Linux, macOS and Windows; fuzzing of the packet parsers and profile loader; traffic-leak tests; benchmarks with a release build; Windows key-file permission checks; independent security review of the items in [SECURITY_MODEL.md](SECURITY_MODEL.md); release process and versioning.
- **Exit criteria:** CI green on all three OSes, fuzz targets running in CI, review findings addressed, `0.1.0` tagged and released on GitHub ([ADR 0009](adr/0009-versioning-and-releases.md)).
- **Status:** in progress, started in parallel with M4 by user decision (2026-12-09) while M4 waits for a FortiGate licence. Plan: [M5 — Hardening and releases](../plans/261209-0421-m5-hardening-and-release/plan.md).

# Roadmap

**Current scope:** seven Mode A network engines. WireGuard, OpenVPN,
IKEv2, SSTP and L2TP/IPsec have CLI and profile support. CSTP and Fortinet SSL are opt-in library paths. Only the two Fortinet paths
have no live result; Fortinet IPsec is part of IKEv2, not an eighth engine. See the [protocol matrix](PROTOCOL_MATRIX.md)
and [hosted checks by revision](reports/ci-matrix-2026-12.md).

Milestones are ordered; each starts only after the previous one meets its exit criteria. None has a date. Three exceptions, by user decision: M5 runs in parallel with M4 while M4's live steps wait for a FortiGate licence (2026-12-09), M6 starts while M4 waits for that licence and M5's `0.1.0` tag waits for M4 (2026-12-09), and M7 starts while both still wait (2026-12-11). On 2026-12-16 the user closed M4 with its live steps recorded as blocked, so the `0.1.0` tag no longer waits for a licence.

## Remaining gates, in order

1. **Close independent-peer gaps.** [Linux stock peers](reports/ci-matrix-2026-12.md#stock-linux-peers)
   now cover password-only OpenVPN login, echo and token renewal plus client-requested
   IKEv2 encapsulation. [WireGuard desktop](reports/ci-matrix-2026-12.md#desktop-wireguard-loopback)
   covers dual-stack loopback; [Linux daemon recovery](reports/ci-matrix-2026-12.md#linux-daemon-recovery)
   covers pause/resume and a [peer process restart](reports/ci-matrix-2026-12.md#linux-peer-process-restart).
   IKEv2 and WireGuard passed [through a real Linux address translator](reports/ci-matrix-2026-12.md#linux-nat-lab),
   including a WireGuard NAT rebinding. macOS and Windows clients passed echo, DNS and a rebind against
   [stock OpenVPN and strongSwan](reports/ci-matrix-2026-12.md#desktop-stock-peers) in an emulated Debian
   guest on the runner. Clients on [Windows Server 2022](reports/interop-windows-client-2026-12.md)
   and [macOS 27](reports/interop-macos-client-2026-12.md) passed the live tests of RouterOS and the Debian servers. Every
   item this gate listed now has a run.
2. **Finish the application paths.** Follow the [expansion gates](PROTOCOL_EXPANSION.md)
   for L2TP/IPsec; stock xl2tpd and
   [RRAS](reports/interop-windows-rras-2026-12.md) have passed. CSTP managed
   recovery passed against [stock ocserv](../scripts/interop/ocserv/README.md#managed-recovery-checkpoint)
   after a reset connection and after a
   [black-holed path](../scripts/interop/ocserv/README.md#black-holed-path-checkpoint)
   detected by the DPD timer (DNS, echo, old sockets, cleanup, host snapshot). SSTP
   managed recovery passed against [stock SoftEther](../scripts/interop/softether/README.md#managed-recovery-checkpoint)
   after a reset connection and after a silent path detected by the idle probe
   (same lease, old sockets refused, UDP echo, cleanup). Neither proves
   Cisco interoperability.
3. **Keep vendor and release decisions separate.** M4 is closed as blocked
   ([ADR 0008 amendment](adr/0008-fortinet.md#amendment-2026-12-16-live-tests-blocked-milestone-closed));
   a licensed FortiGate reopens its live tests as new work. Each release is a
   separate decision: recheck the code changed since the last security review
   and get explicit tag and release-note approval, as for
   [`v0.1.0`](../plans/261209-0421-m5-hardening-and-release/phase-07-release-0-1-0.md).
   Independent human review ([scope](security-review-scope.md)) remains open and
   does not replace those checks.
   The beta [`v0.2.0-beta.4`](https://github.com/hao159/vpn-client-rs/releases/tag/v0.2.0-beta.4) is labelled as
   not independently audited for that reason.
4. **MikroTik RouterOS interop.** All five protocols carry traffic against RouterOS
   7.24.8 ([report](reports/interop-routeros-2026-12.md)). The maintainer's decisions
   on legacy mechanisms are in [ADR 0013](adr/0013-secure-by-default-compatibility-by-opt-in.md).
   Open: an independent review of the new cryptographic code
   ([scope](security-review-scope.md)).

## Legacy protocols

Done, each off by default and allowed per connection
([ADR 0013](adr/0013-secure-by-default-compatibility-by-opt-in.md)): IKEv2 with a
pre-shared key, IKEv1 main mode with a pre-shared key for L2TP/IPsec, and PPP
MS-CHAPv2 for SSTP and L2TP.

Not scheduled. Each needs its own ADR before work starts:

- IKEv1 with certificates;
- XAuth on IKEv1;
- IKEv1 that starts on UDP port 500, for gateways that refuse a first message on port 4500.

MS-CHAPv1 and PPTP are out of scope.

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
- **Status:** closed as blocked 2026-12-16 by user decision. Implemented and merged with offline evidence; the live steps need a full-encryption FortiGate licence, and both Fortinet paths stay experimental and off by default. Decision: [ADR 0008](adr/0008-fortinet.md) (Accepted with the [stop reason](adr/0008-fortinet.md#amendment-2026-12-16-live-tests-blocked-milestone-closed)). Plan: [M4 — Fortinet](../plans/261208-1742-m4-fortinet/plan.md).

## M5 — Hardening and releases

- **Goal:** a first release.
- **Scope:** cross-platform CI green on Linux, macOS and Windows; fuzzing of the packet parsers and profile loader; traffic-leak tests; benchmarks with a release build; Windows key-file permission checks; independent security review of the items in [SECURITY_MODEL.md](SECURITY_MODEL.md); release process and versioning.
- **Exit criteria:** CI green on all three OSes, fuzz targets running in CI, review findings addressed, `0.1.0` tagged and released on GitHub ([ADR 0009](adr/0009-versioning-and-releases.md)).
- **Status:** completed 2026-12-17. [`v0.1.0`](https://github.com/hao159/vpn-client-rs/releases/tag/v0.1.0) is tagged on `229c419` and released on GitHub, with Fortinet experimental and off by default after M4 closed as blocked (2026-12-16). Plan: [M5 — Hardening and releases](../plans/261209-0421-m5-hardening-and-release/plan.md). Evidence: [fuzz campaign](../plans/reports/261217-0116-fuzz-campaign-0-1-0.md), [review scope](security-review-scope.md), [leak audit](reports/leak-audit-0.1.0.md). Independent human review remains open.

## M6 — CLI, docs and profiling

- **Goal:** finish the master prompt's Phase 7 items that M5 did not cover: stable CLI commands, public documentation, memory profiling and wider interoperability.
- **Scope:**
  - A per-user control daemon behind `connect`, `status`, `disconnect` and `proxy`, for WireGuard profiles ([ADR 0010](adr/0010-cli-control-daemon.md)).
  - Memory profiling: heap per session, a steady-state series, a churn check and a daemon RSS row, with the leak checks in CI.
  - Interop on the lab VM against wireguard-go and boringtun peers besides kernel WireGuard, and M5's live leak re-runs, including the daemon path.
  - macOS and Windows clients in CI against a wireguard-go netstack peer.
  - A Markdown guide under `docs/guide/`, and rustdoc with doctests checked in CI.
- **Exit criteria:**
  - ADR 0010 is Accepted, and only the same OS user can use the control channel on all three OSes, with tests for each refusal.
  - `connect`, `status [--json]`, `disconnect` and `proxy` (through the daemon and `--foreground`) pass end-to-end tests on Linux, macOS and Windows, and a live run against the lab VM that passes the leak audit.
  - A memory report with per-session heap, a steady-state series, a churn result and a daemon RSS row; the leak assertions run in CI.
  - M5's live leak runs pass with their run ids recorded; the WireGuard matrix passes against kernel, wireguard-go and boringtun peers, or a step reports `N/A` with its reason.
  - The macOS/Windows live job is green against the netstack peer.
  - The guide covers install, profiles, CLI, library and troubleshooting; rustdoc and doctests run in CI with warnings denied.
  - The daemon security review has every finding fixed with a test or rejected with a source, and CI is green on all three OSes.
- **Status:** completed 2026-12-10. Plan: [M6 — CLI, docs and profiling](../plans/261210-0715-m6-cli-docs-profiling/plan.md). Evidence: [ADR 0010](adr/0010-cli-control-daemon.md) (Accepted, with its Result), [M6 interop](reports/interop-wireguard-m6-2026-12.md), [leak audit live results](reports/leak-audit-0.1.0.md#live-results), [memory profile](reports/memory-profile-0.1.0.md), the [user guide](guide/README.md), and the [daemon security review](../plans/reports/security-review-261209-m6-daemon.md) with its dispositions in the [security model](SECURITY_MODEL.md#control-daemon).

## M7 — Production OpenVPN and IPsec

- **Goal:** take the OpenVPN and IKEv2/IPsec prototypes to sessions that last past the server's rekey and that profiles and the CLI can use.
- **Scope:**
  - Session rebinding for OpenVPN and IPsec, used by the CLI for every protocol.
  - OpenVPN: renegotiation, tls-crypt and tls-auth, `auth-user-pass` with `auth-token`, an optional client certificate, and failover across remotes.
  - IPsec: CHILD SA and IKE SA rekeying as responder and initiator, and a reconnect before a gateway's `AUTH_LIFETIME` ends.
  - TOML profiles for both protocols, and `vpn-client profiles import` for `.ovpn` files.
  - A daemon prompt relay for passwords and one-time codes.
  - Live UDP and tunnel DNS checks for both engines, and leak audits.
- **Exit criteria:** the success criteria of the [M7 plan](../plans/261211-1127-m7-production-openvpn-ipsec/plan.md), including:
  - ADR 0011 is Accepted;
  - renegotiation and rekey soaks pass against OpenVPN 2.6.23 and strongSwan 6.0.1;
  - the CLI works with both protocols and relayed prompts;
  - leak audits are clean;
  - CI is green on all three OSes.
- **Status:** completed 2026-12-11. Plan: [M7 — Production OpenVPN and IPsec](../plans/261211-1127-m7-production-openvpn-ipsec/plan.md). Evidence: [ADR 0011](adr/0011-production-openvpn-and-ipsec.md) (Accepted, with its Result), [M7 interop](reports/interop-openvpn-ipsec-m7-2026-12.md), [M7 leak-audit runs](reports/leak-audit-0.1.0.md#m7-runs), and the [M7 security review](../plans/reports/security-review-261211-m7.md) with its dispositions in the [security model](SECURITY_MODEL.md).

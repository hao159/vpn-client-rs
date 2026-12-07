# Feasibility and risks

Feasibility of each protocol tier for application-scoped (Mode A) operation, and the technical risks of this bootstrap with their decisions. Facts marked `[UNVERIFIED]` have not been checked against source code or a live system.

## Feasibility

### Tier 1: WireGuard

Feasible now. boringtun 0.7.1 provides the Noise handshake, transport crypto and timers as a sans-IO state machine (ADR 0002), and smoltcp 0.14 provides userspace TCP over the resulting IP packets (ADR 0003). Both are implemented in this plan: an in-process WireGuard engine plus a per-session smoltcp stack, verified offline against an in-process boringtun peer and live against a kernel WireGuard peer on the test VM.

### Tier 2: OpenVPN, IKEv2/IPsec

Both carry IP packets (OpenVPN data channel, ESP), so they fit the packet-channel engine contract of ADR 0004 and can reuse the smoltcp netstack unchanged. The crates.io search on 2026-12-07 found no mature pure-Rust client for either protocol: results were parsers (`openvpn-parser`, `ipsec-parser`), kernel XFRM bindings, or very young crates (`docs/research/protocol-landscape.md`). Building either engine would mean implementing the control channel (OpenVPN TLS control, or IKE_SA_INIT/IKE_AUTH/CHILD_SA) on existing TLS and AEAD crates, or binding a C library. Effort, interop behaviour and license fit of any FFI option are `[UNVERIFIED]`.

### Tier 3: Fortinet SSL, AnyConnect (Cisco SSL VPN protocol)

Research only. Fortinet SSL VPN is PPP over TLS after a web portal login; AnyConnect is a proprietary SSL VPN protocol. After PPP decapsulation Fortinet SSL also yields IP packets, so ADR 0004 would still apply, but authentication flows (portal, SAML, MFA) and vendor behaviour across server versions are unknown `[UNVERIFIED]`. openfortivpn (GPL-3.0) may be studied for protocol behaviour only; no code may be copied. No Rust crate for either protocol was found beyond the very new `anyconnect` / `anyconnect-sys` 0.1.2, which has not been reviewed `[UNVERIFIED]`.

## Risks

| Risk | Decision | Proof / gate |
| --- | --- | --- |
| smoltcp throughput, MTU | Configurable socket buffers (256 KiB–1 MiB default; window scale derives from rx-buffer size), `socket-tcp-cubic` congestion control per socket, MTU from `TunnelConfig` (default 1420, user override), batched drain per wake, packet channel ≥1024 | 100 MB checksum-verified transfer each direction through the kernel peer, at MTU 1420 and 1280 and under `tc netem` loss; record the throughput floor as a regression number |
| boringtun timers | One task owns `Tunn` and the UDP socket (no mutex). It selects over cancel, UDP recv, outbound recv and a 250 ms tick. Inside select arms, never await a bounded send: use `try_send`, count drops. After `WriteToNetwork`, repeat decapsulate until `Done`. Treat `ConnectionExpired` as state: emit an event; the next outbound packet starts a fresh handshake | **Phase 2 exit gate:** a 200 s continuous echo with no stream errors and a fresh `latest-handshake`. Also a stalled-reader test, plus a nightly idle >540 s then reconnect. boringtun reads its own clock, so `tokio::time::pause()` cannot fake rekeys |
| UDP dev host → VM | **Verified 2026-12-07:** a datagram to a Docker-published UDP port (51900) on the VM arrived in the container. Endpoint comes from an env var; the live test is `#[ignore]` | Fallback: run the client test binary in a second container on the same compose network |
| Shared VM privilege | No sudo grant. Docker-group membership is already root-equivalent. The peer runs with `--cap-add NET_ADMIN` (not `--privileged`); the TCP service shares the peer's netns (`--network container:<peer>`). Use a unique compose project name and subnet; containers are prefixed `vpnrs-` | The owner loads the module once as explicit consent (`sudo modprobe wireguard`); `lsmod` is captured before and after |
| Zeroization | `SECURITY_MODEL.md` states three things. **Wiped:** config-layer keys in `secrecy`/`Zeroizing` until handoff, with redacted `Debug`. **Not wiped:** the boringtun PSK (a `Copy` array), session keys, compiler copies, swap and core dumps. **Out of scope:** an attacker who can read process memory. Never claim "keys are zeroized" | Redaction tests on `Debug` and errors; events redaction `[UNVERIFIED]` (by construction only) |
| Engine dependency | boringtun 0.7.1. Fallback is defguard_boringtun 0.7.2, a near drop-in. gotatun is not adopted now (MPL-2.0, different API). No boringtun or x25519 types in public signatures; record an ADR | Switch if a RUSTSEC advisory stays unfixed for 30 days, or a fix lands only in a fork |
| Transitive copyleft license | directories excluded (option-ext is MPL-2.0); cargo deny license gate | cargo deny check licenses bans sources exits 0 |

## Sources

- `plans/reports/brainstorm-261207-vpn-client-rs-bootstrap.md` (risk rows 1–6, resolved under the kongming checkpoint, 2026-12-07)
- `docs/research/omnitun.md`
- `docs/research/dependencies.md`
- `docs/research/protocol-landscape.md`
- `docs/adr/` (ADRs 0001–0005)

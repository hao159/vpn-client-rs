---
phase: 5
title: "ESP, driver and engine"
status: completed
priority: P1
effort: 27h
dependencies: [4]
---

# Phase 5: ESP, driver and engine

## Goal

Add the UDP-encapsulated ESP data plane, the tunnel driver and an `IpsecEngine` implementing `VpnEngine`, and expose it through `vpn-client-rs` behind a non-default `ipsec` feature, so a `Session` runs TCP over IPsec with the netstack unchanged.

## Context

- Contract: [`engine.rs`](../../crates/vpn-core/src/engine.rs), [ADR 0004](../../docs/adr/0004-engine-contract.md). `EngineContext` carries `cancel`, `events`, `packet_capacity` and `connect_timeout`, but no shutdown timeout (`engine.rs:16-25`). The session treats `VpnError::Rejected` as terminal (`crates/vpn-core/src/session.rs:297`) and aborts a driver that has not stopped after `shutdown_timeout`, 5 s by default (`session.rs:186-192`).
- Disconnect order: an unmanaged session retires its netstack before cancelling the tunnel (`crates/vpn-client/src/session.rs:285-289`). The driver therefore usually sees the packet channel close before the cancel token. M2 handles both paths with one `notify_exit` (`crates/vpn-openvpn/src/driver.rs:219-225`, `:311-315`).
- Pattern to mirror: `crates/vpn-openvpn/src/driver.rs` and `src/engine.rs` (single deadline with the elapsed pre-check, drop counters, `PacketsDropped`, connect budget below the outer timeout). Façade wiring from the M2 phase 4 task list.
- Existing helpers to share, not copy: `ReplayWindow` (`crates/vpn-openvpn/src/data.rs:65-105`, check then commit), and `inner_addr`, `inbound_allowed` and `outbound_allowed` (`crates/vpn-openvpn/src/driver.rs:205-216`, `:238`). `vpn-core::packet` already hosts the shared `is_plausible_ip_packet` (`crates/vpn-core/src/packet.rs:48`).
- ESP layout: [Rust-native research §3](../reports/researcher-261208-0510-ikev2-rust-native.md), RFC 4303 §2, RFC 4106 §3–5, RFC 3948 §2.

## Files

- Create: `crates/vpn-ipsec/src/esp.rs`, `src/driver.rs`, `src/engine.rs` (`IpsecEngine`, `static_capabilities()`).
- Modify:
  - `crates/vpn-core/src/packet.rs`: add a generic `ReplayWindow` (u32 sequence numbers, 64 packets, optional age limit), the IPv4 source/destination and route-containment helpers, and the printable-text sanitizer, all with their tests.
  - `crates/vpn-openvpn/src/data.rs`, `src/driver.rs`, `src/control.rs`: use the shared helpers, with behaviour unchanged and existing tests green. `crates/vpn-wireguard/src/filter.rs` stays as is; its migration is recorded as debt in ADR 0007.
  - `crates/vpn-ipsec/Cargo.toml`: add `async-trait`, `tokio`, `tokio-util` and `ipnet`.
  - `crates/vpn-ipsec/src/lib.rs`.
  - `crates/vpn-core/src/capabilities.rs`: add `ProtocolKind::Ipsec`. The enum is already `#[non_exhaustive]`.
  - `crates/vpn-client/Cargo.toml`: add feature `ipsec = ["dep:vpn-ipsec"]`, not in `default`.
  - `crates/vpn-client/src/client.rs`: `ConnectConfig::Ipsec`, plus arms in `Debug` (never prints the password), `connect` and `connect_rebinding` (returns `Unsupported`).
  - `crates/vpn-client/src/lib.rs`: re-export `IpsecConfig` and `EapPassword` under the feature; add the feature to the `compile_error!` list; set the `protocols()` order to WireGuard, OpenVPN, IPsec, Mock, and update its doc comment.
  - `crates/vpn-client/tests/registry.rs`: feature-aware assertions.
  - `crates/vpn-ipsec/tests/live_ipsec_steps.rs`: add the data step.
  - `.github/workflows/ci.yml`: an ipsec-only build step next to the mock-only build.

## Tasks

<!-- Red team: client DPD liveness, DELETE on both shutdown paths, IkeSaCrypto reuse, shared helpers, contract gaps and ipsec-only build -->

- [x] UDP demux on the one socket, which accepts datagrams only from the configured gateway address and port:
  - 4 zero bytes, then IKE;
  - a single `0xFF`, which is a NAT keepalive and is ignored;
  - a non-zero SPI equal to our inbound SPI, which is ESP;
  - anything else is dropped and counted.

  The first verified inbound ESP-in-UDP packet confirms encapsulation; it is logged once and recorded for the evidence report.
- [x] ESP outbound: tunnel mode; SPI ‖ Seq ‖ IV(8) ‖ AES-GCM{inner IP ‖ pad to 4-byte alignment ‖ pad_len ‖ next_header 4} ‖ ICV(16); AAD = SPI ‖ Seq; nonce = salt ‖ IV. Seq starts at 1, and the IV is the sequence number. The tunnel fails with `TunnelLost` (naming the missing rekey support) before Seq would wrap.
- [x] ESP inbound, in this order:
  1. Check the SPI.
  2. Check the shared `ReplayWindow` without committing.
  3. Open the AEAD.
  4. Verify the pad bytes.
  5. Commit the sequence number.

  `next_header` 59 (dummy) is dropped silently, and any value other than 4 is dropped and counted.
- [x] Filters through the shared helpers:
  - Inbound must pass `is_plausible_ip_packet`, have a source inside TSr and a destination equal to the assigned address.
  - Outbound must pass `is_plausible_ip_packet(mtu)` and have a destination inside TSr; otherwise it is counted as a drop and never encrypted.
- [x] Driver: one `select!` with a single deadline `min(ike_retransmit, keepalive_due, dpd_due)` and the elapsed pre-check, so a busy packet arm cannot starve timers. All IKE traffic goes through phase 4's `exchange.rs` and the moved `IkeSaCrypto`, never a rebuilt one.
  - NAT keepalive `0xFF` after 20 s without outbound traffic.
  - Liveness (DPD): after `IpsecConfig.dpd_interval` (default 30 s) without authenticated inbound traffic, <!-- Updated: Validation Session 1 - configurable liveness interval --> the driver sends an empty INFORMATIONAL request. It declares `TunnelLost` only when that request runs out of retransmits. Only AEAD-verified ESP or authenticated IKE messages count as inbound traffic.
  - The driver answers every gateway INFORMATIONAL request (DPD included) under the peer's message id, caching the last response for retransmits.
  - DELETE of our CHILD SA or of the IKE SA ends the driver with `TunnelLost`.
  - A gateway `CREATE_CHILD_SA` (rekey) is answered with `NO_ADDITIONAL_SAS` and ends the tunnel with a `TunnelLost` naming the rekey limit.
  - Exit notification: one synchronous `notify_exit` sends the sealed SK{D(IKE)} once, fire-and-forget, and does not wait for the response. It runs on both the cancel path and the packet-channel-closed path, mirroring M2.
  - Emit `HandshakeCompleted` and `PacketsDropped`.
- [x] `TunnelConfig`: the address from CP as a `/32`, routes from TSr, DNS from CP, and the MTU from `IpsecConfig.mtu` (default 1400, documented with the ESP-in-UDP overhead). Call `validate()`.
- [x] Engine: `connect` runs the phase 4 handshake through `exchange.rs` on a tokio `UdpSocket` connected to the gateway. Dropping the future releases the socket. Capabilities: `ProtocolKind::Ipsec`, Mode A, IPv4 only, `interactive_auth: false`; the password comes from config.
- [x] Façade, as listed under Files. No profile, CLI or rebinding support. The default build does not pull `vpn-ipsec`, `md4` or `des`.
- [x] Deterministic driver tests with an injected clock and the in-test responder:
  - one IP packet echoed through `IpsecEngine::connect` and the packet channel;
  - a replayed ESP packet; a forged high-sequence packet with a bad ICV that does not advance the window;
  - a packet to a non-TSr destination is never encrypted;
  - DPD answered, and a retransmitted DPD request gets the cached response;
  - with a non-default `dpd_interval`, the liveness request fires at that interval;
  - an idle tunnel with a healthy peer stays up past the liveness interval, because the peer answers our liveness check;
  - a silent peer is declared lost after the liveness retransmits;
  - DELETE ends with `TunnelLost`; a rekey request ends with `TunnelLost`;
  - keepalives with the outbound idle; a busy outbound channel with timers still firing;
  - closing the netstack channel emits exactly one DELETE, and so does cancelling;
  - no (key, IV) pair repeats across the handshake and the driver's IKE messages.
- [x] Mandatory live step (ignored test `live_ipsec_data` in `crates/vpn-ipsec/tests/live_ipsec_steps.rs`, case `run-m3.sh data`): after connect, one ICMP echo request to `10.209.0.1` gets its reply through ESP. The gateway log shows no ESP authentication or replay errors, and the `ipsec0` counters on the gateway grow.

## Verification

- `ak host gate --max-wait 0 -- cargo test -p vpn-ipsec -p vpn-core -p vpn-openvpn`
- `ak host gate --max-wait 0 -- cargo test -p vpn-client-rs --all-features --test registry`
- `ak host gate --max-wait 0 -- cargo build -p vpn-client-rs` (default features), and `! cargo tree -p vpn-client-rs -e normal | grep -qE '(vpn-ipsec|md4|des) v'`.
- `ak host gate --max-wait 0 -- cargo build -p vpn-client-rs --no-default-features --features ipsec`.
- The CI commands from [ci.yml](../../.github/workflows/ci.yml) run locally: fmt; clippy `--all-features -D warnings`; `cargo test --workspace --all-features`; the mock-only build; the new ipsec-only build.
- `bash scripts/interop/run-m3.sh data` with `VPNRS_VM` set.
- `bash scripts/interop/run-m2.sh all` with `VPNRS_VM` set, once, after the helper migration: the OpenVPN live cases still pass.

## Risk

If assigned-address or MTU handling disagrees with the netstack, fix it in `vpn-ipsec`, not `vpn-netstack`; a needed netstack change is a finding for the ADR. Moving the helpers into `vpn-core` must not change OpenVPN behaviour: the existing `vpn-openvpn` tests and the M2 live cases are the regression gate. <!-- Updated: Validation Session 1 - migrate OpenVPN onto the shared helpers in M3 -->

## Implementation notes (2026-12-08)

`cargo test --workspace --all-features` passes 333 tests. Workspace clippy (`--all-features -D warnings`), fmt, `cargo deny check`, the mock-only build and the new ipsec-only build are all clean, and the default build's dependency tree has no `vpn-ipsec`, `md4` or `des`.

Live results:

- **`run-m3.sh data`:** the client connected in about 30 ms. An ICMP echo to `10.209.0.1` came back through ESP in 4–5 ms, and the gateway's `ipsec0` packet count grew from 2 to 4. The gateway log shows no ESP errors, and no SA is left after the exit DELETE.
- **`run-m3.sh smoke` and `retry`** still pass.
- **`run-m2.sh all`** (OpenVPN) passes after the helper migration.

Deviations and decisions:

- **IKE traffic in the driver.** IKE requests go out as non-blocking pending state inside the driver's single `select!`, using the `Exchanger`'s socket and the moved `IkeSaCrypto`. They do not go through `round_trip`, which would block the ESP path.
- **Liveness retransmits.** The liveness request is retransmitted after 1, 2, 4 and 8 s. The gateway is declared lost when the last 16 s wait ends unanswered, which is 31 s after the first send.
- **DELETE on exit.** The best-effort DELETE goes out on cancel, when the channel closes, and on every error exit except two: the gateway deleted the IKE SA, or the liveness check failed. It also goes out when the engine fails after a successful handshake.
- **Exit sends use a direct syscall.** Exit datagrams go through `socket2`'s `send`. tokio's `try_send` returns `WouldBlock` without a syscall until the socket has been polled writable, which silently dropped the DELETE. The OpenVPN driver had the same bug and is fixed too.
- **Receive errors caused by ICMP are transient.** `vpn_core::is_transient_udp_error` now covers the Linux ICMP errnos that have no portable `ErrorKind`: `ENOPROTOOPT`, `EHOSTDOWN`, `ENONET`, `EPROTO` and `EMSGSIZE`. Before, a single spoofed ICMP packet could end either driver.
- **Handshake timeouts** return the typed `VpnError::Timeout`. The gateway's last refusal goes to the debug log.
- **The inbound ESP SPI** is drawn again until it is above 255, so it never collides with the non-ESP marker or the reserved range.
- **Routes.** TSr ranges become the fewest CIDRs that cover them, and only IPv4 is used. Protocol and port limits in the selectors are ignored. This fails closed, because the gateway drops non-matching traffic.
- **Known limits.**
  - If a liveness request is still unanswered at exit, the DELETE takes the next message id. A gateway that missed that request drops it.
  - The driver's biased `select!` polls the socket before the outbound channel, so an inbound flood delays outbound traffic. Timers are not affected, and a test shows the liveness check still fires on time under a replayed-ESP flood.
- **WireGuard is not migrated.** `crates/vpn-wireguard/src/filter.rs` still has its own filter; phase 6 records this as debt in ADR 0007.


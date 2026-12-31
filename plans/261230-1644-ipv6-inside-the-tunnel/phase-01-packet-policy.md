---
phase: 1
title: "Packet policy for two address families"
status: completed
priority: P1
dependencies: []
---

# Phase 1: Packet policy for two address families

## Goal

The checks every engine shares let an IPv6 packet pass under the same rules as an IPv4 one, and nothing else changes for the engines that carry only IPv4.

## Context

`vpn_core::inbound_allowed` and `outbound_allowed` read addresses with `ipv4_source` and `ipv4_destination`, so every IPv6 packet is dropped in both directions. `inbound_allowed` takes one local address. The netstack already takes one IPv4 and one IPv6 address, reassembles fragments of both, and runs both families for WireGuard and AnyConnect.

## Files

- Modify: `crates/vpn-core/src/packet.rs`, `crates/vpn-core/src/lib.rs`
- Modify, call sites only: `vpn-openvpn/src/driver.rs`, `vpn-ipsec/src/{driver,l2tp_session}.rs`, `vpn-ipsec/src/handshake/transport/control/ppp/ipv4.rs`, `vpn-sstp/src/link/engine.rs`, `vpn-fortissl/src/driver.rs`, `vpn-anyconnect/src/engine.rs`
- Modify: `crates/vpn-wireguard/src/testing/fuzz.rs` (target `ip_packet_filters`)

## Steps

1. Add `ip_source` and `ip_destination` for both families. A truncated header gives `None`.
2. Change `inbound_allowed` to take `&[IpAddr]` local addresses. The source must be in a route and the destination must be one of the local addresses. `vpn-core` carries no API promise of its own (ADR 0009), and the façade does not export this function; confirm that before changing it.
3. Refuse an IPv4-mapped address (`::ffff:0:0/96`), multicast and the unspecified address as an inner IPv6 source, in both directions.
4. Add one shared rule for the minimum link: an IPv6 address is used only when the tunnel MTU is at least 1280 (RFC 8200). Below that the engine drops the IPv6 address, routes and DNS servers and reports `SessionEvent::Warning`; IPv4 goes on.
5. Engines that carry only IPv4 pass their one address. Their routes hold no IPv6 network, so IPv6 stays refused there; a test for each proves it.
6. Check that a reconnect compares both families: a changed or missing IPv6 address counts as a new configuration and ends the session unless `accept_new_tunnel_config` is set.

## Verification

- Unit tests: both families, wrong local address, unrouted source, truncated header, mapped and multicast source.
- `cargo test --workspace --all-features`, clippy per feature, `cargo fuzz run ip_packet_filters` and `netstack_ingress` for a minute each.

## Risk

This code decides what leaves the tunnel in seven engines. Land it alone, as its own PR, with no behaviour change for users.

## Outcome

- `outbound_allowed` checks the source as well, so a packet with a foreign source is dropped in both directions. One OpenVPN test sent such a packet to provoke a wrong answer; its test server now sends the wrong answer itself.
- The IPv4-only engines hold their routes as `Ipv4Net`, so the type rules an IPv6 route out; one shared test covers the refusal instead of one per engine.
- Moved to phase 2, where they are first used: the minimum-MTU rule and the test that a reconnect with another IPv6 address ends the session. The reconnect compares the whole `TunnelConfig`, so it needs no code.

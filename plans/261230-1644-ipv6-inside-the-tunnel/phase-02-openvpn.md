---
phase: 2
title: "OpenVPN"
status: completed
priority: P1
dependencies: [1]
---

# Phase 2: OpenVPN

## Goal

A session whose server pushes an IPv6 address carries both families; one whose server pushes none behaves as before.

## Context

`push.rs` logs and ignores `ifconfig-ipv6` and `route-ipv6`, skips an IPv6 DNS server, and ignores the `ipv6` flag of `redirect-gateway`. The data channel carries whole IP packets, so its format does not change. The server needs no new `IV_PROTO` bit: it pushes IPv6 options to every client that pulls.

## Files

- Modify: `crates/vpn-openvpn/src/{push,engine,driver,config}.rs`, `src/testing/fixtures.rs`, tests beside them
- Modify: `crates/vpn-client/src/profile/{openvpn,ovpn}.rs`, `profile/ovpn/tests.rs`

## Steps

1. Parse `ifconfig-ipv6 ADDR/BITS REMOTE` (once, a usable host address), `route-ipv6 NET/BITS [gateway] [metric]` (up to the limit used for IPv4 routes, or a new shared one if there is none) and IPv6 `dhcp-option DNS`. Malformed values refuse the connect, as they do for IPv4.
2. `redirect-gateway ... ipv6` adds `::/0`. `block-ipv6` changes nothing: IPv6 outside the tunnel is never sent anyway.
3. IPv6 routes or DNS servers without an assigned IPv6 address are left out, with a warning.
4. `tunnel_config` builds both addresses and applies the MTU rule of phase 1. `ifconfig` stays required: a tunnel with only IPv6 is out of scope.
5. New setting `redirect_gateway_ipv6` in `OpenVpnConfig` and the profile, default false; `profiles import` accepts the flag `ipv6`. `redirect_gateway` keeps meaning IPv4 only, as its documentation promises. Setting it when the server gives no IPv6 address is a warning.
6. The driver checks both local addresses, inbound and outbound.
7. `Capabilities::ipv6` becomes true.

## Verification

- Push tests: each option, duplicates, bad prefixes, multicast and mapped addresses, IPv6 options without an address, MTU 1279 and 1280.
- Engine tests over UDP and TCP: IPv6 TCP, UDP and DNS; an unrouted IPv6 destination never reaches the server; a renegotiation and a rebind keep both families.
- Import tests; `openvpn_push` and `ovpn_import` fuzzed.
- The existing OpenVPN tests pass unchanged, except those that assert that IPv6 is ignored.

## Risk

A server that already pushes IPv6 starts to work without a change by the user. That adds reachable destinations inside the session only; the host is not touched. The changelog says so.

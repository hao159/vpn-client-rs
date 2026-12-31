---
phase: 3
title: "IKEv2"
status: completed
priority: P1
dependencies: [1]
---

# Phase 3: IKEv2

## Goal

With `ipv6 = true`, a tunnel to a gateway that assigns an IPv6 address carries both families in one CHILD SA. Without it, every byte on the wire stays as it is.

## Context

- `first_request` asks for IPv4 attributes and offers `0.0.0.0/0` as both selectors. `wire.rs` already encodes and decodes IPv6 selectors.
- ESP is fixed to next header 4 (`Payload::TunnelIpv4`); IPv6 in tunnel mode is 41.
- `TunnelParams`, `tunnel_params` and `tunnel_config` hold one `Ipv4Addr` and `Ipv4Net` lists.
- Rekeys send back the negotiated selectors, so they need no new logic, only tests.

## Files

- Modify: `crates/vpn-ipsec/src/{config,handshake,engine,esp,driver,wire}.rs` and tests; `testing/{builders,fuzz}.rs`
- Modify: `crates/vpn-client/src/profile/ipsec.rs`

## Steps

1. Setting `IpsecConfig::ipv6`, default false, and the profile field `ipv6`. It needs an MTU of at least 1280; less is a configuration error.
2. With it, request `INTERNAL_IP6_ADDRESS`, `INTERNAL_IP6_DNS` and `INTERNAL_IP6_SUBNET` (15), and offer `::/0` beside `0.0.0.0/0`.
3. Read the reply: address and DNS (17 and 16 bytes), subnets with their prefix length. TSi must cover each assigned address. A gateway may narrow to one family (RFC 7296 §2.9): IPv4 alone goes on with a warning; no IPv4 address stays an error.
4. Build routes per family with the present rules: selectors narrowed by subnets, a host route for a DNS server inside a selector.
5. ESP: seal next header 4 or 41 by the packet's version. On receipt accept both only when IPv6 was negotiated, and drop a packet whose version differs from its next header. L2TP transport mode keeps accepting UDP only.
6. Driver: both local addresses; client and gateway rekeys, and `DELETE`, keep both families.
7. IKEv1 and `fortigate_compat`: reject `ipv6 = true` with a clear configuration error until someone can test a FortiGate.

## Verification

- A byte-for-byte test that the first `IKE_AUTH` request without `ipv6` is unchanged.
- Reply tests: both families, one, narrowed selectors, an address outside TSi, wrong lengths, duplicates.
- ESP tests: 41 with AES-GCM and AES-CBC, next header and version that disagree, 41 when not negotiated.
- Driver tests: a rekey from either side under traffic of both families.
- Fuzz: `ike_auth_reply`, `ike_message`, `ike_create_child_sa`, `esp_open`.

## Risk

Some gateways answer a mixed offer with `TS_UNACCEPTABLE` instead of narrowing. That is why the setting is opt-in and the error names it. No silent second attempt without IPv6.

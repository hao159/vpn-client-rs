# ADR 0001: Workspace layout

## Status

Accepted, 2026-12-07

## Context

The master prompt (§5) proposes nine crates, including protocol crates for OpenVPN, IPsec and Fortinet and a DNS crate. Only WireGuard is in scope now, and the project bans empty placeholder crates. The netstack and the engines change for different reasons and have different dependency graphs (boringtun pulls `ring`, a C build). The crates.io name `vpn-client` is taken (version 0.0.7, checked 2026-12-07), while `vpn-client-rs`, `vpn-core` and `vpn-netstack` are free.

## Decision

A Cargo workspace with five crates under `crates/`:

- `vpn-core`: engine contract, session state machine, events, errors, configuration types. No protocol or netstack dependencies.
- `vpn-netstack`: userspace TCP/IP over smoltcp, fed by the engine's IP-packet channel.
- `vpn-wireguard`: the WireGuard engine on boringtun.
- `vpn-client`: the public façade. Directory `crates/vpn-client`, package name `vpn-client-rs` (because `vpn-client` is taken on crates.io at 0.0.7), library name `vpn_client`, so applications write `use vpn_client::…`. Protocols are selected with cargo features.
- `vpn-cli`: the command-line tool; its binary is named `vpn-client`.

Examples live in `crates/vpn-client/examples/`. Integration tests live in each crate's `tests/` directory. No empty protocol crates: a new protocol crate (for example `vpn-openvpn`) is created when its code lands.

## Consequences

- `vpn-core` and `vpn-netstack` stay free of protocol dependencies; adding a protocol adds one crate and one façade feature.
- The package name differs from the library name; documentation must show both (`cargo add vpn-client-rs`, `use vpn_client`).
- Five crates are more than one protocol strictly needs. If no second protocol lands, merging crates is cheap.

## Alternatives considered

- Single crate with features: simplest now, but every future protocol's dependencies (OpenVPN FFI, IKE C libraries) would affect every build, and boundaries would not be enforced by the compiler.
- The nine-crate proposal from the master prompt: four of the crates would hold no code yet, which violates the no-placeholder rule.

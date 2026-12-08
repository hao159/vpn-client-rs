---
phase: 4
title: "Data channel and engine"
status: completed
priority: P1
effort: 24h
dependencies: [3]
---

# Phase 4: Data channel and engine

## Goal

Add the AEAD data channel and an `OpenVpnEngine` implementing `VpnEngine`, and expose it through `vpn-client-rs` behind a non-default `openvpn` feature so a `Session` runs TCP over OpenVPN with the netstack unchanged.

## Context

- Contract: [`engine.rs`](../../crates/vpn-core/src/engine.rs), [ADR 0004](../../docs/adr/0004-engine-contract.md). Session retry: [`session.rs`](../../crates/vpn-core/src/session.rs) treats every error except `Cancelled` as retryable and wraps `engine.connect` in an outer `connect_timeout`. Pattern: [`vpn-wireguard` engine](../../crates/vpn-wireguard/src/engine.rs) and [`driver.rs`](../../crates/vpn-wireguard/src/driver.rs) (timer anti-starvation pre-check, `outbound_allowed`, inbound source filter, drop counters, `PacketsDropped`).
- The netstack ignores `TunnelConfig.routes` ([`config.rs`](../../crates/vpn-netstack/src/config.rs)), so the driver is the only place routes are enforced.
- Data packet layout from [Rust-native research §2](../reports/researcher-261207-2324-openvpn-rust-native.md): `[op<<3|kid][peer_id:24][packet_id:32][tag:16][ciphertext]`, nonce `packet_id ‖ implicit_iv(8)`, AAD for DATA_V2 = first 4 header bytes ‖ packet_id; tag precedes ciphertext. Key block: 2 × {cipher 64, hmac 64}, client→server first; implicit IV = first 8 bytes of each HMAC part. Ping magic from `ping.c`.

## Files

- Create: `crates/vpn-openvpn/src/data.rs`, `src/engine.rs` (`OpenVpnEngine`, `static_capabilities()`), `src/driver.rs`.
- Modify: `crates/vpn-openvpn/src/lib.rs`; `crates/vpn-core/src/error.rs` (terminal variant) and `crates/vpn-core/src/session.rs` (`run_one_attempt` treats it as `Terminal`); `crates/vpn-core/src/capabilities.rs` (`ProtocolKind::OpenVpn`); `crates/vpn-client/Cargo.toml` (feature `openvpn = ["dep:vpn-openvpn"]`, not in `default`); `crates/vpn-client/src/client.rs` (`ConnectConfig::OpenVpn`, redacted `Debug`, connect dispatch, `connect_rebinding` arm); `crates/vpn-client/src/lib.rs` (re-export `OpenVpnConfig` under the feature, `protocols()` order WireGuard, OpenVPN, Mock, doc comment); `crates/vpn-client/tests/registry.rs` (feature-aware assertions).

## Tasks

<!-- Red team: terminal errors, replay commit order, filters, post-establishment control, timer starvation, connect budget, façade completeness -->

- [x] Terminal errors: add `VpnError::Rejected(String)` (server refusal or policy refusal: `AUTH_FAILED`, `HALT`, pushed compression, missing EKM, unoffered cipher, certificate rejected) and make `run_one_attempt` return it as `Terminal`. Unit test in `vpn-core` that a `Rejected` connect error makes exactly one attempt. Existing retry tests stay green.
- [x] `data.rs`: AES-256-GCM only, via `ring::aead` with `seal_in_place_separate_tag` / `open_in_place_separate_tag`. <!-- Updated: Validation Session 1 - single cipher --> Outgoing packet id starts at 1 and the tunnel fails with `TunnelLost` before 2^32. Inbound order: parse header; reject `key_id ≠ 0`, peer-id mismatch on DATA_V2, `packet_id == 0`; check the replay window without updating it; AEAD-open; only then commit the packet id. Replay window 64 packets / 15 s. Tests: round trip; tag before ciphertext; AAD covers peer-id; tamper rejection; replay and too-old rejection; a forged high-id packet with a bad tag does not advance the window (a following low-id valid packet is accepted); key-direction split; ping magic recognised and not delivered; known-answer DATA_V2 vector from phase 2's capture when available.
- [x] Filters mirroring WireGuard's driver: inbound must pass `is_plausible_ip_packet`, have a source inside the pushed routes plus subnet and a destination equal to the pushed address; outbound must pass `is_plausible_ip_packet(mtu)` and have a destination inside the routes, otherwise counted as an outbound drop and never encrypted. Unit test: a packet to a non-pushed destination is never encrypted.
- [x] Driver: one `select!` with a single deadline `min(reliable.next_timeout, ping_due, ping_restart_due)` and WireGuard's elapsed pre-check so a busy packet arm cannot starve timers. After establishment the control channel keeps running: ACK and ignore repeated `PUSH_REPLY`s; `RESTART`/`HALT` end the driver (`TunnelLost`/`Rejected`); `SOFT_RESET_V1` on the pinned session ends the tunnel with a typed error naming the renegotiation limit; mismatched-session packets are dropped. Send a ping after `ping` seconds without outbound traffic; only AEAD-verified data or authenticated control packets reset the ping-restart deadline, which ends with `TunnelLost`. On cancel, best-effort send of the OCC exit notification within `shutdown_timeout`, then stop. Emit `HandshakeCompleted` and `PacketsDropped`.
- [x] Connect budget: the engine finishes with its own typed error at `connect_timeout` minus a margin, so engine errors surface before the outer session timeout drops the future; dropping the future releases the socket.
- [x] `TunnelConfig` from push: `ifconfig` → address with prefix, `route`s plus the subnet, `dhcp-option DNS`, MTU from the pushed `tun-mtu`, otherwise the `OpenVpnConfig` MTU (default 1400, documented on the field); call `validate()`.
- [x] Façade: `ConnectConfig::OpenVpn(vpn_openvpn::OpenVpnConfig)` with a `Debug` that never prints the key; `connect_rebinding` returns `Unsupported("session rebinding is only supported for WireGuard")` for OpenVPN; re-export `OpenVpnConfig`; `protocols()` order WireGuard, OpenVPN, Mock; registry test assertions depend on enabled features. No profile, CLI or rebinding support.
- [x] Deterministic driver tests with an injected clock and the in-test server harness: duplicate `PUSH_REPLY`, lost ACK, busy outbound channel with timers still firing, ping-restart expiry, one IP packet echoed through `OpenVpnEngine::connect` and the packet channel.
- [x] Mandatory live step (ignored test, `run-m2.sh data`): after connect, one ping and one IP packet reach the lab server and its log shows them decrypted without AEAD errors.

## Verification

- `ak host gate --max-wait 0 -- cargo test -p vpn-openvpn -p vpn-core`
- `ak host gate --max-wait 0 -- cargo test -p vpn-client-rs --all-features --test registry`
- `ak host gate --max-wait 0 -- cargo build -p vpn-client-rs` (default features) and `! cargo tree -p vpn-client-rs -e normal | grep -q rustls` (no rustls in the default build).
- Local offline CI commands from [ci.yml](../../.github/workflows/ci.yml): fmt, clippy `--all-features -D warnings`, `cargo test --workspace --all-features`, mock-only build.
- `bash scripts/interop/run-m2.sh data` with `VPNRS_VM` set.

## Risk

If pushed MTU or address handling disagrees with the netstack, fix it in `vpn-openvpn`, not `vpn-netstack`; a needed netstack change is a finding for the ADR. Adding `VpnError::Rejected` is additive (`VpnError` is `#[non_exhaustive]`, `crates/vpn-core/src/error.rs:8`); WireGuard behaviour stays unchanged.

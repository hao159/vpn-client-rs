# Protocol matrix

Status values: `experimental` (implemented, tested, API may change), `not started` (research only, no code). A cell says only what its evidence column supports. Live evidence: [initial interop](reports/interop-wireguard-2026-12.md), [M1 interop](reports/interop-wireguard-m1-2026-12.md) and [OpenVPN M2 interop](reports/interop-openvpn-m2-2026-12.md). Research: [protocol landscape](research/protocol-landscape.md).

| Protocol | Status | Mode A (userspace) | Mode B (system) | Auth | Verified against | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| WireGuard | experimental | yes | no | static keys + optional PSK | Linux kernel WireGuard 5.15 (Docker) | [interop report](reports/interop-wireguard-2026-12.md); offline `crates/vpn-wireguard/tests/loopback_peer.rs` |
| OpenVPN | experimental (non-default feature `openvpn`; UDP only) | yes | no | client certificate | OpenVPN 2.6.23 (Docker) | [OpenVPN M2 interop](reports/interop-openvpn-m2-2026-12.md); [ADR 0006](adr/0006-openvpn-rust-native.md) |
| IPsec/IKEv2 | not started | no | no | — | — | [docs/research/protocol-landscape.md](research/protocol-landscape.md) |
| Fortinet IPsec | not started | no | no | — | — | [docs/research/protocol-landscape.md](research/protocol-landscape.md) |
| Fortinet SSL VPN | not started | no | no | — | — | [docs/research/protocol-landscape.md](research/protocol-landscape.md) |
| SSTP | not started | no | no | — | — | [docs/research/protocol-landscape.md](research/protocol-landscape.md) |
| L2TP/IPsec | not started | no | no | — | — | [docs/research/protocol-landscape.md](research/protocol-landscape.md) |
| AnyConnect (Cisco SSL VPN protocol) | not started | no | no | — | — | [docs/research/protocol-landscape.md](research/protocol-landscape.md) |

WireGuard interop has been checked against one peer implementation only (Linux kernel WireGuard 5.15); behaviour with other peers is unverified.

## Feature matrix (WireGuard)

| Feature | Status | Evidence |
| --- | --- | --- |
| TCP connect | verified | Offline: `tcp_echo_through_tunnel`, `bulk_4mib_through_tunnel`; live: `live_echo`, CLI proxy and `wireguard_tcp` example steps ([interop report](reports/interop-wireguard-2026-12.md)) |
| TCP listen | netstack-only, verified offline; not exposed in the `vpn_client` façade | `sixteen_concurrent_streams`, `half_open_syn_does_not_block_listener`, `accept_returns_after_shutdown` (`crates/vpn-netstack/tests/pipe_tcp.rs`) |
| Overlapping session CIDRs | verified on Linux | `live_overlapping_cidrs`: two peers share an inner endpoint; no cross-delivery ([M1 interop](reports/interop-wireguard-m1-2026-12.md)) |
| UDP sockets | verified on Linux | `live_udp_echo` and offline [packet pipe tests](../crates/vpn-netstack/tests/pipe_udp.rs) |
| Tunnel DNS | verified on Linux | A/AAAA, UDP and TCP fallback; no host DNS observed ([M1 interop](reports/interop-wireguard-m1-2026-12.md)) |
| IPv6 inner traffic | implemented, unverified live | Offline filter unit test `v6_src_dst`; live runs used IPv4 only |
| Multiple peers | not supported | `WireGuardConfig` has one `peer` |
| Session-level reconnect after drop | opt-in WireGuard, verified on Linux | `live_session_rebind`: fresh authenticated tunnel on the same session, old handles fail closed ([M1 interop](reports/interop-wireguard-m1-2026-12.md)) |
| Rekey | verified | `live_rekey_soak_200s`: handshake received 120.3 s after connect (> 115 s), plus VM `wg show wg0 latest-handshakes` advanced from 1796659457 to 1796659610 (153 s, ≥ 100 s) |
| Idle expiry and re-handshake | verified | `live_idle_545s`: `ConnectionExpired` at 540.0 s, fresh handshake on the next outbound packet at 560 s |
| Bulk transfer | verified | `live_bulk_verified`: 100 MiB each direction at MTU 1420 (34.01 s), MTU 1280 (29.68 s) and MTU 1280 under 1 % added loss (54.03 s), debug build |
| Backpressure with a stalled reader | verified | `live_stalled_reader`: a stalled stream did not block 30 echo round trips on a second stream |
| Proxy CLI | verified | `cli-proxy` step: loopback-only listener, `nc` round trip, SIGINT exit 0; offline `cli_rejects_non_loopback_listen` |
| Host network untouched | verified | `host-unchanged` step: routes, addresses, links, `/etc/resolv.conf` and tun devices identical before and after; client non-root |
| macOS / Windows | partial | M1 build, Clippy and offline tests pass in CI; live interop is unverified ([M1 report](reports/interop-wireguard-m1-2026-12.md)) |

## Feature matrix (OpenVPN)

Prototype scope from [ADR 0006](adr/0006-openvpn-rust-native.md). Verified against one server only (OpenVPN 2.6.23); behaviour with other servers is unverified.

| Feature | Status | Evidence |
| --- | --- | --- |
| Handshake (UDP, TLS 1.3 and TLS 1.2 with EMS, key method 2, push) | verified live on Linux | `live_smoke` on the default and the TLS 1.2-only server ([OpenVPN M2 interop](reports/interop-openvpn-m2-2026-12.md)) |
| TLS-EKM data keys, AES-256-GCM `DATA_V2` | verified live on Linux | `live_data`: ICMP echo through the tunnel, no server-side decrypt or replay errors |
| TCP connect through the session | verified live on Linux | `live_openvpn_echo`: one `VpnClient` session, one connect attempt, byte-for-byte echo |
| Exit notification on disconnect | verified live on Linux | `live_openvpn_echo` plus the server log; offline `closed_packet_channel_notifies_the_server` |
| Server certificate verification (CA chain, EKU serverAuth, optional common name, handshake signatures) | verified offline | `tls::tests::*`, `handshake_signed_by_another_key_is_rejected`, `tls12_server_without_ems_is_rejected` |
| Compression refusal | verified offline | `captured_compression_reply_is_refused` (push captured from a stock 2.6 server with `compress stub-v2`), `pushed_compression_is_rejected` |
| Full-tunnel push (`redirect-gateway`) | refused with `VpnError::Rejected` naming the option; only pushed routes are supported | `redirect_gateway_is_refused_with_a_clear_error` |
| Server refusals not retried (`AUTH_FAILED`, `HALT`, refused push); TLS alerts before the handshake completes are retried | verified offline | `auth_failed_is_terminal_and_sanitized`, `rejected_connect_is_not_retried`, `alert_before_server_authentication_is_retryable` |
| Ping and ping-restart | verified offline | `idle_tunnel_sends_pings`, `ping_restart_fires_under_busy_outbound_traffic` |
| UDP sockets and tunnel DNS through an OpenVPN session | implemented through the shared netstack, unverified live | — |
| TCP transport, tls-auth, tls-crypt, renegotiation (`reneg-sec`, default 3600 s ends the tunnel), PRF key derivation, other ciphers, username/password and challenge auth, `.ovpn`/TOML profiles, CLI, session rebinding, IPv6 inner traffic, Mode B | not supported | [ADR 0006](adr/0006-openvpn-rust-native.md) |
| macOS / Windows | build and offline tests only | CI; live interop unverified |


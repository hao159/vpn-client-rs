# Protocol matrix

Status values: `experimental` (implemented and tested; the API promise of each feature is set by [ADR 0009](adr/0009-versioning-and-releases.md)), `not started` (research only, no code). A cell says only what its evidence column supports. Live evidence: [initial interop](reports/interop-wireguard-2026-12.md), [M1 interop](reports/interop-wireguard-m1-2026-12.md) [OpenVPN M2 interop](reports/interop-openvpn-m2-2026-12.md) and [IKEv2/IPsec M3 interop](reports/interop-ipsec-m3-2026-12.md) and [WireGuard M6 interop](reports/interop-wireguard-m6-2026-12.md). Research: [protocol landscape](research/protocol-landscape.md).

| Protocol | Status | Mode A (userspace) | Mode B (system) | Auth | Verified against | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| WireGuard | experimental | yes | no | static keys + optional PSK | Linux kernel WireGuard 5.15, wireguard-go 0.0.20250522 and boringtun-cli 0.7.1 (Docker; boringtun shares the client's core) | [interop report](reports/interop-wireguard-2026-12.md), [M6 interop](reports/interop-wireguard-m6-2026-12.md); offline `crates/vpn-wireguard/tests/loopback_peer.rs` |
| OpenVPN | experimental (non-default feature `openvpn`; UDP only) | yes | no | client certificate | OpenVPN 2.6.23 (Docker) | [OpenVPN M2 interop](reports/interop-openvpn-m2-2026-12.md); [ADR 0006](adr/0006-openvpn-rust-native.md) |
| IPsec/IKEv2 | experimental (non-default feature `ipsec`; UDP-encapsulated ESP only) | yes | no | gateway certificate (ECDSA) + EAP-MSCHAPv2 | strongSwan 6.0.1 (Docker, kernel-libipsec) | [IKEv2/IPsec M3 interop](reports/interop-ipsec-m3-2026-12.md); [ADR 0007](adr/0007-ipsec-rust-native.md) |
| Fortinet IPsec | not started | no | no | — | — | [docs/research/protocol-landscape.md](research/protocol-landscape.md) |
| Fortinet SSL VPN | not started | no | no | — | — | [docs/research/protocol-landscape.md](research/protocol-landscape.md) |
| SSTP | not started | no | no | — | — | [docs/research/protocol-landscape.md](research/protocol-landscape.md) |
| L2TP/IPsec | not started | no | no | — | — | [docs/research/protocol-landscape.md](research/protocol-landscape.md) |
| AnyConnect (Cisco SSL VPN protocol) | not started | no | no | — | — | [docs/research/protocol-landscape.md](research/protocol-landscape.md) |

WireGuard interop has been checked on Linux against two independent peer implementations, Linux kernel WireGuard 5.15 and wireguard-go, plus boringtun-cli, which shares the client's core and so checks packaging only ([M6 interop](reports/interop-wireguard-m6-2026-12.md)). Behaviour with other peers is unverified.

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
| Session-level reconnect after drop | opt-in in the library (`connect_rebinding`), always on in the CLI daemon and `proxy --foreground`; verified on Linux | `live_session_rebind`: fresh authenticated tunnel on the same session, old handles fail closed ([M1 interop](reports/interop-wireguard-m1-2026-12.md)); the CLI path is unverified live |
| Rekey | verified | `live_rekey_soak_200s`: handshake received 120.3 s after connect (> 115 s), plus VM `wg show wg0 latest-handshakes` advanced from 1796659457 to 1796659610 (153 s, ≥ 100 s) |
| Idle expiry and re-handshake | verified | `live_idle_545s`: `ConnectionExpired` at 540.0 s, fresh handshake on the next outbound packet at 560 s |
| Bulk transfer | verified | `live_bulk_verified`: 100 MiB each direction at MTU 1420 (34.01 s), MTU 1280 (29.68 s) and MTU 1280 under 1 % added loss (54.03 s), debug build |
| Backpressure with a stalled reader | verified | `live_stalled_reader`: a stalled stream did not block 30 echo round trips on a second stream |
| Proxy CLI | verified | `cli-proxy` step: loopback-only listener, `nc` round trip, SIGINT exit 0; offline `cli_rejects_non_loopback_listen` |
| Host network untouched | verified | `host-unchanged` step: routes, addresses, links, `/etc/resolv.conf` and tun devices identical before and after; client non-root |
| macOS / Windows | live: TCP, UDP, DNS against a wireguard-go netstack peer on the same runner (loopback) | `live_echo`, `live_dropped_packets_low`, `live_stalled_reader` and `live_single_peer_udp_dns` pass, and the peer's handshake status file is checked, on macos-26 and windows-2025 ([interop-desktop run 48540613579](https://github.com/hao159/vpn-client-rs/actions/runs/48540613579)); a wrong peer key fails the job. Loopback does not exercise a real network path, NAT or MTU. Build, Clippy and offline tests pass in CI ([M1 report](reports/interop-wireguard-m1-2026-12.md)) |

## Feature matrix (IPsec/IKEv2)

Prototype scope from [ADR 0007](adr/0007-ipsec-rust-native.md). It has been verified against one gateway only (strongSwan 6.0.1, which forces UDP encapsulation). Behaviour with other gateways is unverified.

| Feature | Status | Evidence |
| --- | --- | --- |
| IKEv2 handshake (AES-GCM, PRF HMAC-SHA2, ECP-256/X25519/ECP-384), gateway ECDSA certificate, EAP-MSCHAPv2, assigned IPv4 address and DNS | verified live on Linux | `live_ipsec_handshake` ([IKEv2/IPsec M3 interop](reports/interop-ipsec-m3-2026-12.md)) |
| COOKIE and INVALID_KE retries | verified live on Linux | `live_ipsec_retry`: one COOKIE, then a retry with ECP-384 |
| AES-GCM ESP in UDP (RFC 4303, RFC 3948) | verified live on Linux | `live_ipsec_data`: ICMP echo, the gateway's `ipsec0` counters grew, no gateway ESP errors |
| TCP connect through the session | verified live on Linux | `live_ipsec_echo`: one `VpnClient` session, one connect attempt, byte-for-byte echo |
| DELETE on disconnect | verified live on Linux | every live case: the gateway logged the DELETE and no SA was left; offline `exit_sends_exactly_one_delete_on_both_paths` |
| Key schedule | verified against a strongSwan capture | `strongswan_capture_reproduces_every_key` |
| Gateway verifier (CA chain, EKU, identity bound to IDr and the certificate, RFC 7427 ECDSA signatures) | verified offline | `verifier::tests::*` |
| Credential firewall (no EAP response before the gateway authenticates) and EAP binding | verified offline | `no_eap_leaves_before_the_gateway_authenticates`, `forged_reply_failing_auth_is_followed_by_a_genuine_one`, `eap_success_before_the_authenticator_is_refused` |
| Gateway refusals after authentication not retried; unauthenticated refusals and timeouts retried | verified offline | `authenticated_failures_are_rejected`, `spoofed_refusal_does_not_stop_the_genuine_reply` |
| Liveness checks, NAT keepalives, replay window | verified offline | `silent_gateway_is_declared_lost_after_the_retransmits`, `keepalive_after_idle_outbound`, `replays_and_foreign_spis_are_dropped` |
| Forcing UDP encapsulation through NAT detection | implemented, not proven | the lab gateway forces encapsulation on its own |
| UDP sockets and tunnel DNS through an IPsec session | implemented through the shared netstack, unverified live | — |
| Session rebinding (`connect_rebinding`): a lost tunnel (liveness failure, gateway DELETE of the SA in use) reconnects on the same session with a new IKE SA; a reconnect with another address or routes ends the session | verified offline, unverified live | `a_lost_tunnel_rebinds_with_a_new_generation`, `a_rebind_with_another_address_fails_the_session` (`crates/vpn-ipsec/src/engine/tests.rs`) |
| Gateway-initiated rekeys, answered as responder: CHILD SA with and without PFS (ECP-256, X25519, ECP-384) and IKE SA (same PRF, new SPIs, message ids from 0, the gateway becomes original initiator); the new inbound SA is installed before the response, outbound moves on the gateway's DELETE or its first packet on the new SA, the old inbound SA receives until 5 s after its DELETE; an unacceptable proposal is refused (`NO_PROPOSAL_CHOSEN`, `INVALID_KE_PAYLOAD`, `CHILD_SA_NOT_FOUND`, `TEMPORARY_FAILURE`) and the current SA carries on | verified offline, unverified live | `gateway_child_rekey_with_and_without_pfs_moves_traffic_to_the_new_sa`, `gateway_ike_rekey_then_a_child_rekey_on_the_new_ike_sa`, `the_old_child_sa_receives_until_five_seconds_after_its_delete`, `unacceptable_rekey_requests_are_refused_and_the_tunnel_stays`, `a_gateway_ike_rekey_during_a_liveness_check_does_not_lose_the_tunnel` (`crates/vpn-ipsec/src/driver/tests.rs`); key derivation `child_keys_put_the_pfs_secret_before_the_nonces`, `rekeyed_ike_sa_seeds_from_the_old_sk_d` |
| Client-initiated rekeys, IKE fragmentation, MODP groups, AES-CBC/CTR, RSA signatures, client certificates, PSK, EAP-TLS/TTLS, raw ESP, MOBIKE, IPv6 inner traffic, traffic selector protocol and port limits, profiles and CLI, Mode B | not supported | [ADR 0007](adr/0007-ipsec-rust-native.md) |
| macOS / Windows | build and offline tests only | CI; live interop unverified |

## Feature matrix (OpenVPN)

Prototype scope from [ADR 0006](adr/0006-openvpn-rust-native.md). Verified against one server only (OpenVPN 2.6.23); behaviour with other servers is unverified.

| Feature | Status | Evidence |
| --- | --- | --- |
| Handshake (UDP, TLS 1.3 and TLS 1.2 with EMS, key method 2, push) | verified live on Linux | `live_smoke` on the default and the TLS 1.2-only server ([OpenVPN M2 interop](reports/interop-openvpn-m2-2026-12.md)) |
| TLS-EKM data keys, AES-256-GCM `DATA_V2` | verified live on Linux | `live_data`: ICMP echo through the tunnel, no server-side decrypt or replay errors |
| TCP connect through the session | verified live on Linux | `live_openvpn_echo`: one `VpnClient` session, one connect attempt, byte-for-byte echo |
| Exit notification on disconnect | verified live on Linux | `live_openvpn_echo` plus the server log; offline `closed_packet_channel_notifies_the_server` |
| Server certificate verification (CA chain, EKU serverAuth, optional common name, handshake signatures) | verified offline | `tls::tests::*`, `handshake_signed_by_another_key_is_refused_and_retryable`, `tls12_server_without_ems_is_refused_and_retryable` |
| Compression refusal | verified offline | `captured_compression_reply_is_refused` (push captured from a stock 2.6 server with `compress stub-v2`), `pushed_compression_is_rejected` |
| Full-tunnel push (`redirect-gateway`) | refused with `VpnError::Rejected` naming the option; only pushed routes are supported | `redirect_gateway_is_refused_with_a_clear_error` |
| Server refusals not retried (`AUTH_FAILED`, `HALT`, refused push); every TLS failure before the handshake completes (alert, refused ServerHello or certificate) is retried | verified offline | `auth_failed_is_terminal_and_sanitized`, `rejected_connect_is_not_retried`, `alert_before_server_authentication_is_retryable`, `server_from_other_ca_is_refused_and_retryable` |
| Ping and ping-restart | verified offline | `idle_tunnel_sends_pings`, `ping_restart_fires_under_busy_outbound_traffic` |
| UDP sockets and tunnel DNS through an OpenVPN session | implemented through the shared netstack, unverified live | — |
| Session rebinding (`connect_rebinding`): a lost tunnel (`ping-restart`, server exit notification) reconnects on the same session; a reconnect with another address or routes ends the session | verified offline, unverified live | `a_lost_tunnel_rebinds_with_a_new_generation`, `a_rebind_with_another_address_fails_the_session` (`crates/vpn-openvpn/src/engine/tests.rs`) |
| Renegotiation (`SOFT_RESET_V1`) started by the server or by the client (`reneg_sec`, default 3600 s, counted from each key's establishment; packet ids at `0xFF000000`): key ids 1..7 wrapping to 1, the old key accepted inbound until `tran-window` (3600 s), sending moved to the new key `min(hand-window, reneg-sec/2)` after the start or at the first packet on it. A renegotiation not done within `hand-window` (60 s) is retried; the old key keeps working until it expires, then the tunnel ends with `TunnelLost` and a rebinding session reconnects | verified offline, unverified live | `server_started_renegotiation_replaces_the_key`, `client_starts_a_renegotiation_when_reneg_sec_elapses`, `eight_renegotiations_wrap_the_key_id_from_seven_to_one`, `simultaneous_starts_merge_into_one_key`, `failed_renegotiation_keeps_the_old_key_until_it_expires` (`crates/vpn-openvpn/src/control/tests.rs`); `server_renegotiation_moves_traffic_to_the_new_key`, `an_unanswered_renegotiation_expires_the_key_and_the_session_rebinds` (`crates/vpn-openvpn/src/engine/tests.rs`) |
| tls-crypt (v1) and tls-auth (`key-direction 1`, `auth` SHA1, SHA256 or SHA512) from an "OpenVPN Static key V1" file (`OpenVpnConfig::control_auth`): every control packet of every key id is wrapped, with one packet id sequence and one 64-packet replay window per session; a packet that fails authentication or replay is dropped and counted before the reliability layer and TLS, and a key or direction mismatch fails the connect with a retryable handshake timeout | verified offline against openvpn's unit-test vectors and an independent server-side wrapping; unverified live | `tls_crypt_wrap_matches_the_upstream_client_reset`, `tls_crypt_seal_matches_the_upstream_dynamic_key_vector`, `tls_auth_wrap_matches_the_upstream_client_reset`, `tls_auth_unwraps_independent_server_vectors_per_digest` (`crates/vpn-openvpn/src/control_auth.rs`); `handshake_and_renegotiations_share_one_packet_id_sequence`, `forged_resets_without_the_static_key_are_dropped`, `tampered_datagrams_reach_neither_the_replay_window_nor_the_reliability_layer`, `mismatched_wrapping_times_out_the_handshake` (`crates/vpn-openvpn/src/control/tests/wrap.rs`); `tls_crypt_and_tls_auth_tunnels_carry_traffic`, `wrong_tls_auth_key_direction_times_out_the_connect` (`crates/vpn-openvpn/src/engine/tests.rs`) |
| TCP transport, tls-crypt-v2, dynamic tls-crypt (`IV_PROTO` bit 9), tls-auth without a key direction, PRF key derivation, other ciphers, username/password and challenge auth, `.ovpn`/TOML profiles, CLI, IPv6 inner traffic, Mode B | not supported | [ADR 0006](adr/0006-openvpn-rust-native.md) |
| macOS / Windows | build and offline tests only | CI; live interop unverified |


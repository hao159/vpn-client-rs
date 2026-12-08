# Security model

Scope: the code in this repository at version 0.1.0 (unreleased). Every mitigation names the test that verifies it, or says `unverified`. Test names are functions in `crates/*/src` (unit tests) or `crates/*/tests`. This document lists what has been checked; it does not certify the library for production use.

## Assets

- **Keys:** the WireGuard private key and optional preshared key, read from key files referenced by a profile; boringtun's derived session keys. OpenVPN (experimental feature `openvpn`): the client private key passed in `OpenVpnConfig`, the TLS session and the 256-byte TLS-EKM data-channel key block.
- **Tunnel traffic:** plaintext inner IP packets inside the process, including session TCP, UDP and DNS data.
- **Profiles:** TOML files that hold the peer endpoint, public key, allowed IPs and paths to key files (never keys inline).

## Trust boundaries

| Boundary | Trusted side | Untrusted / less trusted side | Notes |
| --- | --- | --- | --- |
| Application ↔ library | Application code | — | The library runs in the application's address space; anything that can read process memory can read keys and plaintext. |
| Library ↔ OS UDP | Library | Network between host and peer | Only WireGuard-encrypted datagrams cross this boundary; the endpoint name is resolved by the OS resolver. OpenVPN control packets are not authenticated before TLS (no tls-auth/tls-crypt); see the threats below. |
| Tunnel ↔ peer | Library | Peer and anything routed behind it | Decrypted inbound packets are parsed by the allowed-IPs filter and smoltcp; a hostile authenticated peer can send arbitrary inner packets. |
| Loopback proxy ↔ local users | `vpn-client proxy` process | Every local process and browser page on the host | The proxy listener has no authentication. |

## Threats and mitigations

| Threat | Mitigation | Verified by |
| --- | --- | --- |
| Spoofed inner source address from the peer | Inbound packets whose inner source is outside the peer's allowed IPs are dropped and counted; outbound packets to destinations outside allowed IPs are dropped | `allowed_checks_membership`, `v4_src_dst`, `v6_src_dst` (`crates/vpn-wireguard/src/filter.rs`) |
| Malformed or truncated packets | `is_plausible_ip_packet` (length 20..=MTU, version 4 or 6), filter header parsing returns `None` on short input, smoltcp parses the rest; key decoding rejects wrong lengths and bad base64 | `short_packet_rejected`, `unknown_version_rejected`, `ipv6_length_rules`, `over_mtu_rejected`, `ipv4_header_accepted`, `truncated_packet_is_none`, `malformed_inbound_ignored`, `rejects_31_bytes`, `rejects_non_base64` |
| Unbounded memory growth | Bounded packet channels (1024 per direction by default), bounded event channel (64), drop-and-count when full, `max_sockets` (256), finite ephemeral port range, `LISTEN_BACKLOG` = 16, proxy `--max-connections` (default 64) | `channel_is_bounded`, `packet_channel_is_bounded`, `backpressure_times_out`, `allocates_all_16384_then_fails`, `socket_reuse`, `cli_rejects_out_of_range_max_connections`; inbound flood: `timers_survive_inbound_flood` |
| DNS leak | `Session::resolve` uses only configured session DNS servers, with TCP fallback through the same session. The outer WireGuard endpoint may still be resolved by the OS. | [M1 interop](reports/interop-wireguard-m1-2026-12.md): client trace with numeric endpoints and peer-side UDP/TCP counts |
| Traffic fallback to the direct network | Session TCP, UDP and DNS use the session netstack; there is no direct-network fallback. Opt-in rebinding fences old sockets and in-flight lookups before a replacement is admitted. | [M1 interop](reports/interop-wireguard-m1-2026-12.md): unchanged host snapshot, traced DNS and stale-handle closure; no general syscall audit for other traffic |
| LAN exposure of the proxy | `proxy::ensure_loopback` refuses non-loopback `--listen` addresses | `ensure_loopback_accepts_loopback`, `ensure_loopback_rejects_other`, `cli_rejects_non_loopback_listen` |
| Local processes and browser pages connecting to the loopback proxy | Unmitigated: the proxy has no authentication; any local user or a browser page able to reach `127.0.0.1:<port>` can relay through the tunnel. Known limit | unverified |
| Inbound listener exposure | `tcp_listen` is not exposed in the `vpn_client` façade; it exists only in `vpn-netstack` (netstack-only, used by tests). The library does not accept inbound connections from the tunnel | `sixteen_concurrent_streams`, `half_open_syn_does_not_block_listener`, `accept_returns_after_shutdown` (`crates/vpn-netstack/tests/pipe_tcp.rs`) |
| Predictable TCP initial sequence numbers and ports | smoltcp `Config::random_seed` is seeded from `getrandom`; the ephemeral port allocator starts at a random offset | `two_stacks_use_different_isn`, `random_start_in_range` |
| Secrets in arguments, logs and errors | Keys only from files (inline keys rejected); `PrivateKey`/`PresharedKey` and `ConnectConfig` have redacted `Debug`; TOML parse errors report a span, not the source text; errors never contain key material | `profile_rejects_inline_key`, `private_key_debug_redacted`, `connect_config_debug_redacts`, `profile_parse_error_does_not_echo_source`, `errors_never_contain_key_material` |
| Key file tampering or disclosure | Unix: key and PSK files must be regular files (opened, then `fstat`ed), not symlinks, with no group/other bits (0600); profile directory must not be group/other writable. Windows: permissions are not checked | `profile_rejects_world_readable_key`, `profile_rejects_world_readable_psk`, `profile_rejects_symlinked_key`, `profile_rejects_fifo_key`, `profile_rejects_group_writable_dir`; Windows: unverified |
| Peer unreachable or ICMP errors kill the session | ICMP-driven UDP errors are transient; the driver keeps running and WireGuard's own expiry decides. Side effect: a dead network leaves the session `Connected` until expiry | `message_too_long_is_transient`, `other_io_errors_end_the_driver`, `peer_restart_recovers` |
| OpenVPN server impersonation | Hand-written server certificate verifier: chain to the configured CA only (never the system store), EKU serverAuth required, CA-flagged leaves rejected, optional exact common name, handshake signatures checked with ring; TLS 1.2 requires Extended Master Secret; no session resumption | `valid_server_is_accepted`, `client_certificate_as_server_is_rejected`, `certificate_without_eku_is_rejected`, `ca_flagged_leaf_is_rejected`, `other_ca_is_rejected`, `expired_certificate_is_rejected`, `common_name_mismatch_is_rejected`, `handshake_signed_by_another_key_is_rejected`, `tls12_server_without_ems_is_rejected`, `server_from_other_ca_is_rejected` |
| OpenVPN compression (VORACLE), weakened keys and silent traffic loss | Any pushed `comp-lzo` or `compress`, a cipher other than AES-256-GCM, a push without TLS-EKM, or `redirect-gateway` (full tunnel, not supported) fails the connect with `VpnError::Rejected`, never retried | `captured_compression_reply_is_refused`, `pushed_compression_is_rejected`, `refusals_and_invalid_values`, `redirect_gateway_is_refused_with_a_clear_error`, `rejected_connect_is_not_retried` |
| Spoofed OpenVPN control packets | Partly mitigated: the server session id is pinned only from a reset that is message 0 and acknowledges our own reset (so a blind spoofer, who cannot know our random session id, cannot win the pin); packets from other sessions or acknowledging another session are dropped and counted. Without tls-auth/tls-crypt, an on-path or spoofing attacker who learns the session id can still end the tunnel (for example with `SOFT_RESET_V1`). Known limit. A TLS alert received before the handshake completes is unauthenticated, so it fails the attempt as a retryable handshake error rather than a terminal `Rejected` | `foreign_sessions_are_dropped_silently`, `soft_reset_on_pinned_session_names_the_renegotiation_limit`, `first_packet_must_be_a_server_reset`, `alert_before_server_authentication_is_retryable`, `alert_after_the_handshake_stays_terminal` |
| Replayed or forged OpenVPN data packets | Key id, peer id and packet id checked first; the 64-packet / 15 s replay window advances only after AEAD verification; packet ids never wrap | `forged_high_id_does_not_advance_the_window`, `replay_and_too_old_are_rejected`, `header_checks`, `packet_id_exhaustion_fails_before_wrap` |
| OpenVPN secrets or hostile text in logs and errors | Pushed option values are never logged (names only); server reasons are reduced to printable ASCII, at most 128 bytes; control messages over 4 KiB fail closed; `ClientKey` and `ConnectConfig::OpenVpn` have redacted `Debug` | `auth_token_value_never_logged`, `auth_failed_is_terminal_and_sanitized`, `oversized_control_message_fails_closed`, `key_debug_is_redacted` |
| Custom cryptography bugs | No custom crypto: the Noise handshake and transport crypto come from boringtun 0.7.1 (ring, x25519-dalek); OpenVPN uses rustls (ring provider) for TLS and EKM and ring for AES-256-GCM; only the OpenVPN packet framing is written here | unverified (dependency choices, ADR 0002 and ADR 0006); OpenVPN framing verified live ([OpenVPN M2 interop](reports/interop-openvpn-m2-2026-12.md)) |

## Zeroization

- **Wiped:** configuration-layer keys are held in `secrecy`/`Zeroizing` wrappers until they are handed to boringtun, and their `Debug` output is redacted.
- **Not wiped:** the boringtun preshared key (a `Copy` array), boringtun session keys, copies made by the compiler, swap and core dumps.
- **OpenVPN:** the client key PEM (`ClientKey`), the key method 2 randoms and the exported EKM block are zeroized on drop; copies inside rustls and ring (the parsed private key, TLS secrets, AES key schedules) are not.
- **Out of scope:** an attacker who can read process memory.

## Needs independent review before production

- boringtun integration: receiver index handling, the timer driver (250 ms tick, overdue handling under load), handshake resend and expiry behaviour.
- smoltcp exposure to hostile peers: an authenticated peer can send arbitrary TCP/IP packets to the in-process stack.
- Profile parsing: TOML parsing, path resolution relative to the profile directory, and the file permission checks.
- The loopback proxy: no authentication, concurrency limit only.
- OpenVPN: the hand-written server certificate verifier (`crates/vpn-openvpn/src/tls.rs`), the wire, push and key method parsers (not fuzzed), and the unauthenticated control channel.

## Reporting

See [SECURITY.md](../SECURITY.md).

# Security model

Scope: the code in this repository at version 0.1.0 (unreleased). Every mitigation names the test that verifies it, or says `unverified`. Test names are functions in `crates/*/src` (unit tests) or `crates/*/tests`. This document lists what has been checked; it does not certify the library for production use.

## Assets

- **Keys:** the WireGuard private key and optional preshared key, read from key files referenced by a profile; boringtun's derived session keys.
- **Tunnel traffic:** plaintext inner IP packets inside the process, and the TCP payloads applications send through `Session::tcp_connect`.
- **Profiles:** TOML files that hold the peer endpoint, public key, allowed IPs and paths to key files (never keys inline).

## Trust boundaries

| Boundary | Trusted side | Untrusted / less trusted side | Notes |
| --- | --- | --- | --- |
| Application ↔ library | Application code | — | The library runs in the application's address space; anything that can read process memory can read keys and plaintext. |
| Library ↔ OS UDP | Library | Network between host and peer | Only WireGuard-encrypted datagrams cross this boundary; the endpoint name is resolved by the OS resolver. |
| Tunnel ↔ peer | Library | Peer and anything routed behind it | Decrypted inbound packets are parsed by the allowed-IPs filter and smoltcp; a hostile authenticated peer can send arbitrary inner packets. |
| Loopback proxy ↔ local users | `vpn-client proxy` process | Every local process and browser page on the host | The proxy listener has no authentication. |

## Threats and mitigations

| Threat | Mitigation | Verified by |
| --- | --- | --- |
| Spoofed inner source address from the peer | Inbound packets whose inner source is outside the peer's allowed IPs are dropped and counted; outbound packets to destinations outside allowed IPs are dropped | `allowed_checks_membership`, `v4_src_dst`, `v6_src_dst` (`crates/vpn-wireguard/src/filter.rs`) |
| Malformed or truncated packets | `is_plausible_ip_packet` (length 20..=MTU, version 4 or 6), filter header parsing returns `None` on short input, smoltcp parses the rest; key decoding rejects wrong lengths and bad base64 | `short_packet_rejected`, `unknown_version_rejected`, `ipv6_length_rules`, `over_mtu_rejected`, `ipv4_header_accepted`, `truncated_packet_is_none`, `malformed_inbound_ignored`, `rejects_31_bytes`, `rejects_non_base64` |
| Unbounded memory growth | Bounded packet channels (1024 per direction by default), bounded event channel (64), drop-and-count when full, `max_sockets` (256), finite ephemeral port range, `LISTEN_BACKLOG` = 16, proxy `--max-connections` (default 64) | `channel_is_bounded`, `packet_channel_is_bounded`, `backpressure_times_out`, `allocates_all_16384_then_fails`, `socket_reuse`, `cli_rejects_out_of_range_max_connections`; inbound flood: `timers_survive_inbound_flood` |
| DNS leak | No tunnel DNS is implemented; `tcp_connect` takes a `SocketAddr`, so destinations are IP-only and no name is resolved for tunnel traffic. Only the peer endpoint is resolved, by the OS resolver, outside the tunnel | unverified (design property; DNS servers in a profile are carried in `TunnelConfig` but never used) |
| Traffic fallback to the direct network | The API has no direct-network fallback: `Session::tcp_connect` only goes through the session's netstack; a failed or disconnected session returns an error | unverified for fallback (no dedicated test); host isolation verified live: dev-host routes, addresses, links, `/etc/resolv.conf` and tun devices identical before and after the full run, client non-root ([interop report](reports/interop-wireguard-2026-12.md), Host isolation) |
| LAN exposure of the proxy | `proxy::ensure_loopback` refuses non-loopback `--listen` addresses | `ensure_loopback_accepts_loopback`, `ensure_loopback_rejects_other`, `cli_rejects_non_loopback_listen` |
| Local processes and browser pages connecting to the loopback proxy | Unmitigated: the proxy has no authentication; any local user or a browser page able to reach `127.0.0.1:<port>` can relay through the tunnel. Known limit | unverified |
| Inbound listener exposure | `tcp_listen` is not exposed in the `vpn_client` façade; it exists only in `vpn-netstack` (netstack-only, used by tests). The library does not accept inbound connections from the tunnel | `sixteen_concurrent_streams`, `half_open_syn_does_not_block_listener`, `accept_returns_after_shutdown` (`crates/vpn-netstack/tests/pipe_tcp.rs`) |
| Predictable TCP initial sequence numbers and ports | smoltcp `Config::random_seed` is seeded from `getrandom`; the ephemeral port allocator starts at a random offset | `two_stacks_use_different_isn`, `random_start_in_range` |
| Secrets in arguments, logs and errors | Keys only from files (inline keys rejected); `PrivateKey`/`PresharedKey` and `ConnectConfig` have redacted `Debug`; TOML parse errors report a span, not the source text; errors never contain key material | `profile_rejects_inline_key`, `private_key_debug_redacted`, `connect_config_debug_redacts`, `profile_parse_error_does_not_echo_source`, `errors_never_contain_key_material` |
| Key file tampering or disclosure | Unix: key and PSK files must be regular files (opened, then `fstat`ed), not symlinks, with no group/other bits (0600); profile directory must not be group/other writable. Windows: permissions are not checked | `profile_rejects_world_readable_key`, `profile_rejects_world_readable_psk`, `profile_rejects_symlinked_key`, `profile_rejects_fifo_key`, `profile_rejects_group_writable_dir`; Windows: unverified |
| Peer unreachable or ICMP errors kill the session | ICMP-driven UDP errors are transient; the driver keeps running and WireGuard's own expiry decides. Side effect: a dead network leaves the session `Connected` until expiry | `message_too_long_is_transient`, `other_io_errors_end_the_driver`, `peer_restart_recovers` |
| Custom cryptography bugs | No custom crypto: the Noise handshake and transport crypto come from boringtun 0.7.1 (ring, x25519-dalek) | unverified (dependency choice, ADR 0002) |

## Zeroization

- **Wiped:** configuration-layer keys are held in `secrecy`/`Zeroizing` wrappers until they are handed to boringtun, and their `Debug` output is redacted.
- **Not wiped:** the boringtun preshared key (a `Copy` array), boringtun session keys, copies made by the compiler, swap and core dumps.
- **Out of scope:** an attacker who can read process memory.

## Needs independent review before production

- boringtun integration: receiver index handling, the timer driver (250 ms tick, overdue handling under load), handshake resend and expiry behaviour.
- smoltcp exposure to hostile peers: an authenticated peer can send arbitrary TCP/IP packets to the in-process stack.
- Profile parsing: TOML parsing, path resolution relative to the profile directory, and the file permission checks.
- The loopback proxy: no authentication, concurrency limit only.

## Reporting

See [SECURITY.md](../SECURITY.md).

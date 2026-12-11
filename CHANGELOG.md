# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `vpn-core`: `VpnEngine` contract (`EngineContext`, `EstablishedTunnel`), `Capabilities` and `OperatingMode`, `TunnelSession` lifecycle with retry/backoff for the initial connect, parent cancellation and shutdown timeout, `SessionState` and `SessionEvent`, bounded IP packet channel, and a `MockEngine` behind the `mock` feature.
- `vpn-netstack`: userspace TCP/IP stack on smoltcp driven by a Tokio task; `TcpStream` with `AsyncRead`/`AsyncWrite`, `TcpListener` with a backlog of 16, randomized ISN seed and ephemeral port start, socket limit and drop counters.
- `vpn-wireguard`: userspace WireGuard engine on boringtun 0.7.1 (static keys, optional preshared key, persistent keepalive, IPv4 and IPv6 inner traffic), allowed-IPs filtering in both directions, transient handling of ICMP-driven UDP errors, key types with redacted `Debug`.
- `vpn-client-rs` (`vpn_client`): `VpnClient` and `Session` façade, `ConnectConfig` with redacted `Debug`, TOML profiles with keys in separate permission-checked files, `protocols()` registry of compiled-in engines, examples `wireguard_tcp`, `tcp_proxy` and `multi_session`.
- `vpn-cli`: `vpn-client` binary with `profiles list` and a loopback-only `proxy` subcommand.
- `vpn-cli`: `connect`, `status [--json]` and `disconnect --profile|--all [--stop]` for WireGuard profiles, backed by a per-user daemon (`vpn-client daemon`, started on demand) with a same-user control channel ([ADR 0010](docs/adr/0010-cli-control-daemon.md)). `status --json` carries `schema_version` 1. Exit codes: 0 success, 1 runtime error, 2 usage or profile error.
- User guide in `docs/guide/` (install, profiles, CLI, library, troubleshooting), examples `udp_dns`, `session_events` and `prompter`, and a CI `docs` job that builds rustdoc with warnings denied and checks the guide's relative links.
- `vpn-ipsec`: the client answers the rekeys an IKEv2 gateway starts, so a session against a default strongSwan gateway no longer ends at its first CHILD SA rekey (54 to 60 min) or IKE SA rekey (3 h 36 min to 4 h); verified offline, the live check is pending. CHILD SA rekeys are accepted with and without PFS and IKE SA rekeys with the same PRF; the old SAs stay until the gateway deletes them. A rekey the client cannot accept is refused and the current SA carries on; before, the first gateway rekey ended the tunnel. New fuzz target `ike_create_child_sa`.
- ADR 0011 (Proposed): production OpenVPN and IPsec for M7, with amendments to ADRs 0005, 0006, 0007 and 0010.
- ADR 0010 (Accepted): the CLI control daemon, its same-user trust boundary and the CLI's stability contract; ADR 0009 amended for the CLI and the `platform` helpers. The security model gains a control-daemon section, and the memory report a daemon RSS row.
- Research notes, ADRs 0001–0005, architecture, protocol matrix, security model, roadmap, live interop and final engineering reports, CI workflow and `cargo deny` configuration.

### Changed

- `vpn-openvpn`: OpenVPN sessions survive renegotiation. A server `SOFT_RESET_V1` no longer ends the tunnel; the client answers it, starts its own when the new `OpenVpnConfig::reneg_sec` passes (default `DEFAULT_RENEG_SEC`, 3600 s; zero disables) or its packet ids reach `0xFF000000`, and moves traffic to the new key without loss. A failed renegotiation keeps the old key until it expires (`tran-window`, 3600 s), then the tunnel ends with `TunnelLost` and a rebinding session reconnects. **Breaking** for the experimental `openvpn` feature: `OpenVpnConfig` gains the public field `reneg_sec` (whole seconds, at most `u32::MAX`), so struct literals must set it.
- `vpn-client-rs`: `VpnClient::connect_rebinding` accepts OpenVPN and IPsec configurations as well as WireGuard. A lost OpenVPN tunnel (`ping-restart`, server exit notification) or IPsec tunnel (liveness failure, gateway DELETE of the SA in use) reconnects on the same `Session`; a reconnect that negotiates another address or routes ends the session as `Failed`. Fortinet SSL VPN and mock configurations still return `Unsupported`; the new `ConnectConfig::supports_rebinding()` says which configurations it accepts.
- `vpn-core`: a managed rebind that ends because the user dismissed a prompt now ends the session as `Failed` with a `SessionEvent::Warning` naming the reason, instead of `Disconnected` with no reason. A rebind interrupted by a disconnect still ends `Disconnected`.
- `vpn-cli`: the daemon and `proxy --foreground` connect with session rebinding for every protocol that supports it. WireGuard sessions in the CLI now replace an expired tunnel with a fresh one and a fresh network stack instead of re-handshaking inside the old one; connections open at the expiry are closed. A session stays in `status` while it reconnects and leaves it only when it fails or disconnects.
- `vpn-client-rs`: `Session::resolve` resends a DNS query that gets no answer within its 1 s exchange, up to three tries per server and family, inside the same 5 s deadline. One lost datagram no longer drops a family from the answer; a server that never answers now fails a lookup in about 3 s instead of 1 s.
- `vpn-cli`: `proxy` now holds its session and listener in the daemon; the listener closes when the `proxy` command exits, and a profile it connected is disconnected then. `proxy --foreground` keeps the previous standalone behaviour. A profile name never runs two sessions at once, in the daemon or a foreground proxy, from whichever profiles directory it is loaded; the rule is per profile, not per key. `--profile` refuses a name outside `[A-Za-z0-9_-]{1,64}` as a usage error before any daemon contact. A daemon whose runtime directory is replaced by another daemon's drops its sessions and exits.

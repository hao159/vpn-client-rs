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
- ADR 0011 (Proposed): production OpenVPN and IPsec for M7, with amendments to ADRs 0005, 0006, 0007 and 0010.
- ADR 0010 (Accepted): the CLI control daemon, its same-user trust boundary and the CLI's stability contract; ADR 0009 amended for the CLI and the `platform` helpers. The security model gains a control-daemon section, and the memory report a daemon RSS row.
- Research notes, ADRs 0001–0005, architecture, protocol matrix, security model, roadmap, live interop and final engineering reports, CI workflow and `cargo deny` configuration.

### Changed

- `vpn-client-rs`: `Session::resolve` resends a DNS query that gets no answer within its 1 s exchange, up to three tries per server and family, inside the same 5 s deadline. One lost datagram no longer drops a family from the answer; a server that never answers now fails a lookup in about 3 s instead of 1 s.
- `vpn-cli`: `proxy` now holds its session and listener in the daemon; the listener closes when the `proxy` command exits, and a profile it connected is disconnected then. `proxy --foreground` keeps the previous standalone behaviour. A profile name never runs two sessions at once, in the daemon or a foreground proxy, from whichever profiles directory it is loaded; the rule is per profile, not per key. `--profile` refuses a name outside `[A-Za-z0-9_-]{1,64}` as a usage error before any daemon contact. A daemon whose runtime directory is replaced by another daemon's drops its sessions and exits.

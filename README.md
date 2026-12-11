# vpn-client-rs

vpn-client-rs is a Rust library for opening isolated VPN sessions inside an application process. Each session has its own tunnel and userspace TCP/IP stack (smoltcp): applications use TCP, UDP and tunnel DNS without a TUN device or changes to the host's interfaces, routes or DNS settings. A command-line client, `vpn-client`, connects WireGuard profiles through a per-user daemon and relays loopback TCP connections into a tunnel.

## Status

Experimental. Nothing is released (version 0.1.0, `publish = false`).

- **WireGuard** (default feature): verified live on Linux against Linux kernel WireGuard 5.15, including UDP, tunnel DNS, overlapping sessions and opt-in rebinding ([interop report](docs/reports/interop-wireguard-2026-12.md), [M1 interop](docs/reports/interop-wireguard-m1-2026-12.md)), and against wireguard-go on the same matrix ([M6 interop](docs/reports/interop-wireguard-m6-2026-12.md)). On macOS and Windows, TCP, UDP and DNS pass in CI against a wireguard-go peer on the same runner, over loopback only.
- **OpenVPN** (`openvpn`) and **IKEv2/IPsec** (`ipsec`): experimental prototypes behind non-default features, each verified live against one server on Linux (handshake and TCP echo). Fortinet SSL VPN (`fortissl`) is experimental and unverified against a gateway; SSTP, L2TP/IPsec and AnyConnect are not started.
- **CLI**: WireGuard profiles only.

[PROTOCOL_MATRIX](docs/PROTOCOL_MATRIX.md) has the per-feature status with evidence, and [SECURITY_MODEL](docs/SECURITY_MODEL.md) the threat model and known limits.

## Quick start

Requires Rust 1.100+ and a C compiler ([install.md](docs/guide/install.md)). Put a WireGuard profile `corp.toml` and its key file in `~/.config/vpn-client/profiles/` ([profiles.md](docs/guide/profiles.md)), then:

```sh
cargo build --release --locked -p vpn-cli
export PATH="$PWD/target/release:$PATH"
vpn-client profiles list
vpn-client connect --profile corp
vpn-client proxy --profile corp --listen 127.0.0.1:8080 --remote 10.99.0.1:80   # Ctrl-C to stop
vpn-client status --json
vpn-client disconnect --all --stop
```

From Rust, see [`wireguard_tcp.rs`](crates/vpn-client/examples/wireguard_tcp.rs) and [library.md](docs/guide/library.md).

## Documentation

- [Guide](docs/guide/README.md): [install](docs/guide/install.md), [profiles](docs/guide/profiles.md), [CLI](docs/guide/cli.md), [library](docs/guide/library.md), [troubleshooting](docs/guide/troubleshooting.md).
- API reference: `cargo doc --workspace --all-features --no-deps --open`.
- Design: [ARCHITECTURE](docs/ARCHITECTURE.md), [ADRs](docs/adr/), [ROADMAP](docs/ROADMAP.md), [CHANGELOG](CHANGELOG.md).

## Testing

Offline, no network needed: `cargo test --workspace --all-features`. Live tests (`crates/vpn-client/tests/live_*.rs`) are `#[ignore]` and need your own peer; the scripts in [`scripts/interop/`](scripts/interop/) start a WireGuard peer in Docker on a test host and run the interop matrix (settings in `scripts/interop/env.sh`).

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option (`MIT OR Apache-2.0`).

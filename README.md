# vpn-client-rs

vpn-client-rs is a Rust library for opening isolated VPN sessions inside an application process. Each session has its own tunnel and userspace TCP/IP stack (smoltcp): applications use TCP, UDP and tunnel DNS without a TUN device or changes to the host's interfaces, routes or DNS settings. A command-line client, `vpn-client`, connects WireGuard, OpenVPN and IKEv2/IPsec profiles through a per-user daemon and relays loopback TCP connections into a tunnel.

## Status

**Beta, not independently audited.** The security reviews so far were done by AI and do not replace a review by a professional person. Do not protect anything with it that you cannot afford to expose. Report a vulnerability [privately](SECURITY.md).

The current release is the beta [0.2.0-beta.3](https://github.com/hao159/vpn-client-rs/releases/tag/v0.2.0-beta.3), distributed as a git tag and a GitHub Release only (`publish = false`; nothing is on crates.io). Changes are listed in the [CHANGELOG](CHANGELOG.md).

`wireguard` is the default library feature. `openvpn`, `ipsec`, `l2tp`, `fortissl`, `sstp` and `anyconnect` are experimental non-default library features; the Fortinet IPsec options are experimental options of `ipsec`. Of the library features, only `wireguard` carries the 0.x API promise ([ADR 0009](docs/adr/0009-versioning-and-releases.md)).

- **WireGuard** (default feature): verified live on Linux against Linux kernel WireGuard 5.15, including UDP, tunnel DNS, overlapping sessions and opt-in rebinding ([interop report](docs/reports/interop-wireguard-2026-12.md), [M1 interop](docs/reports/interop-wireguard-m1-2026-12.md)), and against wireguard-go on the same matrix ([M6 interop](docs/reports/interop-wireguard-m6-2026-12.md)). On macOS and Windows [IPv4 and IPv6 inside the tunnel](docs/reports/ci-matrix-2026-12.md#desktop-wireguard-loopback) passed against wireguard-go on the same runner, with [additional IPv6 outer + PSK loopback runs](https://github.com/hao159/vpn-client-rs/actions/runs/49150822736).
- **OpenVPN** (`openvpn`) and **IKEv2/IPsec** (`ipsec`): experimental library features. Each has [Linux interop evidence](docs/reports/interop-openvpn-ipsec-m7-2026-12.md) for one server, including TCP, UDP, DNS, session recovery, key rotation and CLI prompts. OpenVPN also passed [password-only login, echo and token renewal without a client certificate](docs/PROTOCOL_MATRIX.md#feature-matrix-openvpn) against 2.6.14 on Linux. IKEv2 authenticates the user with EAP-MSCHAPv2 or EAP-TLS. Both carry [IPv6 inside the tunnel](docs/reports/interop-ipv6-inside-the-tunnel-2026-12.md) beside IPv4; IKEv2 asks for it only with `ipv6 = true`. Fortinet SSL VPN (`fortissl`) is experimental and unverified against a gateway.
- **SSTP** (`sstp`) and **AnyConnect-compatible CSTP** (`anyconnect`): [opt-in library adapters](docs/guide/library.md#other-protocols). SSTP is IPv4 with mutual EAP-TLS, or MS-CHAPv2 as an opt-in, and has [TOML profiles](docs/guide/profiles.md#sstp). [SoftEther DE 5.2.5192 on Linux](scripts/interop/softether/README.md) passed SSTP session setup, two IPv4 leases, a UDP round trip, teardown and [managed recovery](scripts/interop/softether/README.md#managed-recovery-checkpoint) after a reset or silent connection. [Windows Server 2022 RRAS](docs/reports/interop-windows-rras-2026-12.md) passed with MS-CHAPv2. CSTP uses a caller-supplied cookie and IPv4, with optional inner IPv6. Both support opt-in [managed recovery](docs/PROTOCOL_MATRIX.md#long-lived-connections) in the library, not the CLI. CSTP requires an application-supplied fresh-cookie provider. [Linux ocserv](scripts/interop/ocserv/README.md) passed IPv4 and dual-stack traffic and [managed recovery](scripts/interop/ocserv/README.md#managed-recovery-checkpoint), not native Rust login or Cisco certification.
- **L2TP/IPsec** (`l2tp`): library and CLI, IPv4, [TOML profiles](docs/guide/profiles.md#l2tp). IPsec in transport mode over IKEv2, or over IKEv1 with a pre-shared key as an opt-in; it works through address translation. Earlier work used a [Linux transport lab](scripts/interop/l2tp/README.md).
- **MikroTik RouterOS 7.24.8**: WireGuard, OpenVPN, IKEv2, SSTP and L2TP/IPsec carry traffic in a [live lab](docs/reports/interop-routeros-2026-12.md). OpenVPN, SSTP and L2TP need legacy opt-ins there.
- **Stock Debian servers**: strongSwan, Libreswan, OpenVPN, WireGuard, SoftEther, ocserv and xl2tpd, and RouterOS 6.49, in a [second live lab](docs/reports/interop-debian-lab-2026-12.md) with bad paths and many sessions at once.
- **Windows Server 2022 (RRAS)**: [SSTP, IKEv2 and L2TP/IPsec](docs/reports/interop-windows-rras-2026-12.md), from a Linux client. IKEv2 and L2TP need a stronger policy on the server than its default.
- **Windows as the client**: the live tests against RouterOS and the Debian servers [passed on Windows Server 2022](docs/reports/interop-windows-client-2026-12.md).
- **macOS as the client**: the same live tests [passed on a MacBook Air M1 with macOS 27](docs/reports/interop-macos-client-2026-12.md).
- **Secure by default**: an old mechanism is used only when that one connection's profile [allows it by name](docs/guide/profiles.md#legacy-compatibility). There is no automatic fallback, and the session reports each one it uses ([ADR 0013](docs/adr/0013-secure-by-default-compatibility-by-opt-in.md)).
- **CLI**: WireGuard is always enabled; the default CLI build also enables OpenVPN (including `.ovpn` import) and IPsec.

[PROTOCOL_MATRIX](docs/PROTOCOL_MATRIX.md) has the per-feature status with evidence, and [SECURITY_MODEL](docs/SECURITY_MODEL.md) the threat model and known limits.

## Quick start

[Tiếng Việt: kéo mã, kiểm thử offline và chạy lab Linux riêng](docs/guide/kiem-thu-cuc-bo.md).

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

Run `scripts/interop/check-features.sh` to build each library engine without default features and verify its public registry. This requires cached dependencies and no gateway.

For the independent wireguard-go peer on POSIX, run `scripts/interop/run-loopback.sh` with `library`, `foreground`, `daemon` or `soak`. These do not use a VM or require a WireGuard driver. See the [behavior report](docs/reports/interop-behavior-2026-12.md) for prerequisites and [hosted results](docs/reports/ci-matrix-2026-12.md) for the daemon and desktop runs.

Offline with dependencies already cached: `cargo test --workspace --all-features`. Live tests (`crates/vpn-client/tests/live_*.rs`) are `#[ignore]` and need your own peer; the VM-based WireGuard scripts in [`scripts/interop/`](scripts/interop/) start a WireGuard peer in Docker on a test host and run the interop matrix (settings in `scripts/interop/env.sh`).

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option (`MIT OR Apache-2.0`).

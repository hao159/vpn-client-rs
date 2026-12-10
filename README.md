# vpn-client-rs

vpn-client-rs is a Rust library for opening isolated VPN sessions inside an application process. Each session has its own tunnel and userspace TCP/IP stack (smoltcp): applications use TCP, UDP and tunnel DNS without a TUN device or changes to the host's interfaces, routes or DNS settings.

## Status

Experimental. Nothing is released (version 0.1.0, `publish = false`).

- Linux: built and tested (offline test suite; live interop against Linux kernel WireGuard 5.15 in Docker: all 11 steps of `scripts/interop/run-matrix.sh` passed on 2026-12-07, see [the interop report](docs/reports/interop-wireguard-2026-12.md)).
- macOS and Windows: build, Clippy and offline tests pass in CI. WireGuard TCP, UDP and tunnel DNS pass live in CI against a wireguard-go peer on the same runner, over loopback only, so a real network path, NAT and MTU are not exercised there (see [PROTOCOL_MATRIX](docs/PROTOCOL_MATRIX.md)); OpenVPN and IPsec live interop is unverified there. On Windows, key files, profile files and the profile directory are checked against their owner and DACL (see [SECURITY_MODEL](docs/SECURITY_MODEL.md)).
- Protocols: WireGuard, experimental. OpenVPN is an experimental prototype behind the non-default `openvpn` feature (UDP, client certificates; handshake and TCP echo verified live against OpenVPN 2.6.23, see [the OpenVPN interop report](docs/reports/interop-openvpn-m2-2026-12.md)). IKEv2/IPsec is an experimental prototype behind the non-default `ipsec` feature (UDP-encapsulated ESP, gateway certificate plus EAP-MSCHAPv2; handshake and TCP echo verified live against strongSwan 6.0.1, see [the IPsec interop report](docs/reports/interop-ipsec-m3-2026-12.md)). Fortinet, SSTP, L2TP/IPsec and AnyConnect are not started.
- Overlapping sessions, UDP, tunnel DNS and opt-in WireGuard rebinding pass [M1 Linux live interop](docs/reports/interop-wireguard-m1-2026-12.md).

## What works

See [docs/PROTOCOL_MATRIX.md](docs/PROTOCOL_MATRIX.md) for the per-protocol and per-feature status with evidence, [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design and [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) for the threat model and known limits.

## Quick start

### 1. Profile

Profiles are TOML files named `<name>.toml` in the profiles directory (default: `$XDG_CONFIG_HOME/vpn-client/profiles` or `$HOME/.config/vpn-client/profiles` on unix, `%APPDATA%\vpn-client\profiles` on Windows; override with `--profiles-dir`). Keys are never inline: they live in separate files referenced by path, relative to the profile directory.

```toml
# company.toml
protocol = "wireguard"

[wireguard]
private_key_file = "company.key"      # base64 private key, mode 0600
addresses = ["10.99.0.2/32"]
dns = ["10.99.0.1"]                  # optional, only for Session::resolve
mtu = 1420

[wireguard.peer]
public_key = "<peer public key, base64>"
preshared_key_file = "company.psk"    # optional, mode 0600
endpoint = "203.0.113.10:51820"
allowed_ips = ["10.99.0.0/24"]
persistent_keepalive = 25
```

On unix, key files must be regular files (not symlinks) with mode 0600, and the profile file and directory must not be writable by group or others.

### 2. Command-line proxy

```sh
vpn-client profiles list
vpn-client proxy --profile company --listen 127.0.0.1:8080 --remote 10.99.0.1:80
```

`proxy` relays connections accepted on a loopback address to one address inside the tunnel until Ctrl-C. Non-loopback `--listen` addresses are refused. The listener has no authentication: any local process can use it. `--max-connections` (default 64) bounds concurrent relays.

### 3. Library

From [`crates/vpn-client/examples/wireguard_tcp.rs`](crates/vpn-client/examples/wireguard_tcp.rs):

```rust
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vpn_client::{ConnectOptions, Profile, VpnClient};

let profile = Profile::load(&PathBuf::from(dir), name)?;
let client = VpnClient::new();
let session = client
    .connect(profile.into_connect_config()?, ConnectOptions::default())
    .await?;

let mut stream = session.tcp_connect(remote).await?;
stream.write_all(b"hello\n").await?;
let mut buf = vec![0u8; 1024];
let n = stream.read(&mut buf).await?;

session.disconnect().await?;
```

Run it: `cargo run -p vpn-client-rs --example wireguard_tcp -- <profiles-dir> <profile> <remote-addr>`. Other examples: `tcp_proxy` (feature `wireguard`) and `multi_session` (feature `mock`, no network needed).

See [`Session`](crates/vpn-client/src/session.rs) for `udp_bind` and `resolve`. To reopen sockets after a WireGuard tunnel drop on the same session, opt in with [`VpnClient::connect_rebinding`](crates/vpn-client/src/client.rs); old sockets and in-flight lookups are not transferred.

## Building

Requires Rust 1.100 or newer (install with [rustup](https://rustup.rs)) and a C compiler, because boringtun depends on `ring`. On Debian/Ubuntu:

```sh
sudo apt install build-essential
cargo build --workspace
```

## Testing

Offline (no network or VM needed):

```sh
cargo test --workspace --all-features
```

Live tests (`crates/vpn-client/tests/live_wireguard.rs`) are `#[ignore]` and need your own WireGuard peer. The scripts in `scripts/interop/` start a kernel WireGuard peer in Docker on a test host (`up.sh`, `down.sh`, `netem.sh`, `host-snapshot.sh`) and run the full matrix (`run-matrix.sh`); their settings are in `scripts/interop/env.sh`: `VPNRS_VM` (required, `user@host` of a Linux host with Docker and the `wireguard` kernel module, reachable over ssh), `VPNRS_VM_KEY` (ssh key, default `~/.ssh/vpn_testvm`), `VPNRS_WG_PORT`, `VPNRS_MTU`. The tests read:

- `VPNRS_LIVE_PROFILE_DIR`, `VPNRS_LIVE_PROFILE`: profile to connect with (required);
- `VPNRS_LIVE_IDLE_PROFILE`: profile for the idle test;
- `VPNRS_BULK_MB`, `VPNRS_BULK_TIMEOUT_S`: bulk transfer size and timeout.

```sh
cargo test -p vpn-client-rs --test live_wireguard -- --ignored
```

Use the [M1 runner](scripts/interop/run-m1.sh) with `all` for the overlapping peer, UDP, DNS, rebind and baseline cases. It uses run-owned lab resources and requires `strace` on the client for DNS.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option (`MIT OR Apache-2.0`).

# vpn-client-rs

vpn-client-rs is a Rust library for opening isolated VPN sessions inside an application process. Each session has its own tunnel and its own userspace TCP/IP stack (smoltcp), so applications open TCP connections through the tunnel without a TUN device and without changing the host's interfaces, routes or DNS.

## Status

Experimental. Nothing is released (version 0.1.0, `publish = false`).

- Linux: built and tested (offline test suite; live interop against Linux kernel WireGuard 5.15 in Docker: all 11 steps of `scripts/interop/run-matrix.sh` passed on 2026-12-07, see [the interop report](docs/reports/interop-wireguard-2026-12.md)).
- macOS and Windows: build, clippy and the offline test suite pass in CI (GitHub Actions `macos-latest` / `windows-latest`, first run 2026-12-07); live interop is unverified there, and Windows key-file permissions are not checked.
- Protocols: WireGuard only, experimental. OpenVPN, IPsec/IKEv2, Fortinet, SSTP, L2TP/IPsec and AnyConnect are not started.
- TCP only. UDP sockets and tunnel DNS are not implemented.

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

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option (`MIT OR Apache-2.0`).

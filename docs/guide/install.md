# Install and build

vpn-client-rs is not published to crates.io and has no binary releases or installers ([ADR 0009](../adr/0009-versioning-and-releases.md)). You build it from source, or use the library as a git dependency.

## Requirements

- **Rust 1.100 or newer.** The minimum supported Rust version equals the toolchain pinned in [`rust-toolchain.toml`](../../rust-toolchain.toml) (1.100.1), and `rust-version` in the root [`Cargo.toml`](../../Cargo.toml) states it. With [rustup](https://rustup.rs), building inside the repository installs the pinned toolchain on first use.
- **A C compiler.** boringtun depends on `ring`, which compiles C and assembly. On Debian or Ubuntu:

  ```sh
  sudo apt install build-essential
  ```

  On macOS, the Xcode Command Line Tools provide one; on Windows, the MSVC build tools that rustup asks for. CI builds on `ubuntu-latest`, `macos-latest` and `windows-latest` ([`ci.yml`](../../.github/workflows/ci.yml)).

## Build the CLI

```sh
git clone https://github.com/hao159/vpn-client-rs
cd vpn-client-rs
cargo build --release --locked -p vpn-cli
```

The binary is `target/release/vpn-client` (`vpn-client.exe` on Windows). Copy it to a directory on your `PATH`. The default CLI supports WireGuard, OpenVPN, IPsec, SSTP and L2TP/IPsec profiles; see [cli.md](cli.md).

On Windows the binary needs the Microsoft Visual C++ runtime (`vcruntime140.dll`), which a freshly installed Windows does not have: without it the program ends at once with code `0xC0000135`. For a binary that runs on any machine, link the runtime in. In PowerShell:

```powershell
$env:RUSTFLAGS = '-C target-feature=+crt-static'
cargo build --release -p vpn-cli
```

To check a build without a VPN server, run the offline tests:

```sh
cargo test --workspace --all-features
```

## Use the library

The library crate is the package `vpn-client-rs`; its import name is `vpn_client`. Depend on it through git, pinned to a release tag. The current release is the beta `v0.2.0-beta.2`, which has not been independently audited; `v0.1.0` lacks its security fixes.

```toml
[dependencies]
vpn-client-rs = { git = "https://github.com/hao159/vpn-client-rs", tag = "v0.2.0-beta.2" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }

# Required: the workspace patches smoltcp to a git revision, and a [patch] section
# applies only in the workspace that declares it. Copy the entry from the root
# Cargo.toml of the tag you depend on.
[patch.crates-io]
smoltcp = { git = "https://github.com/smoltcp-rs/smoltcp", rev = "7de37764f793ad70c44096d746f9f8715496709b" }
```

The smoltcp patch exists because `set_min_rto` is only on smoltcp's main branch (see the comment above `[patch.crates-io]` in the root [`Cargo.toml`](../../Cargo.toml)). Up to `v0.2.0-beta.2`, `SessionOptions` came only from the package `vpn-core`, as a second git dependency with the same tag; after it, `vpn_client` exports every type an application needs, and `tokio` is the only other dependency.

## Feature flags

Features of the `vpn-client-rs` package, from [`crates/vpn-client/Cargo.toml`](../../crates/vpn-client/Cargo.toml). The promise column is the stability class from [ADR 0009](../adr/0009-versioning-and-releases.md#stability-promise); the protocol status and its evidence are in [PROTOCOL_MATRIX](../PROTOCOL_MATRIX.md).

| Feature | Default | What it enables | Promise |
| --- | --- | --- | --- |
| `wireguard` | yes | Userspace WireGuard (boringtun), TOML profiles | 0.x: patch releases do not break it |
| `openvpn` | no | OpenVPN over UDP or TCP, with a client certificate, a username and password, or both | Experimental: may change in any release |
| `ipsec` | no | IKEv2/IPsec, EAP-MSCHAPv2 or EAP-TLS, UDP-encapsulated ESP; experimental prototype | Experimental: may change in any release |
| `fortissl` | no | Fortinet SSL VPN tunnel mode; experimental, not verified against a gateway | Experimental: may change in any release |
| `anyconnect` | no | CSTP over TLS, IPv4 or opt-in dual stack, explicit split routes, one caller-authorized cookie; library only | Experimental: scripted peer only |
| `sstp` | no | IPv4 SSTP over TLS, EAP-TLS client certificate and explicit routes, TOML profiles | Experimental: [SoftEther DE 5.2.5192](../../scripts/interop/softether/README.md) IPCP and UDP on Linux; [Windows Server 2022](../reports/interop-windows-rras-2026-12.md) with MS-CHAPv2 |
| `l2tp` | no | L2TP/IPsec over IKEv2, or over IKEv1 as an opt-in; IPv4 split routes, TOML profiles; includes `ipsec` | Experimental: may change in any release |
| `mock` | no | An in-process mock engine for tests and offline examples | Test surface: no promise, not for production |
| `testing` | no | Fuzz entry points, `#[doc(hidden)]` | Test surface: no promise, not for production |

At least one of `wireguard`, `openvpn`, `ipsec`, `fortissl`, `anyconnect`, `sstp`, `l2tp` or `mock` must be enabled ([`lib.rs`](../../crates/vpn-client/src/lib.rs)). The CLI (package `vpn-cli`, binary `vpn-client`) always includes WireGuard and by default also enables its `openvpn`, `ipsec`, `sstp` and `l2tp` features; its subcommands, flags, exit codes and the `status --json` schema carry the 0.x promise, and its human-readable output carries none.

Example: the library with only the experimental OpenVPN engine.

```toml
vpn-client-rs = { git = "https://github.com/hao159/vpn-client-rs", tag = "v0.2.0-beta.2", default-features = false, features = ["openvpn"] }
```

## API documentation

Build the rustdoc of every crate locally (nothing is hosted):

```sh
cargo doc --workspace --all-features --no-deps --open
```

Start at the `vpn_client` crate; the other crates are implementation crates whose items carry a promise only where `vpn_client` re-exports them.

---

Commands checked on Linux at commit `ff62b37` (`cargo build --release --locked -p vpn-cli`, `cargo test --workspace --all-features`, `cargo doc`). At commit `86a55d8` a separate crate that depends only on `vpn-client-rs`, by path, and `tokio`, with the smoltcp patch above, built configurations for WireGuard, OpenVPN, IPsec, L2TP and Fortinet SSL VPN; the git form of the dependency was not built.

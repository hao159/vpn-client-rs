# Architecture decision records

| ADR | Summary |
| --- | --- |
| [0001 Workspace layout](0001-workspace-layout.md) | Five crates (`vpn-core`, `vpn-netstack`, `vpn-wireguard`, `vpn-client` published as `vpn-client-rs`, `vpn-cli`); no empty protocol crates. |
| [0002 WireGuard via boringtun](0002-wireguard-boringtun.md) | boringtun 0.7.1 sans-IO `Tunn`, no boringtun types in public APIs, defguard_boringtun as the fallback. |
| [0003 smoltcp userspace stack](0003-smoltcp-userspace-stack.md) | smoltcp 0.14, one stack task per session, shared state behind a mutex never held across `.await`. |
| [0004 Engine contract](0004-engine-contract.md) | `connect` returns tunnel config, a bounded IP-packet channel and a driver task; registry = `ConnectConfig` + features + `protocols()`. |
| [0005 Profiles and credentials](0005-profiles-and-credentials.md) | Public TOML profiles; keys only in separate `0600` files, never in CLI args or env vars. |
| [0006 OpenVPN as a Rust-native engine](0006-openvpn-rust-native.md) | Accepted (prototype verified live against OpenVPN 2.6.23): `vpn-openvpn` on rustls 0.23 (ring provider) + ring behind the non-default `openvpn` feature; UDP, cert auth, TLS-EKM and AES-256-GCM only; FFI and subprocess routes rejected; no new license exception. |
| [0007 IKEv2/IPsec as a Rust-native engine](0007-ipsec-rust-native.md) | Proposed: `vpn-ipsec` on ring + rustls-webpki (+ RustCrypto `md4`/`des` for EAP-MSCHAPv2) behind the non-default `ipsec` feature; ECDSA gateway certificate, EAP-MSCHAPv2, AES-GCM, ESP always in UDP; strongSwan embedding and OS-native routes rejected; no new license exception. |
| [0008 Fortinet gateways](0008-fortinet.md) | Proposed: certificate-only FortiGate IKEv2 deltas (legacy RSA/ECDSA AUTH, AES-CBC/HMAC behind `fortigate_compat`, CP subnet routes, OTP append and push wait), a Rust-native SSL VPN engine `vpn-fortissl` behind the non-default `fortissl` feature, and a prompter with a pausable connect deadline; PSK gateway auth, MODP-2048 and IKEv2 SAML out of scope; no new license exception. |
| [0009 Versioning and releases](0009-versioning-and-releases.md) | Accepted: SemVer 0.x in lockstep; `wireguard` under the 0.x promise, `openvpn`/`ipsec`/`fortissl` experimental, `mock`/`testing` unpromised test surfaces; one reviewed `cfg(windows)` unsafe ACL module; MSRV = pinned toolchain; git tag + GitHub Release by the maintainer after approval, no release workflow, no crates.io publish yet. |

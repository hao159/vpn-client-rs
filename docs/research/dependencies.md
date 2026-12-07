# Dependency and license review

Direct dependencies planned for the workspace (phase 2 pins them). Versions, licenses and update dates come from the crates.io API on 2026-12-07 (see Sources). "Updated" is the crate's last crates.io update.

## Adopted

| Crate | Version | License | Updated | Purpose | Verdict |
| --- | --- | --- | --- | --- | --- |
| boringtun | 0.7.1 | BSD-3-Clause | 2026-05-01 | WireGuard Noise handshake, transport crypto and timers (sans-IO `noise::Tunn`) | adopt |
| smoltcp | 0.14.0 | 0BSD | 2026-08-17 | Userspace TCP/IP stack over the tunnel's IP packets | adopt |
| tokio | 1.54.1 | MIT | 2026-10-21 | Async runtime, UDP sockets, bounded mpsc channels, timers | adopt |
| tokio-util | 0.7.20 | MIT | 2026-10-09 | `CancellationToken` for session and task cancellation | adopt |
| bytes | 1.12.2 | MIT | 2026-11-17 | Owned IP packet buffers (`Bytes`) on the packet channel | adopt |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | 2026-09-23 | Typed error enums in library crates | adopt |
| tracing | 0.1.44 | MIT | 2025-12-18 | Structured logging without secrets | adopt |
| tracing-subscriber | 0.3.23 | MIT | 2026-03-13 | Log output for the CLI and examples | adopt |
| secrecy | 0.10.3 | Apache-2.0 OR MIT | 2024-10-09 | `SecretBox` wrappers with redacted `Debug` for key material | adopt |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | 2026-11-17 | Wiping key buffers in the configuration layer | adopt |
| base64 | 0.22.1 (latest 0.23.1) | MIT OR Apache-2.0 | 2026-08-04 | Decoding WireGuard keys; pinned to 0.22 to share boringtun 0.7.1's copy | adopt |
| clap | 4.6.10 | MIT OR Apache-2.0 | 2026-11-24 | CLI argument parsing (`vpn-client`) | adopt |
| serde | 1.0.229 | MIT OR Apache-2.0 | 2026-07-18 | Profile deserialization | adopt |
| toml | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | 2026-11-25 | TOML profile files | adopt |
| ipnet | 2.12.3 | MIT OR Apache-2.0 | 2026-11-29 | CIDR types for addresses and `AllowedIPs` | adopt |
| async-trait | 0.1.92 | MIT OR Apache-2.0 | 2026-08-08 | Object-safe async `VpnEngine` trait | adopt |
| getrandom | 0.4.4 | MIT OR Apache-2.0 | 2026-12-07 | OS randomness for the smoltcp seed (ISN, ephemeral ports) | adopt |
| tempfile | 3.27.0 | MIT OR Apache-2.0 | 2026-03-11 | Test-only temporary profile and key files | adopt |

## Rejected / deferred

| Crate | Reason |
| --- | --- |
| gotatun | MPL-2.0 (banned by the license policy) and a different API from boringtun; deferred |
| defguard_boringtun | Fallback if boringtun stalls (maintained BSD-3-Clause fork, 0.7.2 on 2026-11-17) |
| tokio-wireguard | Stale since 2024-08 (0.1.3) |
| onetun | Binary, not a library; pattern reference only (boringtun + smoltcp port forwarder) |
| x25519-dalek (direct) | Not needed: use the `boringtun::x25519` re-export so key types match boringtun's x25519-dalek 2.0.1 |

## Transitive notes

boringtun 0.7.1 pulls `ring` 0.17 (C build, license `Apache-2.0 AND ISC`) and `nix` (unix only), and builds as `staticlib`, `cdylib` and `rlib`. A C compiler is therefore required on every build host. Phase 8 refreshes this file from `cargo deny list`.

## License policy

The workspace is licensed `MIT OR Apache-2.0`. Allowed dependency licenses are MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD, Unicode-3.0 and Zlib. MPL-2.0 and every GPL-family license (GPL, LGPL, AGPL) are banned, whether the dependency is direct or transitive.

The `directories` crate (version 6) is excluded. Its chain `directories 6 → dirs-sys 0.5 → option-ext 0.2.0` contains `option-ext`, which is licensed MPL-2.0, so adopting it would fail the license gate. The default profile directory is instead computed with the standard library only (phase 6).

## cargo deny usage

`cargo deny check licenses bans sources` runs fully offline and is the license gate for every phase. `cargo deny check advisories` needs network access once to fetch the RustSec advisory database; after that it can run against the cached copy.

## Sources

- `curl -s -A vpn-client-rs-research https://crates.io/api/v1/crates/<name> | jq -r '.crate.max_stable_version, .crate.updated_at, .versions[0].license, .crate.repository'` for each of the 18 adopted crates, run 2026-12-07.
- `plans/reports/brainstorm-261207-vpn-client-rs-bootstrap.md` (2026-12-07): gotatun, defguard_boringtun, tokio-wireguard and onetun versions and licenses.
- Transitive notes and the excluded crate's license chain are taken from the accepted plan (2026-12-07) and are to be re-checked by `cargo deny` in phase 2 and phase 8.

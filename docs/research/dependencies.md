# Dependency and license review

Direct dependencies planned for the workspace (phase 2 pins them). Versions, licenses and update dates come from the crates.io API on 2026-12-07 (see Sources). "Updated" is the crate's last crates.io update.

## Adopted

| Crate | Version | License | Updated | Purpose | Verdict |
| --- | --- | --- | --- | --- | --- |
| boringtun | 0.7.1 | BSD-3-Clause | 2026-05-01 | WireGuard Noise handshake, transport crypto and timers (sans-IO `noise::Tunn`) | adopt |
| smoltcp | 0.14.0, git rev 7de3776 | 0BSD | 2026-08-17 | Userspace TCP/IP stack over the tunnel's IP packets. Patched to main rev `7de37764f793ad70c44096d746f9f8715496709b` (`[patch.crates-io]` in `Cargo.toml`) because 0.14.0 fixes the minimum retransmission timeout at 1 s and `set_min_rto` (used with 200 ms) exists only on main; revert to a release once one contains it | adopt |
| tokio | 1.54.1 | MIT | 2026-10-21 | Async runtime, UDP sockets, bounded mpsc channels, timers | adopt |
| tokio-util | 0.7.20 | MIT | 2026-10-09 | `CancellationToken` for session and task cancellation | adopt |
| bytes | 1.12.2 | MIT | 2026-11-17 | Owned IP packet buffers (`Bytes`) on the packet channel | adopt |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | 2026-09-23 | Typed error enums in library crates | adopt |
| tracing | 0.1.44 | MIT | 2025-12-18 | Structured logging without secrets | adopt |
| tracing-subscriber | 0.3.23 | MIT | 2026-03-13 | Log output for the CLI | adopt |
| secrecy | 0.10.3 | Apache-2.0 OR MIT | 2024-10-09 | `SecretBox` wrappers with redacted `Debug` for key material | adopt |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | 2026-11-17 | Wiping key buffers in the configuration layer | adopt |
| base64 | 0.22.1 (latest 0.23.1) | MIT OR Apache-2.0 | 2026-08-04 | Decoding WireGuard keys; pinned to 0.22 to share boringtun 0.7.1's copy | adopt |
| clap | 4.6.10 | MIT OR Apache-2.0 | 2026-11-24 | CLI argument parsing (`vpn-client`) | adopt |
| serde | 1.0.229 | MIT OR Apache-2.0 | 2026-07-18 | Profile deserialization | adopt |
| toml | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | 2026-11-25 | TOML profile files | adopt |
| ipnet | 2.12.3 | MIT OR Apache-2.0 | 2026-11-29 | CIDR types for addresses and `AllowedIPs` | adopt |
| async-trait | 0.1.92 | MIT OR Apache-2.0 | 2026-08-08 | Object-safe async `VpnEngine` trait | adopt |
| getrandom | 0.4.4 | MIT OR Apache-2.0 | 2026-12-07 | OS randomness for the smoltcp seed (ISN, ephemeral ports), WireGuard key generation and the tunnel index | adopt |
| socket2 | 0.6.5 | MIT OR Apache-2.0 | — | Enlarges the tunnel UDP socket's `SO_RCVBUF` to 4 MiB (loopback tests showed kernel receive-buffer drops at the default size) | adopt |
| libc | 0.2 (resolved 0.2.191) | MIT OR Apache-2.0 | — | Unix only: `EMSGSIZE` detection in the WireGuard driver | adopt |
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

boringtun 0.7.1 pulls `ring` 0.17 (C build, license `Apache-2.0 AND ISC`) and `nix` (unix only), and builds as `staticlib`, `cdylib` and `rlib`. A C compiler is therefore required on every build host. The resolved graph is summarized below.

## License policy

The workspace is licensed `MIT OR Apache-2.0`. Allowed dependency licenses are MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD, Unicode-3.0 and Zlib. MPL-2.0 and every GPL-family license (GPL, LGPL, AGPL) are banned, whether the dependency is direct or transitive.

The `directories` crate (version 6) is excluded. Its chain `directories 6 → dirs-sys 0.5 → option-ext 0.2.0` contains `option-ext`, which is licensed MPL-2.0, so adopting it would fail the license gate. The default profile directory is instead computed with the standard library only (phase 6).

## cargo deny usage

`cargo deny check licenses bans sources` runs fully offline and is the license gate for every phase. `cargo deny check advisories` needs network access once to fetch the RustSec advisory database; after that it can run against the cached copy.

## Sources

- `curl -s -A vpn-client-rs-research https://crates.io/api/v1/crates/<name> | jq -r '.crate.max_stable_version, .crate.updated_at, .versions[0].license, .crate.repository'` for each of the 18 adopted crates, run 2026-12-07.
- `plans/reports/brainstorm-261207-vpn-client-rs-bootstrap.md` (2026-12-07): gotatun, defguard_boringtun, tokio-wireguard and onetun versions and licenses.
- `cargo deny list -f tsv`, run 2026-12-07 against the committed `Cargo.lock` (section below).

## Resolved graph (cargo deny list, 2026-12-07)

`cargo deny list -f tsv` (all features, per `deny.toml`) lists 139 crates in the resolved graph. Counts are crates that offer each license; a crate with an `OR` expression is counted under every option, so the column sum exceeds 139.

| License | Crates |
| --- | --- |
| MIT | 129 |
| Apache-2.0 | 109 |
| BSD-3-Clause | 4 |
| 0BSD | 2 |
| BSD-2-Clause | 2 |
| ISC | 2 |
| Apache-2.0 WITH LLVM-exception | 1 |
| Unicode-3.0 | 1 |
| BSD-1-Clause | 1 |
| LGPL-2.1-or-later | 1 |
| Unlicense | 1 |

Licenses outside the allow list appear only as alternatives in `OR` expressions, so an allowed option exists for each: `fiat-crypto` 0.2.9 (BSD-1-Clause alternative to MIT / Apache-2.0), `r-efi` 7.2.0 (LGPL-2.1-or-later alternative to MIT / Apache-2.0), `byteorder` 1.5.1 (Unlicense alternative to MIT). `ring` 0.17.14 is the one crate whose expression requires two licenses (`Apache-2.0 AND ISC`); both are allowed. Resolved versions of the security-relevant crates: boringtun 0.7.1, ring 0.17.14, x25519-dalek 2.0.1, smoltcp 0.14.0 (git rev 7de3776), socket2 0.6.5, libc 0.2.191.
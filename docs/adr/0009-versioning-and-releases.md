# ADR 0009: Versioning and releases

## Status

Accepted, 2026-12-09.

## Context

No version of vpn-client-rs has been released. Every crate in the workspace inherits `version = "0.1.0"`, `publish = false` and `rust-version = "1.100"` from the root [`Cargo.toml`](../../Cargo.toml), and [`rust-toolchain.toml`](../../rust-toolchain.toml) pins Rust 1.100.1. [CHANGELOG.md](../../CHANGELOG.md) keeps an `[Unreleased]` section in Keep a Changelog format, and [SECURITY.md](../../SECURITY.md) lists no supported version.

The roadmap's M5 milestone asks for a release process and a first release ([ROADMAP](../ROADMAP.md)). The plan is [M5 — Hardening and releases](../../plans/261209-0421-m5-hardening-and-release/plan.md). On 2026-12-09 the user decided that:

- M5 starts now, in parallel with M4, while M4's live FortiGate steps wait for a full-encryption licence;
- `0.1.0` is a git tag and a GitHub Release, and nothing is published to crates.io;
- the tag is cut only after M4 closes and after the user approves it;
- one Windows-only module may use `unsafe` to read file ACLs, because no maintained safe wrapper exists.

Three engines are experimental cargo features of `vpn-client-rs` and are off by default: `openvpn`, `ipsec` and `fortissl` ([PROTOCOL_MATRIX](../PROTOCOL_MATRIX.md)). Two features exist only for tests: `mock` (`vpn-core` and `vpn-client-rs`) and `testing` (`vpn-fortissl`, extended to more crates by the M5 fuzzing work).

The root `Cargo.toml` patches smoltcp to a git revision, because `set_min_rto` exists only on smoltcp's main branch. A package uploaded to crates.io cannot carry a `[patch]` entry or a git dependency.

## Decision

### Versions

- The project follows Semantic Versioning in its 0.x form. While the major version is 0, a breaking change bumps the minor version (0.1 → 0.2), and every other change bumps the patch version.
- All workspace crates share one version and are released together. The version lives once, in `[workspace.package]`.

### Stability promise

While the version is 0.x, every minor release may break the public API. The CHANGELOG names each break. Beyond that, each cargo feature is classified:

| Feature | Crates | Promise |
| --- | --- | --- |
| `wireguard` (default) | `vpn-client-rs` | The 0.x promise above: patch releases do not break it. |
| `openvpn`, `ipsec`, `fortissl`, `sstp`, `anyconnect` | `vpn-client-rs` | Experimental. They may change in any release, patch releases included. |
| `l2tp-lab` | `vpn-client-rs` | Lab surface, `#[doc(hidden)]`: no stability promise, not for production builds. It runs only inside the disposable L2TP interop guest and may change or disappear in any release. |
| `mock` | `vpn-core`, `vpn-client-rs` | Test surface: no stability promise, not for production builds. |
| `testing` | `vpn-fortissl`, and the crates the M5 fuzzing work extends it to | Test and fuzzing surface, `#[doc(hidden)]`: no stability promise, not for production builds. |
| CLI (`vpn-cli`, binary `vpn-client`) | `vpn-cli` | Subcommands, flags, exit codes and the `status --json` schema carry the 0.x promise; human-readable output carries none. Defined by [ADR 0010](0010-cli-control-daemon.md). |
| `platform` module, `#[doc(hidden)]` | `vpn-client-rs` | No stability promise: helpers for `vpn-cli` only ([ADR 0010](0010-cli-control-daemon.md)). |

`vpn-core`, `vpn-netstack` and the engine and codec crates (`vpn-wireguard`, `vpn-openvpn`, `vpn-ipsec`, `vpn-fortissl`, `vpn-sstp`, `vpn-ppp-eap`, `vpn-anyconnect`, `vpn-l2tp`) are implementation crates behind `vpn-client-rs`. An item that `vpn-client-rs` re-exports (`crates/vpn-client/src/lib.rs`) carries the promise of the feature it is re-exported under; the rest of their APIs carry no promise.

"Experimental" in [PROTOCOL_MATRIX](../PROTOCOL_MATRIX.md) describes the verification evidence of a protocol. The API promise is the one in this table.

### Unsafe code

`unsafe_code = "forbid"` stays the workspace lint. There is one exception: a `cfg(windows)` module in `vpn-client-rs` that reads the owner and DACL of key files, profile files and profile directories through `windows-sys`. It is the only module with `#![allow(unsafe_code)]`. Because `forbid` cannot be lifted for one module, `vpn-client-rs` sets `unsafe_code = "deny"` in its manifest and forbids it in `lib.rs` on every other OS; every other crate keeps the workspace `forbid`. Amended by [ADR 0010](0010-cli-control-daemon.md): the module's scope also covers the Windows checks of the CLI daemon's runtime directory and secret file, and the current user's SID string, reusing its existing `unsafe` blocks, plus one new block that clears the inherit flag on the CLI's standard handles before it starts the daemon (agreed with the user in ADR 0010's amendment); any further `unsafe` block needs a new ADR. Every `unsafe` block carries a `// SAFETY:` comment, and it is on the [security model](../SECURITY_MODEL.md)'s list of code that needs independent review. Any other exception needs a new ADR.

### Minimum supported Rust version

The MSRV equals the pinned toolchain in `rust-toolchain.toml`, and `rust-version` in `[workspace.package]` states it. While the version is 0.x, raising the MSRV is a minor version bump.

### Release process

1. Move the CHANGELOG's `[Unreleased]` entries into a `[X.Y.Z] - <date>` section, and update SECURITY.md's supported versions.
2. Merge that change through a pull request.
3. Check the merge commit: `ci.yml` green on Linux, macOS and Windows (including the leak-audit job), a green `fuzz.yml` run on that commit, and `cargo deny check`.
4. The maintainer approves, then creates an annotated tag `vX.Y.Z` on the merge commit and pushes it.
5. The maintainer runs `gh release create vX.Y.Z --verify-tag` once, from their own credentials, with the CHANGELOG section as the notes.

There is no release workflow and no registry publish. Nothing in CI holds a token that can write tags or releases.

### CI budget

`ci.yml` runs the checks every pull request needs. `fuzz.yml` replays the committed seed corpora on pull requests that touch code and on pushes to `main`. The time-boxed fuzzing runs weekly and on manual dispatch.

### crates.io

Publishing to crates.io is deferred. These blockers must be resolved first, in a later decision:

- every crate has `publish = false`;
- the smoltcp git patch, which needs a smoltcp release that contains `set_min_rto`;
- the availability of the crate names on crates.io;
- the naming of `vpn-cli`, whose binary is called `vpn-client`.

## Consequences

- A user of `0.1.x` can rely on the default WireGuard API across patch releases, and on nothing else.
- Git tags and GitHub Releases are the only distribution channel. A user depends on the project with a git dependency pinned to a tag.
- The Windows ACL module is a reviewed, bounded exception to the no-`unsafe` invariant. The rest of the workspace stays free of `unsafe`.
- A release requires a human approval step; no automation can create one on its own.

## Alternatives considered

- **Publish 0.1.0 to crates.io.** Rejected for now: the smoltcp git patch cannot be published, and the user decided against a registry release.
- **A release workflow triggered by tags.** Rejected: it duplicates `ci.yml`, needs a token with write access and an approval gate, and saves one manual command per release.
- **Independent versions per crate.** Rejected: the crates are released together and only `vpn-client-rs` is meant to be used directly.

## Amendment, 2026-12-16: features added before 0.1.0

The table now classifies the features added after this ADR. `sstp` and `anyconnect` join the experimental row. `l2tp-lab` gets its own row: decided by the user on 2026-12-16, its re-exports (`connect_l2tp_lab`, `L2tpLabSession`, `L2tpLabAuth`, `L2tpLabGateway`) are `#[doc(hidden)]` and carry no promise, because L2TP/IPsec has no production path yet ([protocol matrix](../PROTOCOL_MATRIX.md)). The private `vpn-ipsec` `l2tp-*` features are not re-exported and carry no promise either.

## Amendment, 2026-12-25: beta releases

`0.2.0-beta.1` is the first pre-release. A version `X.Y.Z-beta.N` carries no API promise for any feature: anything may change before `X.Y.Z`. It follows the same release process, and its GitHub Release is marked as a pre-release. It names on its first line that no independent audit has taken place, for as long as that is so.

The `l2tp` feature, added after `0.1.0`, belongs to the experimental row of the table.

## Amendment, 2026-12-30: configuration types can grow

The project is mainly a library, and each new setting broke code that built the configuration in a struct literal. Before 0.2.0 the types that carry settings became `#[non_exhaustive]`: `ConnectOptions`, `SessionOptions`, `ReconnectPolicy`, `RecoveryPolicy` (already), `WireGuardConfig`, `PeerConfig`, `OpenVpnConfig`, `IpsecConfig`, `L2tpConfig` and `FortiSslConfig`.

- Such a type has a `Default`, or a `new` that takes what has no sensible default. Its fields stay public, and a caller sets them after that. A builder would repeat every field for no gain.
- A new field has a default that keeps the old behaviour. Adding one is then not a breaking change.
- Small types with a fixed meaning stay plain structs, such as `UserAuth`, `ClientCert` and the gateway names. So do `TunnelConfig` and `Capabilities`, which the library hands out and an application only reads; an application should not take them apart with an exhaustive pattern.

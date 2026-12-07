# Contributing

## Checks

Every change must pass the same checks as CI (`.github/workflows/ci.yml`):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build -p vpn-client-rs --no-default-features --features mock
cargo deny check
```

`cargo deny check licenses bans sources` runs offline. `cargo deny check advisories` needs network access once to fetch the RustSec advisory database. New dependencies must use a license allowed in `deny.toml`; MPL-2.0 and GPL-family licenses are not accepted.

Do not silence lints with `#[allow]` to get a green build. The workspace forbids `unsafe` code and warns on missing docs.

## Local machine notes

On shared development machines, run heavy commands (`cargo build`, `cargo test`, `cargo clippy`, `cargo deny`) through `ak host gate --max-wait 0 -- <command>` from the repository root, so they wait while the host is saturated. Never run cargo with a working directory under `/tmp`: it is a small tmpfs on the reference host.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, with an optional scope such as `feat(wireguard):`). Keep each commit focused. Never commit keys, preshared keys, profiles with real endpoints, or other credentials.

## Cryptography

No custom cryptography. Protocol crypto comes from maintained libraries (boringtun for WireGuard); see `docs/adr/0002-wireguard-boringtun.md`.

## Live tests

Tests in `crates/vpn-client/tests/live_wireguard.rs` are `#[ignore]` and require your own WireGuard peer; they panic with a clear message when their environment variables are missing. The scripts in `scripts/interop/` set up a kernel WireGuard peer in Docker on a host you control. See the Testing section of the [README](README.md).

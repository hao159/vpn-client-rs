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

## Fuzzing

The `fuzz/` crate holds one [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer) target per parser that reads bytes from a peer, a gateway, a local browser or a profile file. It is its own workspace on a pinned nightly, so every command names the toolchain:

```sh
rustup toolchain install nightly-2026-12-01 --profile minimal
cargo +nightly-2026-12-01 install cargo-fuzz --locked --version 0.13.2
cargo +nightly-2026-12-01 fuzz list
# Fuzz one target; new inputs go to the ignored target/fuzz-corpus, the committed seeds stay read only.
mkdir -p target/fuzz-corpus/ike_message
cargo +nightly-2026-12-01 fuzz run ike_message target/fuzz-corpus/ike_message fuzz/corpus/ike_message -- -max_total_time=600
```

- **Corpus layout.** `fuzz/corpus/<target>/` holds minimized seeds only, built by `fuzz/extract-seeds.sh` from the fixtures and unit-test vectors already in the repository and minimized with `cargo fuzz cmin`. Keep the committed corpora under 1 MiB in total. Never commit `target/fuzz-corpus`.
- **Entry points.** Each target calls a `testing::fuzz` function in the owning crate (behind the hidden `testing` feature), which calls the real parser without weakening any check.
- **A crash.** libFuzzer writes the input to the ignored `fuzz/artifacts/<target>/`. Minimize it with `cargo +nightly-2026-12-01 fuzz tmin <target> <file>`, turn it into a regression unit test in the owning crate, named after the behaviour, and land the test in the same commit as the fix.
- **Keep crash details private until the fix is merged.** The repository is public: do not open an issue, push a reproducer or paste a crash input anywhere public. Report it through a private security advisory ([SECURITY.md](SECURITY.md)) if you are not fixing it yourself.
- **CI.** `.github/workflows/fuzz.yml` builds every target and replays the committed seeds on pull requests that touch code and on pushes to `main`, checks that `fuzz/Cargo.toml` carries the root smoltcp patch, and runs `cargo deny` on the fuzz lockfile. Every Monday, and on manual dispatch, it fuzzes each target for 10 minutes. A failing run uploads nothing and its log names only the target; the repository owner gets GitHub's failed-workflow email. GitHub disables scheduled workflows after 60 days without repository activity, so re-enable it on the Actions tab after a quiet period.
- **Toolchain bumps.** Change the pinned nightly in `fuzz/rust-toolchain.toml`, `fuzz.yml` and this section together, then rerun the fuzz `cargo deny` check.

## Live tests

Tests in `crates/vpn-client/tests/live_wireguard.rs` are `#[ignore]` and require your own WireGuard peer; they panic with a clear message when their environment variables are missing. The scripts in `scripts/interop/` set up a kernel WireGuard peer in Docker on a host you control. See the Testing section of the [README](README.md).

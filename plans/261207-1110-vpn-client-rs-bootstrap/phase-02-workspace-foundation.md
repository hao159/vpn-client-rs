---
phase: 2
title: "Workspace foundation"
status: completed
priority: P1
effort: "2h"
dependencies: [1]
---

# Phase 2: Workspace foundation

## Goal
A compiling 5-crate Cargo workspace with pinned dependencies, lint policy, license files, cargo-deny policy and CI workflow; every crate builds, and none claims functionality it lacks.

## Context
- ADR 0001 (layout) and `docs/research/dependencies.md` (versions) from phase 1.
- Toolchain present: rustc/cargo 1.100.1, rustfmt, clippy, cargo-deny 0.22.3, cargo-nextest 0.9.152 in `~/.cargo/bin`; gcc, git, pkg-config installed.

## Files to Create
- `Cargo.toml`, `rust-toolchain.toml`, `.gitignore`, `deny.toml`, `LICENSE-MIT`, `LICENSE-APACHE`, `README.md`
- `crates/vpn-core/{Cargo.toml,src/lib.rs}`
- `crates/vpn-netstack/{Cargo.toml,src/lib.rs}`
- `crates/vpn-wireguard/{Cargo.toml,src/lib.rs}`
- `crates/vpn-client/{Cargo.toml,src/lib.rs}`
- `crates/vpn-cli/{Cargo.toml,src/main.rs}`
- `.github/workflows/ci.yml`, `.github/dependabot.yml`

## Tasks

### Task 2.1 — Root manifest and toolchain
- Goal: the workspace root defines members, shared metadata, dependency versions and lints.
- Target files: `Cargo.toml`, `rust-toolchain.toml`, `.gitignore`.
- Steps:
  1. Write `Cargo.toml` exactly:
     ```toml
     [workspace]
     resolver = "3"
     members = ["crates/*"]

     [workspace.package]
     version = "0.1.0"
     edition = "2024"
     rust-version = "1.100"
     license = "MIT OR Apache-2.0"
     publish = false

     [workspace.dependencies]
     vpn-core = { path = "crates/vpn-core", version = "0.1.0" }
     vpn-netstack = { path = "crates/vpn-netstack", version = "0.1.0" }
     vpn-wireguard = { path = "crates/vpn-wireguard", version = "0.1.0" }
     vpn-client-rs = { path = "crates/vpn-client", version = "0.1.0" }
     async-trait = "0.1.92"
     base64 = "0.22"
     boringtun = { version = "0.7.1", default-features = false }
     bytes = "1.12"
     clap = { version = "4.6", features = ["derive"] }
     getrandom = "0.4"
     ipnet = { version = "2.12", features = ["serde"] }
     secrecy = "0.10.3"
     serde = { version = "1", features = ["derive"] }
     smoltcp = { version = "0.14.0", default-features = false, features = ["std", "async", "medium-ip", "proto-ipv4", "proto-ipv6", "socket-tcp", "socket-tcp-cubic"] }
     tempfile = "3.27"
     thiserror = "2"
     tokio = { version = "1.54", features = ["rt-multi-thread", "macros", "net", "sync", "time", "io-util", "signal"] }
     tokio-util = "0.7.20"
     toml = "1.2"
     tracing = "0.1.44"
     tracing-subscriber = { version = "0.3.23", features = ["env-filter"] }
     zeroize = "1.9"

     [workspace.lints.rust]
     unsafe_code = "forbid"
     missing_docs = "warn"

     [workspace.lints.clippy]
     all = { level = "warn", priority = -1 }
     ```
  2. Write `rust-toolchain.toml`:
     ```toml
     [toolchain]
     channel = "1.100.1"
     components = ["rustfmt", "clippy"]
     profile = "minimal"
     ```
<!-- Red Team: Ignore key material and interop artifacts - 2026-12-07 -->
  3. Write `.gitignore` with exactly these lines: `/target`, `target/`, `target/interop/`, `*.key`, `*.psk`.
<!-- Red Team: Drop directories crate (MPL-2.0 transitive) - 2026-12-07 -->
  4. `directories` is intentionally absent from `[workspace.dependencies]`: its transitive `option-ext` is MPL-2.0 (banned). Do not add it.
- Success criteria: files exist with the content above.
- Verify: no verification needed (task 2.3 builds the workspace).

### Task 2.2 — Crate manifests and roots
- Goal: five crates exist with the dependency sets they will use, and minimal crate roots.
- Target files: the five `Cargo.toml` and crate roots listed above.
- Steps:
  1. Every crate `Cargo.toml` starts with `[package]` containing `name`, `description`, `version.workspace = true`, `edition.workspace = true`, `rust-version.workspace = true`, `license.workspace = true`, `publish.workspace = true`, then `[lints] workspace = true`.
<!-- Red Team: Drop unused tokio test-util - 2026-12-07 -->
  2. `crates/vpn-core/Cargo.toml`: name `vpn-core`; `[features] mock = []`; deps (all `.workspace = true`): `async-trait bytes ipnet thiserror tokio tokio-util tracing`; dev-deps: `tokio` (workspace, no extra features; no test uses `tokio::time::pause`).
<!-- Red Team: getrandom for ISN seed and ephemeral ports - 2026-12-07 -->
  3. `crates/vpn-netstack/Cargo.toml`: name `vpn-netstack`; deps: `vpn-core bytes getrandom smoltcp thiserror tokio tokio-util tracing ipnet`; dev-deps: `vpn-core` with `features = ["mock"]`, `tokio`.
  4. `crates/vpn-wireguard/Cargo.toml`: name `vpn-wireguard`; deps: `vpn-core async-trait base64 boringtun bytes getrandom ipnet secrecy thiserror tokio tokio-util tracing zeroize`; dev-deps: `vpn-netstack tokio`.
<!-- Red Team: Drop directories crate (MPL-2.0 transitive) - 2026-12-07 -->
  5. `crates/vpn-client/Cargo.toml`: name `vpn-client-rs`; `[lib] name = "vpn_client"`; `[features] default = ["wireguard"]`, `wireguard = ["dep:vpn-wireguard"]`, `mock = ["vpn-core/mock"]`; deps: `vpn-core vpn-netstack`, `vpn-wireguard = { workspace = true, optional = true }`, `ipnet serde thiserror tokio tokio-util toml tracing zeroize`; dev-deps: `tempfile tokio`, and `vpn-core` with `features = ["mock"]`.
  6. `crates/vpn-cli/Cargo.toml`: name `vpn-cli`; `[[bin]] name = "vpn-client"`, `path = "src/main.rs"`; deps: `vpn-client-rs clap tokio tracing tracing-subscriber`; dev-deps: `tempfile`.
  7. Each library `src/lib.rs` contains only a crate doc comment stating the crate's purpose and `Status: under construction, see docs/ROADMAP.md`. `crates/vpn-cli/src/main.rs` contains a doc comment and `fn main() {}`.
  8. Unused-dependency warnings from cargo are expected in this phase and disappear in later phases; they are not a failure here.
- Success criteria: `cargo metadata` lists 5 workspace members.
- Verify: `cargo metadata --no-deps --format-version 1 | jq -r '.packages[].name' | sort | tr '\n' ' '` prints `vpn-cli vpn-client-rs vpn-core vpn-netstack vpn-wireguard `.

### Task 2.3 — Build and lint baseline
- Goal: the empty workspace builds with the pinned dependency graph.
- Target files: `Cargo.lock` (generated).
- Steps:
  1. Run `ak host gate --max-wait 2m -- cargo build --workspace --all-features`.
  2. Run `cargo fmt --all --check`.
  3. Run `ak host gate --max-wait 2m -- cargo clippy --workspace --all-targets --all-features -- -D warnings`.
- Success criteria: all three exit 0. `Cargo.lock` exists and is committed (this workspace ships a binary).
- Verify: each command exits 0; `cargo tree -p vpn-wireguard -i boringtun --depth 0` prints `boringtun v0.7.1`.

### Task 2.4 — License files and dependency policy
- Goal: dual license texts and a `cargo deny` policy that passes.
- Target files: `LICENSE-MIT`, `LICENSE-APACHE`, `deny.toml`.
- Steps:
  1. `LICENSE-APACHE`: `curl -sf https://www.apache.org/licenses/LICENSE-2.0.txt -o LICENSE-APACHE`.
  2. `LICENSE-MIT`: standard MIT text with the line `Copyright (c) 2026 vpn-client-rs contributors`.
  3. `deny.toml`:
     ```toml
     [graph]
     all-features = true

     [advisories]
     version = 2
     yanked = "deny"

     [licenses]
     version = 2
     allow = ["MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Unicode-3.0", "Zlib"]
     confidence-threshold = 0.9

     [bans]
     multiple-versions = "warn"
     wildcards = "deny"

     [sources]
     unknown-registry = "deny"
     unknown-git = "deny"
     ```
<!-- Red Team: Split cargo deny offline vs advisories - 2026-12-07 -->
  4. Run `ak host gate --max-wait 2m -- cargo deny check licenses bans sources` (works offline).
  5. Run `ak host gate --max-wait 2m -- cargo deny check advisories` (needs network once to fetch the RustSec advisory DB).
- Success criteria: both commands exit 0. If a license not in the allow list appears, do NOT add it: Failure Protocol. If `advisories` fails with a network/fetch error (e.g. failure to fetch the advisory database), that is an environment issue: Failure Protocol; never change `deny.toml` or licenses to work around it.
- Verify: `cargo deny check licenses bans sources 2>&1 | tail -5` shows `bans ok, licenses ok, sources ok`; `cargo deny check advisories 2>&1 | tail -5` shows `advisories ok`.
- Execution note (2026-12-07): `advisories` failed on RUSTSEC-2026-0620 (curve25519-dalek 4.1.3 AVX-512 backend, via boringtun → x25519-dalek 2.0.1). Failure Protocol ran; kongming verified non-exposure (AVX-512 path needs nightly; x25519 uses the Montgomery ladder and the serial basepoint table). Resolution: a reasoned `ignore` entry in `deny.toml` `[advisories]` plus one Consequences line in ADR 0002. Any other advisory still fails the gate.

### Task 2.5 — README stub and CI
- Goal: a truthful README stub and a cross-platform CI workflow.
- Target files: `README.md`, `.github/workflows/ci.yml`, `.github/dependabot.yml`.
- Steps:
  1. `README.md`: title, one-paragraph vision (copy master prompt §15 quote), a `Status` section saying "pre-alpha; nothing is released; see docs/ROADMAP.md", and a License section (MIT OR Apache-2.0). Phase 8 expands it.
<!-- Red Team: Pin actions, least-privilege token, mock-only build - 2026-12-07 -->
  2. `.github/workflows/ci.yml`: triggers `push` and `pull_request`; top-level `permissions:` block with `contents: read`; job `check` with matrix `os: [ubuntu-latest, macos-latest, windows-latest]`, steps: `uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4`, `dtolnay/rust-toolchain` with `components: rustfmt, clippy`, then `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`, `cargo build -p vpn-client-rs --no-default-features --features mock`; job `deny` on ubuntu using `EmbarkStudios/cargo-deny-action`. Pin every other action by commit SHA: for `EmbarkStudios/cargo-deny-action` run `git ls-remote https://github.com/EmbarkStudios/cargo-deny-action refs/tags/v2` and write `uses: EmbarkStudios/cargo-deny-action@<printed-sha> # v2`; for `dtolnay/rust-toolchain` (`stable` is a branch, not a tag) run `git ls-remote https://github.com/dtolnay/rust-toolchain refs/heads/stable` and write `uses: dtolnay/rust-toolchain@<printed-sha> # stable`. No step runs ignored tests.
  3. `.github/dependabot.yml`: `version: 2`, updates for `cargo` (directory `/`, weekly) and `github-actions` (directory `/`, weekly).
<!-- Red Team: Honest CI YAML check - 2026-12-07 -->
- Success criteria: required keys present. YAML is NOT machine-validated locally (this host has no YAML parser: `python3 -c 'import yaml'` fails, no ruby/yq); record "CI YAML not machine-validated locally" in the phase commit body.
- Verify (key presence only, not YAML validity): `grep -c '^permissions:' .github/workflows/ci.yml` prints `1`; `grep -c 'actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4' .github/workflows/ci.yml` prints `1`; `grep -cE '^  (check|deny):' .github/workflows/ci.yml` prints `2`; `grep -c 'no-default-features --features mock' .github/workflows/ci.yml` prints `1`; `grep -cE '@(v[0-9]+|stable)( |$)' .github/workflows/ci.yml` prints `0`; `grep -c '^version: 2' .github/dependabot.yml` prints `1`.

## Failure Protocol
If any Verify step does not meet its stated pass condition, STOP this phase.
Do not improvise a fix, retry blindly, or reason around the failure.
Spawn the `kongming` subagent for next-step counsel and pass:
- the phase and task id,
- what you attempted (the steps you ran),
- the exact command and its full output,
- the pass condition it failed to meet.
Apply kongming's guidance, then re-run the Verify step.
If `kongming` cannot be spawned in this environment, STOP and report the same
failure evidence to the user. Never continue by self-reasoning.

## Phase Verification
- Tasks 2.2–2.5 Verify pass.
- CI workflow is recorded as **unverified** (no remote yet) in the commit body.
- Commit: `build: initialize cargo workspace, license policy and CI`.

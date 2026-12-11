---
phase: 7
title: "Public docs and rustdoc"
status: completed
priority: P2
effort: "12h"
dependencies: [3]
---

# Phase 7: Public docs and rustdoc

## Goal

A user can install, configure and run the client, and a developer can use the library, from documentation in the repository alone. Rustdoc builds warning-free and its examples compile in CI. Nothing is hosted (user decision, 2026-12-09).

## Context

- Today: `README.md` (110 lines) holds the quick start; `docs/` holds design records (ARCHITECTURE, SECURITY_MODEL, PROTOCOL_MATRIX, ADRs, reports). There is no user guide.
- Profile files support only WireGuard (`crates/vpn-client/src/profile.rs:131`); OpenVPN, IPsec and SSL VPN are reachable only through the library API (`ConnectConfig`).
- CI (`.github/workflows/ci.yml`) has `check` (3 OSes), `deny` and `leak-audit`; no rustdoc job. The workspace sets `missing_docs = "warn"`.
- ADR 0009 stability table decides what the docs may promise.

## Files

- Create: `docs/guide/README.md` (index), `docs/guide/install.md`, `docs/guide/profiles.md`, `docs/guide/cli.md`, `docs/guide/library.md`, `docs/guide/troubleshooting.md`
- Modify: `README.md` (shorten the quick start, link the guide), `.github/workflows/ci.yml` (a `docs` job), crate-level docs in `crates/vpn-client/src/lib.rs` and the public items rustdoc reports, `crates/vpn-cli/tests/cli.rs` (`cli_help_matches_guide`) <!-- Red Team: unowned test -->
- Modify: `docs/ARCHITECTURE.md` only for the daemon (one section that links ADR 0010)

## Steps

1. **Guide** (each page under 300 lines; facts linked to source or tests, not copied from plans):
   - `install.md`: toolchain (MSRV from `rust-toolchain.toml`), C compiler, building from a git tag (ADR 0009: git dependency pinned to a tag, no registry), feature flags and their stability class.
   - `profiles.md`: the TOML schema field by field from `profile.rs`, file-permission rules per OS (unix mode rules, Windows owner/DACL rules from SECURITY_MODEL), relative key paths, what a refusal message means.
   - `cli.md`: every subcommand and flag from phase 3, exit codes, the `status --json` schema with `schema_version`, the daemon's lifetime, runtime directory and log file, `proxy` safety (loopback only, no auth on the listener, `--max-connections`) and `--foreground`, and the one-session-per-key rule.
   - `library.md`: connect, TCP, UDP, `resolve`, rebinding, events, the prompter for interactive auth, cancellation and timeouts, and multi-session use. Every snippet is the body of a compiled example under `crates/vpn-client/examples/`, or a doctest.
   - `troubleshooting.md`: handshake timeout, permission refusals, DNS through the tunnel, MTU, "daemon not running", a stale socket, a failed daemon identity check (and `proxy --foreground`), and how to collect `-vv` logs from the CLI and from `daemon.log` without leaking secrets.
2. **Rustdoc.** Fix every warning from `cargo doc --workspace --all-features --no-deps`, and add a crate-level overview with a compiled example (`no_run` where a network is needed). Intra-doc links must resolve. `missing_docs` is already enforced: the workspace lint warns (`Cargo.toml:63`) and CI's Clippy runs with `-D warnings`. <!-- Red Team: redundant steps -->
3. **CI `docs` job** (ubuntu-latest): `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps` (doctests already run in `check`'s `cargo test`), plus a Markdown link check over `README.md` and `docs/guide/` (kept by user decision) with a pinned `lychee` action in offline mode, relative links only, so nothing is fetched from the network.
4. **README**: status, a 10-line quick start and links into the guide; remove the copied details that now live there.

## Verification

- `ak host gate -- env RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps` passes locally; the `docs` job is green on the PR.
- Every guide page's commands were run once on Linux against the phase 3 binary (record "checked on <commit>" at the bottom of each page).
- No guide page states a capability that PROTOCOL_MATRIX does not list as verified; any statement about an experimental protocol says that it is experimental.

## Risk

- Docs drift from code. Response: snippets are compiled examples or doctests, and CLI help text is the source for `cli.md` flags (the page quotes `vpn-client <cmd> --help` output captured in a test, `cli_help_matches_guide`, which fails when they diverge).

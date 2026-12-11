## Phase Implementation Report

### Executed Phase
- Phase: phase-07-public-docs-and-rustdoc
- Plan: plans/261210-0715-m6-cli-docs-profiling/
- Status: completed. PR #20 is open and not merged; the controller merges it.

### Files Modified
- New guide pages in docs/guide/:
  - README.md: 19 lines
  - install.md: 85 lines
  - profiles.md: 115 lines
  - cli.md: 210 lines
  - library.md: 210 lines
  - troubleshooting.md: 114 lines
- New examples in crates/vpn-client/examples/: udp_dns.rs, session_events.rs, prompter.rs, plus their `[[example]]` entries in crates/vpn-client/Cargo.toml.
- README.md was rewritten from 110 lines to 43.
- docs/ARCHITECTURE.md gained one "CLI control daemon" section that links ADR 0010.
- CHANGELOG.md gained one line.
- .github/workflows/ci.yml gained a `docs` job and nothing else.
- crates/vpn-cli/tests/cli.rs gained `cli_help_matches_guide`.
- Doc-comment-only rustdoc fixes in:
  - crates/vpn-fortissl/src/lib.rs and engine.rs
  - crates/vpn-ipsec/src/lib.rs and engine.rs
  - crates/vpn-openvpn/src/lib.rs and testing/fuzz.rs
  - crates/vpn-core/src/engine.rs
  - crates/vpn-client/src/lib.rs (crate overview and feature table)
- crates/vpn-cli/Cargo.toml now sets `doc = false` on the `vpn-client` bin. Both of these files fall outside the listed paths; see Issues.

### Tasks Completed
- [x] Guide: install, profiles, cli, library and troubleshooting pages, plus an index. Each page is under 300 lines, links its facts to source or tests, and ends with "checked on <commit>".
- [x] Rustdoc: `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps` passes, the crate-level overview has a compiled `no_run` example, and intra-doc links resolve.
- [x] CI `docs` job: rustdoc with `-D warnings`, then `lycheeverse/lychee-action@e7477775783ea5526144ba13e8db5eec57747ce8 # v2.9.0` with `--offline --include-fragments` over README.md and docs/guide/.
- [x] README: status, a quick start of about 10 lines, and links into the guide.
- [x] `cli_help_matches_guide`: I checked that it fails on a changed help line and on a removed block.
- [x] library.md snippets are generated verbatim from line ranges of the compiled examples.
- [x] Every guide command was run once on Linux:
  - The CLI ran against the in-process loopback WireGuard `TestPeer`, started from a scratch example that was not committed.
  - The handshake-timeout case took 46.7 s.
  - The refusal cases (profile and runtime directory), a 116-byte socket path, a stale socket after SIGKILL, the identity failure (by replacing `daemon.secret`) and the `-vv` daemon log were all reproduced.
  - The examples ran.
  - The UDP half of `udp_dns` was checked separately, because the peer has no DNS server.

### Tests Status
- Build and type check: `cargo fmt --all --check` and `cargo clippy --workspace --all-targets --all-features -- -D warnings` pass.
- Rustdoc: passes with `-D warnings`.
- Unit and integration tests: `cargo test -p vpn-cli` and `cargo test --workspace --all-features` pass.
- Link check: lychee 0.24.2 offline over README.md and docs/guide/ reported 0 errors.
- CI on PR #20 at 796e0a6 is all green: check on ubuntu, macos and windows, docs, deny, leak-audit, desktop interop and fuzz seeds.
  - The first macOS run failed only in the known vpn-ipsec handshake timing flake (`one_loss_on_each_exchange_still_connects`). A rerun of that job passed.
  - An earlier Windows failure was mine. clap prints the argv[0] name, `vpn-client.exe`, in Windows usage lines, so `cli_help_matches_guide` now maps it to `vpn-client` (commit 776f34d).
  - The Windows daemon pipe hang came from the base branch and was fixed there (0836be2, f719d88).

### Issues Encountered
- **Two files outside the listed paths were changed, both manifests:**
  - crates/vpn-client/Cargo.toml needs `[[example]]` entries with `required-features` for the new examples.
  - crates/vpn-cli/Cargo.toml needs `doc = false` on the bin. Without it, `cargo doc` writes the `vpn-client` binary's page over the `vpn_client` library's index (cargo warns about an "output filename collision"). Neither change alters behaviour.
- **Socket path limit:** the brief said "under 108 bytes", but the code refuses `control.sock` paths over 103 bytes (`MAX_SOCKET_PATH`, for macOS). The client prints `socket path ... is longer than 103 bytes; use a shorter runtime directory`, and the daemon logs `cannot listen on ...`. The guide states 103 bytes.
- **DNS resolver text:** library.md and troubleshooting.md describe the resolver from the separate resolver PR. The PR body asks for that PR to merge first.
- **`SessionOptions` is not re-exported by `vpn_client`:** library users need `vpn-core` as a second git dependency to change timeouts, the prompter or cancellation. install.md documents this. A re-export would be an API change, so it was left alone.
- **Downstream builds need the smoltcp patch:** they must copy the `[patch.crates-io]` smoltcp entry, because vpn-netstack calls `set_min_rto`. install.md says so. I did not build a downstream crate.
- **`fortissl`:** PROTOCOL_MATRIX lists Fortinet SSL VPN as "not started", but the feature exists. The guide calls it experimental and unverified against a gateway.
- **Two observations outside this phase's scope, left as they are:**
  - `daemon.pid` is created with mode 0664.
  - A missing profile file exits 1 (an I/O error), not 2; the guide documents the actual behaviour.

### Coordinator requests handled
- I merged origin/feat/m6-cli-commands twice: once for the Windows pipe fix (0836be2) and once for the clippy fix (f719d88). The ADR 0009, ADR 0010 and SECURITY_MODEL edits were kept.
- cli.md now says the daemon does not keep the starting command's stdout or stderr open (on Windows the CLI clears the inherit flag on its standard handles).
- After #19 merged, I merged origin/main (796e0a6). PR #20's diff is now the docs work only, and the PR body was updated to match.

### Next Steps
- The controller merges PR #20.
- Phase 8 (review and close) can include this PR.

Status: DONE_WITH_CONCERNS
Summary: The guide, rustdoc fixes, three new examples, `cli_help_matches_guide` and the CI docs job are done. PR #20 is open against main with CI fully green and was not merged.
Concerns/Blockers: Two manifests outside the listed paths were changed. The DNS text in the guide assumes the separate resolver PR merges. `SessionOptions` needs a `vpn-core` dependency.

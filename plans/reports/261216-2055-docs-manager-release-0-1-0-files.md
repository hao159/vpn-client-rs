# Release 0.1.0 files: docs-manager report

Branch `release/0.1.0` (commit `df06062`, pushed, no PR, no tag). Stateful record, 2026-12-16.

## Surfaces changed

- `CHANGELOG.md`: `[Unreleased]` renamed to `[0.1.0] - 2026-12-16` with a short scope paragraph; new empty `[Unreleased]`; link references at the bottom.
- `Cargo.toml`: `repository` in `[workspace.package]`; all 12 crates have `repository.workspace = true`. `publish = false` is unchanged. `fuzz/` is a separate workspace and was left alone.
- `SECURITY.md`: supported version 0.1.x (only the latest 0.1 release); reports go through the Security tab's "Report a vulnerability". Checked with the GitHub API: the repo is public and private reporting is enabled.
- `README.md`: Status names the 0.1.0 release URL and the CHANGELOG, and lists default vs experimental features using PROTOCOL_MATRIX wording.

## Added to the CHANGELOG, by area

Every entry was checked against the source, Cargo features and the PR bodies.

- Core: the Prompter contract (`Prompter`, `PromptRequest`, `PromptAnswer`, `OtpMode`, `ChannelPrompter`/`prompt_channel`, `SessionOptions::prompter`/`interactive_timeout`, `ConnectDeadline`, `SessionEvent::OpenBrowser`/`PushPending`, `Capabilities::interactive_auth`); `VpnError::Rejected` and the shared helpers.
- Base engines. These were missing from the old section, which only listed the M7 follow-ups:
  - the OpenVPN engine (#4, with the #5 alert retry folded in);
  - the IPsec engine (#6).
- M4 Fortinet:
  - IPsec: `fortigate_compat`, legacy RSA method 1, ECDSA methods 9/10 and RFC 7427 SHA-256/384, the IDr DN rule, OTP append, `push_wait`, `INTERNAL_IP4_SUBNET` routes and RFC 7383 IKE_AUTH fragment reassembly;
  - the `vpn-fortissl` engine (password/token, push, SAML browser, cookie, client cert, logout) and its `vpn_client` re-exports;
  - `VpnClient::connect_with_events`.
- M5:
  - Windows ACL checks;
  - fuzzing (`testing` features, 22 targets, `fuzz.yml`);
  - leak audit (`scripts/leak`, CI `leak-audit`, `--daemon`);
  - Criterion benchmarks and baseline;
  - dhat memory profile;
  - the security-review fixes, under Fixed: WireGuard ICMP, `EACCES` transient, netstack panic, pre-auth retryability, IKE replay liveness, the `verify_x509_name` warning.
- PRs #49 to #61:
  - the `vpn-sstp` engine, folding in the #52 duplicate-EAP and CCP/IPv6CP rejects;
  - SSTP TOML profile;
  - the `vpn-anyconnect` engine, folding in the #53 base MTU, with `with_ipv6_routes`;
  - `Profile::load_anyconnect` (nonsecret reader);
  - managed recovery: SSTP and CSTP `with_cookie_refresh` (#57), and `connect_fortissl_rebinding` with `FortiSslCookie` (#59);
  - the `vpn-ppp-eap` and `vpn-l2tp` crates;
  - the `vpn-ipsec` `l2tp-*` features;
  - the `l2tp-lab` feature (`connect_l2tp_lab`, `L2tpLabSession`, #60);
  - the FortiSSL cancellation fix;
  - interop workflows and labs;
  - `windows-sys` 0.61 to 0.101, under Changed.
- Docs: ADR 0006/0007/0009 Accepted and ADR 0008 Proposed; protocol expansion gates; security review scope; MTU sizing; Vietnamese guide.
- Corrected one existing line: ADR 0011 was listed as Proposed, but its file says Accepted.

## Deliberately not added

- #61 (netstack peer ephemeral port) and #58 (desktop stock-client wrapper): test tooling only.
- WireGuard IPv6 outer + PSK (#51): test fixtures only, with no production change. The interop bullet mentions it. PSK support was already in the WireGuard entry.
- OpenVPN password-only: the existing `user_auth` entry already says "with or without a client certificate". #49 added only tests, an import fixture and a report.
- No new **Breaking** markers. I found no API break to an experimental feature in #49 to #61; the new APIs are additive.

## Verification

- `cargo metadata --format-version 1 --no-deps`: OK. All 12 packages report the repository URL and `publish = []`.
- `ak host gate -- cargo check --workspace --all-features`: OK.
- Relative links and anchors in CHANGELOG, README and SECURITY: all resolve (scripted check).

## Unresolved

- The release URL and the compare link only resolve once `v0.1.0` is tagged.
- The 2026-12-16 date needs adjusting at tag time if the tag is cut later. The main history shows merges dated 2026-12-17, which is UTC commit time.
- The CHANGELOG is ordered by area inside Added/Changed/Fixed. It is not a strict per-crate regrouping of the pre-existing bullets: I inserted entries next to related ones and did not reorder existing text.
- I could not write this report to the shared-checkout path, because worktree isolation refused it. It is in the worktree, uncommitted.

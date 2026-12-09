---
phase: 4
title: "Interactive-auth contract"
status: pending
priority: P1
effort: "18h"
dependencies: [2]
---

# Phase 4: Interactive-auth contract

## Goal

Turn `Capabilities::interactive_auth` from a bare flag into a working contract:
- an engine can ask the application for a secret or an OTP, or open a browser login, and wait for the result under cancellation;
- time spent waiting on the user pauses the connect deadline everywhere it is read, in the session and inside every engine;
- a one-time answer is never replayed.

## Context

- `crates/vpn-core/src/capabilities.rs:40`: `interactive_auth: bool`. Every engine sets it to false, and nothing reads it.
- `crates/vpn-core/src/engine.rs:16-25`: `EngineContext { cancel, events, packet_capacity, connect_timeout }`, built only at `crates/vpn-core/src/session.rs:250-255` from `&SessionOptions`.
- Engines turn `connect_timeout` into their own fixed `Instant`:
  - `crates/vpn-ipsec/src/engine.rs:96-101` passes it to `Exchanger::connect`, stored at `exchange.rs:52,76` and read at `handshake.rs:869,917-921`;
  - `crates/vpn-ipsec/src/lib.rs:74` (`handshake_then_delete`);
  - `crates/vpn-openvpn/src/engine.rs:107-109`.
- `session.rs:262` wraps each attempt in `tokio::time::timeout(opts.connect_timeout, …)`. `:297-298` makes only `Cancelled` and `Rejected` terminal; everything else, including `Config`, is retried (`max_attempts` 3, `:52`).
- `SessionOptions` derives `Debug, Clone` (`session.rs:70`). Its 12 literals all use `..SessionOptions::default()`. `ConnectOptions { session }` is at `crates/vpn-client/src/client.rs:80-84`. There is no session builder.
- `vpn-core` does not depend on `secrecy`. The engines' secret wrapper is `secrecy::SecretString` (`crates/vpn-ipsec/src/config.rs:7,26`).

## Design

<!-- Red Team: deadline reaches engines; prompt semantics; prompter route; Config retry -->

- **`vpn_core::prompt`:**
  - `#[non_exhaustive] enum PromptRequest { Secret { label }, Otp { message } }`;
  - `enum PromptAnswer { Text(SecretString), Dismissed }`;
  - `#[async_trait] trait Prompter: Send + Sync { async fn prompt(&self, id: PromptId, req: PromptRequest) -> PromptAnswer; fn cancel(&self, id: PromptId) {} }`.

  A `PromptId` is unique per request. The session calls `cancel` when an attempt ends with a prompt still open, so the app can close its dialog. An answer for an unknown or old id is discarded.
- **Browser logins.** A browser login is not a prompt:
  - The engine emits `SessionEvent::OpenBrowser { url }` and waits for its own localhost callback inside an interactive scope (see below).
  - Push approvals emit `SessionEvent::PushPending { message }` and never pause the clock by themselves.
  - Both are new `SessionEvent` variants, sent on the existing event channel.
- **`OtpMode { None, Append }`** is defined once, in `vpn_core::prompt`. The IPsec and SSL VPN configs both use it.
- **The pausable deadline:**
  - `EngineContext.connect_timeout: Duration` is replaced by `deadline: ConnectDeadline`, a cheap clonable handle created for each attempt in `run_one_attempt` and shared with that attempt's outer wait.
  - API:
    - `deadline.instant()` returns the current, possibly extended, `Instant`;
    - `deadline.sleep_until()` is a future that re-arms when the deadline moves;
    - `ctx.interactive(fut)` pauses the deadline for as long as `fut` runs, bounded by `SessionOptions.interactive_timeout` (default 5 min, total per attempt).
  - `ctx.prompt(req)` is `ctx.interactive(prompter.prompt(..))`.
  - Engines read the deadline through the handle on every wait, never once at the start.
  - `Exchanger` takes the handle instead of an `Instant`; the OpenVPN engine and `handshake_then_delete` are migrated the same way.
- **Prompter route.**
  - Add `SessionOptions.prompter: Option<Arc<dyn Prompter>>` and `interactive_timeout`.
  - Write `Debug` by hand (the prompter shows as present or absent).
  - The prompter is reachable through `ConnectOptions.session`, unchanged.
  - Add `secrecy.workspace = true` to `vpn-core/Cargo.toml`.
- **A missing prompter fails before the first attempt.** `VpnClient::connect` checks the config's needs (a `needs_prompter()` on each config) against `options.session.prompter` and returns `VpnError::Config` without calling the engine. Inside an engine, `ctx.prompt` with no prompter returns `Rejected("interactive auth required")`. The session's retry classification is unchanged.
- **No replay.**
  - The prompter is called again on every attempt. Engines never cache OTP answers, browser results or derived cookies across attempts (SSL VPN cookie scope: phase 7).
  - A refusal after the user answered an OTP or completed a browser login is `Rejected`.
  - `Dismissed` maps to `Cancelled`.
- **Capabilities.** `interactive_auth` keeps its meaning, "may require". Engines that support prompting return `true` from `static_capabilities()`, independent of config.
- **Extension trace.** IPsec (OTP append) and SSL VPN (Secret, OTP, browser, push) are the two real users. A likely next variant, another SAML VPN such as AnyConnect, fits `OpenBrowser` plus `ctx.interactive` unchanged. The proof is that phase 6's SAML test needs no SSL VPN-specific type in `vpn-core`.

## Files to Create / Modify

- Create: `crates/vpn-core/src/prompt.rs`, `crates/vpn-core/src/deadline.rs`
- Modify: `crates/vpn-core/{Cargo.toml,src/engine.rs,src/session.rs,src/state.rs,src/lib.rs,src/capabilities.rs,src/mock.rs}`
- Modify, to read the deadline through the handle:
  - `crates/vpn-ipsec/src/{engine.rs,exchange.rs,handshake.rs,lib.rs}`;
  - `crates/vpn-openvpn/src/engine.rs`;
  - `crates/vpn-wireguard` connect, if it reads `connect_timeout` (`grep -rn connect_timeout crates/`).
- Modify the `EngineContext` constructors (5):
  - `crates/vpn-core/src/session.rs:250`;
  - `crates/vpn-openvpn/src/engine/tests.rs:144`;
  - `crates/vpn-openvpn/tests/live_openvpn_steps.rs:36`;
  - `crates/vpn-ipsec/src/engine/tests.rs:25`;
  - `crates/vpn-ipsec/tests/live_ipsec_steps.rs:135`.
- Modify: `crates/vpn-client/src/client.rs` (prompter pre-check), `docs/adr/0004-engine-contract.md` (amendment section, decision unchanged)

## Tasks & Steps

1. Add `deadline.rs` and switch the session's outer wait to `deadline.sleep_until()`.
2. Replace `EngineContext.connect_timeout` and migrate the readers and constructors listed above.
3. Add `prompt.rs`, the new `SessionEvent` variants and the `SessionOptions` fields, and write the manual `Debug`.
4. Add the `VpnClient::connect` pre-check.
5. Extend `MockEngine` (mock feature only) with a scripted prompt sequence.
6. **Tests (paused time):**
   - **Mock engine:**
     - a 60 s prompt inside a 15 s `connect_timeout` connects;
     - total interactive time over `interactive_timeout` fails;
     - cancelling mid-prompt returns `Cancelled` and calls `Prompter::cancel`;
     - a retry after a transient failure prompts again with a new id;
     - a late answer for an old id is discarded;
     - a missing prompter fails with `attempts == 1` and the engine never called;
     - `Debug` of an answer and of `SessionOptions` shows no secret.
   - **Real engine:** the IPsec engine against the in-repo test gateway (`crates/vpn-ipsec/src/testing.rs`), with a scripted 60 s OTP prompt and the default `connect_timeout`, connects.

## Verification

- `ak host gate --max-wait 0 -- cargo test --workspace --all-features`
- `cargo clippy --workspace --all-features -- -D warnings`. The public API change compiles on all three CI OSes.

## Risk

- This changes a shared contract and touches every engine's deadline handling. WireGuard, OpenVPN and IPsec behaviour must stay identical with no prompter and no prompts; their existing tests, and one `run-m2.sh all` plus one `run-m3.sh all`, are the guard.

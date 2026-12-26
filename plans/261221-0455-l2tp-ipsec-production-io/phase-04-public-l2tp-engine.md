---
phase: 4
title: "Public L2TP engine"
status: completed
priority: P1
effort: "16h"
dependencies: [3]
---

# Phase 4: Public L2TP engine

## Goal

Expose the phase 2 and phase 3 path as an experimental library engine behind a non-default `l2tp` feature of `vpn-client-rs`. That means:
- `ProtocolKind::L2tp`, `ConnectConfig::L2tp(L2tpConfig)` and an `L2tpEngine` implementing `VpnEngine`;
- a checked TOML profile `[l2tp]`;
- `connect_rebinding` support.

There is no CLI or daemon support (user decision).

## Context

- `ProtocolKind`: `crates/vpn-core/src/capabilities.rs`.
- `ConnectConfig`, `supports_rebinding` and engine selection: `crates/vpn-client/src/client.rs` (around lines 95–240 and 326–420).
- Profiles: `crates/vpn-client/src/profile.rs`, `crates/vpn-client/src/profile/ipsec.rs` (IKE fields), `crates/vpn-client/src/profile/sstp.rs` (EAP-TLS certificate fields and routes), `profile/files.rs` (private file permission checks).
- Model tests: `crates/vpn-client/tests/sstp.rs` and `crates/vpn-client/tests/sstp/profile.rs`.
- **Outer IKE auth:** exactly what `IpsecConfig` does today (gateway certificate plus EAP from the IPsec section).
- **Inner PPP auth:** EAP-TLS with its own CA, server name, client certificate and key (the `EapTls` type used by the lab engine `crates/vpn-ipsec/src/handshake/transport/socket/engine.rs`). Neither layer substitutes for the other.
- Feature policy: experimental and off by default ([ADR 0009](../../docs/adr/0009-versioning-and-releases.md)).

## Files to Create / Modify

- Modify: `crates/vpn-core/src/capabilities.rs` (`ProtocolKind::L2tp`, documented as experimental).
- Create: `crates/vpn-ipsec/src/l2tp_engine.rs` (`L2tpConfig`, `L2tpEngine`), under `#[cfg(feature = "l2tp")]`.
- Modify: `crates/vpn-ipsec/src/lib.rs` (re-exports under the feature).
- Modify: `crates/vpn-client/Cargo.toml`. Add `l2tp = ["ipsec", "vpn-ipsec/l2tp"]` with the comment `# Library only: IKEv2 transport-mode L2TP with PPP EAP-TLS and explicit IPv4 routes.`
- Modify: `crates/vpn-client/src/client.rs`, `crates/vpn-client/src/lib.rs`, `crates/vpn-client/src/profile.rs`.
- Create: `crates/vpn-client/src/profile/l2tp.rs`.
- Create: `crates/vpn-client/tests/l2tp.rs`.

## Tasks

### Task 4.1 — Engine type
- Goal: `L2tpEngine::new(config)` for one-shot use and `L2tpEngine::new_rebinding(config)`, mirroring `SstpEngine`. `connect` runs `handshake::establish_child(.., ChildRequest::Transport { local_port })`, then `driver::run_with_kind(params, ChildKind::Transport { local, remote })` (local:`local_port` and gateway:1701, the negotiated selectors) plus `l2tp_session::run`. The driver `mtu` must be at least the inner MTU plus the PPP and L2TP headers plus 28: the driver drops and counts any transport payload where `len + 28 > mtu`, and returns `EstablishedTunnel` with the session's `TunnelConfig`. Capabilities: `ProtocolKind::L2tp`, `Userspace`, `ipv4: true`, `ipv6: false`, `interactive_auth` the same as `IpsecEngine`.
- `L2tpConfig` fields: `ipsec: IpsecConfig`, `ppp: EapTls`, `routes: Vec<Ipv4Net>` (required, non-empty), `local_port: u16` (default 1701). It has a redacted `Debug`.
- Prerequisites, from the phase 3 checkpoint:
  - **MRU first.** Our LCP Configure-Request carries no options, so a stock pppd keeps its default 1500 MTU toward us. The session and the netstack then drop inbound packets of 1401–1500 bytes. Before Task 4.4, add an opt-in `PppOptions` field that requests MRU 1400 in our LCP Configure-Request and handles Ack, Nak and Reject. Opt-in keeps the lab's first LCP bytes unchanged. Add a session test where the scripted LNS sends no MRU option and assert `mtu == 1400`.
  - **Driver MTU constant.** Take the driver MTU from a constant exported beside `MAX_MTU` (1400 + 4 PPP + 6 L2TP + 28 = 1438), and assert it at engine construction. Do not compute it by hand.
  - **Session run contract.**
    - `l2tp_session::run` returns `Result<()>`, and the `TunnelConfig` arrives on a oneshot. A failure before establishment drops the sender, so surface the task's error, not the receive error.
    - Setup failures can be `TunnelLost` (no SCCRP, control give-up) or `Timeout`; decide how `connect` and `connect_rebinding` classify them. PPP authentication failure is `Rejected` and is never retried.
    - The caller picks the L2TP `Ids`, and must drop the driver channel after the session returns so the driver sends IKE DELETE.
- Success criteria: `cargo check -p vpn-ipsec --features l2tp` passes, and a unit test `l2tp_config_debug_is_redacted` passes.
- Verify: `ak host gate -- cargo test --locked --offline -p vpn-ipsec --lib --features l2tp l2tp_engine::` exits 0 with at least 1 passed.

### Task 4.2 — Client wiring
- Goal: `ConnectConfig::L2tp` exists only with the feature. `supports_rebinding()` returns `true` for it. `connect` is one-shot and `connect_rebinding` uses `new_rebinding`. `VpnClient::protocols()` lists L2TP only with the feature on. `Debug` prints `ConnectConfig::L2tp(<redacted>)`.
- Target files: `crates/vpn-client/src/client.rs` (every `match` on `ConnectConfig`), `lib.rs` re-exports (`L2tpConfig`).
- Verify:
  - `ak host gate -- cargo check --locked --offline -p vpn-client-rs --no-default-features --features l2tp` exits 0.
  - `ak host gate -- cargo check --locked --offline -p vpn-client-rs` exits 0 (default features, no L2TP).

### Task 4.3 — TOML profile
- Goal: `protocol = "l2tp"` with an `[l2tp]` section:
  - IKE fields: the same names and rules as `IpsecSection` (`gateway`, `gateway_id`, `ca_file`, `eap_identity`, `password_file`, `dpd_interval_secs`);
  - PPP EAP-TLS fields: the same names as `SstpSection` (`eap_identity` becomes `ppp_identity`, plus `eap_server_name`, `eap_ca_file`, `cert_file`, `key_file`);
  - `routes` (required) and `local_port` (optional).
  
  Private files go through the same permission checks as the other profiles. Writing a profile round-trips.
- Target files: `crates/vpn-client/src/profile/l2tp.rs`, `profile.rs`, `profile/write.rs`.
- Success criteria: tests in `crates/vpn-client/tests/l2tp.rs` (module `profile`), mirroring `tests/sstp/profile.rs`:
  - `checked_profile_round_trips`;
  - `world_readable_key_is_refused`;
  - `empty_routes_are_refused`;
  - `unknown_field_is_refused`.
- Verify: `ak host gate -- cargo test --locked --offline -p vpn-client-rs --no-default-features --features l2tp --test l2tp` exits 0 with at least 4 passed.

### Task 4.4 — End-to-end through the public API against the scripted peer
- Goal: one in-process test connects through `VpnClient::connect_rebinding` to the scripted IKE responder and LNS from `transport_review` (exposed under the `testing` feature if needed). The test then checks:
  - UDP and TCP echo, including one 1400-byte inner packet echoed end to end;
  - `session.resolve()` through IPCP DNS;
  - a forced transport break with one reconnect, the same lease, and the old socket refused;
  - a clean disconnect with CDN, StopCCN and IKE DELETE observed by the peer.
- Loopback constraint: `Offer::new` refuses loopback and equal local and peer addresses, so an in-process connect over 127.0.0.1 stops before IKE_AUTH. Decide the test seam at the start of this task. The default is a `testing`-feature seam that lets the scripted peer test use loopback; do not loosen `Offer::new` for production. If no seam is acceptable, STOP and consult kongming before moving the test to the guest lab. This is the first test to carry a transport IKE_AUTH through `establish_child`.
- Target files: `crates/vpn-client/tests/l2tp.rs`.
- Success criteria: tests `managed_l2tp_session_echoes_resolves_and_recovers` and `a_detected_nat_fails_closed_with_unsupported` pass.
- Verify: same command as 4.3, at least 6 passed.

### Task 4.5 — Regression gate
- Verify, each must exit 0:
  - `ak host gate -- cargo test --locked --offline --workspace --all-features`. If the known Unix-socket failures listed in `docs/PROTOCOL_EXPANSION.md` appear, compare the failing test names with `main` and accept only identical names.
  - `ak host gate -- cargo clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`
  - `RUSTDOCFLAGS="-D warnings" ak host gate -- cargo doc --locked --offline --workspace --all-features --no-deps`
  - `bash scripts/interop/check-features.sh`. First add `l2tp` to its `for feature in ...` list, and add the L2TP entry to `protocols_lists_compiled_engines_in_order` in `crates/vpn-client/tests/registry.rs`, after `Sstp` in enum order.
  - `cargo fmt --all -- --check`

## Decisions recorded during the phase

- **Task 4.4 test location (the user approved this on 2026-12-21, on kongming's recommendation).**
  - The scripted IKE responder, its test CA and the L2TP fixtures compile only inside `vpn-ipsec` unit tests. Exporting them would have cost about 1,700 lines, optional certificate dependencies, and a test surface the fuzz crate (which enables `testing`) would compile.
  - So `managed_l2tp_session_echoes_resolves_and_recovers` and `a_detected_nat_fails_closed_with_unsupported` run in `crates/vpn-ipsec/src/l2tp_engine/tests.rs`, through `TunnelSession::connect_managed` under paused time. This follows the IPsec precedent in `engine/tests.rs`.
  - The loopback seam is `#[cfg(all(test, feature = "l2tp"))]`, not a `testing` feature, and applies only to an exactly listed gateway address. The NAT check keeps the real socket addresses, and `Offer::new` is unchanged.
  - `crates/vpn-client/tests/l2tp.rs` keeps the four profile tests and adds four more:
    - redaction and rebinding;
    - invalid configuration refused;
    - `connect` and `connect_rebinding` reaching IKE_SA_INIT on a silent loopback socket;
    - one-shot `connect` making a single attempt whatever the caller's policy.
  - `Session::resolve` and old-socket refusal through `VpnClient` are proven for L2TP in phase 5 Task 5.2.
  - Files changed outside the phase's list:
    - IKE handshake: `handshake.rs` (the seam), `handshake/tests.rs`, `handshake/tests/l2tp_peer.rs` (new) and `handshake/tests/transport_review/lns.rs`.
    - Production IPsec code: `crates/vpn-ipsec/src/engine.rs`. The prompting and gateway-resolution steps of `IpsecEngine::connect` were extracted into helpers for `L2tpEngine` to share, with no behaviour change.
    - L2TP session and driver: `l2tp_session.rs` with its tests, `driver/transport_tests.rs` and `l2tp_engine/tests.rs`.
    - `vpn-l2tp`: `lib.rs`, `ppp.rs`, `ppp/link.rs` and `wire.rs` with their tests (the MRU option and the review fixes), and `tests/common/eap_tls.rs`.
    - Profiles: `files.rs`, `ipsec.rs` and `sstp.rs` under `crates/vpn-client/src/profile/`. The PEM and password-file helpers moved here unchanged, to be shared.
    - Features: the `vpn-client-rs` `l2tp` feature also enables `dep:rustls`, for the PEM parsing.
- **Verify for 4.4**, which replaces the count gate above (that gate already passes without the 4.4 tests):
  - `ak host gate -- cargo test --locked --offline -p vpn-ipsec --lib --features l2tp l2tp_engine::` exits 0, and both named tests pass;
  - `ak host gate -- cargo test --locked --offline -p vpn-client-rs --no-default-features --features l2tp --test l2tp` exits 0 with at least 7 passed;
  - `cargo test -p vpn-ipsec --lib` still builds and passes without `l2tp`.
- **Forced break.** The forced break is a silent blackhole under the paused clock; a gateway IKE DELETE is the fallback.
- **NAT classification.** `Unsupported` stays retryable, because the NAT detection reply is unauthenticated. That means 3 IKE_SA_INIT attempts per connect, times 1 through `connect` or times 3 through `connect_rebinding`; no identity is sent on any of them.
- **MTU and keys.**
  - Nak to a larger MRU fails the link.
  - The tunnel MTU follows a peer MRU below 1400. pppd sets its own interface MTU to the same value, so it does not send larger packets.
  - Each attempt copies the PPP EAP-TLS identity, including its private key, because `PppSetup` takes it by value. Avoiding the copy needs a `vpn-l2tp` API change, which is not in scope.

- Review outcome (0111b50):
  - A late or stale Configure-Ack is discarded, and so is a Nak or Reject with a stale id. Before, the stored Ack carried the PPP protocol field, so a late duplicate Ack ended the open link.
  - LCP replies (Echo-Reply, Protocol-Reject, Code-Reject) are truncated to `LCP_REPLY_LIMIT`, so they always fit `DRIVER_MTU`.
  - The lab path inherits these tolerances through the shared `PppSetup`. The hosted L2TP transport lab was green on 0111b50 (run 50856177610).

## Risk Assessment

- **API surface creep.** Signal: `cargo public-api` or a rustdoc diff shows new items outside `#[cfg(feature = "l2tp")]`. Response: gate them, then re-run 4.5.
- **Password handling regresses for IPsec.** Signal: `tests/profile_protocols.rs` fails. Response: the Failure Protocol.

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

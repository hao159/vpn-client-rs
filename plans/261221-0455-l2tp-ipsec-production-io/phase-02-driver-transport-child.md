---
phase: 2
title: "Driver transport child"
status: completed
priority: P1
effort: "32h"
dependencies: [1]
---

# Phase 2: Driver transport child

## Goal

Give the M7 IKEv2 driver a second child kind: a transport-mode CHILD SA with exact UDP selectors that carries opaque UDP payloads. All existing rekey, collision, DPD, DELETE and `AUTH_LIFETIME` behavior must apply to it unchanged. The tunnel-mode path must be byte-for-byte unchanged.

## Context

- Driver: `crates/vpn-ipsec/src/driver.rs`.
  - `struct State` (around line 420) holds `to_netstack`, `routes`, `local`, `mtu` and `selectors`.
  - `outbound()` (around line 1427) is the only inner-IP send path.
- Rekey: `crates/vpn-ipsec/src/rekey.rs` already takes selectors as parameters.
- Transport seal/open: `crates/vpn-ipsec/src/esp/transport.rs`.
- Transport policy and offer: `crates/vpn-ipsec/src/l2tp_policy.rs` (`USE_TRANSPORT_MODE` 16391, single-host UDP selectors, remote port 1701).
- Engine entry: `crates/vpn-ipsec/src/engine.rs` (`IpsecEngine`). The handshake builds a CP request for tunnel mode; transport mode must send none.
- Regression guard: the existing test file `crates/vpn-ipsec/src/driver/tests.rs` must not change.
- Phase 1 spike report: read its driver-probe table first.
- Decision: address translation is refused. ESP is always UDP-encapsulated, because the client forges its NAT detection source hash (`handshake.rs`, `nat_source: random(rng)?`). No production code reads the gateway's NAT_DETECTION_* notifies today, so Task 2.5 adds that check.

## Files to Create / Modify

- Modify: `crates/vpn-ipsec/src/driver.rs`, `crates/vpn-ipsec/src/rekey.rs`, `crates/vpn-ipsec/src/engine.rs`, `crates/vpn-ipsec/src/esp/transport.rs`, `crates/vpn-ipsec/src/handshake.rs` (child request only).
- Modify: `crates/vpn-ipsec/Cargo.toml`. Add feature `l2tp = ["dep:vpn-l2tp", "dep:smoltcp"]` beside the existing lab chain. Do not remove the lab features yet.
- Create: `crates/vpn-ipsec/src/driver/transport_tests.rs`, declared from `driver.rs` under `#[cfg(all(test, feature = "l2tp"))]`.

## Tasks

### Task 2.1 — Introduce the child kind without behavior change
- Goal: an `enum ChildKind { Tunnel, Transport { local_port: u16 } }` threaded through child setup. Every existing call site uses `Tunnel`.
- Target files: `driver.rs`, `engine.rs`, `rekey.rs`.
- Steps:
  1. Add `ChildKind` as `pub(crate)` in `driver.rs`.
  2. Add it to the driver's setup struct and to `State`.
  3. Pass `ChildKind::Tunnel` from every current constructor.
  4. Do not change any wire output.
- Success criteria: it compiles, and all existing tests pass with `driver/tests.rs` untouched.
- Verify:
  - `git diff --quiet main -- crates/vpn-ipsec/src/driver/tests.rs` exits 0.
  - `ak host gate -- cargo test --locked --offline -p vpn-ipsec --lib driver::` exits 0, and the summary line shows `0 failed`.

### Task 2.2 — Transport-mode CHILD request in IKE_AUTH
- Goal: with `ChildKind::Transport`, IKE_AUTH carries `USE_TRANSPORT_MODE`, exact UDP selectors and no CP. A response that lacks `USE_TRANSPORT_MODE`, changes a selector or port, or assigns a virtual IP is refused with an authenticated DELETE. There is no tunnel-mode retry.
- Target files: `handshake.rs` (child payload building), reusing the selector and notify builders in `l2tp_policy.rs` rather than duplicating them.
- Steps:
  1. Move or reuse the `l2tp_policy.rs` offer and selector helpers so the production handshake calls them for `Transport`.
     - Do not reuse `Offer::confirm` verbatim. It refuses `AUTH_LIFETIME`, but the production path must accept it and end the tunnel at 90 % of the lifetime, as in tunnel mode.
  2. Leave the `Tunnel` branch byte-identical.
- Success criteria: new unit tests in `transport_tests.rs`:
  - `transport_child_is_offered_with_mode_notify_and_exact_selectors`;
  - `a_response_without_transport_mode_is_refused_and_deleted`;
  - `a_response_with_other_selectors_is_refused_and_deleted`;
  - `a_virtual_ip_in_a_transport_response_is_refused`.
- Verify: `ak host gate -- cargo test --locked --offline -p vpn-ipsec --lib --features l2tp driver::transport_tests` exits 0 with at least 4 passed.

### Task 2.3 — Carry opaque UDP payloads for a transport child
- Goal: for `Transport`, the driver channel carries L2TP UDP payloads, not IP packets.
  - **Outbound:** seal with `esp/transport.rs` toward gateway:1701 from local:`local_port`.
  - **Inbound:** open, check the selectors, and pass the UDP payload up.
  - **Checksums:** checksum 0 is accepted on inbound (user decision). A non-zero wrong checksum is dropped and counted. Outbound always sets a correct checksum.
- Target files: `driver.rs` (`outbound()` and the inbound ESP branch, behind a `match` on the kind), `esp/transport.rs`.
- Design notes:
  - The child kind lives in the driver `State`. There is one seal site (`seal_outbound`) and one open site (`inbound_esp`), so do not use a global or a per-SA flag.
  - `Transport` owns its `EspSa` by value. Turn the UDP framing into functions over `&mut EspSa` so that current, previous and redundant children share them.
  - The test peer must open strictly as UDP (next header 17). A child that seals as tunnel (4) after a rekey must then fail the test, not pass silently.
- Steps:
  1. In `esp/transport.rs`, replace the `udp.checksum() == 0` refusal with acceptance, and document that ESP integrity already covers the datagram.
  2. Keep the non-zero verification.
  3. Route-filter and MTU logic stays only in the `Tunnel` arm.
- Success criteria: these tests exist:
  - `transport_payloads_cross_in_both_directions`;
  - `zero_udp_checksum_is_accepted_inside_esp`;
  - `a_wrong_nonzero_udp_checksum_is_dropped`;
  - `a_datagram_for_another_port_is_dropped`.
- Verify: same command as 2.2, at least 8 passed in total.

### Task 2.4 — Rekey, DPD and DELETE for a transport child
- Goal: every CREATE_CHILD_SA for a transport child, in both roles, carries and requires `USE_TRANSPORT_MODE` and the identical selectors.
  - A gateway rekey that drops the mode or changes selectors is refused with `NO_PROPOSAL_CHOSEN` and leaves the SA in place, as `unacceptable_rekey_requests_are_refused_and_the_tunnel_stays` does for tunnel mode.
  - IKE rekey moves the transport child unchanged.
- Target files: `rekey.rs`, `driver.rs`.
- Steps: for each test below, mirror the named tunnel test in `driver/tests.rs`, using a transport rig and UDP payloads instead of `ipv4()` packets:
  - `gateway_child_rekey_with_and_without_pfs_moves_traffic_to_the_new_sa`;
  - `our_child_rekey_against_pfs_and_non_pfs_gateways`;
  - `gateway_ike_rekey_then_a_child_rekey_on_the_new_ike_sa`;
  - `our_ike_rekey_moves_the_child_sa_and_deletes_the_old_ike_sa`;
  - `a_child_rekey_collision_leaves_one_sa_on_each_side`;
  - `silent_gateway_is_declared_lost_after_the_retransmits`;
  - `exit_sends_exactly_one_delete_on_both_paths`.
  
  Add four refusals:
  - `a_gateway_rekey_dropping_transport_mode_is_refused`;
  - `a_gateway_rekey_changing_selectors_is_refused`;
  - `a_rekey_answer_without_transport_mode_is_declined`;
  - `a_rekey_answer_with_other_selectors_is_declined`.

  For the last two: `rekey::collect` drops status notifies today, and `complete_child` only checks that selectors are present. The answer check must require the transport notify and the exact selectors. On failure it returns `Declined::Malformed`, so the driver deletes the new SPI and retries as it already does.
- Success criteria: all mirrored and new tests pass.
- Verify: same command as 2.2, at least 19 passed and `0 failed`.

### Task 2.5 — NAT refusal
- Goal: for a transport child, read the gateway's NAT detection notifies in the IKE_SA_INIT reply. Two checks:
  - `NAT_DETECTION_DESTINATION_IP` must equal the hash of `ex.local_addr()`;
  - `NAT_DETECTION_SOURCE_IP` must equal the hash of the configured gateway address.

  A missing notify or a mismatch fails connect with `VpnError::Unsupported("L2TP/IPsec through NAT")`. The check runs after IKE_SA_INIT and before IKE_AUTH, so no credential is sent and no SA exists to delete. The responder's AUTH later covers its IKE_SA_INIT bytes, so the check cannot be bypassed undetected. Tunnel mode is unchanged.
- Target files: `handshake.rs` (`InitExchange` reply handling) and the transport connect path.
- Success criteria: these tests pass:
  - `transport_child_behind_nat_fails_closed`;
  - `transport_child_with_missing_nat_detection_fails_closed`;
  - `transport_child_without_translation_proceeds_to_ike_auth`.
- Verify: same command as 2.2, at least 22 passed.

### Task 2.6 — Regression gate
- Goal: nothing regressed for tunnel mode, and feature combinations build.
- Steps: run the commands below in order.
- Verify, each must exit 0:
  - `git diff --quiet main -- crates/vpn-ipsec/src/driver/tests.rs`
  - `ak host gate -- cargo test --locked --offline -p vpn-ipsec --all-features`
  - `ak host gate -- cargo check --locked --offline -p vpn-ipsec --no-default-features`
  - `ak host gate -- cargo clippy --locked --offline -p vpn-ipsec --all-features --all-targets -- -D warnings`
  - `cargo fmt --all -- --check`
  - The `Linux peer lab` workflow runs only on pushes to `ci/linux-peer-lab`. Run `git push -f origin HEAD:ci/linux-peer-lab`, then wait with `gh run watch <id> --exit-status` (the id comes from `gh run list --branch ci/linux-peer-lab --limit 1 --json databaseId --jq '.[0].databaseId'`). It must exit 0 with every matrix case green.

## Deviations recorded at completion

kongming reviewed these at the phase checkpoint (2026-12-20) and found no conflict with a user decision or ADR 0012.

1. **Test location.** The handshake-level tests of Tasks 2.2 and 2.5 need the in-test gateway double, so they live in `handshake/tests/transport_child.rs`. The driver tests of Tasks 2.3 and 2.4 live in `driver/transport_tests.rs`. The Verify counts of Tasks 2.2–2.5 apply to the two filters together: `ak host gate -- cargo test --locked --offline -p vpn-ipsec --lib --features l2tp -- driver::transport_tests handshake::tests::transport_child`. At completion: 18 + 11 = 29 passed, 0 failed.
2. **In-memory negotiation.** `Offer::new` refuses loopback endpoints, so the IKE_AUTH negotiation tests run in memory. Over loopback, `establish_child` is tested through the NAT check: translated and missing NAT detection fail closed, and an untranslated path passes on the first attempt and then stops at the loopback refusal. No test yet carries a transport IKE_AUTH through `establish_child`; phase 4 Task 4.4 must.
3. **Rekey mode checks.** The checks live in `driver.rs` as `ChildKind::{mark_request, mark_answer, kept}`, not as a mode parameter on `rekey::offer_child`, `answer_child` and `complete_child`. `rekey.rs`, `engine.rs` and the lab `renewal.rs` are unchanged.
4. **Zero UDP checksum.** It is accepted only on the driver path (`Checksum::ZeroAllowed`). The private lab `Transport::open` still refuses it until phase 6 removes that path.
5. **`ChildKind` shape.** It is `Transport { local: SocketAddrV4, remote: SocketAddrV4 }`, holding both selector endpoints, not `Transport { local_port }`.
6. **Driver entry.** The kind reaches the driver through `driver::run_with_kind(params, kind)`; `DriverParams` is unchanged. The handshake takes `handshake::establish_child(.., ChildRequest::Transport { local_port })`.
7. **NAT retries.** The IKE_SA_INIT reply is unauthenticated, so a NAT mismatch restarts the exchange like any unauthenticated failure. It returns `Unsupported("L2TP/IPsec through NAT")` after the third attempt. No identity or credential is sent on any attempt.

Contract for later phases: the driver drops and counts a transport payload when `len + 28 > mtu`, so the `mtu` passed to the driver must cover the inner MTU plus the PPP and L2TP headers plus 28.

## Risk Assessment

- **Shared code paths change tunnel behavior.** Signal: any `driver/tests.rs` failure. Response: revert the last task's change and follow the Failure Protocol.
- **XFRM differs from kernel-libipsec on peer rekey.** This is covered by the phase 1 probe; real proof comes in phase 5.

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

---
phase: 2
title: "Driver transport child"
status: pending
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
- Decision: NAT is refused. If NAT detection (the NAT_DETECTION_* notifies already handled for tunnel mode) reports a translator for a transport child, connect fails with `VpnError::Unsupported("L2TP/IPsec through NAT")`.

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
  1. Move or reuse the `l2tp_policy.rs` offer and acceptance helpers so the production handshake calls them for `Transport`.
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
  
  Add two refusals:
  - `a_gateway_rekey_dropping_transport_mode_is_refused`;
  - `a_gateway_rekey_changing_selectors_is_refused`.
- Success criteria: all mirrored and new tests pass.
- Verify: same command as 2.2, at least 17 passed and `0 failed`.

### Task 2.5 — NAT refusal
- Goal: a transport child with NAT detected fails connect with `VpnError::Unsupported("L2TP/IPsec through NAT")` after sending DELETE.
- Target files: `engine.rs` or `handshake.rs`, wherever NAT detection results are read today.
- Success criteria: test `transport_child_behind_nat_fails_closed` passes.
- Verify: same command as 2.2, at least 18 passed.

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

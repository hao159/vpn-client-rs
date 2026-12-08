---
phase: 1
title: "Live overlapping CIDRs"
status: completed
priority: P1
effort: 5h
dependencies: []
---

# Phase 1: Live overlapping CIDRs

## Goal

Prove separation against two actual Linux kernel WireGuard peers before changing production code. The existing [mock test](../../crates/vpn-client/tests/multi_session.rs) covers isolated stacks offline; [the bootstrap fixture](../../scripts/interop/up.sh) starts only one peer and its TCP echo has no peer identity.

## Files

- Create `scripts/interop/m1-fixture.sh` (setup/cleanup), `scripts/interop/run-m1.sh` (cases/evidence). Reuse `scripts/interop/env.sh` and `scripts/interop/host-snapshot.sh` without changing the legacy single-peer matrix.
- Modify `crates/vpn-client/tests/live_wireguard.rs`: share existing profile and bounded TCP exchange helpers where useful; add `live_overlapping_cidrs`.

## Tasks & acceptance

<!-- Red team: peer-side isolation, run ownership and non-vacuous live evidence -->

- [x] Start two named, ownership-labeled containers on a dedicated run-owned bridge, with distinct keypairs and published UDP endpoints reserved by Docker at creation. Use a numeric peer address, discovered or supplied separately from the `user@host` SSH setting; preflight both endpoint paths with authenticated handshakes. Each namespace has `10.99.0.1/24`, allows client `10.99.0.2/32`, and serves TCP on `10.99.0.1:7`. Both profiles assign the same client address and route the same CIDR. If the lab firewall cannot reach two dynamically published ports, reserve two allowed ports with the lab owner instead of changing client routes.
- [x] Make `live_overlapping_cidrs` use one `VpnClient` and assert distinct session IDs and identical local addresses/routes. Synchronize at least two connected streams per session and verify exact server marker and unique run-scoped stream payload on the same destination/port. Observe inbound inner traffic on both peers and require each fixture payload only at its intended peer (a correct echo alone misses duplicate delivery). Disconnect A while B carries traffic; assert registry contains only B until B disconnects, and verify B’s surviving stream and a fresh connection.
- [x] Give `run-m1.sh overlap` its own restricted `target/interop-m1` run directory and case logs; require non-root client and a reachable Docker VM with the WireGuard module. Install EXIT/signal cleanup before creating resources, fail on name/label conflict rather than delete unrelated resources, remove both test clients’ private keys, and verify owned resources are gone. Capture and compare the host snapshot even on failure, preserving the original status and reporting teardown/snapshot failures separately. For every live case, verify exactly one test ran and passed under the expected fully qualified name. No previous key, log, or marker may satisfy a fresh run.

## Verification

- `bash -n scripts/interop/m1-fixture.sh && bash -n scripts/interop/run-m1.sh`
- `ak host gate --max-wait 0 -- cargo test -p vpn-client-rs --all-features --test multi_session`
- With `VPNRS_VM` for the existing lab and its configured SSH identity: `ak host gate --max-wait 0 -- bash scripts/interop/run-m1.sh overlap`. The runner executes only `live_overlapping_cidrs --ignored --exact`, reports both peer markers and independent teardown, and fails if the snapshots differ.
- During fixture bring-up explicitly exercise partial setup failure followed by clean rerun, and make a nonexistent exact test filter fail the runner. Record resource names and absence after cleanup, not credentials.

**Risk / rollback:** Docker permissions, host addressing or unavailable images can make the live proof impossible. Stop and report the missing prerequisite; do not substitute the mock test or touch unrelated VM state. The single-peer fixture remains unchanged.

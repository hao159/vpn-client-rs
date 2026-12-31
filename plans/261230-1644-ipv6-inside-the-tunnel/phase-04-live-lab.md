---
phase: 4
title: "Live lab"
status: completed
priority: P1
dependencies: [2, 3]
---

# Phase 4: Live lab

## Goal

Both protocols carry IPv6 against stock servers, proven with the stock client first, as in the rest of the lab.

## Files

- Modify: `scripts/interop/debian-lab/{lab,openvpn,strongswan,libreswan,target-networks,teardown,reference}.sh`
- Modify: `crates/vpn-client/tests/debian_lab.rs` (module `ipv6`; `assert_dual_stack` exists)

## Steps

1. OpenVPN VM: pool `fd54:240:11::/64`, one new server over UDP and one over TCP that push `route-ipv6`, and one that pushes `redirect-gateway ipv6`. The present servers stay IPv4 only and guard against regressions.
2. strongSwan VM: a connection with a second pool in `fd54:240:10::/64` and `local_ts` for both families.
3. Return routes for both pools on the test target; `teardown.sh` removes everything it adds.
4. Tests for each: HTTP, UDP at the tunnel MTU, DNS over IPv6, an unrouted IPv6 destination refused, server restart, rekeys under traffic, host network unchanged.
5. Compatibility with `ipv6 = true`: strongSwan with an IPv4 pool only, Libreswan and RouterOS. Record whether each narrows, ignores or refuses.
6. Run the whole Debian and RouterOS suites again from Linux, and from macOS if the Mac is still on loan.

## Constraints

Only the lab's own VMs change, with no new VM, no resource change and no change to the management network. Turn the VMs off afterwards.

## Verification

All live tests pass, `lab.sh health` is clean, and a teardown leaves nothing behind.

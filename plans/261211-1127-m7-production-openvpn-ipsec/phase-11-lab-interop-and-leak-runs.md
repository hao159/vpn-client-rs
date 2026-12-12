---
phase: 11
title: "Lab interop and leak runs"
status: completed
priority: P1
effort: "22h"
dependencies: [10]
---

# Phase 11: Lab interop and leak runs

## Goal

Prove each M7 feature live on the lab VM against OpenVPN 2.6.23 and strongSwan 6.0.1, add live UDP and tunnel-DNS checks for both engines, and re-run the leak audits.

## Context

- `run-m2.sh` and `run-m3.sh` drive the OpenVPN and strongSwan fixtures (`scripts/interop/m2-fixture.sh`, `m3-fixture.sh`). `m2-server.conf` sets no `reneg-sec`, and per-variant lines are appended by the fixture. `m3-swanctl.conf` sets no lifetimes and is templated (`m3-fixture.sh:423`).
- Neither engine has a live tunnel-DNS or UDP echo test. Live tests only check that the DNS list is non-empty (`crates/vpn-client/tests/live_openvpn.rs:93`, `live_ipsec.rs:97`). The WireGuard lab has `m1-dns-peer.py`.
- Lab VM `hao@10.222.1.115`, key `~/.ssh/vpn_testvm`; `VPNRS_VM` is passed per command.
- Research lab recipes: [OpenVPN](../reports/researcher-261211-0236-openvpn-production.md) §5 and [IKEv2](../reports/researcher-261211-0236-ikev2-rekey.md) §4. `reneg-sec` must be at least twice `hand-window`, or the server refuses to start (`options.c:2692-2698`).

## Files

- Modify: `scripts/interop/m2-fixture.sh`, `run-m2.sh`, and `m2-server.conf` (only if a shared line is needed). New variants:
  - `reneg`: `reneg-sec 10`, `hand-window 5`;
  - `reneg-client`: a server `reneg-sec 0`, with the client's `reneg_sec` at 15 s;
  - `auth`: a `via-file` verify script;
  - `auth-token`: `auth-gen-token`, `reneg-sec 60`, `hand-window 25`;
  - `tls-crypt` and `tls-auth`: keys from `openvpn --genkey`;
  - `failover`: the first remote is a closed port (ICMP), and `failover-blackhole`: the first remote's packets are dropped with an iptables rule inside the fixture network, with no reply; <!-- Red Team: blackhole failover -->
  - `dns`: a DNS responder and a UDP echo service behind the server, reusing `m1-dns-peer.py`.
- Modify: `scripts/interop/m3-fixture.sh`, `run-m3.sh`, `m3-swanctl.conf`. New connections:
  - `rw-rekey`: CHILD `rekey_time` 30 s and IKE `rekey_time` 90 s, `rand_time = 0`;
  - `rw-rekey-pfs`: the same, with `esp_proposals = aes256gcm16-ecp256`;
  - `rw-client-rekey`: the gateway's `rekey_time = 0` with a short `life_time`, so the client rekeys first. The live test shortens the client lifetimes with `IpsecEngine::with_test_lifetimes` (phase 7, `testing` feature only), and its `CARGO_CASES` entry in `run-m3.sh` adds `--features testing`;
  - `rw-client-rekey-pfs`: as above, with an ESP group that differs from the IKE group, so the client's first `KEi` gets `INVALID_KE_PAYLOAD`; <!-- Red Team: INVALID_KE live -->
  - `rw-reauth`: `reauth_time` short, so `AUTH_LIFETIME` is sent;
  - `dns`: a DNS responder and UDP echo behind the gateway.
  - The fixture has one connection per EAP user (`USERS` at `m3-fixture.sh:67`, one connection per user in `m3-swanctl.conf:1-10`). Each new connection gets its own user, secret and pool, and `run-m3.sh` gets matching `CARGO_CASES` entries. <!-- Red Team: m3 users -->
- Create or modify the live tests:
  - `crates/vpn-openvpn/tests/live_openvpn_steps.rs`: `live_reneg_soak` (echo stream for at least 100 s, at least 8 renegotiations, no gap over 1 s), `live_reneg_client`, `live_auth`, `live_auth_token`, `live_tls_crypt`, `live_tls_auth`, `live_failover`, `live_failover_blackhole`;
  - `crates/vpn-ipsec/tests/live_ipsec_steps.rs`: `live_child_rekey`, `live_ike_rekey`, `live_rekey_pfs`, `live_client_rekey`, `live_client_rekey_pfs`;
  - `crates/vpn-client/tests/live_ipsec.rs`: `live_reauth_rebind` (the `AUTH_LIFETIME` reconnect through a rebinding `Session`: the state goes `Reconnecting` then `Connected`, and an echo works afterwards);
  - `crates/vpn-client/tests/live_openvpn.rs`, `live_ipsec.rs`: `live_*_udp_dns` (UDP echo, A/AAAA resolve through the tunnel, no host DNS observed).
- Modify: `scripts/leak/audit.sh` and `scripts/leak/check-trace.py`: the endpoint marker comes from the remote the engine reports (phase 10), and the daemon audit for OpenVPN and IPsec uses one remote and no reauthentication inside the traced window, as the checker judges one generation per trace. The report states this scope. <!-- Red Team: audit markers -->
- Create: `docs/reports/interop-openvpn-ipsec-m7-2026-12.md`
- Modify: `docs/reports/leak-audit-0.1.0.md` (M7 runs), `docs/PROTOCOL_MATRIX.md`

## Steps

1. Fixture variants first, each checked by an oracle run with the stock `openvpn` client or the reference strongSwan client where the fixture already has one.
2. Run every new case through `ak host gate --`, record the run ids, and assert the server or gateway logs: renegotiation counts, "rekeyed CHILD_SA", "IKE_SA ... rekeyed between", the verify-script count.
3. A CLI live run: `vpn-client profiles import` of the lab `.ovpn`, then `connect` with a prompted password (driven through a pty in the test, the password from a lab file), `status --json`, `proxy`, and `disconnect`, for OpenVPN; the same for an IPsec TOML profile.
4. Leak audits: `run-m2.sh --leak-audit` and `run-m3.sh --leak-audit` with renegotiation and rekey inside the traced window (one tunnel generation, so the checker's one begin/end pair holds), plus `audit.sh --daemon` for one OpenVPN and one IPsec profile. Host snapshots are compared before and after.
5. Capture a strongSwan CHILD rekey (with and without PFS) and an IKE rekey with `ike 4` logs from a torn-down lab run, as `m3-kat-check.py` did for the first handshake, and commit a known-answer test for the rekey key derivation in `crates/vpn-ipsec/src/keys.rs`. Also confirm whether strongSwan deletes the responder's new CHILD SA when it rejects our rekey response (the driver rolls back in that case). <!-- Review: PR #31 -->
6. Settle the OpenVPN renegotiation failure path: run the `reneg` variant with a client that ignores one server renegotiation, and record whether OpenVPN 2.6.23 keeps the old key and session usable (the client keeps the old key until it expires, by user decision) or resets the session at `hand-window`. If the old key stops working at once, bring the evidence to the user before changing the decision. <!-- Review: PR #32 -->
7. Write the interop report: versions, run ids, step results, and any `N/A` with its reason.

## Verification

- Every case above passes, or reports `N/A` with a script-produced reason. A live failure is a blocker that goes back to the owning phase, never a pass.
- The host snapshot is unchanged; leak audits are clean, and the negative control is caught.

## Risk

- Lab packet loss on the return path (open since M6) causes flaky soak runs. Signal: gaps unrelated to renegotiation times. Response: run each soak 3 times, report all runs, and gate on 2 of 3 with the failure analysed.
- The `testing` lifetime hook could be reached outside tests, since cargo unifies features (the fuzz crate enables `vpn-ipsec/testing`, `fuzz/Cargo.toml:17`). It lives on `IpsecEngine`, not on `IpsecConfig`, so no profile or config can set it; phase 7 tests that.

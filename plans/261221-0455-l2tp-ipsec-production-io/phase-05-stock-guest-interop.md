---
phase: 5
title: "Stock guest interop"
status: pending
priority: P1
effort: "16h"
dependencies: [4]
---

# Phase 5: Stock guest interop

## Goal

Prove the public `l2tp` engine against **unmodified** strongSwan (kernel XFRM), xl2tpd and pppd in the existing offline QEMU guest. The proof covers echo, IPCP DNS, idle, disconnect, gateway- and client-initiated CHILD rekey, IKE rekey and managed rebinding, plus the negative cases. If the phase 1 conclusion was "blocked", run the fallback described in `plan.md` instead and record the stock PPP row as failed.

## Context

- **Guest lab:** `scripts/interop/l2tp/` (`run.sh --preflight|--guest`, `Dockerfile`, `init`, `swanctl.conf`, `strongswan.conf`, `xl2tpd.conf`) and its README.
- **Workflow:** `.github/workflows/l2tp-lab.yml`, which runs on a push to `ci/night-lab-l2tp`.
- **Current guest passes** use the scripted LNS and the `l2tp-lab` test `crates/vpn-client/tests/l2tp_lab.rs`. Keep them until phase 6.
- **Phase 1 report:** peer versions, pppd options that worked, and the furthest stage reached.
- **Lifetimes:** use strongSwan `rekey_time` values short enough to see at least two gateway CHILD rekeys and one IKE rekey in a 3-minute run. For a client-initiated rekey, use the hidden test-lifetime hook, as M7 did with `IpsecEngine::with_test_lifetimes`; add the same hook to `L2tpEngine` under the `testing` feature.
- **Isolation rules stay as they are:**
  - no NIC, no host mounts;
  - temporary PKI generated in the guest;
  - stage markers only, no keys or captures downloaded;
  - the host snapshot is unchanged.

## Files to Create / Modify

- Modify: `scripts/interop/l2tp/init`, `run.sh`, `xl2tpd.conf`, `swanctl.conf`, `Dockerfile` (ppp package if phase 1 required it).
- Create: `scripts/interop/l2tp/pppd-options` (EAP-TLS server, `ms-dns`, no PAP/CHAP/MSCHAP). Do **not** set `noccp`, `novj`, `nobsdcomp`, `nodeflate` or MTU/MRU overrides; the reject paths must meet pppd's defaults. The phase 1 spike's working server setup is: `require-eap`, `name auth.test`, an `/etc/ppp/eaptls-server` line `anonymous auth.test - server.crt ca.crt server.key *`, a client certificate CN equal to the EAP identity, the `ppp_generic`, `ppp_async` and `ppp_synctty` modules, and devpts mounted in the guest.
- Create: `crates/vpn-client/tests/l2tp_stock.rs` (`#![cfg(feature = "l2tp")]`, ignored tests run only inside the guest).
- Modify: `.github/workflows/l2tp-lab.yml` (add a stock step).
- Modify: `scripts/interop/l2tp/README.md`.

## Tasks

### Task 5.1 — Stock peer configuration in the guest
- Goal: the guest starts xl2tpd as LNS and pppd as EAP-TLS authenticator with a DNS server address. A small DNS responder answers inside the guest; reuse `scripts/interop/m1-dns-peer.py` the way the desktop guest does. strongSwan accepts a transport-mode child for UDP/1701 only.
- Steps:
  1. Add an `--stock` mode to `run.sh`, which boots the guest with the stock configuration instead of the scripted LNS.
  2. Print the stage markers `stock: strongswan ready`, `stock: xl2tpd ready` and `stock: dns ready`.
- Success criteria: all three markers appear before the client starts.
- Verify: `ak host gate -- bash scripts/interop/l2tp/run.sh --stock 2>&1 | grep -c "^stock: .* ready"` prints `3`. Run this once the client test from 5.2 exists; before that, a run that stops after the markers is acceptable.

### Task 5.2 — Client cases through the public API
- Goal: ignored tests in `crates/vpn-client/tests/l2tp_stock.rs`, each printing fixed `phase: <name>` markers:
  - `stock_l2tp_echo_dns_idle_disconnect`:
    - connect with a profile;
    - check the lease and that DNS comes from IPCP;
    - UDP echo, TCP echo and `resolve()`, including one 1372-byte UDP payload echo (a full 1400-byte inner packet) under pppd's default MRU;
    - idle for 30 s, then echo again;
    - disconnect.
  - `stock_l2tp_survives_gateway_and_client_rekeys`:
    - with short lifetimes, keep echoing for 180 s;
    - require at least 2 gateway CHILD rekeys, 1 client CHILD rekey and 1 IKE rekey, counted by the guest from `swanctl --list-sas` events (counts only);
    - the same lease throughout.
  - `stock_l2tp_managed_recovery`: `connect_rebinding`, then the guest restarts xl2tpd once; require one reconnect, the same lease, the old socket refused and echo again.
- Success criteria: `run.sh --stock` prints every expected phase marker, in order, for all three tests, then `PASS: stock L2TP`.
- Verify: `ak host gate -- bash scripts/interop/l2tp/run.sh --stock` exits 0, and its output contains `PASS: stock L2TP`.

### Task 5.3 — Negative cases
- Goal: each case fails closed, and the guest confirms cleanup (no SA, no XFRM policy left):
  - the guest gateway offers tunnel mode only: connect fails, no cleartext L2TP is seen by the guest's 1701 counter;
  - an L2TP reply with a wrong non-zero UDP checksum: dropped and counted, call setup times out;
  - pppd configured to require a client certificate from another CA: EAP-TLS fails, and the session ends with an auth error, not `TunnelLost` retries.
  - **Translation between the client and charon (the user added this on 2026-12-21):**
    - put a guest-side SNAT or port-rewrite rule in front of charon, so the client's source address or port is translated on the way in;
    - the connect must fail with `Unsupported("L2TP/IPsec through NAT")` through the public API;
    - charon must log no IKE_AUTH, and the 1701 counter must stay at zero;
    - no SA may be left.
- Replace the old xl2tpd "SCCRP refused because checksum 0" diagnostic with the wrong-checksum case. State this in the README.
- Verify: `ak host gate -- bash scripts/interop/l2tp/run.sh --stock` still exits 0 and prints `negative: tunnel-only refused`, `negative: bad checksum dropped`, `negative: wrong client CA refused` and `negative: nat refused`.

### Task 5.4 — Repeat and hosted run
- Goal: three consecutive local passes and one hosted pass.
- Steps:
  1. Run `run.sh --stock` three times. Save only the marker lines to `plans/reports/<yymmdd-hhmm>-l2tp-stock-runs.md`.
  2. Add a step `bash scripts/interop/l2tp/run.sh --stock` to `.github/workflows/l2tp-lab.yml`, and raise `timeout-minutes` if the run needs it.
  3. Push to `ci/night-lab-l2tp` with `git push -f origin HEAD:ci/night-lab-l2tp`, and wait with `gh run watch <id> --exit-status`.
- Verify: `grep -c "PASS: stock L2TP" plans/reports/*-l2tp-stock-runs.md` prints `3`, and the hosted run exits 0. Record its URL in the report.

## Fallback (only if the phase 1 conclusion is "blocked")

Run 5.1–5.4 with stock strongSwan, stock xl2tpd control and the scripted PPP peer from `transport_review` behind xl2tpd's data path. If that is not possible, drop xl2tpd and use the scripted LNS. Record the stock PPP stage and reason in the report and in `docs/PROTOCOL_MATRIX.md`. Then ask the user before phase 6.

## Notes from the phase 4 checkpoint (kongming, 2026-12-21)

- Config from a profile. `l2tp_stock.rs` can build its config with `Profile::load(dir, name)?.into_connect_config()`, as the phase 4 profile tests do.
  - Write the key and password files with private permissions.
  - Include the IPCP DNS server address in `routes`.
  - Match strongSwan's `remote_ts` port to the profile's `local_port`. The lab `swanctl.conf` uses `udp/45020`, so either use 1701 or set `local_port = 45020`.
- Client-initiated rekey is not reachable through the public API. `L2tpConfig` carries no lifetimes, and M7 drove client rekeys only from `crates/vpn-ipsec/tests/live_ipsec_steps.rs`. The user decided on 2026-12-21 to split the test:
  - `stock_l2tp_survives_gateway_and_client_rekeys` in `l2tp_stock.rs` keeps the gateway CHILD rekey (at least 2) and the IKE rekey (at least 1) through the public API.
  - The client CHILD rekey against stock strongSwan is proven by a `vpn-ipsec` integration test (features `l2tp,testing`) with short test lifetimes, run as a second guest binary from `run.sh --stock`.
  - Do not add a lifetime field to `L2tpConfig` or to the profile.
- MTU and MRU. This is the first run against pppd's default MRU, CCP, VJ and IPV6CP. The spike used `mtu/mru 1024` and disabled them. Expect the first stock failure here; the risk response below applies. Also check that the inbound data parser accepts xl2tpd's length, sequence and offset bits.
- NAT case (Task 5.3).
  - The client always forges its NAT source hash, so charon logs the client as NATed on every run. Judge the case by the client error, the absence of IKE_AUTH, and the 1701 counter, not by charon's NAT log line.
  - Each connect leaves 3 half-open IKE SAs, or 9 through `connect_rebinding`. So "no SA left" must count established SAs only, or wait out the half-open timeout.
  - Use a source-port rewrite in the client namespace; it needs nft or iptables and the NAT modules in the offline image. Remove the rule and flush conntrack afterwards, or run this case last.
- Managed recovery timing. Killing xl2tpd without a StopCCN takes about 60 s to detect: LCP echo every 20 s, and three misses end the session. Budget the test for that, or stop xl2tpd gracefully.

## Risk Assessment

- **TCG guest too slow for the 180 s soak in CI.** Signal: hosted timeout. Response: shorten lifetimes before shortening the soak; never drop the rekey counts.
- **pppd negotiates an option phase 3 does not handle.** Signal: the run stops at an LCP or IPCP marker. Response: add the option test in phase 3's files, re-run phase 3 Verify, then retry here.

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

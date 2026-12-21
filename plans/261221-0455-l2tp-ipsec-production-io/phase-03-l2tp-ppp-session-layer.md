---
phase: 3
title: "L2TP/PPP session layer"
status: completed
priority: P1
effort: "32h"
dependencies: [2]
---

# Phase 3: L2TP/PPP session layer

## Goal

Build a long-lived L2TP/PPP session task that sits between the phase 2 driver channel (opaque L2TP UDP payloads) and the netstack packet channel (inner IPv4). It must have no absolute deadline and no packet cap. It needs:
- reliable control with retransmit, Hello and ZLB ACK;
- LCP with Config-Reject and Protocol-Reject for unsupported options and protocols;
- LCP echo keepalive;
- mutual EAP-TLS with the approved L2TP-only tolerances;
- IPCP with address and DNS options;
- orderly StopCCN/CDN teardown.

## Context

- **Building blocks:**
  - control and framing in `crates/vpn-l2tp/src/lib.rs` (`Call`, `Ids`, `Phase`, `receive_control`, `retransmit`, `request_stop`, `encode_ppp`, `decode_ppp`) and `wire.rs`;
  - PPP in `crates/vpn-l2tp/src/ppp.rs` (`PppSetup`, `PppLink`);
  - IPCP in `crates/vpn-l2tp/src/ipcp.rs`;
  - EAP-TLS in `crates/vpn-ppp-eap/src/lib.rs`, which SSTP shares.
- **Lab-only logic to replace:** the 30 s `BUDGET` in `crates/vpn-ipsec/src/handshake/transport/control.rs` is a lab limit and must not apply here. Neither must `MAX_PACKETS` or the 64-frame echo cap in `handshake/transport/control/ppp/ipv4.rs`. Leave the lab files untouched until phase 6.
- **Tolerances, L2TP caller only (ADR 0012):**
  - EAP-Success id equal to last or last+1, accepted only after the TLS handshake completed with mutual authentication;
  - TLS 1.2 (RFC 5216, AEAD ECDHE suites) or TLS 1.3. TLS 1.3 still requires the protected-success byte.
  - `vpn-ppp-eap` defaults and the SSTP caller stay strict.
- **Scripted peer:** `crates/vpn-ipsec/src/handshake/tests/transport_review/` has a scripted LNS and test authenticator (`crates/vpn-l2tp/tests/common/eap_tls.rs`). Reuse them; do not write a new peer.
- **Timers:** use `tokio::time`, so tests can run with `#[tokio::test(start_paused = true)]`.

## Files to Create / Modify

- Modify: `crates/vpn-ppp-eap/src/lib.rs`. Add an explicit options struct, for example `EapTlsPolicy { allow_tls12: bool, success_id_plus_one: bool }`. `Default` keeps both `false`.
- Modify: `crates/vpn-l2tp/src/ppp.rs` and `crates/vpn-l2tp/src/ipcp.rs`: IPCP DNS options 129/131 (RFC 1877), LCP reject handling, echo.
- Modify: `crates/vpn-l2tp/src/lib.rs`: Hello handling and keeping the control channel open after ICCN.
- Create: `crates/vpn-ipsec/src/l2tp_session.rs` (session task), declared under `#[cfg(feature = "l2tp")]`.
- Create: `crates/vpn-ipsec/src/l2tp_session/tests.rs`.

## Tasks

### Task 3.1 — Explicit EAP-TLS policy with strict defaults
- Goal: `vpn-ppp-eap` accepts a policy. Defaults are unchanged. With the policy on:
  - TLS 1.2 is offered beside 1.3;
  - Success id `last+1` is accepted only after mutual TLS completed.
- Target files: `crates/vpn-ppp-eap/src/lib.rs`, plus its existing tests module.
- Steps:
  1. Add the struct, and add a constructor that takes it. Keep the old constructor calling it with `Default`.
  2. Gate the TLS version list and the Success-id check on the policy.
  3. With TLS 1.2, do not require the protected-success byte (RFC 5216 has none).
  4. With TLS 1.3, keep requiring it.
- Success criteria: these tests exist:
  - `default_policy_rejects_success_id_plus_one`;
  - `l2tp_policy_accepts_success_id_plus_one_after_mutual_tls`;
  - `l2tp_policy_rejects_success_id_plus_two`;
  - `l2tp_policy_rejects_success_before_tls_completes`;
  - `default_policy_refuses_tls12`;
  - `l2tp_policy_negotiates_tls12_without_protected_success`;
  - `tls13_without_protected_success_is_rejected_under_any_policy`;
  - `l2tp_policy_rejects_tls12_server_without_client_certificate_request`;
  - `l2tp_policy_rejects_success_without_a_prior_response_id`.

  The policy never resumes TLS sessions. A missing last id refuses the Success; the spike's `unwrap_or(0)` must not be copied. Under TLS 1.2 the key material comes from the RFC 5216 §2.3 label `client EAP encryption` with no context.
- Verify:
  - `ak host gate -- cargo test --locked --offline -p vpn-ppp-eap` exits 0 with `0 failed`;
  - `ak host gate -- cargo test --locked --offline -p vpn-client-rs --no-default-features --features sstp --test sstp` exits 0, which proves SSTP is unchanged.

### Task 3.2 — LCP robustness against stock pppd
- Goal: unknown LCP options get Config-Reject. Unknown PPP protocols (CCP 0x80FD, IPV6CP 0x8057 and others) get LCP Protocol-Reject instead of ending the call. This holds from LCP Opened onward, including before IPCP completes: stock pppd sends IPV6CP right after IPCP, and CCP may arrive earlier. LCP Echo-Request is answered. Our own Echo-Request runs every 20 s, and 3 unanswered requests end the session with `TunnelLost`.
- Target files: `crates/vpn-l2tp/src/ppp.rs`, `crates/vpn-l2tp/src/ppp/tests.rs`.
- Success criteria: these tests exist:
  - `ccp_and_ipv6cp_get_protocol_reject_and_the_link_stays`;
  - `unknown_lcp_option_gets_config_reject`;
  - `peer_echo_request_is_answered`;
  - `three_missed_echo_replies_end_the_link`.
- Verify: `ak host gate -- cargo test --locked --offline -p vpn-l2tp --all-features` exits 0 with `0 failed`.

### Task 3.3 — IPCP DNS options
- Goal: IPCP requests primary and secondary DNS (options 129 and 131) and accepts Nak values. The negotiated servers are exposed on `PppLink` as `dns: Vec<Ipv4Addr>`.
- Target files: `crates/vpn-l2tp/src/ipcp.rs`, `ppp.rs`.
- Success criteria: these tests exist:
  - `ipcp_learns_dns_from_nak`;
  - `ipcp_without_dns_offer_completes_with_empty_dns`;
  - `ipcp_rejecting_dns_options_retries_without_them`;
  - `ipcp_config_rejects_vj_and_other_peer_options_in_any_order`.

  Stock pppd 2.5.2 puts VJ compression (option 2) before the address in its first ConfReq. The phase 1 client failed on it, and only `novj` got the spike through. Configure-Reject every peer IPCP option except the address, in any order.
- Verify: same command as 3.2.

### Task 3.4 — Session task with no deadline and no packet cap
- Goal: `l2tp_session::run(driver_channel, netstack_channel, config, ctx)` drives the whole sequence: SCCRQ → ICCN → LCP → EAP-TLS → IPCP → data → teardown. It returns the established `TunnelConfig` (local /32, MTU = min(negotiated MRU, 1400), DNS from IPCP, caller routes).
  - **Control channel:** retransmits with backoff 1, 2, 4, 8 s, then fails. It answers Hello and sends Hello after 60 s idle.
  - **Data:** only IPv4 is passed to the netstack, filtered by the shared packet policy against caller routes.
- Target files: `crates/vpn-ipsec/src/l2tp_session.rs`.
- Steps:
  1. Copy the sequencing from the lab code (`handshake/transport/control.rs`, `control/ppp.rs`, `control/ppp/ipv4.rs`) without its `BUDGET`, `MAX_PACKETS` and echo cap.
  2. Do not modify the lab files.
  3. Teardown on cancel: CDN, then StopCCN, wait at most 2 s for ACK, then return so the driver sends IKE DELETE.
- The scripted LNS must replay the stock pppd behaviors the spike observed, so phase 5 is not their first run:
  - an LCP ConfReq with `asyncmap`, `pcomp` and `accomp`;
  - an EAP-Success with id = last + 1, including 255 → 0;
  - an IPCP ConfReq with VJ before the address;
  - an IPV6CP and a CCP ConfReq.
- Success criteria: these tests exist, driven against the scripted LNS from `transport_review` over an in-memory driver-channel pair:
  - `session_reaches_ipcp_and_echoes_udp_and_tcp`;
  - `session_carries_2000_packets_over_ten_paused_minutes` (start_paused, more than 1,024 packets, 600 virtual seconds);
  - `hello_is_sent_after_idle_and_answered`;
  - `control_retransmit_gives_up_after_four_tries`;
  - `cancel_sends_cdn_and_stopccn`.
- Verify: `ak host gate -- cargo test --locked --offline -p vpn-ipsec --lib --features l2tp l2tp_session::` exits 0 with at least 5 passed.

### Task 3.5 — Session survives driver rekeys
- Goal: a CHILD rekey and an IKE rekey in the driver are invisible to the session. No packet is dropped from the session's point of view except those in flight on the old SA.
- Target files: `l2tp_session/tests.rs`, using the phase 2 transport rig with shortened lifetimes (`Setup` helpers like `child_lifetime` and `ike_lifetime` in `driver/tests.rs`; add transport equivalents in `driver/transport_tests.rs`, not in `driver/tests.rs`). The transport `Rig`, `rig()` and peer helpers in `driver/transport_tests.rs` are private, and there is no `ike_lifetime` helper yet: widen their visibility to `pub(crate)` and add it there.
- Success criteria: test `session_keeps_echoing_across_child_and_ike_rekey` passes with the same lease and the same L2TP tunnel and session ids before and after.
- Verify: same command as 3.4, at least 6 passed.

### Task 3.6 — Regression gate
- Verify, each must exit 0:
  - `ak host gate -- cargo test --locked --offline --all-features -p vpn-ipsec -p vpn-l2tp -p vpn-ppp-eap`
  - `ak host gate -- cargo test --locked --offline -p vpn-client-rs --no-default-features --features sstp`
  - `ak host gate -- cargo clippy --locked --offline -p vpn-ipsec -p vpn-l2tp -p vpn-ppp-eap --all-features --all-targets -- -D warnings`
  - `cargo fmt --all -- --check`

## Deviations and completion notes

kongming reviewed these at the phase checkpoint (2026-12-21) and found no conflict with a user decision or ADR 0012.

1. **Feature wiring.** The `l2tp` feature of `vpn-ipsec` also enables `vpn-l2tp/eap-tls`, so it pulls in rustls.
2. **Rig visibility.** `driver/transport_tests` is a test-only `pub(crate) mod`, so the session tests can reach the transport rig.
3. **Scripted LNS.** `transport_review` had no reusable LNS object; its scripts are tied to the lab types. `transport_review/lns.rs` reuses the control fixtures and the test authenticator, with the four stock pppd behaviours opt-in. No new peer implementation was written.
4. **`vpn-l2tp` API additions.**
   - `PppOptions { request_dns, eap: EapTlsPolicy }`; both default to the old behaviour.
   - `PppSetup::open(now)` returns a `PppLinkControl` for the data phase.
   - `PppSetup::into_call` and `try_start` return the call for teardown after a failed negotiation. A `PppSetup::receive` error now marks the setup failed and leaves the call open; it no longer closes it.
   - `send_hello` is allowed in `WaitCall`, and `request_stop` from `WaitAck` and `WaitCall`.
   - `ProtectedCall::awaiting_ack`.
   - The public `Phase` enum has a new `Disconnecting` variant.
5. **Lab on-wire behaviour.** The lab path shares `PppSetup`. Its production files are unchanged, but it now sends LCP Protocol-Reject and Code-Reject, Configure-Rejects non-address IPCP options, and accepts Set-Link-Info. DNS is opt-in, so its first IPCP request is byte-identical. The hosted guest lab ran on this branch before merge.
6. **Protocol-Reject from LCP Opened.** It is sent during authentication too, as Task 3.2 requires: RFC 1661 §5.7 applies once LCP is Opened, and all of it is inside authenticated ESP.
7. **Session MTU.** The session MTU is min(MRU, 1400). The driver contract (`len + 28 <= mtu`) then needs a driver MTU of at least 1438 (1400 + 4 PPP + 6 L2TP + 28). Phase 4 owns this, and also the missing MRU option in our LCP request; see Task 4.1.
8. **Before SCCCN.** A cancel before SCCCN sends nothing; the LNS's half-open tunnel ages out through its own retransmit limit. After a ZLB for our SCCRQ no Hello can be addressed, because the LNS tunnel id is still unknown, so setup gives up at 60 s with `TunnelLost`.
9. **One mutation not caught.** Removing the "Success only after TLS completes" guard leaves `l2tp_policy_rejects_success_before_tls_completes` passing, because the key exporter also refuses an early Success. The behaviour is enforced; the guard is defence in depth.
10. **Plan criterion.** `session_carries_over_1024_echoes_for_ten_minutes_across_child_and_ike_rekeys` covers it in one run: 1,200 echoes, all answered, over 600 virtual seconds across 6 CHILD and 2 IKE rekeys, with one lease and one L2TP tunnel and call.
11. **Peer StopCCN drain.** After a peer StopCCN, the session re-acks its retransmits for at most 2 s before returning, so that error returns up to 2 s later.

## Risk Assessment

- **Tolerance leaks to SSTP.** Signal: the SSTP test in 3.1 fails, or `grep -n "success_id_plus_one: true\|allow_tls12: true" crates/vpn-sstp` finds a match. Response: the Failure Protocol.
- **Stock pppd negotiates options not covered here (ACCM, PFC/ACFC, VJ).** Signal: phase 5 stalls at LCP or IPCP. Response: add a Config-Reject or Nak test for the exact option in this phase's test file, then continue.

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

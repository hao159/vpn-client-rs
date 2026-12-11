---
phase: 7
title: "IPsec rekey as initiator and reauthentication"
status: completed
priority: P1
effort: "16h"
dependencies: [6]
---

# Phase 7: IPsec rekey as initiator and reauthentication

## Goal

The client starts its own CHILD and IKE rekeys on fixed lifetimes, resolves collisions with the gateway's rekeys, and reconnects before a gateway-imposed `AUTH_LIFETIME` ends.

## Context

- Phase 6 provides the SA table, the generalised `Pending`, role-aware keys and rekey key derivation. Phase 2 turns `TunnelLost` into a rebind.
- `Exchanger::round_trip_until` owns the socket while it waits and drops ESP and unrelated IKE messages (`exchange.rs:121-170`), so it cannot carry a rekey while the tunnel runs. <!-- Red Team: no exchange.rs round trip -->
- `INVALID_KE_PAYLOAD` is handled only in IKE_SA_INIT (`handshake.rs:369`). The lab already has a gateway whose groups differ from the client's first choice (`scripts/interop/m3-swanctl.conf:8-10`).
- `EspSa` fails with `SequenceExhausted` at 2^32 (`esp.rs:66-69`).
- From [research](../reports/researcher-261211-0236-ikev2-rekey.md):
  - Collision rule: the redundant SA is the one with the lowest of the four nonces, and the node that created it deletes it (§2.8.1; `child_rekey.c:540-721`).
  - A client-started CHILD rekey offers two proposals: the IKE group with `KEi`, and the same cipher with no group. This works with PFS and non-PFS gateways (`proposal.c:326-359`).
  - strongSwan does not reauthenticate as responder with EAP or a virtual IP. It sends `AUTH_LIFETIME` and later deletes the IKE SA (`ike_sa.c:1961-2004`).
- User decision: fixed lifetimes, no config fields. CHILD: 72 min ± 3 min jitter, or 2^31 outbound packets. IKE: 4.5 h ± 10 min. `AUTH_LIFETIME` schedules a reconnect at 90 % of the lifetime.

## Files

- Modify: `crates/vpn-ipsec/src/rekey.rs` (build initiator requests, process the responses, and rebuild a request once in the group named by `INVALID_KE_PAYLOAD`), `driver.rs`:
  - lifetime timers with jitter from `ring::rand`, and the packet-count trigger;
  - the client rekey request as a `Pending` variant in the one window-1 slot; DPD is deferred while a rekey is outstanding, and gateway requests are still answered (§2.3);
  - collision handling;
  - a DELETE of the old SA after a successful client rekey;
  - the `AUTH_LIFETIME` timer.
- Modify: `handshake.rs` (parse `AUTH_LIFETIME` in IKE_AUTH and hand it to the driver)
- Modify: `engine.rs`: `#[cfg(feature = "testing")] #[doc(hidden)] pub fn with_test_lifetimes(self, child: Duration, ike: Duration) -> Self`, the only way to shorten the client lifetimes (user decision, 2026-12-11). `IpsecConfig` gets no field. <!-- Red Team: test hook -->
- The scheduled reconnect is a `TunnelLost` with the reason `gateway authentication lifetime`, which phase 2 rebinds; the session's `Reconnecting` state makes it visible. No `vpn-core` change is needed here.
- Modify: `driver/tests.rs`, `testing/builders.rs`, `docs/PROTOCOL_MATRIX.md`, `CHANGELOG.md`

## Steps

1. Lifetime timers, kept internal. Tests drive them through the existing test clock or tokio's paused time, with no new public field.
2. The client CHILD rekey: two proposals, an optional `KEi`, install on success, DELETE of the old SA, and the old inbound SA kept 5 s.
   - On `NO_PROPOSAL_CHOSEN`, keep the current SA and retry at half the time left. On `INVALID_KE_PAYLOAD`, retry once at once in the named group.
   - A rekey request that runs out of retransmits is a liveness failure (`TunnelLost`), as DPD is (RFC 7296 §2.4).
   - When the hard limit (2^32 packets, or the gateway's DELETE) arrives with no successor, end with `TunnelLost`, so phase 2 rebinds.
3. The client IKE rekey: new SPIs in the proposal, a mandatory KE, a CHILD SA move, a DELETE of the old IKE SA, and the client stays original initiator of the new SA.
4. Collisions, for CHILD and for IKE: compare nonces, delete the redundant SA when we created it, and accept the gateway's DELETE of the one it created.
5. `AUTH_LIFETIME`: store it, and at 90 % end the tunnel with `TunnelLost("gateway authentication lifetime")`. Phase 2 rebinds with a fresh attempt. A configured or kept password is reused; a fresh OTP needs a prompter, and in the daemon an OTP reconnect ends the session with "reauthentication needed" (phase 10, user decision).
6. Offline tests:
   - a client CHILD rekey against a PFS gateway and against a non-PFS one;
   - a client IKE rekey;
   - both CHILD and IKE collisions, where each side ends with exactly one SA;
   - a gateway request arriving while the client's own request is outstanding;
   - the packet-count trigger;
   - a failed rekey that retries and then reconnects at the hard limit;
   - a client CHILD rekey answered with `INVALID_KE_PAYLOAD`, then succeeding in the named group;
   - a rekey request that runs out of retransmits ending with `TunnelLost`;
   - the DPD timer firing while a rekey is outstanding, sending nothing;
   - the `AUTH_LIFETIME` reconnect, through a `TunnelSession` that rebinds;
   - `with_test_lifetimes` absent from a build without `testing`, checked by a compile-fail doctest.

## Verification

- `ak host gate -- cargo test -p vpn-ipsec -p vpn-core -p vpn-client-rs --all-features`
- Live checks in phase 11: gateway `rekey_time = 0` with a short `life_time` forces the client path, and `swanctl --rekey` during a client rekey exercises collisions as far as timing allows. The collision proof rests on the offline tests.

## Risk

- A collision race in the lab is timing-dependent; offline tests carry the proof, as the research advises.
- A scheduled reconnect causes a short outage. This is accepted by the user decision (no make-before-break).

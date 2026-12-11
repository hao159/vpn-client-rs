## Phase Implementation Report

### Executed Phase
- Phase: phase-07-ipsec-initiator-rekey-and-reauth
- Plan: plans/261211-1127-m7-production-openvpn-ipsec/
- Status: completed

The client now rekeys its CHILD SA and IKE SA on fixed lifetimes, resolves collisions with gateway rekeys, and ends the tunnel at 90 % of a gateway `AUTH_LIFETIME` so a rebinding session reconnects with a fresh authentication. Everything is verified offline; the live check against strongSwan stays with the lab interop phase. The branch also carries a separate commit that makes the vpn-ipsec tests robust against slow loopback delivery under a paused clock (two macOS CI flakes on main).

### Files Modified
- `crates/vpn-ipsec/src/proposal.rs`: initiator-side offers and reply checks, `child_rekey_offer` (proposal 1 with the IKE SA's group, proposal 2 without a key exchange, so PFS and non-PFS gateways can choose), `ike_rekey_offer`, `select_child_rekey_reply`, `select_ike_rekey_reply`. Two new tests.
- `crates/vpn-ipsec/src/rekey.rs`: `offer_child`/`complete_child`, `offer_ike`/`complete_ike`, `ChildOffer::rebuilt`/`IkeOffer::rebuilt` for `INVALID_KE_PAYLOAD`, `Declined` (invalid KE, refusal, malformed), and the RFC 7296 §2.8.1 `lowest_nonce`. The gateway-side `NewIkeSa` now records its lowest nonce too. Four new tests.
- `crates/vpn-ipsec/src/driver.rs`: lifetimes and schedules (`Lifetimes`, `Schedule` with ring-random jitter, rekey time plus 10 % as the hard expiry), the packet trigger (2^31 sealed packets), one outstanding request per IKE SA with a `Purpose` (liveness, CHILD rekey, IKE rekey, CHILD delete, IKE delete), collision handling through a redundant IKE and CHILD slot, `AUTH_LIFETIME` from IKE_AUTH or INFORMATIONAL, and the tunnel-loss reasons. The liveness failure message became the shared "gateway did not answer the ... within Ns".
- `crates/vpn-ipsec/src/engine.rs`: `IpsecEngine` holds `Lifetimes`; `with_test_lifetimes(child, ike)` behind `#[cfg(feature = "testing")] #[doc(hidden)]`, and a module doctest that is `compile_fail` without the feature.
- `crates/vpn-ipsec/src/handshake.rs`: `IkeSa::auth_lifetime`, `TunnelParams::local_selectors` (the gateway's TSi, offered again in our CHILD rekeys), `parse_auth_lifetime`.
- `crates/vpn-ipsec/src/esp.rs`: `sealed()` and a test-only `skip_to_sequence`. `crates/vpn-ipsec/src/wire.rs`: `notify::AUTH_LIFETIME`.
- Tests: `driver/tests.rs` (peer helpers that answer the client's rekeys, 11 new tests), `engine/tests.rs` (2 new tests), `handshake/tests.rs` (1 new test; the scripted gateway can send `AUTH_LIFETIME` and counts CREATE_CHILD_SA requests).
- Test stability commit: `driver/tests.rs` gains `within`, which gives a receive 250 ms of real time (a `spawn_blocking` sleep holds the paused clock) before the virtual timeout starts, used by every peer receive and by `delivered`; the scripted gateway in `handshake/tests.rs` keeps answering after its stop until the socket has been quiet for 250 ms of real time, so the seven paused 50 ms sleeps before a stop are gone. The OpenVPN engine tests do not pause the clock, so their helpers are not affected (read only, not edited).
- Docs: `docs/PROTOCOL_MATRIX.md` (client rekey row and `AUTH_LIFETIME` row; the rebinding row names the new loss causes), `docs/ARCHITECTURE.md` (vpn-ipsec line and the prototype limits line), `docs/guide/library.md` (the stale "gateway rekey" loss cause), `CHANGELOG.md`.

### Tasks Completed
- [x] Lifetime timers: CHILD 72 min ± 3 min, IKE 4.5 h ± 10 min, jitter from ring's `SystemRandom`; no `IpsecConfig` fields.
- [x] Packet trigger at 2^31 outbound packets; the hard limit is the 32-bit sequence space.
- [x] Client CHILD rekey: two proposals, KEi in the IKE SA's group, new SA installed, outbound moves at once, old SA deleted and its inbound side kept 5 s.
- [x] Refusals keep the current SA and retry at half the time left (at least 2 s); `INVALID_KE_PAYLOAD` rebuilds the request once at once in the named group; unanswered retransmits, an expiry without a successor, sequence exhaustion or a gateway DELETE end the tunnel as `TunnelLost`.
- [x] Client IKE rekey: the client stays original initiator, message ids from 0, the CHILD SA moves, the old IKE SA is deleted.
- [x] CHILD and IKE collisions per RFC 7296 §2.8.1: the exchange with the lowest nonce is redundant and its creator deletes it; the survivor's initiator deletes the old SA. Each side ends with exactly one SA.
- [x] `AUTH_LIFETIME` reconnects at 90 % through `TunnelSession` rebinding (`TunnelLost("gateway authentication lifetime")`).
- [x] Test hook and its compile-fail doctest.
- [x] Every offline test the phase lists: `our_child_rekey_against_pfs_and_non_pfs_gateways`, `our_ike_rekey_moves_the_child_sa_and_deletes_the_old_ike_sa`, `a_child_rekey_collision_leaves_one_sa_on_each_side`, `an_ike_rekey_collision_leaves_one_ike_sa_on_each_side`, `the_gateways_requests_are_answered_while_our_rekey_is_outstanding`, `the_packet_limit_brings_the_child_rekey_forward`, `a_declined_child_rekey_retries_and_the_sa_expires_without_a_successor`, `a_declined_rekey_at_the_sequence_limit_ends_the_tunnel`, `invalid_ke_rebuilds_our_child_rekey_once_in_the_named_group`, `an_unanswered_rekey_request_loses_the_tunnel`, `the_liveness_check_waits_while_our_rekey_is_outstanding`, `the_authentication_lifetime_ends_the_tunnel_at_ninety_percent`, `the_gateway_authentication_lifetime_rebinds_before_it_ends`, `test_lifetimes_shorten_the_rekey_time`.

### Tests Status
- `ak host gate -- cargo test -p vpn-ipsec --all-features`: pass (222 unit tests, 1 doctest).
- `ak host gate -- cargo test -p vpn-ipsec --doc` without features: the `compile_fail` doctest passes. CI now runs this step too (see Review Fixes).
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` and `cargo fmt --all --check`: pass.
- `ak host gate -- cargo test --workspace --all-features`: pass.
- Stability: the driver and engine tests (61) passed 20 of 20 consecutive runs under `ak host gate` with the stability commit.
- Fuzz: `ak host gate -- cargo build --bins` in `fuzz/` passes; no fuzz target changed, and the unrelated `fuzz/Cargo.lock` churn was reverted.

### Issues Encountered
- "Half the time left" needs an end time the phase does not define. The hard expiry is the rekey time plus 10 % (strongSwan's `life_time` default convention), so with 72 min the CHILD SA expires about 7 min after the first attempt and retries come at 3.6 min, 1.8 min, ... (at least 2 s apart).
- The liveness check and a rekey share the one outstanding request per IKE SA, so a liveness check waits while a rekey is outstanding; the rekey's own retransmits detect a dead gateway.
- `AUTH_LIFETIME` is handled by ending the tunnel (no make-before-break), as decided.

### Review Fixes
The independent review of the PR found nothing Critical or High. Six Medium and Low items are fixed in one commit, each with a test. With its fix disabled, each of the four new driver tests for items 2 to 4 fails. The driver and engine tests then passed 10 of 10 consecutive runs.

1. **Tiny or zero `AUTH_LIFETIME`.** The tunnel now ends at 90 % of the lifetime, but never before 60 s (`MIN_REAUTHENTICATION`), so a lifetime of 0 cannot cause a tight reconnect loop. The rule is documented in PROTOCOL_MATRIX and CHANGELOG. Test: `a_tiny_authentication_lifetime_waits_a_minute_before_it_ends_the_tunnel`.
2. **Rekeys of the other kind (RFC 7296 §2.25.2).** While our CHILD SA rekey is outstanding, a gateway IKE SA rekey gets `TEMPORARY_FAILURE`. While our IKE SA rekey is outstanding, a gateway CHILD SA rekey or create gets the same. A same-kind request still takes the collision path. Tests: `a_gateway_ike_rekey_is_refused_while_our_child_rekey_is_outstanding` and `a_gateway_child_rekey_is_refused_while_our_ike_rekey_is_outstanding`.
3. **A success response the client rejects.**
   - CHILD SA: the client deletes the SA the response described, then retries the rekey later. Test: `a_child_rekey_response_we_reject_deletes_what_the_gateway_created`.
   - IKE SA: the tunnel ends with `TunnelLost("gateway IKE rekey response rejected: …")`. Test: `an_ike_rekey_response_we_reject_ends_the_tunnel`.
   - Refusals sent as error notifies are handled as before.
   - Deviation: the review asked for the DELETE to name the SPI from the gateway's response. Under RFC 7296 §3.11, an ESP DELETE names the SPI the sender receives on, which is our SPI from the offer, so that is what the client sends. strongSwan looks up a deleted CHILD SA by the same rule.
4. **Linger when the old IKE SA takes our DELETE with it.** If the old IKE SA is deleted while our CHILD SA DELETE on it is still outstanding, the replaced CHILD SA now still gets its 5 s linger. Test: `the_replaced_child_sa_lingers_when_its_delete_goes_with_the_old_ike_sa`.
5. **`with_test_lifetimes` bounds.** The hook now returns `Result<Self, VpnError>` and rejects any lifetime under one second with `VpnError::Config`; the minimum is documented. Schedules use `checked_add`, so a lifetime too large for the clock means "decades away" instead of an overflow panic. Test: `test_lifetimes_refuse_zero_and_survive_the_longest`, which includes `Duration::MAX`.
6. **CI never ran the compile-fail doctest.** `.github/workflows/ci.yml` gains one step, `cargo test -p vpn-ipsec --doc` with default features, after the all-features test step.

The review's traffic-selector comparison and slot-overwrite Lows are left for the lab interop phase, as instructed.

### Next Steps
- Live rekey and `AUTH_LIFETIME` checks against strongSwan in the lab interop phase, with short lifetimes through `with_test_lifetimes`.

### Unresolved Questions
- None blocking.

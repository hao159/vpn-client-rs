# Code Review: IKEv2 initiator handshake and authentication (phase 4)

## Scope
- Files: crates/vpn-ipsec/src/{handshake.rs, handshake/tests.rs, eap.rs, verifier.rs, auth.rs, exchange.rs, config.rs, lib.rs}, tests/live_ipsec_steps.rs, crates/vpn-core/src/packet.rs, scripts/interop/run-m3.sh; context from keys.rs, sk.rs, proposal.rs, wire.rs
- LOC: ~4.9k new/changed (handshake 903, tests 848, eap 1545, verifier 858, exchange 303)
- Focus: uncommitted changes on feat/ipsec-prototype over 9a0d4d5
- Re-verified: `cargo test -p vpn-ipsec` 89 passed, 2 ignored (live)

## Overall Assessment
The credential firewall holds. RFC 7296 signed octets, MSK AUTH, key/child derivation and NAT-D hashes are correct. No panics reachable from attacker input. Secrets do not reach Debug, tracing or errors. The remaining defects are lifecycle/classification edges: one forged packet can burn the whole connect budget; authenticated-but-failed IKE SAs are left on the gateway; a few local failures are misclassified as terminal `Rejected` (session.rs:297 never retries `Rejected`).

## Verified correct (no action)
- Credential firewall: `EapPeer::handle` is reachable only via `eap_round`, called from `on_gateway_auth` after `verify_gateway` (chain to profile CA, EKU, IDr == gateway_id, SAN) and `verify_auth` (method 14, ECDSA P-256/P-384, key/alg match) (handshake.rs:612-636), or from `on_eap` in `Phase::Eap`, set only at :635. Error notifies, missing AUTH, bad signature and SK ICV failures all exit before EAP. Test `no_eap_leaves_before_the_gateway_authenticates` asserts it at the gateway side.
- Signed octets: gateway = RealMessage2 | Ni | prf(SK_pr, IDr body as received, reserved bytes included) (:620-626, :708-714); ours = final request | Nr | prf(SK_pi, IDi) (:644-650). RealMessage1 is the last rebuilt request (:409), proven by the cookie+INVALID_KE test, where the gateway checks AUTH over the bytes it answered.
- Keys: SK order d/ei/er/pi/pr with empty SK_a for AEAD; KEYMAT = prf+(SK_d, Ni|Nr), i->r first, salt included (keys.rs:318-334). NAT_DETECTION_DESTINATION_IP = SHA1(SPIi|0|IP|port) per RFC 7296 §2.23.
- Matching: IKE_SA_INIT on SPIi/response/msgid 0; IKE_AUTH on both SPIs, response flag, msgid == next_id-1, then ICV. Late duplicates are ignored. Next ids are handed over correctly (next_request_id = next_id, peer = 0). IkeSaCrypto is moved with its IV counter.
- COOKIE: first payload, same SPIi/Ni/offer, at most 2, 1..64 bytes. INVALID_KE: once, only a group in GROUPS, cookie kept.
- Panics: the two `unreachable!` (:559, :880) are guarded. CP octet indexing is length-guarded. No unwrap/expect on input paths.
- Secrets: password -> SecretString -> NT hash (Zeroizing). MSK, authenticator, SK_* and child keys are Zeroizing. Debug impls for IkeKeys, ChildKeys, IkeSaCrypto, Msk, EapStep and EapPassword redact. tracing only logs `VpnError` text built from notify numbers and static strings.

## Critical Issues
None.

## High Priority
None.

## Medium Priority

### M1. A forged IKE_SA_INIT reply followed by silence consumes the whole connect budget (no restart)
- handshake.rs:821-845 takes the first well-formed reply. :881 makes any IKE_AUTH timeout terminal for `establish`.
- Scenario: an on-path injector (it sees SPIi but cannot drop packets) sends one valid-looking reply with its own SPIr and KE, then says nothing. The client seals IKE_AUTH under the attacker's SPIr. The genuine gateway drops it (unknown SPI). The genuine IKE_SA_INIT reply that arrives later is ignored by `on_response` (wrong exchange type). The client retransmits until the 14 s deadline and reports `Handshake("gateway did not answer the IKEv2 handshake")`. That is retryable but misleading, and repeatable on every session retry.
- The restart design only handles forgeries that answer IKE_AUTH with a bad AUTH. A forgery that never answers IKE_AUTH is not handled.
- Fix (any one):
  - (a) While in `Phase::GatewayAuth`, let the matcher also recognise a second well-formed IKE_SA_INIT reply for our SPIi with a different SPIr. Return `Failure::Unauthenticated("competing IKE_SA_INIT replies")` so the next attempt starts at once.
  - (b) Give the first IKE_AUTH round trip a sub-deadline (for example half the remaining budget) whose expiry is `Unauthenticated`.
- Add a harness case: spoofed full reply, then genuine reply, then the gateway answers only the genuine SA. It should connect.

### M2. A failure after the gateway authenticated leaves an established IKE SA (and IP lease) on the gateway
- handshake.rs:686-763, :879.
- RFC 7296 §1.2: when child creation fails in IKE_AUTH (TS_UNACCEPTABLE, NO_PROPOSAL_CHOSEN, INTERNAL_ADDRESS_FAILURE, FAILED_CP_REQUIRED alongside the gateway's AUTH), the IKE SA still exists. The same holds when the gateway sent a valid final response that our side refuses (`tunnel_params` TSi check, `select_esp`).
- The client returns `Final(Rejected)` and drops the SA without an INFORMATIONAL DELETE. `Rejected` is terminal (vpn-core session.rs:297), so no reconnect with INITIAL_CONTACT ever cleans it up. The gateway keeps the IKE SA (and in the local-refusal case the CHILD SA and virtual IP) until its DPD/timeout. The live harness checks `sas == 0` only on the success path.
- Fix: when `on_final` fails after the SK channel is authenticated, return the failure together with the SA context. In `establish`, send a best-effort `exchange::informational(DELETE IKE)` under a short deadline (for example 2 s) before returning the error. The `IkeSaCrypto` is already available.

### M3. Local failures misclassified as terminal `Rejected`, or swallowed
- handshake.rs:659 maps every `EapError` to `Rejected`, including `EapError::Rng` (eap.rs:346, local getrandom failure) and `Unexpected("identity too long…")`. A transient RNG failure becomes a never-retried "connection rejected". Map `Rng` to `Final(Engine)`.
- handshake.rs:329: `KeyShare::generate` failure on INVALID_KE becomes `Ignore(Some("random generator failed"))`. The client waits out the budget and reports a `Handshake` timeout. It should be `Final(Engine)` immediately. `InitEvent` needs a `Fail` variant or a `Result`.

### M4. Plan/ADR not updated for the deliberate deviations
- phase-04 line 43 still requires "continues with each well-formed full response in turn" and "never Rejected". The implementation restarts (single-use ring keys) and ends as `Rejected` after 3 pre-auth verifier/AUTH failures.
- ADR 0007 line 34 promises a "Result section" recording the MSK half order. The ADR has no such section.
- Record both, so the accepted deviation is a documented decision rather than drift. Live interop already confirms the half order: strongSwan verified our MSK AUTH. The offline test checks only the second half against RFC 3079 §3.5.3; the first half is compared with our own `start_key`.

## Low Priority

- **L1. Late reply to a pre-COOKIE request is bound to the post-COOKIE RealMessage1** (handshake.rs:301-308, :343-346, :409).
  - Scenario: request A is retransmitted. The gateway answers the first copy with COOKIE and, once below its cookie threshold, answers the retransmitted copy with a full reply. The client has meanwhile switched to B and accepts the reply to A (same SPIi, same group). It verifies the gateway's signature (over the reply to A, valid), runs EAP, and signs over B. The gateway answers AUTHENTICATION_FAILED, which becomes a terminal `Rejected` despite a correct password.
  - Rare: it needs a fluctuating cookie threshold, and the lab always demands cookies.
  - Mitigation: after a COOKIE retry, treat a final AUTHENTICATION_FAILED as `Unauthenticated` for one restart, or document it.
- **L2. Unbounded attacker text in errors**: verifier.rs:282 `Chain(format!("{other:?}"))`. webpki's `UnsupportedSignatureAlgorithmContext` carries the certificate's algorithm-id bytes. A crafted certificate can make the `Rejected`/tracing string arbitrarily long, though Debug escaping prevents control characters. Truncate with `sanitize_text(…, MAX_TEXT)` or map to a fixed string.
- **L3. Send-side ICMP errors are not transient**: exchange.rs:122 `self.send(request).await?`. A pending ECONNREFUSED reported on `send` (Linux reports queued ICMP errors on the next syscall) ends the handshake as `Engine`, while `recv_until` treats the same error as transient. Apply `is_transient` on send too.
- **L4. Misleading timeout text**: handshake.rs:881. A timeout during IKE_AUTH in attempt 1 reports "gateway did not answer the IKEv2 handshake" although IKE_SA_INIT was answered. Pass a phase-specific note.
- **L5. DRY**: eap.rs:450-457 `sanitize` duplicates the new `vpn_core::sanitize_text` added in the same change. Use the shared helper.
- **L6. Stale crate header**: lib.rs:5-11 still says the handshake "is not written yet" and keeps a crate-wide `#![allow(dead_code)]`, which now hides dead code in the new modules too. Narrow it to the items phase 5 consumes.
- **L7.** `tunnel_params` accepts 0.0.0.0, broadcast and multicast as the assigned address (handshake.rs:777-786). Cheap to reject.
- **Note (no action).** IDi (the EAP identity) is sent before the gateway authenticates. This is inherent to the IKEv2 initiator (RFC 7296 §2.16). Only the identity is exposed: no NT-Response leaves before verification, so MITM offline cracking is blocked.

## Edge Cases Found by Scout
- A forged reply followed by silence defeats the restart design (M1).
- Child-SA refusals keep the IKE SA alive on the gateway (M2).
- Duplicate COOKIE or INVALID_KE answers to retransmitted pre-switch requests are absorbed correctly (Ignore with a note), but they inflate `stats.cookies`. Cosmetic.
- A pre-COOKIE full reply can win the race (L1).

## Test Adequacy vs phase-04 list
Covered:
- Happy path (both EAP variants), COOKIE + INVALID_KE with AUTH over the final request, second INVALID_KE refused, spoofed NO_PROPOSAL_CHOSEN, forged AUTH then genuine (restart), one loss per exchange (6) under 3 s.
- EAP failure, wrong authenticator, EAP-Success before MSCHAPv2 Success, method switch, bad or missing final AUTH, final refusal notifies.
- Credential firewall (3 variants), silent gateway within budget.
- Verifier matrix complete. RFC 2759 vectors present.

Gaps:
1. No harness case for a pre-auth error notify in the first IKE_AUTH response (restart x3 then Rejected).
2. Final `AUTHENTICATION_FAILED` notify, listed in the spec, is not among the `final_notify` cases. The wrong-password case exercises MSCHAPv2 Failure instead.
3. No forged-then-silent or competing-reply case (M1).
4. No assertion that a DELETE follows an authenticated failure (M2).
5. The MSK first half is not checked by an independent vector (M4). Live evidence covers it.

## Recommended Actions
1. M2: best-effort DELETE after any failure once the gateway's signature verified.
2. M1: restart on a competing IKE_SA_INIT reply, or put a sub-deadline on the first IKE_AUTH round.
3. M3: map RNG/local EAP errors to `Engine`; make KE regeneration failure final.
4. M4: update phase-04 line 43 and add the ADR 0007 Result section.
5. L2/L3/L5/L6 as cleanup; add the test gaps above.

## Metrics
- Tests: 89 pass (re-run), 2 live ignored
- Type coverage / test coverage %: not measured
- Lint: clippy/fmt/deny reported clean (not re-run)

## Unresolved Questions
- Should a terminal `Rejected` caused purely by unauthenticated pre-auth failures (3 forged attempts) remain terminal at the session level? Accepted as a deliberate deviation; flagged only for the M4 record.

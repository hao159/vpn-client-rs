---
phase: 6
title: "IPsec rekey as responder"
status: completed
priority: P1
effort: "20h"
dependencies: [2]
---

# Phase 6: IPsec rekey as responder

## Goal

Answer the CHILD SA and IKE SA rekeys that a gateway starts, so a session against a default strongSwan gateway outlives the first CHILD rekey (54 to 60 min) and the first IKE rekey (3 h 36 min to 4 h).

## Context

- A gateway `CREATE_CHILD_SA` gets `NO_ADDITIONAL_SAS` and the tunnel ends (`crates/vpn-ipsec/src/driver.rs:350-356`). The test `gateway_delete_and_rekey_end_the_tunnel` (`driver/tests.rs:379-416`) asserts this and changes in this phase.
- There is one `IkeSa` with one `ChildSa` (`handshake.rs:83-128`), and one `EspSa` in the driver (`driver.rs:50-56`, `esp.rs:97-117`). `EspSa::new` always seals with the `_i` keys, and `driver.rs:137` always sets the I flag; both are wrong after a gateway-initiated rekey ([research](../reports/researcher-261211-0236-ikev2-rekey.md), risks).
- Message ids are handled responder-side at `driver.rs:267-325` and initiator-side at `driver.rs:137-160` / `exchange.rs:182-230`, with separate counters for each direction.
- Reusable helpers: `KeyShare::generate`/`agree` (`keys.rs:192, 223`), `skeyseed` (`keys.rs:242`), `derive_ike_keys` (`keys.rs:276`, which takes the SKEYSEED as a parameter, so an IKE rekey needs only a new SKEYSEED helper), and `derive_child_keys` (`keys.rs:333-352`, which has no PFS input).
- The driver flattens one IKE SA's state into `State` (`spi_i`, `spi_r`, `crypto`, the message-id counters, `last_response`, the child SPIs; `driver.rs:86-112`). It has one in-flight request slot, `pending: Option<Pending>` (window size 1), used by DPD and the exit DELETE (`driver.rs:68-98`). Running out of retransmits is a liveness failure, `TunnelLost` after about 31 s (`driver.rs:35-41, 171-181`), and only an `INFORMATIONAL` response on the current SPIs clears it (`driver.rs:288-292, 367-379`). <!-- Red Team: driver state and window -->
- From the research:
  - **CHILD rekey.** The request carries `N(REKEY_SA)`, `SA` with a new SPI, `Ni`, an optional `KEi`, `TSi` and `TSr` (§1.3.3). KEYMAT is `prf+(SK_d, [g^ir] | Ni | Nr)` (§2.17). Key direction follows the exchange initiator. The initiator deletes the old SA, and the old SA stays valid inbound until then.
  - **IKE rekey.** KE is mandatory and the new SPIs ride in the proposal. `SKEYSEED = prf(SK_d(old), g^ir | Ni | Nr)` (§2.18). The CHILD SAs move to the new IKE SA, and message ids reset to 0. The gateway becomes the original initiator, so the client clears the I flag. strongSwan keeps the old PRF (`keymat_v2.c:361-383`).
  - **PFS.** The lab's `esp_proposals = default` sends no KE on a CHILD rekey. A gateway with a DH group in `esp_proposals` sends one.

## Files

- Modify: `crates/vpn-ipsec/src/handshake.rs`: `IkeSa` stores the negotiated DH group, cipher and its own `is_original_initiator` flag. `ChildSa` key direction is chosen by role.
- Create: `crates/vpn-ipsec/src/rekey.rs`: pure functions that parse a `CREATE_CHILD_SA` request and build the response for a CHILD rekey and an IKE rekey, returning the new `ChildSa`/`IkeSa`. Fuzzable.
- Modify: `keys.rs` (`derive_child_keys` with an optional shared secret; a rekey SKEYSEED helper from the old `SK_d`, keeping the old PRF as strongSwan does), `proposal.rs` (select a responder proposal for a rekey with or without KE), `esp.rs` (`EspSa` from either role), `driver.rs` (replaces the flat SA fields with a small SA table, current and previous, keyed by SPI, for both IKE and ESP, each ESP entry with its own replay window and sequence counter, and each IKE entry with its own message-id counters, cached response and I flag; routes inbound ESP and IKE by SPI; generalises `Pending` to carry its exchange type and the IKE SA it belongs to, and on an IKE rekey moves or retires an outstanding DPD so its answer on the old SPIs still clears it; handles DELETE of the old CHILD or IKE SA as part of the rekey, not as tunnel end; keeps the old inbound SA for 5 s after its DELETE)
- Modify: `driver/tests.rs`, `handshake/tests.rs`, `testing/builders.rs` (a scripted gateway that sends rekey requests), `testing/fuzz.rs`
- Create: `fuzz/fuzz_targets/ike_create_child_sa.rs` and its `[[bin]]` entry
- Modify: `docs/PROTOCOL_MATRIX.md`, `CHANGELOG.md`

## Steps

1. Add the rekey key derivation, with tests that reproduce §2.17 and §2.18 from fixed inputs. If a strongSwan capture of a rekey can be taken in the lab cheaply (as `m3-kat-check.py` did for the first handshake), add it as a known-answer test.
2. Make the key direction depend on the role and keep the I flag per SA. Existing tests must pass unchanged.
3. Responder CHILD rekey, with and without KE, following the research's steps (`researcher-261211-0236-ikev2-rekey.md:39-46`): <!-- Red Team: responder switch and checks -->
   - look up the CHILD SA by the `REKEY_SA` SPI, answering `CHILD_SA_NOT_FOUND` when none matches and `TEMPORARY_FAILURE` for an SA being deleted;
   - install the new inbound SA before responding, and echo TSi/TSr as received;
   - keep sending on the old SA until the gateway's DELETE or the first valid packet on the new SA, then switch;
   - keep the old inbound SA until the DELETE plus 5 s.
4. Responder IKE rekey. Answer, derive the new IKE SA, move the CHILD SA, keep answering on the old SA until the gateway's DELETE of it, and reset the message-id counters on the new SA.
5. Requests the client cannot accept (an unsupported group or a cipher outside the offer) get `NO_PROPOSAL_CHOSEN`. The current SA continues until it is deleted or expires; the driver then returns `TunnelLost`, and phase 2 rebinds (user decision).
6. Offline tests with the scripted gateway:
   - CHILD rekey with and without PFS;
   - IKE rekey, then a later CHILD rekey on the new IKE SA;
   - ESP arriving on the old SA after the switch, accepted until DELETE + 5 s and then dropped;
   - an unacceptable proposal, which keeps the tunnel up;
   - a retransmitted rekey request, which gets the cached response;
   - a `REKEY_SA` naming an unknown SPI, answered `CHILD_SA_NOT_FOUND`;
   - outbound staying on the old SA until the DELETE or the first inbound packet on the new one;
   - a gateway IKE rekey arriving while a DPD is outstanding, with no `TunnelLost` afterwards.

## Verification

- `ak host gate -- cargo test -p vpn-ipsec`
- The `ike_create_child_sa` target builds and replays its seeds.
- The live check is in phase 11 (strongSwan short-lifetime variants, PFS and non-PFS).

## Risk

- `kernel-libipsec` behaviour across many rekeys is unverified (research limitation). Signal: lab loss after rekey that the offline tests do not show. Response: capture with `ike 4 / esp 2` logs and record it in the interop report.

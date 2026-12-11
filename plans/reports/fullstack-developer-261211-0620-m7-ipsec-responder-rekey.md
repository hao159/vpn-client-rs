## Phase Implementation Report

### Executed Phase
- Phase: phase-06-ipsec-responder-rekey
- Plan: plans/261211-1127-m7-production-openvpn-ipsec/
- Status: completed

The client now answers the CHILD SA and IKE SA rekeys a gateway starts instead of ending the tunnel. Everything is verified offline; the live check against strongSwan stays with phase 11.

### Files Modified
- `crates/vpn-ipsec/src/keys.rs`: `Role`, `ChildKeys::outbound/inbound(role)`, `derive_child_keys` with an optional shared secret (`[g^ir] | Ni | Nr`), and `rekey_skeyseed` (`prf(SK_d(old), g^ir | Ni | Nr)` with the old PRF). Three new tests.
- `crates/vpn-ipsec/src/proposal.rs`: responder-side selection, `select_child_rekey` and `select_ike_rekey`, with `ChildChoice`/`IkeChoice::reply`, `RekeyRefusal` and a now `pub(crate)` `cipher_transforms`. Four new tests.
- `crates/vpn-ipsec/src/rekey.rs` (new): `parse` (child rekey, IKE rekey, or an additional CHILD SA), `answer_child`, `answer_ike`, `rekeyed_ike_keys`, `ike_crypto(role)`, `Refusal::notify`. Five inline tests.
- `crates/vpn-ipsec/src/handshake.rs`: `IkeSa` has `suite`, `compat` and `original_initiator` (replacing `prf`), `ChildSa` has `role`, and `NONCE_LEN`, `random` and `inbound_spi` are now `pub(crate)`.
- `crates/vpn-ipsec/src/esp.rs`: `EspSa::new` seals according to the child's role, and `outbound_spi()` is new.
- `crates/vpn-ipsec/src/driver.rs`: rewritten state. It holds an SA table (current and previous `IkeEntry` with per-SA message ids, cached response and I flag; current and previous `ChildEntry`), routes IKE and ESP by SPI, and uses a generalised `Pending` (exchange type plus IKE SPIs). An `Effect` is applied after sealing and before sending. The old SA is retired 5 s after its DELETE. `send_delete` keeps its signature for `engine.rs`.
- Tests: `driver/tests.rs` (a gateway peer that rekeys, 8 new tests, and the old delete/rekey test replaced), `handshake/tests.rs` (the gateway mirror uses `Role::Responder`, plus asserts on the new `IkeSa` fields), `esp/tests.rs` (a responder-role test), `testing/builders.rs` (`child_rekey_request`, `ike_rekey_request`, `any_ipv4`), `testing/fuzz.rs` (entry `ike_create_child_sa` with 10 seeds and 2 tests).
- `fuzz/fuzz_targets/ike_create_child_sa.rs` and its `[[bin]]` in `fuzz/Cargo.toml`. The 10 seeds are in `fuzz/corpus/ike_create_child_sa/`, named by SHA-1 and not cmin-minimised.
- `docs/PROTOCOL_MATRIX.md` (new IPsec row; the rebinding row no longer counts a rekey as a loss) and `CHANGELOG.md`.
- `crates/vpn-ipsec/src/lib.rs`: one line, `mod rekey;`. This file is outside the listed files, but a new module needs it.

### Tasks Completed
- [x] Rekey key derivation, with tests that reproduce §2.17 (PFS secret first) and §2.18 (old `SK_d`, new nonces and SPIs) from fixed inputs. No new strongSwan capture was taken; see the open questions below.
- [x] Key direction and the I flag follow the role and are kept per SA. The existing tests pass, with literal updates for the new fields only.
- [x] Responder CHILD rekey with and without KE:
  - `REKEY_SA` lookup, answering `CHILD_SA_NOT_FOUND` for an unknown SPI and `TEMPORARY_FAILURE` for the replaced SA;
  - the inbound SA is installed before the response, and TSi/TSr are echoed;
  - outbound switches on the DELETE or on the first valid inbound packet on the new SA;
  - the old inbound SA is kept until DELETE + 5 s.
- [x] Responder IKE rekey. The response goes out on the old SA, the new SA starts at message id 0 with the gateway as original initiator (I flag cleared), and the CHILD SA moves. The old SA answers INFORMATIONAL until its DELETE, then lingers 5 s. A CREATE_CHILD_SA on it gets `TEMPORARY_FAILURE`.
- [x] An unacceptable request gets `NO_PROPOSAL_CHOSEN` or `INVALID_KE_PAYLOAD`, and the current SA carries on.
- [x] A DPD outstanding across an IKE rekey is cleared by its answer on the old SPIs, or retired when the gateway deletes the old SA.
- [x] All the offline tests the phase lists; `gateway_delete_and_rekey_end_the_tunnel` became `gateway_deletes_end_the_tunnel_and_an_additional_child_sa_is_refused`.
- [x] Fuzz target `ike_create_child_sa`.

### Tests Status
- `ak host gate -- cargo test -p vpn-ipsec --all-features` passes (196 tests).
- `ak host gate -- cargo clippy --workspace --all-targets --all-features -- -D warnings` passes, and `cargo fmt --all --check` passes.
- `ak host gate -- cargo test --workspace --all-features` passes.
- Fuzz:
  - `cd fuzz && ak host gate -- cargo build --bins` passes (nightly-2026-12-01 is installed);
  - `cargo fuzz run ike_create_child_sa fuzz/corpus/ike_create_child_sa -- -runs=0` replays all 10 seeds;
  - a 90 s fuzz run did 1.9M executions with no crash.

### Design notes for phase 7
- `rekey::Context`, `rekeyed_ike_keys`, `ike_crypto(cipher, keys, Role)` and `ChildSa { role }` serve both roles. An initiator rekey builds the same objects with `Role::Initiator`.
- `Pending` carries `exchange` and `spis`. A client rekey request becomes another `Pending` with exchange `CREATE_CHILD_SA`, and `inbound_response` already matches on exchange type and SA.
- In the driver, `Effect` and `apply` are where an initiator's install, switch and DELETE steps can plug in.

### Issues Encountered
- `docs/guide/library.md:141` still lists a "gateway rekey" as a cause of tunnel loss. That is no longer true, but the file is outside this phase's ownership, so it was left unchanged.
- The answers to rekeys draw from `SystemRandom` (nonce, SPI, key share), so the fuzz target is deterministic except for those values. No branch depends on them, and the fuzz module doc says so.

### Next Steps
- Phase 7 (client-initiated rekey) is unblocked.
- Phase 11 runs the live check with short-lifetime strongSwan variants, with and without PFS.
- The plan's phase status was not changed here; that is left to the orchestrator through `ak plan`.

### Unresolved questions
1. Should a strongSwan rekey capture (`ike 4` logs with a short `rekey_time`) be added as a known-answer test in phase 11? No lab capture was taken here.
2. Should `docs/guide/library.md:141` be corrected in this PR by its owner, or in phase 8 or 12?

```text
Status: DONE
Summary: Responder CHILD and IKE rekey with an SA table, role-aware keys and the ike_create_child_sa fuzz target; all checks pass.
Concerns/Blockers: lib.rs needed one `mod rekey;` line; docs/guide/library.md:141 is now stale.
```

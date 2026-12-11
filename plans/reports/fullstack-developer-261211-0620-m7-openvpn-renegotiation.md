# OpenVPN renegotiation: implementation report

Date: 2026-12-11. Phase: [phase-03-openvpn-renegotiation](../261211-1127-m7-production-openvpn-ipsec/phase-03-openvpn-renegotiation.md). Branch `feat/m7-openvpn-renegotiation`.

## Outcome

An OpenVPN session now survives renegotiations started by the server or by the client. Every phase step is implemented and covered by offline tests; the live check stays with the `reneg` lab variant.

## Design

- **Key slots** (`control.rs`): `KeySlot` holds the key id, its own `Reliable` (message ids from 0), its own rustls `ClientConnection`, the plaintext buffer and phase. `ControlChannel` keeps at most three: `current`, `lame_duck`, `pending`. Key id 0 starts with `HARD_RESET_*`; later ids start with `SOFT_RESET_V1` in both directions, on the same session ids. Our ClientHello is queued only after the server's reset on that key.
- **Renegotiation state machine** (`control/rekey.rs`, split out because `control.rs` passed 600 lines):
  - Key ids are 1..7, wrapping from 7 to 1 (`next_key_id`).
  - The server starts a renegotiation with `SOFT_RESET_V1`, message 0, on the next key id, once the session is established and no renegotiation is running. Any other soft reset is dropped and counted in `ControlDrops::unknown_key`, or under `malformed` on key 0. A replay is a duplicate on an existing slot and is only re-acknowledged.
  - Collision: when the server's soft reset arrives for the key id the client is already negotiating, it is the server's message 0 on that slot, so the two starts merge into one key.
  - Client triggers: `reneg_sec` counted from each key's establishment (the timer restarts after every renegotiation, whoever started it), and `request_renegotiation` from the driver when the newest data key reaches packet id `0xFF000000`.
  - Starting a renegotiation sets the current key's end of life to `tran-window` later. Promotion makes the old key the lame duck and retires the previous lame duck. It also emits `KeyEvent::Install`, and either `Switch` at `start + min(hand-window, reneg-sec/2)` (`hand-window` alone when the client timer is off) or `Switch` at once when that time has passed.
  - Failure: a renegotiation not ready within `hand-window`, or whose TLS or key-method exchange fails, is dropped. Server commands (`HALT`, `RESTART`, `AUTH_FAILED`) on any key stay fatal. The current key stays in use. The client retries no earlier than one `hand-window` later. When the server never answered, the same key id is offered again, so the two sides stay in sync. When the current key's end of life passes without a successor, `handle_timeout` returns `TunnelLost`, which the rebinding session from the session-rebinding work turns into a reconnect.
- **Data channel** (`data.rs`): `DataChannel` carries its key id in the header and checks it, so all existing tests stay unchanged. The new `DataKeys` holds up to three keys, oldest first, each with its own replay window:
  - inbound opens on the key the header names;
  - outbound uses the send key, which moves forward only, on `Switch` or at the first authenticated inbound packet on a newer key;
  - retiring the send key falls back to the oldest remaining key;
  - an exhausted send key hands over to a newer key instead of failing.
  `DirectionKey` zeroizes its implicit IV on drop. ring does not zeroize its own expanded AES key schedule.
- **Driver**: runs `control.handle_timeout` with its timers and applies key events after every control step. It asks for a renegotiation when `DataKeys::wants_renegotiation` is true. The new control deadlines are part of `next_timeout`, so the existing single-deadline loop covers them.
- **Config**: `OpenVpnConfig::reneg_sec: Duration` (doc-commented), `DEFAULT_RENEG_SEC` = 3600 s exported, zero disables the client timer, and a non-zero value below 1 s is refused. `hand-window` (60 s) and `tran-window` (3600 s) are crate constants in `RekeyTimers`, with a `#[cfg(test)]` override on the engine.

## Files

- New: `crates/vpn-openvpn/src/control/rekey.rs`.
- Modified: `crates/vpn-openvpn/src/{control.rs, control/tests.rs, data.rs, driver.rs, engine.rs, engine/tests.rs, config.rs, lib.rs, reliable.rs, wire.rs, testing/fixtures.rs, testing/fuzz.rs}`, `crates/vpn-openvpn/tests/live_openvpn_steps.rs`, `docs/PROTOCOL_MATRIX.md`, `CHANGELOG.md`, and two new seeds in `fuzz/corpus/openvpn_control/`.
- **Outside the crate (unavoidable)**: `crates/vpn-client/tests/live_openvpn.rs` gains `reneg_sec: Duration::from_secs(3600)`. `OpenVpnConfig` is built with public-field struct literals and has no `Default`, so a new public field breaks every literal. This ignored live test was the only one outside the crate. `vpn-client` source is untouched; it does not re-export `DEFAULT_RENEG_SEC`.
- `fuzz/fuzz_targets/openvpn_control.rs` needed no change: the entry point `testing::fuzz::openvpn_control` now runs a second pass on a channel whose first key counts as established (`ControlChannel::established_for_fuzzing`, `testing` feature only). Its clock advances 1 s per datagram under short timers, so soft resets with key ids 1..7, the client's own renegotiation, the hand-window failure and the key expiry are all reachable. Arbitrary input cannot complete TLS, so promotion is covered by unit tests only.

## Tests

Offline tests added, as listed in the phase file:

- `control/tests.rs`:
  - `server_started_renegotiation_replaces_the_key`, `client_starts_a_renegotiation_when_reneg_sec_elapses`, `eight_renegotiations_wrap_the_key_id_from_seven_to_one` (alternating initiators);
  - `old_key_packets_open_until_tran_window_ends`, `failed_renegotiation_keeps_the_old_key_until_it_expires`, `failed_renegotiation_is_retried_and_can_succeed`;
  - `replayed_or_unexpected_soft_resets_are_ignored`, `simultaneous_starts_merge_into_one_key`, `server_started_renegotiation_restarts_the_client_timer`;
  - `packet_id_trigger_starts_one_renegotiation`, `renegotiation_is_not_started_before_the_session_is_established`, `tls_failure_during_renegotiation_keeps_the_current_key`, `renegotiation_over_tls12_replaces_the_key`.
- `engine/tests.rs` (driver over UDP): `server_renegotiation_moves_traffic_to_the_new_key` (client data key ids `[0, 0, 1]`) and `an_unanswered_renegotiation_expires_the_key_and_the_session_rebinds` (failed renegotiation, then `TunnelLost`, then a second generation through `TunnelSession::connect_managed`).
- `data.rs`: key id in the header, per-key replay windows, the switch rules, retirement, the packet-id trigger and the hand-over on exhaustion. Also tests in `reliable.rs`, `rekey.rs`, `config.rs`, and `fuzz.rs` (`established_pass_reaches_renegotiation`).
- The test server (`testing/fixtures.rs`) now has per-key server slots, `start_renegotiation`, `ignore_renegotiation` and `keys_for`. When a key id comes round again after the wrap, it replaces the stale slot.

One existing test changed on purpose: `soft_reset_on_pinned_session_names_the_renegotiation_limit` asserted the removed behaviour, where `SOFT_RESET_V1` ended the tunnel. It is now `soft_reset_other_than_message_zero_is_dropped`. All other existing tests pass unchanged.

Commands, all passing:

- `ak host gate -- cargo test -p vpn-openvpn --all-features`: 116 lib tests. The engine tests were also run three more times with no flakes.
- `ak host gate -- cargo clippy --workspace --all-targets --all-features -- -D warnings`: clean.
- `cargo fmt --all --check`: clean.
- `ak host gate -- cargo test --workspace --all-features`: all pass.
- `fuzz/`: `ak host gate -- cargo build --bins` builds. The nightly-2026-12-01 toolchain is installed. `cargo +nightly-2026-12-01 fuzz run openvpn_control fuzz/corpus/openvpn_control -- -runs=0` replays the 7 seeds. A 60 s run (21,720 executions) found no crash.

## Concerns and follow-ups

- **Stale docs outside this phase's files** (not edited, to respect file ownership):
  - `docs/SECURITY_MODEL.md:40` cites the renamed test `soft_reset_on_pinned_session_names_the_renegotiation_limit`. It also gives `SOFT_RESET_V1` as an example of a spoofed packet that ends the tunnel. That is no longer true: a spoofed soft reset on the next key id now only opens a renegotiation that fails after `hand-window`. However, repeated spoofing can starve renegotiation until the key expires and the session rebinds. tls-crypt (the next phase) closes this.
  - `docs/ARCHITECTURE.md:109` still says "no renegotiation".
- The send-key timing follows `ssl.c:4112-4134` as the research reports it. As the phase's risk section says, it is unconfirmed until the `reneg` lab run.
- `fuzz/Cargo.lock` is already stale on main: building the fuzz crate adds `rustix` and `linux-raw-sys`, which an earlier PR introduced. This branch does not commit that change.
- Phase file status was not changed. Plan status is the orchestrator's (`ak plan`).

## Review fixes

An independent review of PR #32 found no critical or high issues. These follow-ups are now on the branch, each with tests:

1. **Retry schedule respects the key's end of life.** After a failed renegotiation, the retry is at `min(established + reneg_sec, must_die - hand-window)`, and no earlier than `now + hand-window`. So a retry before expiry also happens when the client timer is off or longer than `tran-window`. Tests: `failed_renegotiation_is_retried_before_the_key_expires` (reneg_sec 0 and 7200) and `retry_before_expiry_can_replace_the_key`.
2. **Garbage on the lame duck no longer ends the tunnel.** An exchange failure on the lame duck now drops only its control state, counted in `ControlDrops::lame_duck_failed`. Its data keys stay until its end of life, and later control packets on that key id are dropped as unknown. The current key stays fatal. Tests: `garbage_on_the_lame_duck_does_not_end_the_tunnel` and `garbage_on_the_current_key_stays_fatal`.
3. **No panic on overflow.** `validate` now refuses a `reneg_sec` with a sub-second fraction or above `u32::MAX` seconds; the docs say so. Renegotiation deadlines use `Instant::checked_add`, and a deadline beyond the clock never fires. Tests: `reneg_sec_must_be_whole_seconds_within_u32` and `timers_beyond_the_clock_never_fire`.
4. **The packet-id trigger honours the retry backoff.** `request_renegotiation` does nothing until a "not before" time, one hand-window after a failure. Test: `packet_id_trigger_respects_the_retry_backoff`.
5. **The test fixtures are independent of the client code.**
   - The test server computes key ids with its own literal wrap rule, and the shared `next_key_id` re-export is gone.
   - A new engine-test mode holds the server's send switch back. `client_switches_to_the_new_key_on_its_timer` shows the client's timed switch working end to end through the driver.
   - A new `TestServer::reset_on_renegotiation` mode refuses the old session's control packets after a failed renegotiation. `a_server_session_reset_expires_the_key_and_the_session_rebinds` shows data still flowing on the old key, then `TunnelLost` at expiry, then a rebind. The user's decision is kept: the client keeps the old key until it expires.
6. **`docs/SECURITY_MODEL.md` row corrected.** A spoofed `SOFT_RESET_V1` forces one real, certificate-verified renegotiation at a time. Forcing them faster than the switch delay costs handshakes and send-key churn. Garbage on the lame duck no longer ends the tunnel.
7. **CHANGELOG marks the new field as breaking.** The public `reneg_sec` field breaks struct literals under the experimental `openvpn` feature.

Results: `cargo test -p vpn-openvpn --all-features` passes all 124 tests. The engine tests passed three more times in a row. Workspace clippy with `-D warnings` and `cargo fmt --check` are clean.

## Unresolved questions

None.

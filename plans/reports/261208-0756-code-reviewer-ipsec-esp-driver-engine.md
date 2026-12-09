# Code review: IPsec ESP, driver and engine (uncommitted, feat/ipsec-prototype)

## Scope
- New: crates/vpn-ipsec/src/{esp,driver,engine}.rs and their tests
- Changed: exchange.rs, handshake.rs (+tests), sk.rs, lib.rs, Cargo.toml; vpn-core capabilities.rs; vpn-client façade, registry test; ci.yml; live_ipsec_steps.rs; run-m3.sh, m3-fixture.sh
- Context read: sk.rs, wire.rs Header::decode, vpn-core packet.rs ReplayWindow and filters, vpn-openvpn driver.rs, config.rs, phase-05 spec
- Did not rerun the suites; relied on the verified facts in the task.

## Overall
ESP is correct: the layout, AAD (SPI|Seq), nonce (salt|IV=seq), RFC 4303 padding check, seq start 1 / no wrap, and check-then-commit replay ordering all hold, and I found no panic on attacker input. IKE handling in the driver is also sound: message-id window 1, a cached response for retransmits, the I|R flags on responses, the DELETE SPI direction, and one IkeSaCrypto IV counter shared across the handshake, liveness and both exit paths. One real robustness hole remains: unauthenticated ICMP can end the tunnel. There are also gaps in SA cleanup on the error exits, and one test that does not prove what its name claims.

## Critical
None.

## High
None.

## Medium

### M1. Spoofed ICMP "hard" errors end the tunnel (driver.rs:112-129)
`check_io` ignores only ConnectionRefused/Reset, HostUnreachable, NetworkUnreachable and WouldBlock. Linux reports *fatal* ICMP dest-unreach codes on a connected UDP socket's `recv`. Those are code 2 → ENOPROTOOPT, code 7 → EHOSTDOWN and code 8 → ENONET. I checked empirically that Rust maps all three to `ErrorKind::Uncategorized`, so they become `VpnError::Io` and the driver exits. An attacker who can spoof one ICMP quoting client:port → gateway:4500 kills the tunnel. That includes an off-path attacker guessing the 16-bit port, or one going through the NAT's mapping. This contradicts the function's own invariant ("unauthenticated input must not end the tunnel"). vpn-openvpn/src/driver.rs:34-48 has the same gap.
Fix: on `recv_raw`, treat every error except the clearly local, fatal ones (e.g. EBADF/ENOTCONN) as transient. Or add `raw_os_error()` matches for EHOSTDOWN, ENONET and ENOPROTOOPT, and add a unit test like the OpenVPN `check_io` test. Liveness already detects a gateway that is really dead.

### M2. Error exits leave the gateway's IKE SA and lease in place (driver.rs:311-313, 380-382; engine.rs:108-109)
`notify_exit` runs only on cancel and on channel close. Three other exits leave the gateway holding the IKE SA and child SA, and the address lease, until the gateway's own DPD or lifetime ends them:
- **CREATE_CHILD_SA rekey path (driver.rs:311-313).** The gateway is alive and authenticated. We answer NO_ADDITIONAL_SAS and return TunnelLost without a DELETE.
- **SequenceExhausted (driver.rs:380-382).** Same: the driver exits without a DELETE.
- **Engine, after `establish` succeeds (engine.rs:108-109).** If `tunnel_config` (no IPv4 TSr) or `EspSa::new` fails, the established SA is dropped without a DELETE.

With the session's reconnect policy, each hourly strongSwan child rekey (the default) leaves one stale SA behind. Without uniqueids, these stale SAs build up per identity. Also, run-m3.sh's "sas-after" check only covers clean exits.
Fix:
- Driver: call `st.notify_exit()` before `break Err(e)` whenever `e` is not a liveness loss. Simplest is to call it on every error except the liveness-timeout error.
- Engine: on post-handshake failure, seal and `try_send` a D(IKE) through `ike.crypto` before returning.

## Low

### L1. DELETE on exit can break the message-id window (driver.rs:393-405)
If a liveness request (id N) is still pending, `notify_exit` sends the DELETE as N+1. A gateway that never received N treats N+1 as outside its window 1 and drops it. The exit DELETE is lost exactly when the path is lossy.
Fix: if `pending` is Some, do not open a new id. Skip the DELETE, or log that it was skipped. Or accept this and add a comment saying so.

### L2. Inbound SPI can be zero or reserved (handshake.rs:489)
`random()` can yield 0x00000000, which collides with NON_ESP_MARKER so all ESP would be parsed as IKE, or 1..=255, which RFC 4303 §2.1 reserves. The chance is about 6e-8 per connect.
Fix: redraw while `u32::from_be_bytes(spi) < 256`.

### L3. An inbound flood starves outbound (driver.rs:473-493)
In the biased `select!`, `recv_raw` comes before `from_netstack`. A spoofed UDP flood, from the gateway's IP to our port, keeps that arm always ready, so outbound packets are never polled. Timers are still safe because of the pre-check. The OpenVPN driver has the same order.
Fix: alternate the priority of the two packet arms, or cap inbound work per iteration.

### L4. The handshake timeout error is less useful (handshake.rs:970-985)
`Timeout { after: budget }` reports the budget that was left when `establish` started, not the session's connect timeout. The gateway's last refusal note now only goes to a debug log; before, it was in the error.
Fix: keep the note in the error, or document the change.

### L5. TSr protocol and port ranges are ignored (engine.rs:57-64)
A narrowed TSr (e.g. UDP/53) becomes an all-protocol route. The gateway then drops the traffic that does not match, with no client-side drop count. This fails closed, so it is not a security issue.

## Test adequacy against the phase-05 list

### T1. `busy_outbound_does_not_starve_the_liveness_timer` does not test starvation (driver/tests.rs:393-419)
The pump sleeps 5 ms between sends under paused time, so the driver goes idle and `sleep_until(deadline)` fires normally. Deleting the elapsed pre-check at driver.rs:467-471 would still pass.
Fix: keep `from_netstack` permanently ready, e.g. prefill the channel to capacity with `try_send` in a loop that only `yield_now()`s, or use an inbound flood from the peer socket. Then assert that the liveness request arrives at dpd.

### T2. Missing negative tests
None of these unauthenticated-input or IKE edge cases are tested:
- A forged/unauthenticated IKE request at `next_peer_request_id` is dropped, does not advance the id, and does not end the tunnel.
- A DELETE(ESP) naming a foreign SPI keeps the tunnel up.
- An unknown exchange type gets INVALID_SYNTAX.
- ICMP-class `check_io` errors are ignored (would have caught M1).
- A stale response or wrong message id does not clear `pending`.

Everything else on the list is covered: the echo through `connect`; replay; a forged high sequence (ESP unit test); non-TSr outbound; DPD with the cached retransmit response; a custom interval; a healthy peer; a silent peer; DELETE IKE/child; rekey; keepalive; exactly one DELETE on each exit path; and IV monotonicity across the handshake and the driver (engine test).

## Verified non-issues
- **ESP short check:** this guarantees ≥2 bytes of plaintext. The `pad` slice is bounds-safe, and NextHeader is dropped after the commit, which is acceptable because the packet is authenticated.
- **IKE header fields from `Header::decode`:** they are used only after `crypto.open` succeeds, and the AAD covers the full IKE header.
- **Keys:** the SK key direction makes reflected requests fail to open. ESP keys `encr_i` seal and `encr_r` open, which is correct for the initiator.
- **Timer deadline:** it always moves forward after `timers()` (next_report, last_tx even on a transient error, resend_at). `dpd_interval` is bounded by config validation, so there is no busy loop.
- **Secrets:** the façade Debug redacts `eap_password`; IpsecEngine Debug prints only the gateway; EspSa and IkeSaCrypto Debug print no keys.
- **API compatibility:** `ProtocolKind` is `#[non_exhaustive]`, so adding a variant is not a breaking change.
- **Exit DELETE send:** `try_send_raw` through socket2 is a correct non-blocking bypass of tokio's readiness cache.

## Recommended actions
1. M1: widen the transient-error set for `recv` (and fix the matching OpenVPN code), with a test.
2. M2: send the exit DELETE on the rekey and seq-exhausted exits and on engine post-handshake failures.
3. T1/T2: make the starvation test real, and add the forged-IKE and foreign-DELETE tests.
4. L1, L2: small hardening.

## Unresolved questions
- M1 is the same gap as in OpenVPN's `check_io`. Should the fix be shared in vpn-core, or done per engine?

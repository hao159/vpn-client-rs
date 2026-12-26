# Security review: reconnect configuration, legacy reporting and IKEv1 fixes

Date: 2026-12-22. Range `1f4f696..60bf7b7`, branch `test/routeros-interop-lab`, committed state only.

## Result

No critical or high finding. I found no authentication bypass, no legacy mechanism used without its
opt-in, and no use that goes unreported. There are two medium and three low findings, plus three notes.

The one to fix before relying on the new IKEv1 text in ADR 0013 is M1: the replay memory does not
cover the client's own messages, so an attacker who sends them back defeats both things it is for.

| Id | Severity | Finding | Evidence | Introduced by this range |
|---|---|---|---|---|
| M1 | Medium | The client accepts its own IKEv1 messages sent back to it | Test | No, but the range claims to close it |
| M2 | Medium | One lost datagram in a gateway-started rekey stops inbound traffic | Test | No |
| L1 | Low | Unauthenticated NAT-D in an ISAKMP rekey ends a healthy tunnel | Test | No, left open by the fix |
| L2 | Low | `Connected` is visible before `TunnelConfigChanged` is queued | Test with a widened window | Yes |
| L3 | Low | A repeated, already refused quick mode now gets no answer | Reading | Yes |

"Test" means a throwaway test against `60bf7b7`, in a detached worktree that has been removed.

## Findings

### M1. Medium: the client accepts its own IKEv1 messages sent back to it

**Where:** `crates/vpn-ipsec/src/ikev1/driver.rs:100-109` (`is_fresh`), `:432-434`, `:533-540`, `:197-200`, `:341-348`.

**Cause.** IKEv1 uses the same SKEYID_a, SKEYID_e and cookie order in both directions, and HASH(1) has
no direction in it. A copy of our own INFORMATIONAL message or first quick mode message therefore
verifies as the gateway's. `seen` records only ids that arrive, never ids we chose, so the first
reflected copy of each message is "fresh".

**Attacker:** on the path, can read and inject. No key and no ability to drop packets is needed for B.

**Scenario A, a dead gateway looks alive.**
1. The gateway dies. After `dpd_interval` the client sends `R-U-THERE(n)`.
2. The attacker sends that datagram back. The client treats it as the gateway's probe, sets `last_rx`
   and sends `R-U-THERE-ACK(n)`.
3. The attacker sends the ACK back. It answers the pending liveness check.

Test: with every client datagram reflected and no gateway, the driver was still up after 40 minutes. With
plain silence it ends in about a minute. In a full tunnel the L2TP Hello should still notice; I tested
the IPsec driver alone.

**Scenario B, no child SA is ever replaced again.**
1. After one child rekey, the attacker sends back an older quick mode request of the client. The flow
   identities are the wrong way round, so the client answers `NO-PROPOSAL-CHOSEN` (`:540`).
2. The attacker keeps that message. When the client starts its next rekey, the attacker sends it back
   before the gateway's answer arrives. `refusal` matches and `declined` drops the offer (`:571-575`).
3. The attacker reflects the request just declined and obtains the next refusal. Repeat.

Test: with a live, honest gateway answering every request, the tunnel ended with
`child SA expired without a successful rekey`.

**Contradicts** ADR 0013: "A replay changes nothing and does not count as a sign of life."

**Fix.** Record the ids we choose in the same memory: in `informational`, for the ACK built in
`on_informational` (on the SA `at` that seals it), in `start_quick_mode`, and for the first quick
mode when `run` starts (`last.message_id`). I tried exactly this: both scenarios then behaved
correctly and all 32 existing `ikev1` tests passed. Keep both scenarios as regression tests.

### M2. Medium: one lost datagram in a gateway-started rekey stops inbound traffic

**Where:** `crates/vpn-ipsec/src/ikev1/driver.rs:519-546`, `:254-256`, `:374-381`.

**Scenario.**
1. The gateway starts a quick mode; we answer and keep the new pair in `accepted`.
2. Its third message is lost. The gateway considers the exchange finished and seals on the new pair.
3. We do not know that inbound SPI, so every inbound packet is counted as dropped. After about 31 s
   `accepted` is discarded and the new pair can no longer be installed.

ISAKMP dead peer detection still succeeds, so the IPsec driver sees nothing wrong. The L2TP Hello
after 60 s idle should end the session, because its answer arrives on the unknown SPI too.

Test: 120 s after the lost confirmation, a packet on the new pair was not delivered and the driver was
still running. The test gateway does not repeat its third message by itself, which is what RFC 2409
leads to: only a repeated second message prompts it.

As I recall, racoon as responder retransmits its second message until the third arrives. I did not check its source here.

**Fix.** Either is enough; the first is closest to the reference:
- retransmit our answer on `LIVENESS_WAITS` while `accepted` is pending; a gateway that finished
  answers a repeated second message with the third again;
- treat an authentic ESP packet on the pending inbound SPI as the confirmation and install the pair.

### L1. Low: unauthenticated NAT-D in an ISAKMP rekey ends a healthy tunnel

**Where:** `crates/vpn-ipsec/src/ikev1/driver.rs:468-472`, `phase1.rs:677-680`.

HASH_R covers the public values, the cookies, the SA offer and the identity, but not the NAT-D payloads.
An attacker who can alter message 4 changes one NAT-D hash. Main mode still completes, `sa.nat`
differs from `flow.nat`, and the driver returns `TunnelLost`. The commit's rule for this phase is
"Nothing authentic said so: the current SAs are as good as before", and this path does not follow it.

Test: with only the NAT-D values changed in the rekey, the driver ended with
`address translation on the path changed`.

Such an attacker can often drop packets as well, hence Low. A second effect: the new ISAKMP SA is
never stored, so the goodbye does not delete it and it stays on the gateway.

**Fix.** Delete the new SA at the gateway and call `main_mode_failed`. A real change then still ends the
tunnel when the current ISAKMP SA expires.

### L2. Low: `Connected` is visible before `TunnelConfigChanged` is queued

**Where:** `crates/vpn-core/src/session.rs:246-264`; documented at `:98-101`.

`send_if_modified` wakes `watch_state()` readers first and the event is sent afterwards. An
application that waits for `Connected` on the watch and then drains its events can miss the change and
keep its old address. `SessionOptions::accept_new_tunnel_config` promises the event "before the session
is `Connected` again". The order inside the event queue is correct, and so is `current_tunnel_config()`.

`an_accepted_new_address_replaces_the_whole_configuration` relies on the same order
(`crates/vpn-client/src/client.rs:1239-1257`), so it can fail on a loaded machine. Test: 0 failures in 1500
unmodified runs; it failed when I put a 5 ms delay in the window.

**Fix.** Call `try_send` for the event inside the `send_if_modified` closure, after `current.set`. It does
not block. Also say in the documentation that the event is dropped when the queue is full and that
`current_tunnel_config()` is authoritative.

### L3. Low: a repeated, already refused quick mode now gets no answer

**Where:** `crates/vpn-ipsec/src/ikev1/driver.rs:533-540`.

The gateway's quick mode is refused, and our one INFORMATIONAL refusal is lost. The gateway repeats the
same request. It is no longer fresh, so nothing is sent, and the gateway waits for its own timeout. Before
this range each repeat was refused again. The same happens to a request repeated after `accepted` has
expired at 31 s.

**Fix.** Keep the last refusal with its request and send it again for an identical body, as `accepted`
already does. This composes with the first fix of M2.

## Notes (no action required)

- **"The transform goes back unchanged" holds for values, not bytes.** `wire.rs:196-207` re-encodes
  attributes: a 4-byte lifetime of 3600 returns in the 2-byte form. This is equivalent under RFC 2408 §3.3,
  but the comment at `phase2.rs:430` claims more.
- **A forged main mode answer can still stall each replacement.** Messages 2 and 4 are not authenticated in
  RFC 2409, so an attacker who wins every race ends the tunnel when the ISAKMP SA expires. ADR 0013
  accepts this for connection attempts; it could name the rekey case too.
- **A failed first connect prints no legacy warning in the CLI.** Only the daemon log has it. ADR 0013
  describes this limit.

## Checked and found sound

**Reconnect configuration**
- Without the opt-in, the comparison is against a value that never changes, so behaviour is as before.
- With it, validation precedes installation. A failed install or a shutdown retires the stack and stops
  the driver before anything is published.
- The configuration is set under the state's write lock, with no lock-order cycle. Shutdown is checked under it.
- `resolve` takes the stack and its DNS servers from one generation. Old sockets fail after the change.
- WireGuard profiles refuse `accept_new_address`.

**Legacy mechanisms**
- Every use has both a policy check and a report: IKEv1 before the first message; the IKE key before our proof
  in IKEv1 and IKEv2; MS-CHAPv2 before the response in SSTP and L2TP; RSA-SHA1 on acceptance; both OpenVPN
  mechanisms before anything is sent under the key, and again for renegotiated keys.
- The L2TP detection offset matches the only header this client sends, and field compression is never negotiated.
- The session set survives dropped events and covers failed attempts.
- `INITIAL_CONTACT` is absent with a pre-shared key and still sent with EAP.

**IKEv1**
- Replayed gateway messages are checked for authenticity first, then recorded, so forgeries cannot fill the memory.
- 4096 ids cover more than one exchange per second for the one-hour maximum lifetime. Eviction needs authentic messages.
- IV derivation and chaining, message ids, cookie binding, SPI inequality and refusal of KE match RFC 2408 and 2409.
- A deleted ISAKMP SA expires after 5 s but is not dropped while its replacement is running. Retries end at
  expiry, so there is no state that looks up for ever without an ISAKMP SA.

**OpenVPN**
- Message 0 must be the reset and only the reset. Reordered, repeated and lost packets still work, including
  the RouterOS order (separate ACK, then a repeated reset) and server-started renegotiation.
- The key method 2 buffer size is exact for every combination of credentials and token.

**Daemon, fuzzing, lab**
- `legacy_mechanisms` is optional on read, and `SessionInfo` accepts unknown fields, so old and new builds interoperate.
- The fuzz entry points stay behind `test` or `testing`.
- `render` passes secrets on stdin, with `pipefail` set.

## Test runs

- `vpn-core`, `vpn-openvpn`, `vpn-ppp-eap`, `vpn-sstp` with default features: all passed (11 live tests ignored).
- `vpn-ipsec` `ikev1` tests with all features: the 32 existing tests passed.
- Not run: the full `vpn-client-rs` and `vpn-cli` suites, and the rest of `vpn-ipsec`. An all-features build filled
  `/tmp`, so I removed it and used a smaller set. The CLI conclusions come from reading.

## Unresolved questions

1. Does RouterOS, as initiator, repeat its third quick mode message without being prompted? That decides how
   often M2 shows in practice.
2. Should M2 be fixed on this branch? It predates the range.

# Re-check of the fixes

Date: 2026-12-22. Commits `a5e5cb8` and `a00c2fb`; the ADR text as committed at `87216fa`. By reading only: I ran
no builds or tests, because a lab test and CI were running. strongSwan behaviour was read in its current `master`.

| Id | Verdict |
|---|---|
| M1 | Closed |
| M2 | Closed |
| L1 | **Not closed.** The client keeps its SAs, but the fix makes strongSwan drop its side of them (N1) |
| L2 | Closed, with one note (N2) |
| L3 | Closed in practice |

## New findings

### N1. Low, but fix before merge: deleting the new ISAKMP SA takes the live ESP SAs with it on strongSwan

**Where:** `crates/vpn-ipsec/src/ikev1/driver.rs:499-503`. **Evidence:** reading of both sides, not a live test.

I suggested this delete in L1. That advice was wrong.

**Cause.** As main mode responder, strongSwan queues `adopt_children_job` as soon as main mode completes
(`main_mode.c`, `MM_AUTH`). For the same peer, identities, addresses and configuration, it moves the child SAs
from the old ISAKMP SA to the new one and schedules deletion of the old one after 10 s. A delete of an
ISAKMP SA returns `DESTROY_ME` (`isakmp_delete.c`, `process_r`), and destroying an SA destroys its child SAs
(`ike_sa.c`, `destroy`).

**Scenario.**
1. Someone on the path alters one NAT-D hash in message 4 of a replacement, or translation really changed.
2. Main mode completes. strongSwan moves the ESP pair to the new ISAKMP SA.
3. The client deletes that SA. strongSwan destroys the ESP pair and does not name it in a delete.
4. The client keeps sealing on the pair. After 10 s strongSwan deletes the old ISAKMP SA as well; the client
   negotiates a new one, and dead peer detection on it succeeds.

No traffic passes until the L2TP Hello fails, which starts after 60 s idle. Before the fix the client
reported `TunnelLost` at once and could reconnect, so on this gateway the outage is now longer.

Leaving out the delete is not enough: strongSwan still drops the old ISAKMP SA, and the client has thrown
the new one away. The test gateway does the opposite of strongSwan (it returns to `previous`), so
`forged_address_detection_in_a_replacement_keeps_the_tunnel` cannot show this.

**Fix.** Use the new ISAKMP SA and ignore its NAT flags: remove the comparison and leave `flow.nat` as first
negotiated. HASH_R has authenticated the SA itself, and only `flow.nat` is used after setup. A forged value then
has no effect. After a real change, traffic continues while the path carries it, and a child rekey the
gateway no longer accepts ends the tunnel at the child's expiry. The test should then expect the rekeys to
succeed, and the gateway in it should move its child SAs to the new ISAKMP SA.

### N2. Info: logging while the state lock is held

**Where:** `crates/vpn-core/src/session.rs:246-262`.

`tracing::info!` and `debug!` now run inside the `send_if_modified` closure. Subscribers run synchronously, so
an application's subscriber that calls `session.state()` would block on the lock its own thread holds.
`try_send` itself does not block and only wakes the receiver. **Fix:** keep `current.set` and `try_send` in the
closure, and log after it returns.

## What I checked

**M1.** Every id we choose while the driver runs is recorded on the SA that seals the message: the first quick
mode, later offers, probes, acknowledgements and refusals, including those on an older ISAKMP SA
(`phase1[at]`). The record moves with its SA when a newer one goes in front. Our second and third quick mode
messages fail verification when reflected, because the IV and the hash prefix differ. The goodbye messages
are not recorded, and need not be. Our own ids share the 4096 entries: a gateway probe now uses two, which
still allows about one every 1.7 s for a full hour.

**M2.** The answer goes out again 1, 3, 7 and 15 s after the first and is given up at 31 s, without ending the
tunnel. It never counts as a sign of life. Confirmation, a repeated request and expiry all clear or reuse
the same state. strongSwan, as initiator, resends its third message when the second is repeated
(`task_manager_v1.c`), so the fix works there. I did not check racoon or RouterOS source.

**L3.** An identical refused request gets the same refusal, sealed on the SA it arrived on, with no new id. A
replay of it draws one datagram for one. Only the latest refusal is kept, which is enough. A request first
repeated after 31 s is still ignored; our own repeats make that unlikely.

**L2.** The new configuration and the event both precede the visible state, and neither is published when
shutdown wins. A receiver that then calls `current_tunnel_config()` gets the new one.

## ADR 0013, "IKEv1 behaviour against forged and replayed messages"

It matches the code except for these points:
- **Other address translation "leaves the ESP SAs in use".** True for the client, not for strongSwan (N1). With the
  suggested fix, say that the difference is ignored in a replacement.
- **"A gateway that refuses it ... ends the tunnel".** Only a gateway that proves the key with another
  identity does so at once. An error notify in main mode is unauthenticated and ignored; with dead peer
  detection the tunnel then lasts until the ISAKMP SA expires.
- **"A replayed or reflected message changes nothing".** Correct for state. A repeated quick mode that was
  refused, or awaits confirmation, is answered again.
- **"Repeated until the gateway confirms it".** For at most 31 s.

## Unresolved questions

1. What does RouterOS do with child SAs when the newer of two ISAKMP SAs is deleted? The suggested N1 fix makes
   the answer unimportant.

Status: DONE_WITH_CONCERNS
Summary: M1, M2, L2 and L3 are closed. L1 is not: deleting the new ISAKMP SA makes strongSwan destroy the live ESP SAs.
Concerns/Blockers: Fix N1 before merge by keeping the new ISAKMP SA and ignoring its NAT flags. Reading only; no tests were run.

# Resolution of the re-check

Written by the implementer, not the reviewer. N1 is fixed as proposed: the new ISAKMP SA is used and its NAT flags are ignored.
The test gateway now drops its child SAs when the client deletes the ISAKMP SA, as strongSwan does, and the test fails with
the earlier code. N2 is fixed: logging happens after the state lock is released. The four ADR points are corrected. This was
not tested against a live strongSwan IKEv1 gateway.

# Confirmation

Date: 2026-12-22. Commits `2bfba6e` (N1) and `3c8335a` (N2), by reading only. **N1, N2 and L1 are closed.** I found no
new defect.

**strongSwan moves its child SAs and deletes the old ISAKMP SA about 10 s later**
(`crates/vpn-ipsec/src/ikev1/driver.rs`):

| When the Delete arrives | Result |
|---|---|
| Old SA behind the new one | Only the old SA is removed. ESP pairs and the new SA stay |
| The same, with a quick mode of ours running | Unaffected: ours always runs on the first SA, and no main mode starts meanwhile |
| The same, with another main mode running | Only the old SA is removed; the exchange goes on |
| Old SA still first, because message 6 was lost | The 5 s expiry does not apply while main mode runs. Message 5 is repeated, and on success the old SA goes |
| It names the only SA | A new main mode starts at once; the ESP pairs keep carrying traffic |

One narrow case remains: the gateway starts a quick mode on the old SA, its confirmation is lost, and the old SA
is deleted before our repeated answer brings it again. The new pair is then not installed, and the L2TP Hello ends
the session. It needs three coincidences; I would not add code for it.

**Ignoring the new SA's NAT flags.** Checksums, identities and rekeys all read `flow.nat`; nothing after setup reads
`sa.nat`. NAT-OA always carries the real addresses and never depended on the flags. A forged difference
therefore has no effect. If translation really appears during a session, the client still requires a valid or
zero inner checksum and exact identities. That can drop packets or refuse a child rekey, and the tunnel then
ends through the L2TP Hello or the child's expiry. It fails closed, and a reconnect detects translation afresh.

**Test gateway.** Fair for N1: child SAs outlive a replaced ISAKMP SA and are dropped when the client deletes one,
so the earlier code would fail the reworked test. The forged value no longer changes the gateway's own view, which is also
right. It does not send the later Delete for the old SA, so the first row of the table has no test. Optional.

**N2.** The configuration and the event are still set under the lock, before `Connected` is visible. Both log calls
now run after it is released.

**ADR 0013.** The corrected lines match the code. One wording point: a silent gateway without dead peer detection
ends the tunnel after 31 s, not "at once" as the sentence can be read.

Status: DONE
Summary: N1, N2 and L1 are closed, so every finding of this review is closed. No new defect found.
Concerns/Blockers: None. Optional: a test for the Delete of an already replaced ISAKMP SA, and the ADR wording above.

## Review of the loss-recovery fixes

Commits `deec1c0` (IKEv1 quick mode) and `8720fdc` (PPP). By reading only; no test was run. Compared with RFC 2409
§5.5, RFC 1661 §§4.3, 5.1, 5.8 and 5.9, and current sources of strongSwan (`task_manager_v1.c`, `keymat_v1.c`,
`quick_mode.c`), a maintained racoon fork (`handler.c`, `isakmp.c`, `isakmp_quick.c`) and pppd (`fsm.c`, `lcp.c`).

Both changes are correct for the loss they address, and neither opens a security hole. One related loss case is still
fatal, and it also stops reconnecting.

### High: with pppd, losing the peer's LCP Ack still ends the connect, for good

`crates/vpn-l2tp/src/ppp.rs:526-535`, `crates/vpn-ipsec/src/l2tp_session.rs:453-455`, `crates/vpn-core/src/session.rs:418`.
Proved by reading both sides, not by a test. It existed before these commits.

1. Both sides send a Configure-Request. We acknowledge pppd's. pppd acknowledges ours and is Opened.
2. That Ack to us is lost. After 3 s we repeat our request, as we should.
3. An Opened peer must start over (RFC 1661 §4.3). pppd's `fsm_rconfreq` calls `fsm_sconfreq` while still Opened, which
   calls `lcp_resetci`: it picks a **new magic number** and asks for its original options again. It sends this new
   request before its Ack to ours.
4. The options differ from the accepted ones, so we return `PppError::Link`. That becomes `VpnError::Rejected`, which the
   session treats as terminal. With reconnect enabled, one lost packet therefore stops all further attempts.

In our state (Ack-Sent) RFC 1661 §4.3 says to judge the new request normally. Stock pppd is a supported peer (ADR 0012).
The RouterOS runs do not show the failure. I do not know whether RouterOS keeps its options or that packet was never lost.

Fix: while `!self.local_acked`, when a request with other options arrives, **clear `peer_request` first** and then run
the normal option parsing. Keep refusing once `local_acked` is set.
- Clearing matters. pppd may ask again for options we reject, and authentication must not start on the old acceptance.
- It allows no downgrade: the exact `auth_option` is still required, and EAP and CHAP are not processed before `local_acked`.
- Separately, consider mapping `PppError::Link` to `Handshake`, so that a link error is retried. `Authentication` and
  `Refused` should stay `Rejected`.

Test: acknowledge the peer's request, withhold its Ack, send a request with another magic number plus a compression
option, expect a Reject, then the reduced request and the Ack, and let authentication finish.

### Low: the tests leave three claims unproved

- **Repeats stop.** `a_lost_confirmation_of_our_quick_mode_is_repeated` proves recovery on the first and on a later pair.
  It would also pass if the repeats never stopped on ESP, or if giving up at 31 s ended the tunnel. Count the
  confirmations after an echo, and add a quiet tunnel that lasts longer than 31 s.
- **Changed options before the link is open.** The LCP test sends them only after `client.lcp()`, so it does not cover the
  case above.
- **Echoes.** Only code 9 before opening is tested. Codes 10 and 11 are now also discarded after opening. That is right, but
  the comment mentions only the first case.

### Checked and sound: `unconfirmed`

- **Set, cleared, given up.** It is set only together with `last`, so the repeated bytes always belong to the newest quick
  mode of ours. Only authenticated, non-replayed ESP on the newest pair clears it. Giving up does not end the tunnel.
- **Amplification and replay.** The timer sends at most four copies, at 1, 3, 7 and 15 s. No packet from outside triggers one.
  The bytes are identical, so no IV or key is reused for other data.
- **strongSwan.** After the third message it clears its stored answer, so an identical repeat is logged and dropped. It does not
  send its second message again, so no loop with our own repeat logic. If another message came in between, the repeat fails
  to parse and may draw an error notify. We act on that only while a quick mode of ours is running, and then only postpone it.
- **racoon.** It finds the phase 2 entry by message id and ignores the message once established. With the commit bit it
  resends its stored answer.
- **Gateway-started quick mode.** Its confirmation proves the gateway has the new pair, so clearing is right. Repeats for our
  older pair are no longer needed.
- **ISAKMP SA replaced or deleted, or the newest pair deleted.** The old bytes may go out until 31 s or until ESP arrives on the
  remaining pair. A gateway without that SA cannot use them. Harmless.
- **ADR 0013.** The new line matches the code.

### Checked and sound: PPP

- **Same options, new identifier.** Parsing the same bytes again gives the same MRU, magic number and authentication. Only the
  identifier of the Ack changes. It does not touch `local_acked`, EAP, CHAP or IPCP state.
- **Codes 9 to 11 before opening.** Discarding matches RFC 1661 §§5.8 and 5.9. pppd does the same for Echo-Requests.
- **IPCP.** Before the link opens, `Ipcp::receive` already takes a new identifier or address, so a lost IPCP Ack recovers in both
  directions. After opening, only the accepted options are acknowledged again.
- **LCP request after `PppLinkControl` took over.** Still fatal (`ppp/link.rs:226-227`). A lost Ack of ours cannot lead there,
  because the peer does not authenticate before it has that Ack. Only a request delayed past the whole setup could. No change needed.

### Unresolved question

Does RouterOS change its LCP options when it starts over? Dropping only its first LCP Ack in the lab would answer it.

Status: DONE_WITH_CONCERNS
Summary: Both fixes are correct and open no security hole. A lost LCP Ack from a pppd peer still ends the connect, and as a terminal error.
Concerns/Blockers: The High finding above, proved by reading only. It is not a regression.

## Confirmation of the loss-recovery fixes

Commits `20464fb`, `a8c4ad5` and `4968cb4`. By reading only, with pppd's `fsm.c`, `lcp.c`, `auth.c` and `chap.c`; no test was run.

**High finding: closed for the reported case, a lost LCP Ack.** The sequence now completes:
1. pppd's changed request replaces the accepted one. If it asks again for options we do not take, it gets a Reject, and
   authentication stays blocked because `peer_request` is empty.
2. pppd's Ack to ours sets `local_acked`. Its reduced request is then acknowledged, and pppd opens again.
3. A Challenge or EAP request sent before it started over arrives while `local_acked` is false and is discarded without
   touching the CHAP or EAP state. pppd's `lcp_down` resets its authenticators, and it starts a new exchange after reopening.

**Low, open: two losses in the same exchange are still terminal** (`ppp.rs:526-541`). pppd sends its changed request and then
its Ack to ours. If the first Ack **and** the changed request are lost, the second Ack sets `local_acked` while `peer_request`
still holds the old request. pppd repeats the changed request 3 s later, and it ends in `PppError::Link`. At 5 % loss that is roughly
1 connect in 400, against 1 in 20 before.

Suggested fix: use "authentication has not begun" as the limit instead of `!self.local_acked`, that is
`self.last.is_none() && self.pending.is_none() && self.ipcp.is_none()`. No existing `ppp/tests.rs` test
conflicts: they send the refused request after `IDENTITY` was answered, or name another method.

**Stale `peer_magic` or `peer_mru`: no path to an open link with pppd.**
- Both are written together with `peer_request`. While that is empty, authentication and Echo-Replies are blocked.
- In the double loss above the old values do stay in force with `local_acked` set. pppd is not open then and
  does not authenticate, and its next request ends the attempt.
- With `peer_request` empty, an old MRU can still bound a Code-Reject. That is harmless.

**Downgrade: none.** Every replacement request goes through the full option parsing and needs the exact `auth_option`. Another
method gets a Nak (MS-CHAPv2) or an error (EAP), never an Ack. The Nak limit of 5 is not reset when the peer starts over, so it cannot loop.

**Tests.**
- **Repeats stop, and giving up keeps the tunnel:** proved by `our_confirmation_is_repeated_only_until_the_pair_is_used`.
- **Codes 9 to 11 before opening:** proved.
- **Changed request before our Ack:** proved for a new magic number, including the stored value and the refusal of another method.
- **Not covered:** a changed request that first draws a Reject, which is what pppd sends by default, and a Challenge or EAP
  request between the two requests. Both work by reading. Worth adding, because the Reject path is the one that needs
  `peer_request` cleared.

**`PppError::Link` stays terminal: I agree.** The input is authenticated by ESP, so only the gateway itself can cause it, and a gateway that sends
malformed LCP will do so again. The condition is that ordinary packet loss does not produce it, which is why I would close
the double loss too.

**Citation.** The code comment is right: the state table is RFC 1661 §4.1. My earlier §4.3 was wrong.

Status: DONE_WITH_CONCERNS
Summary: The High finding is closed for a single lost Ack, with no downgrade and no open link on stale values. Losing the Ack and the changed request together is still terminal.
Concerns/Blockers: One Low finding (the double loss) and one optional test (the Reject path).

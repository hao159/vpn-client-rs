# Security audit: IKEv2 and ESP

Date 2026-12-23, commit `9f2d662`, branch `test/routeros-interop-lab`. Read-only code review by an AI agent. Nothing was built, run or sent. Paths are relative to `crates/vpn-ipsec/src/` unless they start with `crates/`.

## Result

No authentication bypass, credential leak, key or nonce reuse, plaintext escape, peer-triggered panic or unbounded memory was found. One new Low finding (availability) and one Info item.

## Findings

### 1. Low: dropped packets at one point of the login end an always-on session for good

- **Where:** `handshake.rs:1561-1569` (the error), `eap.rs:211-213` and `handshake.rs:949-951` (when it applies), `crates/vpn-core/src/session.rs:482-484` (`Rejected` is terminal in every session kind).
- **Applies to:** EAP-MSCHAPv2, also with a stored password, without a one-time code and without `push_wait`. EAP-TLS and PSK are not affected.
- **Attacker:** on the path, able to drop packets. No key and no forgery needed. An ordinary outage at the same moment has the same effect.
- **Steps:**
  1. For a session that is up, drop all packets. With defaults the driver gives up after 30 s idle and 31 s of unanswered retries (`driver.rs:83-89`, `driver.rs:781-790`) and returns `TunnelLost`. The session reconnects.
  2. Let the new handshake pass until the client sends the MSCHAPv2 Response. The exchange type and message id are in the clear. The Response has id 3 if the gateway asks for the identity first, otherwise id 2.
  3. Drop the gateway's replies until the connect deadline: at most 14 s with the default of 15 s.
  4. `awaiting_verdict()` is true for every MSCHAPv2 peer in the state `ResponseSent`. The timeout becomes `VpnError::Rejected("gateway did not answer the password in time ...")`.
  5. `run_one_attempt` maps `Rejected` to `Terminal`. The session ends as `Failed`, and no later attempt follows after the attacker stops.
- **Contrast:** the same drop one round earlier gives `VpnError::Timeout` (`handshake.rs:1577-1580`), which is retried.
- **Impact:** a drop of a few seconds becomes a permanent loss of the VPN until the application connects again. Traffic does not leave outside the tunnel. An application that falls back to the direct network after `Failed` would be exposed by its own choice.
- **Confidence:** confirmed by trace. `engine/tests.rs:453` already asserts this result for a stored password without a code or `push_wait`.
- **Known?** Partly. ADR 0008 decided it so that a user is not pushed twice, and `SECURITY_MODEL.md:57` lists it for codes and pushes. Risk A3 accepts that *forged* messages can end a recovery. Not documented: that dropping packets is enough, that it hits plain stored passwords, and that `connect` and `connect_rebinding` stop too. `SECURITY_MODEL.md:48` says the opposite: only refusals after the gateway authenticated are `Rejected`.
- **Fix idea (owner decision, since it changes ADR 0008):**
  - A: keep `Rejected` when a one-time code was used or `push_wait` is set. Otherwise send the DELETE as now and return a retryable error. Cost: a gateway that pushes without `push_wait` being configured can push again, within the retry limits.
  - B: keep the behaviour and correct `SECURITY_MODEL.md:48` and risk A3.
- **Regression test idea:** with a stored password and a managed session, let the scripted gateway hold the verdict on the first connect and answer on the second. Expect one DELETE and then `Connected`. Keep a second test that a code or `push_wait` still gives `Rejected` after one attempt.

### 2. Info: a replaced CHILD SA still receives after its expiry

- **Where:** `driver.rs:771-777` and `driver.rs:882-889`.
- **Trace:** after a gateway rekey the old SA becomes `previous_child` with `retire_at: None`. At its `expire_at` only `outbound_on_previous` is cleared. If the gateway never deletes the old SA, it keeps receiving until the next rekey replaces it.
- **Impact:** none for an attacker without the old keys: ICV and replay checks still apply. It extends the inbound life of a key past the client's own limit.
- **Confidence:** confirmed by trace.
- **Fix idea:** also set `retire_at` when the previous SA expires.
- **Test idea:** gateway rekeys and sends no DELETE; after the expiry, a valid packet on the old SPI is counted as foreign.

## Already accepted (KNOWN)

| Item | Where in the code | Accepted in |
| --- | --- | --- |
| Two forged replies before the gateway authenticates end a recovery | `handshake.rs:1591-1602` | Risk A3, `SECURITY_MODEL.md:48,63` |
| Incoming packets are served first; a flood delays outgoing ones | `driver.rs:1759-1780` | Risk register, "Open, not security" |
| Held-back ESP packets can postpone the liveness check | `driver.rs:930` | `SECURITY_MODEL.md:49` |
| An active attacker learns the user name in IDi | `handshake.rs:807-811` | ADR 0007, `SECURITY_MODEL.md:46` |
| A pre-shared key can be guessed offline, and any holder can pose as the gateway | `handshake.rs:812-817` | Risks 5 and A9 |
| `INITIAL_CONTACT` can end another session of the same identity | `handshake.rs:822-825` | Risk 4 |
| No revocation check without a supplied CRL | `verifier.rs:328-337` | Risk 2 |
| Encoded EAP responses and ring's key copies are not wiped | `eap.rs:437`, ring | `SECURITY_MODEL.md:110` |

Three items from earlier reviews are fixed: the rollback to an SA that our own rekey is deleting (`driver.rs:1135-1136`), the packet limit on the previous SA (`driver.rs:1577-1584`), and the expiry of the previous SA for outbound traffic (`driver.rs:771-777`).

## Verified as sound

### Gateway authentication

- AUTH covers the exact received IKE_SA_INIT reply, our nonce and the MAC of the received IDr body, reserved bytes included: `handshake.rs:487`, `handshake.rs:971-979`, `auth.rs:17-30`, `wire.rs` `Identification`.
- Our AUTH covers the last request sent, so a COOKIE or INVALID_KE rebuild is included: `handshake.rs:378`, `handshake.rs:836-849`.
- The order is chain, end entity, EKU, IDr, name, then signature with that same leaf: `verifier.rs:317-343`, `verifier.rs:385-444`. The name is always checked against the configured identity, also with a DN as IDr.
- Only offered hashes verify. SHA-1 with RSA needs the opt-in: `verifier.rs:415-418`, `verifier.rs:429-439`.
- Certificate mode never accepts a shared-key AUTH in the first response, and a missing AUTH is refused, so there is no EAP-only path: `handshake.rs:1005-1012`, `verifier.rs:419`. PSK mode never accepts a certificate: `handshake.rs:1090-1118`.
- No EAP reply is built before `verify_auth` succeeds: `handshake.rs:1019-1037`.
- After EAP, the MSK-based AUTH is mandatory and comes before the child SA is read: `handshake.rs:1126-1153`.
- MSCHAPv2 releases the MSK only after the authenticator response verified and EAP-Success arrived. A second challenge and other methods are refused: `eap.rs:232-334`.
- EAP-TLS needs a verified server, a requested client certificate and, for TLS 1.3, the protected success byte. TLS 1.2 needs the extended master secret. Nothing is resumed: `crates/vpn-ppp-eap/src/lib.rs`.

### Negotiation

- A reply must hold one proposal with one transform per type, all from that offered proposal: `proposal.rs:195-333`. ESN and reserved SPIs are refused.
- INVALID_KE can only choose one of the three offered groups, once. At most two COOKIEs of 64 bytes are echoed: `handshake.rs:403-441`. The weakest group is about 128 bits.
- Public values are checked for length here and for validity by ring: `keys.rs` `agree`.
- A rekey keeps the PRF. Our own rekey accepts only the cipher in use: `proposal.rs:546-595`, `proposal.rs:651-713`.

### SK and ESP protection

- AES-GCM IVs are counters that stop before they wrap, and the counter moves with the key into the driver: `sk.rs` `seal_body`, `handshake.rs:1219-1223`. ESP uses the sequence number and stops at 2^32: `esp.rs:187`. AES-CBC IVs are random.
- A rollback restores the same SA object, so its counter continues: `driver.rs:1234-1241`, `driver.rs:1523-1530`.
- ICVs are verified before decryption results or padding are used. Replay state is committed only afterwards: `esp.rs:245-296`, `sk.rs` `open_body`.
- The replay window handles 0, duplicates, old packets and large jumps correctly: `crates/vpn-core/src/packet.rs:71-125`.
- Each direction has its own key, so a reflected message fails.

### State machine

- Requests need the next message id, responses must match the SPIs, id and exchange type of the one pending request. A replayed request only gets the stored response and does not count as liveness: `driver.rs:992-1014`, `driver.rs:1283-1292`.
- I traced gateway rekeys, our rekeys, both collisions in both outcomes, rollback, rebuild after INVALID_KE and deletes that cross. Outbound traffic always uses an SA the gateway holds or the tunnel ends. No path sends unprotected.
- A rekey of the other kind is refused while ours is out: `driver.rs:1163-1170`.

### Traffic and resources

- Both directions check the routes taken from the first authenticated TSr. Rekey selectors never widen them: `driver.rs:939-942`, `driver.rs:1562-1568`, `engine.rs:160-218`.
- The driver sends only sealed ESP, IKE messages and the one-byte keepalive.
- Every length is checked before use. Message size, payloads, transforms, selectors, attributes, certificates and fragments are bounded: `wire.rs:13-29`, `sk.rs` `Reassembly`, `verifier.rs:285-287`. I found no `expect`, index or subtraction that peer input can break.
- Fragments are authenticated before they are stored and dropped with their request.
- Passwords, PSK, NT hash, MSK, `SK_*` and child keys are wiped on drop, apart from the known copies above. No `Debug`, log or error output shows them.

## Not covered

- `ikev1/`, `l2tp_*`, ESP transport mode and the transport branches of the driver, except where IKEv2 code passes through them.
- The inside of ring, rustls, webpki and the RustCrypto crates. In `vpn-trust` I read loading and anchor selection, not the DER code.
- Timing behaviour was read, not measured. No test, fuzz target or proof of concept was run.
- Raw ESP without UDP encapsulation from a gateway that ignores the forced NAT detection.

## Question for the owner

Finding 1: option A (retry when no code or push is configured) or option B (keep it and correct the documentation)?

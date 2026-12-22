# Security review: IKEv1 main mode and quick mode with a pre-shared key, and L2TP/IPsec

Date: 2026-12-22. Worktree `/tmp/claude-1000/s/649486480290/scratchpad/rev-ikev1`, branch
`test/routeros-interop-lab` at `1f4f696`, compared with `main`. Everything under
`crates/vpn-ipsec/src/ikev1/`, `l2tp_engine.rs` and `l2tp_session.rs` is new on this branch, so
every finding below was introduced here unless it says otherwise. I left the product
untouched. I added one throwaway test module, uncommitted, at the end of
`crates/vpn-ipsec/src/ikev1/phase2.rs` in the review worktree (`review_racoon_claim`); its 2 tests pass.

References I read for this review: RFC 2407 §4.5 and §4.6.3.1, RFC 3948 §3.1.2 and §5.2 (rfc-editor.org), and
the racoon source (ipsec-tools): `quick_r2send`, `quick_i2recv` and `isakmp_add_pl_n` in the Android
mirror (`isakmp_quick.c`, `isakmp_inf.c`), plus `quick_r2send` in NetBSD trunk
`crypto/dist/ipsec-tools/src/racoon/isakmp_quick.c`. For RFC 2408, 2409, 3947, 3526, 4303,
4868, 2661 and 1661 I relied on memory and cite sections only.

## Verdict

I found no Critical, High or Medium issue in the cryptography. Key derivation, IV chaining,
HASH_I and HASH_R, HASH(1) to HASH(3), KEYMAT, NAT-D and the algorithm identifiers match RFC 2409, 3947 and 4868. No
path installs an ISAKMP or ESP SA before the peer's hash has been verified, every hash is compared
in constant time, and no weak algorithm can be negotiated. IKEv1 is reachable only through the
explicit `ikev1` and `ike-preshared-key` opt-ins, with no fallback from IKEv2. The findings
are robustness gaps against an on-path attacker who can inject or replay packets, plus
documentation and defence-in-depth items. Limitation (a) is most likely a defect in the
RouterOS (racoon-derived) responder, not in this library or the protocol; an offline test reproduces it.
Limitation (b) comes from the protocol and the server (RFC 3948 §5.2). It also has a
confidentiality side, which the current docs do not mention.

## Findings

### F1. Low: a replayed gateway quick mode replaces a pending gateway-initiated rekey

- Confidence: high, from reading the code; not proven by a test.
- Location: `crates/vpn-ipsec/src/ikev1/driver.rs:466-489` and `phase2.rs:385-446`.
- Attacker: on-path, able to capture and inject; no key needed.
- Scenario: under the current ISAKMP SA, the gateway once started a quick mode with message
  id B. The attacker recorded its first message. Later the gateway starts a new quick mode A.
  The client answers A and keeps `accepted = A` until A's HASH(3) arrives. The attacker
  replays B. Its HASH(1) is still authentic, because nothing remembers used message ids and
  the IV is derived only from the message id (RFC 2409 Appendix B). `Accepted::new` accepts it, answers it and
  overwrites `self.accepted`. The gateway's HASH(3) for A then fails to open (wrong IV) and is
  dropped. The gateway installs A and moves its traffic to an inbound SPI the client never
  installed. When it deletes the old SA, `on_delete` finds only one child and ends the
  tunnel (`driver.rs:555`). Even without a pending exchange, every replay of B costs the
  client a fresh SPI and nonce and makes it send a reply (1:1).
- Reference: RFC 2408 §3.1 expects message ids to be unique per phase 2 exchange.
  Responders reject repeats (racoon looks up the `ph2handle` by message id).
- Suggested fix: keep a small bounded set of recently seen gateway message ids per ISAKMP
  SA, for example the last 16. Silently drop an authentic quick mode whose message id was
  already used. Keep a pending `accepted` until its own timeout, and refuse to start a second
  one while it waits (or keep two).

### F2. Low: replaying an old authenticated error notification makes the client decline its own rekey

- Confidence: high, from reading the code.
- Location: `driver.rs:513-517` (`refusal` → `declined`), and the informational replay in `phase1.rs:236-246`.
- Attacker: on-path, and only if the gateway has sent at least one error INFORMATIONAL under the
  current ISAKMP SA (NO-PROPOSAL-CHOSEN, INVALID-ID-INFORMATION and so on).
- Scenario: the attacker replays that informational whenever the client starts a quick mode.
  Each replay calls `declined`, which retries at half the time left. With repeated replays the child
  SA expires and the tunnel ends with `child SA expired without a successful rekey`.
  `open_informational` verifies HASH(1) but never asks whether the message id was seen before.
- Suggested fix: use the same message id record as in F1, for INFORMATIONAL messages too.
  Optionally, accept an error notify as a refusal only when it arrives while our offer is
  outstanding and was not seen before that offer.

### F3. Low: unauthenticated main mode messages end the attempt, or end the tunnel during a rekey

- Confidence: high, from reading the code.
- Location: `phase1.rs:666-677`, where an invalid KE or missing NAT-D gives `Step::Failed`; `driver.rs:414`,
  where `Step::Failed` during a rekey gives `TunnelLost`; and `driver.rs:231`, where an unanswered rekey
  main mode gives `TunnelLost` after `LIVENESS_WAITS` (about 31 s), with most of the old SA's
  lifetime still left.
- Attacker: on-path. It needs our `cookie_i` from message 1, so an off-path attacker cannot do this.
- Scenario: a forged message 4 carrying a degenerate MODP value or no NAT-D stops the
  exchange at once. The module comment at `phase1.rs:4-5` says the opposite: "Nothing before the
  gateway's HASH_R is authenticated, so an unusable message is ignored". During the hourly ISAKMP rekey, the forged
  message ends a healthy tunnel and forces a reconnect.
- Inherent or not: partly inherent. Messages 2 and 4 of main mode are unauthenticated in
  RFC 2409 §5, and a forged but valid message 2 or 4 also stalls the exchange, here and in
  strongSwan, which keeps only the first answer. What is not inherent: (i) the code returns
  `Failed` where the stated design is to ignore; (ii) a failed rekey of the ISAKMP SA ends
  the tunnel while the current ISAKMP SA and ESP SAs are still valid for several minutes.
- Suggested fix: make an invalid KE or NAT-D in message 4 return `Step::Ignore` and keep the
  `KeyExchange` state. In the driver, treat a failed or unanswered rekey main mode like a
  declined child rekey (`Schedule::retry`). Report the tunnel lost only at `expire_at`. This is the same
  class as the existing memory note on pre-authentication failures that end a session.

### F4. Low (documentation): two clients behind one NAT on port 1701 are also a confidentiality risk

- Confidence: medium. The server's behaviour comes from the interop report; I could not watch it.
- Location: `l2tp_engine.rs:90` (default `local_port: 1701`); the docs at `docs/reports/interop-routeros-2026-12.md:99-103`
  and the ADR 0012 amendment.
- See answer (b) below. The docs describe only an outage ("the older one goes silent"). When
  the server binds the shared flow (public IP:1701 ↔ server:1701) to the newer client's SA,
  traffic meant for the older client may be encrypted to the newer one. That client decrypts
  it, and the L2TP layer then drops it (`vpn-l2tp/src/lib.rs:134`, wrong tunnel id). With a
  group PSK, the other client may be hostile. RFC 3948 §5.2: "For security guarantees, the
  above problematic scenario MUST NOT be allowed on servers."
- Suggested fix: document `local_port` as a security setting for clients that share a NAT,
  not only an availability one. Keep 1701 as the default (some server policies pin 17/1701;
  changing it is the user's call).

### F5. Info: the quick mode SPIs are never checked to differ, so both directions can share one KEYMAT

- Location: `phase2.rs:201-246`. KEYMAT depends only on the protocol, the receiver's SPI and the
  nonces (RFC 2409 §5.5).
- If the gateway's SPI equals our random inbound SPI, both directions get the same key
  and, with AES-GCM, the same salt. Sequence 1 then uses the same nonce in both directions:
  two-time use of a GCM nonce, which breaks confidentiality and integrity for an on-path observer. Reflected
  packets would also open. An honest gateway collides with probability 2^-32 per SA; a
  malicious gateway gains nothing it does not already have.
- Fix: refuse an answer (in `Offer::on_message`) or a request (in `Accepted::new`) whose SPI equals ours.

### F6. Info: defence in depth in main mode (reflection and cookie consistency)

- `phase1.rs:642-730` accepts a message 4 whose `cookie_r` differs from message 2's, and a KE or
  nonce equal to our own. A reflection attempt (KE_r = KE_i, Nr = Ni, CKY-R = CKY-I) makes
  HASH_R's input equal HASH_I's. Our message 5, prefixed by two chosen blocks so that its first
  plaintext block survives the IV change, then verifies as message 6 with about 2^-24
  probability per online try. The client keeps waiting after each failure. The attack still
  fails for two reasons. First, `gateway_id.matches` (`phase1.rs:754`) would have to accept the client's own
  identity. Second, the attacker never learns SKEYID_a, SKEYID_d or SKEYID_e, because they depend on our private value
  squared, so it cannot answer quick mode. Impact: none found.
- Fix (cheap): store `cookie_r` in `KeyExchange` and require it in message 4. Refuse
  `public_r == public_i` and `nr == ni`.

### F7. Info: smaller gaps

- `phase2.rs:207`: the KEYMAT chaining input `[&block[..], &seed].concat()` holds K_{n-1} in a
  buffer that is not zeroized. The phase 1 equivalent uses `Zeroizing` (`phase1.rs:686`).
- `phase2.rs:333-352`: a KE payload in the gateway's answer (PFS) is not refused, and the
  transform's extra attributes (an ESN or kilobyte lifetime, for example) are not checked. Either one
  makes the keys or the traffic disagree. This is an availability issue, not a security one.
  `Accepted::new` does refuse KE.
- `phase2.rs:415`: our reply to a gateway quick mode re-encodes the transform with a lifetime
  of at most one hour. RFC 2408 §4.2 asks responders not to change the attributes of a proposal.
  This matters for interop only.
- The fuzz harness (`ikev1/fuzz.rs:47-64`) drives only the first main mode answer.
  `on_key_exchange` (KE, NAT-D), `on_identity` (the message 6 parser) and the driver's
  informational and delete handling are not fuzzed. The L2TP and PPP codecs have
  `l2tp_datagram` and `l2tp_ppp`; the session state machine has no target.
- A group PSK combined with `ppp-mschapv2`: any holder of the PSK can pose as the gateway (documented)
  and so collect every user's MS-CHAPv2 exchange for offline cracking (SECURITY_MODEL row 46).
  The two warnings are never stated together. PPP EAP-TLS, which authenticates the server, is not exposed.

## Answers to the two known limitations

### (a) `proposal-check=claim` with a shorter responder lifetime

Conclusion: most likely a responder defect inherited from racoon, not a protocol limit and not a bug here.
A conforming message is not rejected wrongly. Confidence: medium-high. RouterOS's own code is closed,
so the shape below is inferred from racoon and from the symptom.

- What our side hashes: `Opened.covered = plain[4 + hash.len() .. chain_end]`
  (`phase1.rs:206-219`). That is everything after the HASH payload, including the generic
  headers, up to the end of the payload chain, without padding. It is verified as
  prf(SKEYID_a, M-ID | Ni_b | covered) (`phase2.rs:330`). RFC 2409 §5.5 asks exactly for this: "the
  entire message that follows the hash including all payload headers, but excluding any padding added for encryption".
  Payload order does not matter, because the bytes are hashed as received. A RESPONDER-LIFETIME
  notify appended after SA, Nr, IDs and NAT-OA is covered when it is linked into the chain.
- What racoon hashes: `quick_r2send` computes HASH(2) over `nonce_p | body`, where `body` is every
  byte it built, including the RESPONDER-LIFETIME notify that `isakmp_add_pl_n` appended.
- Where it goes wrong: `isakmp_add_pl_n` sets `**np_p = ISAKMP_NPTYPE_N` to link the notify. In
  `quick_r2send`, `np_p` is last set to point at IDcr (`np_p = &((struct isakmp_gen *)p)->np` before
  `set_isakmp_payload(p, iph2->id, natoa)`). In NetBSD trunk the NAT-OA block that follows,
  `set_isakmp_payload(p, nat_oai, natoa); set_isakmp_payload(p, nat_oar, ISAKMP_NPTYPE_NONE);`,
  never moves `np_p`. With NAT-OA present, as in transport mode behind a detected NAT, the
  notify therefore overwrites IDcr's next-payload field. The chain on the wire becomes
  `HASH, SA, Nr, IDci, IDcr → "N"` (really NAT-OAi's 8 bytes) `→ NAT-OA` (really NAT-OAr) `→ end`.
  The real notify trails the chain as if it were padding, but the hash covers it. A NAT-OAi
  body read as a Notify is exactly 8 bytes: DOI, protocol, SPI size and type, with no SPI and no data. That
  fits the report's "empty `RESPONDER-LIFETIME` notification" (`interop-routeros-2026-12.md:92`).
  This client always makes the gateway detect a NAT (`phase1.rs:618-630`), so NAT-OA is always
  present and the bug always fires once claim sends the notify. The Android copy of
  racoon has no NAT-OA in its reply, so its linking is correct.
- No receiver that follows the chain can verify such a message. That includes racoon's own initiator:
  `quick_i2recv` hashes `nonce | sum of parsed pa->len`.
- Proof by test (throwaway, uncommitted, at the end of `crates/vpn-ipsec/src/ikev1/phase2.rs`; 2 passed):
  `linked_responder_lifetime_is_accepted_and_honoured` builds a correctly linked answer
  (SA, Nr, IDci, IDcr, NAT-OAi, NAT-OAr, RESPONDER-LIFETIME of 600 s as a 4-byte variable attribute). It yields
  `Answer::Done` with a lifetime of 600 s, so RFC 2407 §4.6.3.1 notifies are handled.
  `racoon_mislinked_responder_lifetime_fails_hash2` applies racoon's linking (IDcr.np = N,
  NAT-OAr.np = 0, hash over all bytes). It yields `Ignore("... does not match its authentication hash")`,
  the error seen in the lab.
- To confirm on the lab: decrypt one QM2 offline with the session keys. Check that a Notify
  of type 24576 follows the end of NAT-OAr, and that HASH(2) verifies over
  `M-ID | Ni | chain plus that trailing payload`.
- Options that do not weaken security, none of them needed for safety:
  1. Keep refusing it and keep the documentation (current behaviour; correct).
  2. A narrow tolerance: when HASH(2) fails over the chain, and the bytes after the chain end are
     exactly one complete generic payload of type Notify/RESPONDER-LIFETIME followed only by
     fewer than 16 bytes of padding, verify again over chain plus that payload. Honour its lifetime only if
     that check passes. That is one extra candidate for a 256-bit MAC, so the forgery
     advantage stays negligible, and nothing unauthenticated is used. It does add code that
     accepts a malformed chain. It is a product decision for the user.
  3. Make the ESP lifetime configurable in the profile so it can be set at or below the
     gateway's. Then claim sends no notify. Today `Lifetimes::fixed` is test-only
     (`l2tp_engine.rs:205-211`).

### (b) Two clients behind one NAT, both with source port 1701

Conclusion: the protocol and the server are at fault, not this library. RFC 3948 §5.2 (Transport
Mode Conflict) says: "Implementations MUST handle this situation, either by disallowing
conflicting connections, or by other means", and "MUST NOT be allowed on servers". Across the
NAT, both clients' transport SAs protect the same flow (public IP, UDP 1701 ↔ server, UDP 1701).
The client's NAT-OA and IDci carry its private address, but the server keys its policy and
L2TP peer on the translated tuple. RouterOS lets the newer SA take the flow. That is a
server-side failure to apply §5.2 cleanly, by refusing the second client or by telling them apart by outer port. The
library acts correctly: it offers `local_port` (RFC 2661 §8.1 lets the initiator pick its
source port) and documents it. See F4 for the confidentiality side.

## What I checked and found correct

| # | Item | Evidence |
| --- | --- | --- |
| 1 | SKEYID = prf(PSK, Ni_b\|Nr_b); SKEYID_d, a, e with g^xy\|CKY-I\|CKY-R\|0, 1, 2 chaining (RFC 2409 §5) | `phase1.rs:683-694` |
| 1 | Encryption key = SKEYID_e truncated to 16 or 32 bytes. A SHA-2 output is always long enough, so Appendix B expansion is never needed | `phase1.rs:693-694`, `select` at `phase1.rs:454-458` |
| 1 | Phase 1 IV = hash(g^xi\|g^xr), then the last ciphertext block of message 5, then of message 6; phase 2 and informational IV = hash(last phase 1 block\|M-ID); quick mode chains through QM1, QM2 and QM3 (Appendix B) | `phase1.rs:702,726,753,143-146`, `phase2.rs:296-300,327,354-358,393,422-428,451` |
| 1 | The negotiated hash is used for the PRF, the IV, NAT-D and HASH_x; no separate PRF attribute | `phase1.rs:63-85,459` |
| 1 | KEYMAT K1 = prf(SKEYID_d, proto\|SPI\|Ni\|Nr), Kn chained; receiver's SPI; encryption key first; GCM gets 4 salt bytes; directions mapped per role | `phase2.rs:199-246`, `proposal.rs:93-106` |
| 1 | IKEv1 algorithm ids: AES-CBC 7, SHA2 hashes 4, 5, 6, groups 19, 20, 14, PSK 1; ESP AES 12, GCM16 20, HMAC-SHA2 auth 5, 6, 7 (RFC 4868 §4), UDP-Encapsulated-Transport 4 (RFC 3947) | `phase1.rs:37-70`, `phase2.rs:24-70` |
| 2 | HASH_I and HASH_R inputs in the right order, over SAi_b (our offered body without the generic header) and the sender's ID body | `phase1.rs:769-782` |
| 2 | Constant-time comparison (`subtle::ConstantTimeEq`, which is false on a length mismatch) for HASH_R and every phase 2 hash | `phase1.rs:135-138,739` |
| 2 | HASH(1) and (2) cover everything after HASH without padding; HASH(3) = prf(0\|M-ID\|Ni\|Nr) | `phase1.rs:206-219`, `phase2.rs:330,353-359,396,452` |
| 2 | No usable SA without a verified hash. `Step::Done` only after HASH_R plus the `gateway_id` check; `Answer::Done` only after HASH(2); gateway-initiated SAs installed only after HASH(3) | `phase1.rs:732-764`, `phase2.rs:325-369`, `driver.rs:466-479` |
| 2 | Missing or duplicate SA, KE, Nonce, ID or HASH refused (`wire::only`); HASH must be the first payload; quick mode needs exactly two IDs that name our flow | `wire.rs:502-507`, `phase1.rs:209-211`, `phase2.rs:343-349,400-403` |
| 2 | Gateway identity matched strictly (FQDN case-insensitively, IP by bytes); `gateway_id` is mandatory and has no wildcard | `verifier.rs:197-226`, `config.rs:192` |
| 3 | Phase 1 answer must be exactly one proposal and one transform, made of offered values only (all 18 combinations are offered); ESP answer must be one transform from SUITES, UDP transport, no GROUP; no aggressive mode, XAuth, DES, 3DES, MD5, SHA-1 or MODP-1024/1536 code exists | `phase1.rs:405-465`, `phase2.rs:133-184` |
| 3 | IKEv1 requires `ikev1` and `ike-preshared-key` opt-ins and `psk`; `ike_version` is explicit (1 or 2) and never falls back | `l2tp_engine.rs:95-114,463-477`, `config.rs:245-249`, `profile/l2tp.rs:122-126` |
| 4 | MODP-2048 peer value: exact 256-byte length, 1 < y < p-1 (enough for a safe prime and an ephemeral secret; RFC 2631 full validation is optional); secret of 512 random bits; constant-time `pow`; ECP is ring's on-curve checked ECDH (x coordinate) | `dh.rs:373-391`, `keys.rs` KeyShare |
| 4 | Randomness: `ring::SystemRandom` for cookies (non-zero), message ids (non-zero), 32-byte nonces, SPIs > 255; peer nonce 8 to 256 bytes | `phase1.rs:313-321,487-492`, `handshake.rs:195-211` |
| 4 | ESP CBC uses a fresh random IV per packet; GCM IV = sequence number with a per-SA key | `esp.rs:195-215` |
| 5 | ESP replay window checked before authentication and committed after; every SA has its own window; reaching the packet limit triggers a rekey | `esp.rs:246,296`, `driver.rs:599-601` |
| 5 | Retransmissions: repeated QM2 re-answered from `last` with identical bytes; repeated gateway QM1 re-answered; DPD ack accepted only for a sequence in flight | `driver.rs:459-471,526-533` |
| 5 | L2TP Ns/Nr: out-of-order traffic discarded and re-ACKed, duplicates never advance state, one message in flight (RFC 2661 §5.8). All L2TP input reaches the session only after ESP authentication | `vpn-l2tp/src/lib.rs:132-243`, `driver.rs:331-363` |
| 6 | Lifetimes: min of ours, the selected one and RESPONDER-LIFETIME; floor 60 s; renewal at 85 to 90 %; a gateway delete is acted on only after an authenticated informational | `driver.rs:36-76,499-581`, `phase2.rs:351` |
| 6 | Secrets: PSK and IsakmpSa `Debug` redacted; `Zeroizing` for SKEYIDs, DH secret and shared value; errors carry only sanitized identities | `config.rs:79-81`, `phase1.rs:113-122`, `mod.rs:69-77` |
| 7 | Parsers bounded: header length must equal the datagram, 64 items at most, attribute values of 8 bytes or less, checked splits; nothing unauthenticated gets a reply; no panics found on gateway input | `wire.rs:537-551,572-587,714-743` |
| 8 | NAT-D = HASH(CKY-I\|CKY-R\|IP\|port) with the negotiated hash, in the right order (RFC 3947 §3.2) | `phase1.rs:468-477,617-631,672-681` |
| 8 | Inner UDP accepted only from gateway:1701 to our local_port; checksum ignored behind NAT (RFC 3948 §3.1.2 option 3) and always present otherwise; outer address pinned by a connected socket; L2TP is never sent or accepted outside ESP | `esp/transport.rs:85-156`, `exchange.rs:4,58-71`, `driver.rs:324-365,583-605` |
| 9 | Main mode states accept only their own message (encrypted flag, both cookies in Identity, M-ID 0); an unencrypted informational during main mode is only a note | `phase1.rs:546-585` |
| 10 | Offline PSK guessing by an active attacker posing as the gateway, and impersonation by any key holder, are documented | `SECURITY_MODEL.md:53`, `guide/profiles.md:268,274` |

## What I could not verify

- RouterOS's actual QM2 bytes. Answer (a) rests on racoon's source and the "empty notify"
  symptom. Confirming it needs a decrypted lab capture (see above).
- That RouterOS routes the older client's traffic into the newer client's SA (F4).
- `KeyShare` encoding against RFC 5903 for IKEv1 (x\|y without 0x04). I trusted the IKEv2 path
  and the live RouterOS run, which uses ECP-256.
- I re-read the ESP replay window internals and the `check_io` errno classification only
  briefly. Earlier reviews covered them.
- No fuzzing was run. Only the throwaway test module was built and run.

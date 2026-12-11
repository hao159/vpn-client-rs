# IKEv2 CHILD SA and IKE SA rekeying for the Rust-native initiator

Date: 2026-12-11. Scope: what `crates/vpn-ipsec` needs in order to survive gateway rekeys and to rekey on its own, checked against RFC 7296 and the strongSwan 6.0.1 source. This was read-only research and no code was changed or run. strongSwan files were read from `https://raw.githubusercontent.com/strongswan/strongswan/6.0.1/src/...`, and the line numbers below are for that tag. This report builds on [researcher-261208-0510-ikev2-rust-native.md](researcher-261208-0510-ikev2-rust-native.md) and [ADR 0007](../../docs/adr/0007-ipsec-rust-native.md) and does not repeat them.

## Bottom line

1. **Build the responder path first; it is the fix for the one-hour cutoff.** A stock strongSwan gateway initiates every rekey itself. It rekeys the CHILD SA after 54 to 60 minutes and the IKE SA after 3 h 36 min to 4 h. If our client answers those requests correctly, the tunnel lives indefinitely against default gateways, without the client ever starting a rekey.
2. **Then build the initiator path, with lifetimes longer than strongSwan's defaults.** Some gateways disable rekeying or set a hard lifetime and wait for the peer to rekey, and our 32-bit ESP sequence number needs a rekey before it runs out. Suggested client lifetimes are a CHILD rekey at 70 to 75 minutes, or at 2^31 outbound packets, and an IKE rekey at about 4.5 hours, each with jitter. With these values a default strongSwan gateway still rekeys first, so collisions stay rare, while gateways that never rekey are still covered.
3. **PFS on CHILD rekey depends on the gateway's `esp_proposals`.** With `esp_proposals = aes256gcm16` or `default`, strongSwan sends no KE when it initiates a CHILD rekey. With a group in the proposal, such as `aes256gcm16-ecp256`, it sends KEi. It accepts our KEi either way, as long as we also offer a proposal without a group.
4. **Gateway reauthentication means a reconnect.** strongSwan cannot reauthenticate as responder when the client used EAP or got a virtual IP. It sends `AUTH_LIFETIME` in IKE_AUTH and deletes the IKE SA when that time runs out. The client either reconnects before the deadline or sees the gateway's IKE Delete.
5. **The effort is about 1,300 to 1,800 lines of code plus 1,000 lines of tests, roughly 2 to 3 engineer-weeks.** This is a `[UNVERIFIED forecast]`. The hard parts are not cryptographic: the initiator/responder roles flip on rekey, and the current driver assumes exactly one IKE SA and one ESP SA. Each risk is cited in the Risks section.

## 1. CHILD SA rekey

### Protocol (RFC 7296)

- **Request:** `HDR, SK{N(REKEY_SA), SA, Ni, [KEi], TSi, TSr}`. REKEY_SA carries protocol 3 (ESP) and the SPI that the **sender** receives on, which is the sender's inbound SPI for the old SA. The SA payload carries the sender's new inbound SPI. ([§1.3.3](https://www.rfc-editor.org/rfc/rfc7296#section-1.3.3))
- **Response:** `HDR, SK{SA, Nr, [KEr], TSi, TSr}`, using the same Message ID. KEr is sent only if the request had KEi and the selected proposal includes that group ([§1.3.3](https://www.rfc-editor.org/rfc/rfc7296#section-1.3.3)). If the selected proposal has DH = NONE, the responder MUST ignore KEi and omit KEr ([§3.3.6](https://www.rfc-editor.org/rfc/rfc7296#section-3.3.6)). If it selects a different group, it answers `INVALID_KE_PAYLOAD` with that group ([§1.3](https://www.rfc-editor.org/rfc/rfc7296#section-1.3)).
- **Keys:** `KEYMAT = prf+(SK_d, Ni | Nr)` with the fresh nonces, or `prf+(SK_d, g^ir(new) | Ni | Nr)` when KE was exchanged ([§2.17](https://www.rfc-editor.org/rfc/rfc7296#section-2.17)). strongSwan builds the seed the same way in `libcharon/sa/ikev2/keymat_v2.c:612-625` (`seed = secret | nonce_i | nonce_r`).
- **Key direction belongs to the exchange initiator.** "Initiator" means whoever started *this* exchange ([§2.2](https://www.rfc-editor.org/rfc/rfc7296#section-2.2)), and keys for initiator-to-responder traffic come first ([§2.17](https://www.rfc-editor.org/rfc/rfc7296#section-2.17)). When the gateway starts the rekey, our **outbound** keys are `encr_r`. strongSwan does exactly this: `child_create.c:694-711` registers the outbound SA with `encr_i` as initiator and `encr_r` as responder. TSi and TSr also swap meaning: in a gateway request, TSi is the gateway's side.
- **Traffic selectors:** the new SA MUST NOT be narrower than the old one. The initiator proposes the same selectors or a superset, and the responder must not narrow them ([§2.9.2](https://www.rfc-editor.org/rfc/rfc7296#section-2.9.2)). The new SA SHOULD keep the same algorithms ([§2.8](https://www.rfc-editor.org/rfc/rfc7296#section-2.8)).
- **Coexistence of the old and new SA:**
  - The responder MUST accept traffic on the new SA before it sends its response ([§2.8](https://www.rfc-editor.org/rfc/rfc7296#section-2.8)).
  - The initiator may send on the new SA as soon as it has the response.
  - The responder keeps sending on the old SA until it either receives a valid packet on the new SA or receives the Delete for the old SA ([§2.8](https://www.rfc-editor.org/rfc/rfc7296#section-2.8)).
  - While two SAs can receive, a node MUST accept packets on either ([§2.8.1](https://www.rfc-editor.org/rfc/rfc7296#section-2.8.1)).
- **Who deletes the old SA:** the initiator of the rekey, once the new SA is up ([§2.8](https://www.rfc-editor.org/rfc/rfc7296#section-2.8); [§2.8.1](https://www.rfc-editor.org/rfc/rfc7296#section-2.8.1)). The Delete lists the sender's inbound SPI, and the response carries the peer's inbound SPI of the same pair ([§1.4.1](https://www.rfc-editor.org/rfc/rfc7296#section-1.4.1)).
- **Collisions** ([§2.8.1](https://www.rfc-editor.org/rfc/rfc7296#section-2.8.1), [§2.25.1](https://www.rfc-editor.org/rfc/rfc7296#section-2.25.1)):
  - If both sides rekey at once, each answers the other's request normally.
  - Afterwards, the redundant SA is the one created with the lowest of the four nonces, compared octet by octet, where a shorter prefix counts as lower. The node that created that SA deletes it, and the initiator of the surviving SA deletes the old SA.
  - A late request to rekey an SA that is already gone gets `CHILD_SA_NOT_FOUND`, which the original sender ignores.
  - A rekey request for an SA that is being deleted gets `TEMPORARY_FAILURE`.
  - strongSwan implements these rules: nonce comparison in `child_rekey.c:540-558` and collision handling in `child_rekey.c:566-721`; `CHILD_SA_NOT_FOUND` and `TEMPORARY_FAILURE` in `child_rekey.c:411-434`.

### What the client must do

**When the gateway initiates (needed first):**

1. Find the CHILD SA through the REKEY_SA SPI, which equals our current `child_outbound_spi`. If there is no match, answer `CHILD_SA_NOT_FOUND` with that SPI.
2. Select an ESP proposal from the gateway's offers, preferring the current cipher (`proposal.rs` only has initiator-side selection today). If the chosen proposal names a group:
   - if KEi matches it and the group is one of ECP-256, X25519 or ECP-384, generate a `KeyShare` (`keys.rs:192`) and send KEr;
   - otherwise answer `INVALID_KE_PAYLOAD` naming one of our groups.
3. Allocate a new inbound SPI, generate Nr, and derive KEYMAT with the optional `g^ir`. In our role as responder, `encr_r` seals and `encr_i` opens.
4. Install the new inbound SA **before** sending the response, and answer with TSi and TSr echoed as received.
5. Switch outbound to the new SA once the gateway's Delete for the old SA arrives, or once the first valid packet arrives on the new SA, whichever comes first.
6. The gateway then deletes the old SA: strongSwan as initiator sends the Delete right after it installs the new SA (`child_rekey.c:1000-1030`). Answer with a Delete of our old inbound SPI, and keep the old inbound SA a few seconds longer for packets still in flight. strongSwan's own value is `delete_rekeyed_delay` = 5 s (`child_delete.c:26-27, 239-275`; [charon.opt:111-115](https://github.com/strongswan/strongswan/blob/6.0.1/conf/options/charon.opt#L111-L115)).

**When the client initiates:**

1. Send REKEY_SA with our old inbound SPI, a new SPI, Ni, and the current TS (`0.0.0.0/0` or the narrowed set).
2. Offer two proposals: first the current cipher with the IKE SA's group and a KEi, then the same cipher with no group. strongSwan's `select_algo` treats DH as optional for ESP. A gateway with no group therefore matches the second proposal and ignores KEi, while a PFS gateway matches the first (`libstrongswan/crypto/proposal/proposal.c:326-359`; `child_create.c:1153-1176`, which logs "ignoring KE payload, agreed on a non-PFS proposal"). If we sent no KE at all, a PFS gateway would return `NO_PROPOSAL_CHOSEN`.
3. On the response, install both directions (we seal with `encr_i`), then send the Delete for the old SA promptly. A strongSwan responder keeps sending on the old SA until that Delete arrives, because it registers the outbound SA but installs it only on the Delete (`child_create.c:694-711`, `child_rekey.c:1034-1068`).
4. On `TEMPORARY_FAILURE`, retry after a delay. strongSwan itself waits `RETRY_INTERVAL` minus jitter (`child_rekey.c:139-153`). On `INVALID_KE_PAYLOAD`, retry once with the named group. On `NO_ADDITIONAL_SAS` or `NO_PROPOSAL_CHOSEN`, keep the old SA until its lifetime ends, then reconnect ([§2.8](https://www.rfc-editor.org/rfc/rfc7296#section-2.8): "MUST close the IKE SA").

### strongSwan defaults and PFS

| Setting | Default | Source |
|---|---|---|
| CHILD `rekey_time` | 1 h, or `life_time / 1.1` if only `life_time` is set | `vici_config.c:74-77, 2057-2070`; [swanctl.opt:805-818](https://github.com/strongswan/strongswan/blob/6.0.1/src/swanctl/swanctl.opt#L805-L818) |
| CHILD `life_time` | `rekey_time × 1.1`, which is 66 min | `vici_config.c:2094-2097` |
| CHILD `rand_time` | `life_time − rekey_time`, which is 6 min; the effective rekey is therefore uniform in 54 to 60 min | `vici_config.c:2107-2111`; `child_cfg.c:427-455` (`apply_jitter`) |
| IKE `rekey_time` | 4 h, but only if neither `rekey_time` nor `reauth_time` is set; setting `reauth_time` alone makes `rekey_time` 0 | `vici_config.c:2780-2793`; [swanctl.opt:276-286](https://github.com/strongswan/strongswan/blob/6.0.1/src/swanctl/swanctl.opt#L276-L286) |
| IKE `reauth_time` | **0, so reauthentication is off** | `vici_config.c:2784, 2790-2793`; [swanctl.opt:262-274](https://github.com/strongswan/strongswan/blob/6.0.1/src/swanctl/swanctl.opt#L262-L274) |
| IKE `over_time` | 10 % of the larger of rekey and reauth time, which is 24 min | `vici_config.c:2794-2798` |
| IKE `rand_time` | `min(over_time, rekey/2)`, which is 24 min; rekey falls in 3 h 36 min to 4 h, with the hard delete at rekey plus over_time | `vici_config.c:2799-2811`; `ike_sa.c:907-950`; `peer_cfg.c:528-554` |
| Docs summary | "54 to 60 minutes … expiry at 66"; "216 to 240 … expires at 264" | [docs: Expiry and Rekey](https://docs.strongswan.org/docs/latest/config/rekeying.html) |

**Does `esp_proposals = aes256gcm16` mean no KE on rekey? Yes, when strongSwan initiates the rekey.**

- IKE_AUTH strips KE from the child proposals (`child_cfg.c:218-247`, `strip_ke`), so the first CHILD SA's negotiated proposal never names a group.
- On rekey, `child_rekey.c:268-285` reuses the group of the old proposal, which is none. `child_create.c:1544-1551` then falls back to `config->get_algorithm(KEY_EXCHANGE_METHOD)`, the first group in the configured `esp_proposals`.
- With `aes256gcm16` or `default` there is no group. Neither the AEAD nor the classic default ESP proposal adds one (`proposal.c:1310-1319, 1352-1359`). The request therefore has no KEi.
- With `aes256gcm16-ecp256`, the request carries KEi for ECP-256.
- The swanctl docs warn that such a mismatch "may later cause rekeying to fail" ([swanctl.opt:719-735](https://github.com/strongswan/strongswan/blob/6.0.1/src/swanctl/swanctl.opt#L719-L735)).
- The lab currently uses `esp_proposals = default` (`scripts/interop/m3-swanctl.conf`), so the lab's gateway rekeys will carry no KE unless a PFS variant is added.

## 2. IKE SA rekey

- **Messages:** `SK{SA, Ni, KEi}` and `SK{SA, Nr, KEr}`. KE is mandatory and DH = NONE is forbidden. The new 8-byte SPIs sit in the Proposal SPI fields, not in the header, and there is no TS and no REKEY_SA ([§1.3.2](https://www.rfc-editor.org/rfc/rfc7296#section-1.3.2), [§2.18](https://www.rfc-editor.org/rfc/rfc7296#section-2.18)).
- **Keys:** `SKEYSEED = prf(SK_d(old), g^ir(new) | Ni | Nr)` with the **old** SA's PRF. The seven `SK_*` keys come from `prf+(SKEYSEED, Ni | Nr | SPIi | SPIr)` with the new SPIs ([§2.18](https://www.rfc-editor.org/rfc/rfc7296#section-2.18)).
  - The RFC says `prf+` uses the new SA's PRF. strongSwan uses the **old** PRF for both steps (`keymat_v2.c:361-383`, comment "use OLD SAs PRF functions for both prf_plus and prf"; `prf+` seed at `keymat_v2.c:390-395`).
  - **Interop rule:** accept and propose only the same PRF as the old SA. Then the difference cannot matter, and [§2.8](https://www.rfc-editor.org/rfc/rfc7296#section-2.8) asks for unchanged algorithms anyway.
  - strongSwan also reuses the old DH group when it initiates (`ike_init.c:853-871`, `prefer_previous_dh_group`).
- **Role flip:** the rekey initiator becomes the "original initiator" of the new IKE SA ([§1.3.2](https://www.rfc-editor.org/rfc/rfc7296#section-1.3.2), [§2.2](https://www.rfc-editor.org/rfc/rfc7296#section-2.2)). After a **gateway-initiated** IKE rekey:
  - the header's SPIi is the gateway's new SPI;
  - our messages must **clear** the I flag;
  - we seal with `SK_er`/`SK_ar` and verify with `SK_ei`/`SK_ai`.
  `swanctl --list-sas` shows this as the `*` moving to the other SPI (`swanctl/commands/list_sas.c:262-268`).
- **CHILD SAs** move to the new IKE SA unchanged ([§2.8](https://www.rfc-editor.org/rfc/rfc7296#section-2.8)). strongSwan moves children, virtual IPs and conditions in `ike_sa.c:2929-2990` (`inherit_post`). The client keeps its ESP SAs, its virtual IP and its routes, and only the IKE context changes.
- **Message IDs:** the new SA starts at 0 in both directions, with window 1. The old SA keeps its own numbering for the remaining Delete ([§1.3.2](https://www.rfc-editor.org/rfc/rfc7296#section-1.3.2), [§2.2](https://www.rfc-editor.org/rfc/rfc7296#section-2.2)).
- **Deleting the old IKE SA:** the rekey initiator sends the Delete, and it MUST be the last request on the old SA ([§2.8](https://www.rfc-editor.org/rfc/rfc7296#section-2.8)). As responder, strongSwan also deletes the old SA itself after 90 s if the initiator never does (`ike_rekey.c:463-471`).
  - **Consequence for our driver:** a Delete of the *old* IKE SA must not end the tunnel. Today `driver.rs:331-334` ends it on any IKE Delete.
- **Collisions:** compare nonces as for CHILD SAs. The surviving new IKE SA inherits every CHILD SA ([§2.8.2](https://www.rfc-editor.org/rfc/rfc7296#section-2.8.2), [§2.25.2](https://www.rfc-editor.org/rfc/rfc7296#section-2.25.2)).
  - If the peer has already finished its own rekey, it answers `TEMPORARY_FAILURE`.
  - A Delete received for the IKE SA we are rekeying means "answer it and forget our own attempt".
  - A CHILD create or rekey request that arrives during an IKE rekey gets `TEMPORARY_FAILURE`.
  - strongSwan implements this in `ike_rekey.c:570-648` and `ike_rekey.c:408-426`; the latter returns `TEMPORARY_FAILURE` or `NO_PROPOSAL_CHOSEN` when a CHILD SA is half-open.
- **Reauthentication** ([§2.8.3](https://www.rfc-editor.org/rfc/rfc7296#section-2.8.3)) is a fresh IKE_SA_INIT and IKE_AUTH followed by a Delete of the old SA.
  - Your premise needs one correction. RFC 7296 does not forbid the responder from starting a new IKE SA. It says EAP and configuration payloads mean "in practice" only the original initiator can reauthenticate.
  - strongSwan enforces that: with EAP or virtual IPs, `ike_sa_can_reauthenticate()` is false (`ike_sa.c:1961-1973`). The reauth job then logs "initiator did not reauthenticate as requested" and does nothing (`ike_sa.c:1990-2004`).
  - Instead, the gateway sends `AUTH_LIFETIME` ([RFC 4478](https://www.rfc-editor.org/rfc/rfc4478)) in its IKE_AUTH response (`ike_auth_lifetime.c:46-58, 101-113`) and deletes the IKE SA at reauth plus over_time (`ike_sa.c:930-950`).
  - **What the client sees:** an `AUTH_LIFETIME` notify at connect time, then, absent action, an INFORMATIONAL Delete(IKE) and the end of the session. strongSwan's docs say the same ([docs: Expiry and Rekey](https://docs.strongswan.org/docs/latest/config/rekeying.html)).
  - **Recommendation:** parse `AUTH_LIFETIME` and schedule a session-level reconnect before it expires. Until then, rely on `TunnelLost` followed by the session's normal retry.

## 3. Message IDs and retransmission when acting in both roles

- Each end keeps two independent counters: the next ID for its own requests and the next ID it expects in the peer's requests. The I and R flags tell the four message kinds apart ([§2.2](https://www.rfc-editor.org/rfc/rfc7296#section-2.2)). strongSwan keeps `initiating.mid` and `responding.mid` separately (`task_manager_v2.c:76-120`), ignores a request with the wrong ID ("received message ID %d, expected %d, ignored", `task_manager_v2.c:1905-1918`), and resends its cached response to a retransmitted request (`task_manager_v2.c:1868-1872`).
- With window size 1, a node may have only one request of its own outstanding. It MUST still process the peer's requests while waiting, or the two sides deadlock ([§2.3](https://www.rfc-editor.org/rfc/rfc7296#section-2.3)). It keeps its last request until answered and its last response for retransmits. strongSwan 6.0.1 has no window-size option, so the window is 1.
- The current driver already has the right shape: separate `next_request_id` and `next_peer_request_id`, one cached response, and one pending request (`crates/vpn-ipsec/src/driver.rs:85-110, 285-317`). Rekeying adds the following:
  - A CREATE_CHILD_SA request or an IKE Delete is just another `Pending` entry; the liveness check must not overlap with it.
  - Counters, the cached response and the pending request live **per IKE SA**. During an IKE rekey, the old SA's Delete exchange runs on the old counters while the new SA starts at 0.
  - An answer to a request we sent on the old IKE SA must still be matched on the old SA.
  - Retransmits keep the exact bytes ([§2.2](https://www.rfc-editor.org/rfc/rfc7296#section-2.2)). strongSwan resends after 4 s, growing by ×1.8, for 5 retries, about 165 s in total ([charon.opt:400-415](https://github.com/strongswan/strongswan/blob/6.0.1/conf/options/charon.opt#L400-L415)). The client's existing 1/2/4/8/16 s schedule is fine for its own requests.

## 4. Lab test approach (strongSwan 6.0.1 in Docker)

Add one connection, `rw-rekey`, with its own EAP user, so that the existing cases stay unchanged. Each knob below is a swanctl option with a cited default.

| Scenario | Gateway settings | How it is triggered |
|---|---|---|
| Gateway-initiated CHILD rekey, no PFS | `children.net { rekey_time = 20s, life_time = 40s, rand_time = 0 }`, `esp_proposals = default` | Timer, or deterministically `swanctl --rekey --child net` (`swanctl/commands/rekey.c:122-130`) |
| Gateway-initiated CHILD rekey, PFS | as above, plus `esp_proposals = aes256gcm16-ecp256` (and a variant with `x25519`) | Same |
| Gateway-initiated IKE rekey | `rekey_time = 45s, over_time = 30s, rand_time = 0` | Timer, or `swanctl --rekey --ike rw-rekey` |
| Client-initiated CHILD and IKE rekey | `children.net { rekey_time = 0, life_time = 120s, rand_time = 0 }` and IKE `rekey_time = 0`, which disables gateway rekeys (`child_sa.c:994-1012`; `vici_config.c:2786-2798`, where over_time becomes 0); the CHILD hard-expires at 120 s unless the client rekeys first | A client test knob with short lifetimes, for example 30 s and 45 s; the config bounds need a lab-only minimum |
| Reauth, negative | `reauth_time = 60s` | Expect `AUTH_LIFETIME` in IKE_AUTH and a Delete(IKE) at about 60 s plus over_time; `swanctl --rekey --ike rw-rekey --reauth` should log "initiator did not reauthenticate" |
| Collision, best effort | Equal CHILD `rekey_time` on both sides with `rand_time = 0` | Timing race; not deterministic (see Limitations) |

**How to tell that a rekey succeeded:**

- **`swanctl --list-sas`** (`list_sas.c:174-185, 262-268, 323-334`):
  - CHILD: the `net{N}` unique id increments, both SPIs change, and "installed Xs ago" resets.
  - IKE: `rw-rekey: #N` increments, both IKE SPIs change, and after a gateway-initiated rekey the `*` marks the gateway's SPI as initiator.
  - The packet and byte counters on the new SA increase.
- **charon log at default level 1:**
  - CHILD: `rekeyed CHILD_SA net{1} with SPIs … with net{2} with SPIs …` (`child_rekey.c:1062-1067`), then `closing CHILD_SA net{1} with SPIs …` (`child_delete.c:462`).
  - IKE: `IKE_SA rw-rekey[2] rekeyed between …` (`ike_rekey.c:156`).
  - Failure strings to grep and fail the test on: `CHILD_SA rekeying failed`, `IKE_SA rekeying failed`, `no acceptable proposal found`, and `closing expired CHILD_SA`.
- **Client side:** run a continuous TCP echo or ping through at least three CHILD rekeys and two IKE rekeys with zero drops beyond a small bound, check that the tunnel never ends with `TunnelLost`, and check client counters showing ESP accepted on both the old and the new SPI during the overlap.

## 5. Complexity and risks

**Estimate `[UNVERIFIED forecast]`:**

| Part | Lines |
|---|---|
| Responder CHILD rekey: proposal selection as responder, optional KE, role-aware `EspSa`, multi-SA demux | 400–500 |
| Initiator CHILD rekey: timers, sequence-number trigger, retries, Delete of the old SA | 300–400 |
| IKE rekey in both roles: 8-byte-SPI proposals, the new SKEYSEED function, role-aware `IkeSaCrypto` and header flags, per-SA message state | 450–600 |
| Collisions and `TEMPORARY_FAILURE`/`CHILD_SA_NOT_FOUND` handling | 150–300 |

Unit tests come to about 1,000 lines, plus the lab script. The total is 2 to 3 engineer-weeks; the earlier report's 6 to 10 week production figure already included this work.

**Risks, ranked:**

1. **Role-dependent key and flag handling (high).** `EspSa::new` hard-codes "the `_i` keys seal" (`esp.rs:115-143`), and `State::header` always sets the I flag (`driver.rs:137-149`). Both are wrong after a gateway-initiated rekey, and the result is an instant ICV failure at the gateway. Parameterize both by role, and test both roles against known-answer vectors from a strongSwan DBG4 log, as done for M3.
2. **The driver assumes one IKE SA and one ESP SA (high).**
   - Demux compares one SPI pair (`driver.rs:281-284`).
   - ESP Deletes and IKE Deletes end the tunnel (`driver.rs:325-347`).
   - Rekeying needs a small set: the current and previous ESP SA, each with **its own replay window and sequence counter**, and the current and previous IKE SA.
   - A Delete ends the tunnel only if it names the *current* SA.
3. **Packets in flight on the old SA (medium).**
   - Keep the old inbound SA for about 5 s after its Delete, matching strongSwan's `delete_rekeyed_delay`.
   - As responder, keep sending on the old SA until the Delete or the first valid inbound packet on the new SA ([§2.8](https://www.rfc-editor.org/rfc/rfc7296#section-2.8)).
   - Both SAs' replay windows start fresh. The new SA's sequence numbers start at 1, and its new key makes the GCM IV-from-sequence scheme (`esp.rs:150-170`) safe.
4. **ESP sequence exhaustion (medium).** `seal` returns `SequenceExhausted` at 2^32 (`esp.rs:151`). At 100 kpps that is about 12 hours. Trigger a CHILD rekey well before it, for example at 2^31.
5. **PFS reuse (low).** `KeyShare::generate` and `agree` (`keys.rs:176-238`) already give the ephemeral ECDH that CHILD PFS and IKE rekey need. Only the KDF inputs are new: an optional `g^ir` in `derive_child_keys` and `SKEYSEED = prf(SK_d, g^ir | Ni | Nr)`. `IkeSa` must also keep the negotiated DH group and cipher, which it does not store today (`handshake.rs:83-104`).
6. **PRF change on IKE rekey (low once pinned).** strongSwan's old-PRF `prf+` differs from the RFC. Pin the same PRF.
7. **Collisions (low against defaults, given the lifetimes recommended above).** They are hard to reproduce in the lab, so rely on unit tests of the nonce rule built from scripted message sequences.

## Recommendation (ranked)

1. **Ship responder-only CHILD and IKE rekey first,** including PFS answers, role-correct keys, multi-SA demux and handling of old-SA Deletes. This alone removes the one-hour cutoff against default strongSwan, and it is about 60 % of the work.
2. **Add initiator CHILD and IKE rekey** with lifetimes longer than strongSwan's (CHILD 70 to 75 min or 2^31 packets; IKE about 4.5 h; with jitter). Offer two proposals (with and without the IKE group) and handle collisions by the nonce rule. This covers gateways that never rekey and the sequence-number limit.
3. **Add `AUTH_LIFETIME` handling** as a scheduled session reconnect. Make-before-break reauthentication is not worth its complexity for a client whose session layer already reconnects.

Rejected: rekeying by reconnecting on every gateway CREATE_CHILD_SA. It drops traffic every hour, and strongSwan keeps retrying the rekey until the SA hard-expires, so it adds churn without removing the outage.

## Limitations

- Nothing was run. The behaviour of `kernel-libipsec` across many rekeys in the lab container is assumed from the strongSwan source and not tested; libipsec keeps its own SA table and expiry events.
- Only strongSwan 6.0.1 was read. Other gateways may behave differently: Windows RRAS, Fortinet and Palo Alto may rekey with different lifetimes or demand PFS, and some reauthenticate instead of rekeying.
- RFC 9370 multiple key exchanges (`ADDITIONAL_KEY_EXCHANGE`, `ike_rekey.c:436-447`) and RFC 9242 IKE_INTERMEDIATE were not studied. The client never proposes them, so a gateway cannot select them, but a gateway that *requires* them would fail.
- The collision test in the lab is a timing race, so correctness rests on unit tests.

## Unresolved questions

1. Should the client's lifetimes be user-configurable, or fixed constants with a hidden lab override? Configurability changes the public `IpsecConfig` contract.
2. Should a reconnect driven by `AUTH_LIFETIME` reuse the session retry path, which means a brief outage, or should we invest in make-before-break? This is a product decision.
3. Should the lab add a PFS gateway variant (`esp_proposals = aes256gcm16-ecp256`) as a permanent matrix entry, or only as a one-off check?

# Security review: IKEv2, shared security policy, opt-ins

Commit 1f4f696, base `main`. Date 2026-12-22. Scope: IKEv2 in `vpn-ipsec`, `SecurityPolicy` in `vpn-core`, profile and CLI handling of opt-ins, docs, dependencies, fuzz targets, lab scripts. IKEv1/L2TP, PPP/SSTP and OpenVPN have other reviewers.

## Verdict

No Critical, High or Medium finding. I found no way past gateway authentication, no way to reach a legacy mechanism without its opt-in, no unauthenticated downgrade, and no replay or key-separation error.

There are four Low findings. Three concern the promise that the application is told about legacy use, and one concerns INITIAL_CONTACT. None blocks a merge on cryptographic grounds. F1 and F4 are worth fixing first: in F1 the code does not do what the documentation says, and F4 breaks a MUST NOT in RFC 7296.

This is an AI review by reading, plus three throwaway tests and offline suites. It does not replace the human review that `docs/security-review-scope.md` asks for.

## Findings

### F1. A legacy mechanism is reported only if the whole connect succeeds

- **Severity Low. Confidence high. Proven by test. Introduced on this branch.**
- **Where:** `crates/vpn-ipsec/src/engine.rs:331` drains `ike.legacy` after the handshake and `tunnel_config`. `crates/vpn-ipsec/src/l2tp_engine.rs:531` does so after the L2TP/PPP setup. The mechanism is also recorded late: `crates/vpn-ipsec/src/handshake.rs:1088` (PSK) and `:996` (RSA-SHA1).
- **Attacker:** a gateway impostor, or an on-path attacker who makes the connect fail after the weak step.
- **Scenario:** with a pre-shared key, our first IKE_AUTH carries AUTH = prf(prf(PSK, pad), octets). An impostor who answered IKE_SA_INIT knows every other input, so it can guess the key offline (RFC 7296 section 2.15 states this risk). It then answers with garbage or an error. The key is exposed to guessing, but the application gets only a retryable handshake error and no `SecurityWarning`, on every retry. The same holds when a gateway used RSA-SHA1 and the EAP or child step then fails.
- **Contract:** the doc of `SessionEvent::SecurityWarning` (`crates/vpn-core/src/state.rs:82`) says "Emitted for each mechanism in use on every connect attempt that reaches it". ADR 0013 promises a warning when "a peer makes the client use an allowed mechanism".
- **Fix:** warn at the point of use. For a PSK, warn before the first IKE_AUTH leaves. For RSA-SHA1, warn when the signature is accepted. `Interactive.events` already carries an event sender into the handshake. Deduplicate per connect attempt, because the handshake restarts internally.

### F2. The warning can be dropped, and nothing keeps it

- **Severity Low. Confidence high. Proven by test for small queues. Introduced on this branch.**
- **Where:** `crates/vpn-core/src/engine.rs:39`, `try_send` with the result ignored.
- **Attacker:** none needed.
- **Scenario:** `RemoteSelected` and `HandshakeCompleted` are queued first, so an `event_capacity` of 1 or 2 loses the warning when the application reads events only after connect; 3 is enough. With the default of 64, a warning from the first connect does reach an application that subscribes afterwards. An application that never drains the queue loses warnings from later reconnects. If `TunnelSession::connect` fails, its internal receiver is dropped with everything in it.
- **Limits of the claim:** `docs/guide/library.md:139` says that events are dropped when not read, and the warning always goes to `tracing` as well.
- **Fix:** keep the set of mechanisms in use as session state (for example `TunnelSession::legacy_mechanisms()`), and keep the event as a notification.

### F3. The daemon does not show the warning to the CLI user

- **Severity Low. Confidence high, by reading. Introduced on this branch.**
- **Where:** `crates/vpn-cli/src/daemon/mod.rs:876` only logs the event. `SessionInfo` (`crates/vpn-cli/src/daemon/protocol.rs:81`) has no field for it.
- **Scenario:** `vpn-client connect` through the daemon reports success. The warning is only in `daemon.log`, and `status` does not show it. `proxy --foreground` is fine, because the default log level is WARN on stderr. The user wrote `allow_legacy` in the profile, so this is missing visibility, not an unapproved use.
- **Fix:** add the mechanism names to `SessionInfo`, and print them in `connect` and `status`.

### F4. INITIAL_CONTACT is sent for identities that may be shared

- **Severity Low (availability). Confidence high for what we send, medium for the effect on a given gateway. The message content is proven by test.**
- **Origin:** `main` already sends it for EAP. The pre-shared key case is new on this branch.
- **Where:** `crates/vpn-ipsec/src/handshake.rs:784`, unconditional. The default identity is at `handshake.rs:700-702`.
- **Attacker:** none; this happens by accident. A holder of a shared key could also do it on purpose, but can already pose as any other holder.
- **Scenario:** with a pre-shared key and no `eap_identity`, IDi is the local interface address. Two clients at 192.168.1.10 behind different NATs send the same IDi and both claim INITIAL_CONTACT. A gateway that honours it deletes the other client's SA. With automatic reconnects, the two can evict each other repeatedly. One EAP user on two devices has the same problem.
- **Citation:** RFC 7296 section 2.4: the notification "MUST NOT be sent by an entity that may be replicated (e.g., a roaming user's credentials ...)". strongSwan as a responder destroys the duplicate (`ike_sa_manager.c`, `check_uniqueness` with `force_replace`). As an initiator, strongSwan sends the notify unless the policy is `UNIQUE_NEVER` or it already has a contact (`ike_auth.c`, just before "build authentication data"). ADR 0013 avoids the notify in IKEv1 for exactly this reason.
- **Fix:** do not send it with a PSK, at least when the identity is the default address. For EAP, make it a setting. The cost is that a stale SA stays until the gateway's dead peer detection removes it. **Dropping it for EAP changes behaviour that exists on `main`, so that part is an owner decision.**

### Info

| ID | Where | Note | Origin |
| --- | --- | --- | --- |
| I1 | `crates/vpn-ipsec/src/config.rs:227`, `validate_for` | `fortigate_compat` or `ike-rsa-sha1-auth` together with `psk` has no effect and gives no error. ADR 0013 promises an error only for an opt-in "that does not apply to the protocol", so this is a gap in intent, not a bypass | Branch |
| I2 | `config.rs:235`, `validate_client_auth` | Only an empty PSK is refused. RFC 7296 section 2.15 wants as much unpredictability as the strongest negotiated key. Suggest a warning for short keys, not a refusal | Branch |
| I3 | `crates/vpn-ipsec/src/wire.rs:773` | The IKE_SA_INIT nonce check is 16 to 256 bytes. RFC 7296 section 2.10 also asks for half the PRF key size: 24 bytes for HMAC-SHA2-384, 32 for HMAC-SHA2-512. Rekeys do check it (`rekey.rs:229`). An authenticated gateway only weakens itself | Main |
| I4 | `crates/vpn-ipsec/src/driver.rs:206`, `kept` | Selectors that a tunnel-mode rekey narrows are ignored and the old routes stay. The effect is lost traffic, not wider access | Main |
| I5 | `driver.rs:315`, `:383` | The previous SA stays valid inbound until the gateway deletes it. Outbound use does stop at its limits, and replay protection still applies | Main |
| I6 | `crates/vpn-ipsec/src/testing/fuzz.rs` | Fuzz gaps, see below | Branch |
| I7 | `scripts/interop/routeros/lab.sh:112` | `render` passes each secret as a `python3` argument, so other local users can briefly read it in the process list. Lab only. Pass a file path or stdin instead | Branch |
| I8 | Documentation | Stale statements, see below | Branch |
| I9 | `handshake.rs:1149-1162` | A tunnel request answered with an unasked USE_TRANSPORT_MODE is accepted and the notify ignored. Our side stays in tunnel mode, so there is no mode confusion, only a tunnel that carries nothing. Refusing it would give a clear error | Main |

**Fuzz gaps (I6).**

- `ike_auth_reply` always uses a password client. No target reaches the PSK answer (`on_psk_auth`) or EAP-TLS inside IKE_AUTH.
- Nothing after the gateway's AUTH is reached; the target's own comment says so.
- `ike_create_child_sa` has no transport-mode child.
- `ikev1_message` has had no 30-minute run, according to `docs/security-review-scope.md`.
- A PSK mode for `ike_auth_reply` with a fixed key would be cheap, and would reach the child parser.

**Stale documentation (I8).**

- `docs/SECURITY_MODEL.md:64` still ties RustCrypto AES-CBC to `fortigate_compat`. AES-CBC is now always offered.
- `docs/SECURITY_MODEL.md:94` says EAP-TLS is "TLS 1.3 only". `config.rs:60` sets `allow_tls12: true` for IKEv2.
- `docs/SECURITY_MODEL.md:45` says "only MSCHAPv2 is answered". EAP-TLS now is too.
- `docs/SECURITY_MODEL.md:52` says the session reports each mechanism it uses. See F1.
- `docs/PROTOCOL_MATRIX.md:151` cites a test under its old name. It is now `a_fortigate_rsa_gateway_signs_with_sha1_and_needs_the_opt_in`.
- `handshake.rs:240` has a leftover comment about offering CBC, now attached to `spi_i`.

## Answers to the ten questions

1. **AUTH: correct.** Signed octets, the key pad and the MSK substitution match RFC 7296 sections 2.15 and 2.16, and strongSwan `keymat_v2.c` `get_psk_sig`. The comparison is constant time. In PSK mode IDr must match `gateway_id` before AUTH is judged. In EAP modes the certificate, name and signature verify before any EAP response leaves. EAP-only (RFC 5998) is refused, because a missing AUTH is an error. A different EAP method is refused, with no fallback. EAP-TLS checks its own CA and server name. **Known limit:** IDi goes to a gateway that is not yet authenticated (documented).
2. **Certificates: correct, with limits.** Only the configured CA is trusted; name, validity and EKU are checked. RSA-SHA1 needs the opt-in and a key of at least 2048 bits. We announce only SHA2-256 and SHA2-384, and SHA-1 is not accepted inside method 14 (RFC 8247 section 3.2 forbids it). The announced list is in our signed first message, so an attacker cannot change it unseen. Leaf keyUsage and revocation are not checked; only the lack of revocation is documented.
3. **Downgrade: none found.** The answer must be one of our proposals. CBC needs an integrity algorithm, and GCM refuses one. INVALID_KE_PAYLOAD can only name an offered group, once. There are at most two COOKIE rounds. AUTH covers the last IKE_SA_INIT message and both nonces, so tampering ends the handshake. **By design:** an authenticated gateway may choose CBC, or drop PFS in a rekey.
4. **CBC with HMAC: correct.** Encrypt then MAC, constant-time tag check before decryption, random IV, RFC 4868 tag lengths. The key split puts encryption before integrity, with the initiator's keys first. NO_ESN is required, so no high-order sequence bits belong in the ICV.
5. **Replay: correct.** The ESP window is 64 packets and moves only after authentication; large jumps are handled. IKE uses exact message ids with window 1. A repeated request gets the cached answer. Fragments are authenticated and bounded, and reassembly restarts with each request.
6. **Key lifecycle: sound.** ESP rekeys at 2^31 packets or about 72 minutes, IKE at about 4.5 hours, with a hard stop at sequence exhaustion. Collisions and deletes are handled. Keys are wiped on drop, apart from the documented copies. Debug output redacts secrets. See I4 and I5.
7. **Randomness: correct.** SPIs, nonces and shares come from the system generator. ring validates the P-256 and P-384 points and rejects an all-zero X25519 result (`ring` 0.17.14, `x25519.rs:158`).
8. **Malformed input: no panic or unbounded allocation found by reading.** Unauthenticated IKE_SA_INIT notifies never end a session. An on-path attacker can still delay or prevent a connect, as with any IKE implementation.
9. **State machine: correct.** No child is accepted before the gateway's AUTH. A transport child needs exactly one echoed USE_TRANSPORT_MODE and the exact UDP selectors; otherwise the SA is deleted (RFC 7296 section 1.3.1). See I4 and I9.
10. **Policy: no bypass found.** Defaults are strict. Engines validate in their constructors, so the API, TOML, CLI and daemon share one check. Unknown mechanism names and unknown profile fields are errors. Each reconnect uses the same validated configuration. **Warnings are not emitted exactly as promised, and can be lost: F1, F2 and F3.**

## Checked and found correct

"Suite" means that the repository's own tests for the area also passed in my run. "Read" means by reading only.

| Area | Evidence |
| --- | --- |
| Signed octets, key pad, MSK AUTH | `auth.rs`, `handshake.rs`; compared with strongSwan `keymat_v2.c:739`; suite |
| Wrong, missing or forged PSK proof, other IDr | `a_gateway_that_does_not_prove_the_pre_shared_key_is_refused`; suite |
| No EAP before gateway AUTH, with EAP-TLS too | `eap_tls_still_needs_the_gateway_certificate_first`; suite |
| EAP methods never fall back | `eap_methods_never_fall_back_to_each_other`; suite |
| Certificate policy, RSA-SHA1 gate | `verifier.rs`, `legacy_sig.rs`; suite |
| Proposal selection, CBC by default | `proposal.rs`; `a_cbc_only_gateway_connects_by_default_with_each_integrity`; suite |
| Encrypt-then-MAC construction | `cbc_hmac.rs`, `sk.rs`, `esp.rs`; suite, including RFC 3602 and RFC 4868 tests |
| Replay window | `crates/vpn-core/src/packet.rs`; suite |
| Rekey, collisions, rollback, transport child rekey | `driver.rs`, `rekey.rs`, `driver/transport_tests.rs`; suite |
| Reconnect backoff and terminal errors | `session.rs`, `supervise_managed`; suite |
| Policy defaults, unknown names and fields | `security.rs`, `profile.rs`, `profile/files.rs`; suite |
| Lab-only L2TP adapter is feature-gated | `handshake/transport.rs`; read |
| New dependencies | `cmov`, `ctutils`, `crypto-bigint`, `md-5`; `cargo deny --offline` passed for advisories, bans and licenses, against the local advisory copy |
| Credentials in lab scripts | Every `password`, `secret` and `preshared-key` value in the `.rsc` files is an `@NAME@` placeholder. Private lab addresses do appear (`vpn-lab-ipsec.rsc:9`, `lab.sh:18`, `lab.sh:157`); they are not credentials |
| Tracked key material | A file-name search found only three CA certificates, under `crates/vpn-ipsec/tests/fixtures` |

## Tests run

- `vpn-ipsec --all-features`: 390 passed, 0 failed, 10 ignored. The 390 include my three.
- `vpn-core --all-features`: all passed.
- `vpn-client-rs --all-features profile` (a name filter, not the full suite): everything that matched passed.

I added the three throwaway tests to `handshake/tests/client_auth.rs` in my worktree, ran them, and then removed them. Shortened:

```rust
// F1. events_of() connects an IpsecEngine with a PSK and collects every event. It also
// asserts that the gateway received our first IKE_AUTH.
let (ok, seen) = events_of(Behaviour { psk: Some(PSK), ..Default::default() }).await;
assert!(ok && warned(&seen));                       // control
let (ok, seen) = events_of(Behaviour { psk: Some("other"), ..Default::default() }).await;
assert!(!ok && !warned(&seen));                     // AUTH sent, no warning
let (ok, seen) = events_of(Behaviour {
    psk: Some(PSK), tsr_ipv6_only: true, ..Default::default() }).await;
assert!(!ok && !warned(&seen));                     // key proven, a later step fails

// F2. TunnelSession::connect succeeds, then take_events() is drained.
for (capacity, expected) in [(64, true), (3, true), (2, false), (1, false)] {
    opts.event_capacity = capacity;
    // connect, take_events, try_recv until empty
    assert_eq!(warned(&seen), expected);
}

// F4. Two AuthSessions with different IKE SAs, no eap_identity, both at 192.168.1.10.
let payloads = session.identity_payloads();
assert!(payloads.iter().any(
    |p| matches!(p, Payload::Notify(n) if n.kind == notify::INITIAL_CONTACT)));
assert_eq!(idi_of_first, idi_of_second);
```

F1 is proven for the PSK. For RSA-SHA1 and L2TP it follows from reading the code. The F4 test proves what we send, not that a gateway evicts a client.

## Not verified

- **No live gateway.** I did not contact the lab, so the RouterOS report is unchecked, and so is any gateway's reaction to INITIAL_CONTACT.
- **No fuzzing**, and constant-time behaviour was not measured. Those claims rest on `subtle` and ring.
- **Dependencies.** RustCrypto, ring, rustls and webpki were not audited, apart from the one ring check named above.
- **Zeroization** was read, not checked in memory.
- **Windows** code was not built or run. The full workspace, clippy and CI were not run either.
- **Documentation.** I read ADR 0007 and ADR 0011 only in part, and checked the claims in this scope, not every row of `SECURITY_MODEL.md`.
- **Newer changes.** The review covers commit 1f4f696. The main checkout has uncommitted changes to `vpn-core/src/session.rs`, `state.rs` and the CLI daemon, which is where F2 and F3 live. I did not review them.

## Suggested order

1. F1 and F2 together: report at the point of use, and keep the set as session state.
2. F4 for pre-shared keys. The EAP part needs an owner decision.
3. F3, once F2 gives the daemon something to read.
4. The documentation corrections, and a PSK mode for the `ike_auth_reply` fuzz target.

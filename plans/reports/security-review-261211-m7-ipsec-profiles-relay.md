# Security review: IPsec rekey, session rebinding, OpenVPN/IPsec profiles, daemon prompt relay

Date: 2026-12-11. Branch `main` at `dda88ad` (milestone range `cdeab74~30..HEAD`). Reviewer: code-reviewer agent, independent of the implementer. Read-only: no source edited, no cargo build or test run (the host was busy fuzzing), so every claim below comes from reading the code and the existing tests.

Threat model: `docs/SECURITY_MODEL.md`, ADR 0010, ADR 0011, `docs/security-review-scope.md`. In scope: a hostile or MITM gateway, an off-path spoofer, and another local user. The same local user is trusted. An authenticated peer is still untrusted for availability.

## Summary

I found no way for an off-path spoofer, an on-path attacker without keys, or another local user to break confidentiality or integrity. That covers the new IPsec rekey and reauthentication code, the session rebinding, the OpenVPN/IPsec profiles and the prompt relay.

- **IPsec rekey.** Every rekey message is checked under the SK keys of the IKE SA it arrived on. Key direction follows the exchange role. Every rekey uses a fresh nonce and key share, and every new ESP SA starts with a fresh sequence counter and replay window, so no GCM nonce is reused. Proposal selection never leaves our own offer.
- **Profiles.** Secret reads are race-checked. Writes go through an owner-only staging directory and a no-clobber hard link.
- **Prompt relay.** Prompts reach only the client stream that started the session, which already passed the same-uid check and the HMAC check. The client sanitizes labels again and builds the prompt prefix from its own profile name.

Findings: 0 Critical, 0 High, 0 Medium, 3 Low, 5 Info.

- **Low (3).** One is a state-machine defect that leaves an IPsec tunnel half-dead for about 7 minutes. Another is a reconnect loop without backoff that a hostile authenticated server can drive. The third is a stale-SA lifetime gap.
- **Info (5).** Hardening and consistency items.

Earlier review items that are now fixed:

- PR #35: the AUTH_LIFETIME floor (`MIN_REAUTHENTICATION`, 60 s), the RFC 7296 §2.25.2 cross-kind refusal, and the IKE response we cannot use, which now ends the tunnel.
- PR #41: PromptCancel before the final response, the `is_open` check in `forward`, kept passwords keyed by label, and the terminal restore and exit.
- PR #38: the no-clobber write.

## Findings

| ID | Severity | File:line | Scenario | Recommended fix |
| --- | --- | --- | --- | --- |
| S1 | Low | `crates/vpn-ipsec/src/driver.rs:1004-1012`, `:1099-1106`, `:1258-1263` | The rollback for a rejected rekey also fires after **our own** CHILD SA rekey. `install_our_child` makes the old SA `previous_child` with `retire_at = None` and sends `DELETE(old)` (`DeleteChild`). Until the gateway answers, `previous_child` looks "undeleted". If the gateway then sends a DELETE that names the new SA (our outbound SPI) and not the old one, `answer_informational` returns `CurrentChildRejected`, and `apply` makes the old SA current again. That is the SA we have just asked the gateway to delete. Ways this happens: a gateway that resolves a rekey collision differently, or a gateway that cannot install the SA it answered with and deletes it. When `DELETE(old)` is answered, `linger_previous_child` does nothing. The tunnel then seals on an SA the gateway no longer has, and nothing arrives inbound. The IKE SA still answers, so `last_rx` keeps moving and the liveness check never fires. Our CHILD rekey names the deleted SPI, gets `CHILD_SA_NOT_FOUND` and retries until `expire_at`. That gives a black hole of about `interval/10` (about 7 minutes) while the session reports Connected. If the packet limit brought the rekey forward, the black hole lasts longer. Only an authenticated gateway can trigger it, so this is availability only. `a_gateway_that_deletes_the_new_child_sa_keeps_the_old_one` covers only the case where the gateway started the rekey. | Roll back only a CHILD SA the gateway created: require `self.child.lowest_nonce.is_some()`, which is set only for SAs the gateway created, and require that no `DeleteChild(previous)` is pending. Otherwise answer the DELETE and end the tunnel with "gateway deleted the child SA", as for any other deletion of the SA in use. Suggested test: `a_gateway_that_deletes_the_sa_our_rekey_created_ends_the_tunnel`. |
| S2 | Low | `crates/vpn-core/src/session.rs:738-760` (with `connect_attempts_managed`, `:378-379`) | The backoff applies only between failed attempts. After a successful reconnect, a new `TunnelLost` sends the session straight to `Reconnecting { attempt: 0 }` and attempt 1 runs with no delay. A hostile authenticated server can therefore drive an endless full-handshake loop at round-trip speed. An IPsec gateway can send `DELETE(IKE)` right after `IKE_AUTH`. An OpenVPN server can push `RESTART` or the OCC exit. Each loop costs the client ECDH and certificate verification, plus a fresh EAP-MSCHAPv2 or key-method-2 password send. The daemon answers these with the kept password and no user involved, and `daemon.log` gets an info line for each loop. `proxy --foreground` re-prompts the user on every loop. The AUTH_LIFETIME floor covers only one of these triggers. The scope document says an authenticated peer must not be able to exhaust the client. | Make sure that no two generation starts happen less than a minimum interval apart (for example the policy's first backoff step, growing while generations keep dying within N seconds of their start), or count fast generation deaths against `max_attempts`. Suggested test: `a_tunnel_lost_right_after_each_reconnect_backs_off`. |
| S3 | Low | `crates/vpn-ipsec/src/driver.rs:676-680`, `:1390-1396`, `:1405-1411` | After a gateway CHILD rekey, outbound traffic stays on `previous_child` until the gateway's DELETE or the first packet on the new SA (`outbound_on_previous`). In that state the expiry check and the packet-limit check look only at `self.child`. A gateway that never sends on the new SA and never deletes the old one, for example with one-way traffic, keeps us sealing on the old SA past its lifetime and past `CHILD_PACKET_LIMIT`, until `EspSa` stops at 2^32 and the tunnel ends with `SequenceExhausted` instead of a rekey. A GCM nonce is never reused, because the sequence check in `EspSa::seal` holds. This is availability and SA hygiene only. | Apply the packet-limit and `expire_at` checks to the SA `seal_outbound` actually uses. Or switch outbound to the new SA after a short grace period (strongSwan switches once its DELETE is sent). |
| S4 | Info | `crates/vpn-client/src/profile/write.rs:53-114`; `crates/vpn-cli/src/profiles.rs:112`, `:279-285` | `profiles import` creates the profiles directory as 0700 only when the directory is missing. `write_profile` never checks the owner or mode of an existing directory, but `read_profile_text` refuses a group- or other-writable directory. Another user who can write that directory can rename our staging directory and put their own in its place. Our files then land in their directory, still 0600 and owned by us, so they cannot read them. Or they can swap the staged files, and the loader then refuses them by owner. No secret leaks, but the import reports success for a profile that `connect` refuses. | Apply the loader's directory rule (`check_unix_owner_and_mode`, and the Windows profile-directory check) at the start of `write_profile`, and fail before staging. |
| S5 | Info | `crates/vpn-cli/src/daemon/protocol.rs:279-281`, `:241-244`; `crates/vpn-cli/src/session_cmds.rs:169-172` | `write_frame_at` wraps the finished JSON in `Zeroizing`, but `serde_json::to_vec` starts at 128 bytes and reallocates. For an answer longer than about 75 bytes, the freed first buffer keeps the start of the password. In the same way, `SecretText` deserialization goes through serde_json's scratch buffer when the answer has escapes (`"`, `\`, control characters), and that buffer is not wiped. rpassword's own buffers are outside this crate. Reading process memory is out of scope, so this is hardening only. | Serialize into a `Zeroizing<Vec<u8>>` with enough reserved capacity (for example `MAX_FRAME`), or with a writer that wipes on growth. |
| S6 | Info | `crates/vpn-cli/src/session_cmds.rs:216-228` | On Windows, `SavedTerminal` is a no-op. When the CLI exits mid-prompt (`shutdown_background`), the console input mode that rpassword set (echo off) may stay set for the parent shell. The same commit fixed this on Unix. This fails safe (input is hidden, not shown) but is confusing. | Save and restore the console mode with `GetConsoleMode`/`SetConsoleMode` through `windows-sys` in the ACL module that already holds the `unsafe`, or document it as a known limit. |
| S7 | Info | `crates/vpn-ipsec/src/rekey.rs:293-294`, `:577-579` | Gateway CHILD rekeys get the traffic selectors echoed back as the gateway sent them, and our rekey responses are checked only for having TSi/TSr at all. A gateway could widen or narrow the selectors during a rekey without any check. This has no security effect: `inbound_allowed` and `outbound_allowed` still filter on the `routes` negotiated in `IKE_AUTH` (`driver.rs:826`, `:1399`), and a rebind refuses a changed `TunnelConfig`. | Optional: refuse (`TS_UNACCEPTABLE` or `Malformed`) selectors that differ from `State::selectors`, so the SA database matches what the data plane enforces. |
| S8 | Info | `crates/vpn-ipsec/src/driver.rs:1148-1157` | `inbound_response` decrypts every response whose SPIs match a slot before it checks that the response answers our outstanding request. An on-path sender who knows the SPIs (they travel in the clear) can make us run AEAD verification for every datagram. The work per packet is bounded and nothing changes state. | Check `matches` before `crypto.open`, as `inbound_ike` already checks the message id before it decrypts requests. |

## The `with_test_lifetimes` hook

Nothing outside tests reaches it.

- `IpsecEngine::with_test_lifetimes` (`crates/vpn-ipsec/src/engine.rs:84-99`) exists only under `vpn-ipsec`'s `testing` feature. A `compile_fail` doctest proves it is absent without the feature.
- No production manifest turns the feature on. `vpn-client`'s `testing` feature enables only `vpn-wireguard?/testing` and `rcgen`. `vpn-cli` does not depend on `vpn-ipsec`. The only manifest that enables it, besides the crate's own `[[bench]]` and test runs, is `fuzz/Cargo.toml`, which is its own workspace.
- No profile field or CLI flag sets lifetimes. The only callers are `crates/vpn-ipsec/src/engine/tests.rs` and `tests/live_ipsec_steps.rs`.
- A workspace `--all-features` build, which CI uses, does compile the hook into `vpn-ipsec`, but no product code path calls it.
- It also refuses lifetimes under 1 s.

The `pub mod testing` that the same feature exposes is equally unreferenced by product crates. `vpn-cli`'s own `testing` feature (`serve_with_factory`) is reachable only from `tests/daemon.rs`, not from the binary's argument parser.

## Areas checked and found sound

- **Key derivation and roles.**
  - `rekey_skeyseed` is `prf(SK_d_old, g^ir | Ni | Nr)` with the old PRF, and the seven keys come from the new nonces and SPIs (`keys.rs`, checked against a strongSwan known-answer capture).
  - Child KEYMAT puts `g^ir` before the nonces.
  - `ChildKeys::outbound/inbound(Role)` and `rekey::ike_crypto` pick `_i`/`_r` keys by the role in the exchange that created the SA.
  - `IkeEntry::rekeyed` sets the I flag only when we started the rekey.
  - `context(slot)` derives a CHILD SA from the `SK_d` of the IKE SA the exchange ran on.
- **No reuse of nonces or SAs.**
  - Each offer and each `INVALID_KE_PAYLOAD` rebuild draws a fresh nonce, key share and SPI.
  - A key share is taken once, so a second response to the same offer fails.
  - `EspSa::new` starts with sequence 1 and an empty replay window.
  - GCM IVs are the 32-bit sequence number, and sealing stops before it wraps.
  - New inbound SPIs avoid every SPI in the table.
- **Only authenticated input changes state.**
  - Requests: message id is checked first, then SK decrypt with the keys of the slot they arrived on.
  - Responses must match the outstanding request's SPIs, message id and exchange type.
  - A replayed last request gets our cached response, changes nothing and does not count as liveness.
  - IKE rollback needs an authenticated, new-message-id request on the previous SA. CHILD rollback needs an authenticated DELETE on the current SA (see S1 for the one wrong case).
  - Encrypted fragments arriving after the handshake are dropped.
- **Proposal handling.**
  - `select_child_rekey` and `select_ike_rekey` choose only ciphers from our own offer, AES-CBC only with `compat`, and supported groups only.
  - An IKE rekey must keep the PRF in use.
  - Responses to our offers must name exactly the offered transforms, a usable non-reserved SPI, ESN none, and our group or none (`select_*_rekey_reply`).
  - `INVALID_KE_PAYLOAD` is acted on only for supported groups, at most once per offer.
- **Collision handling and the remaining rules.**
  - Collisions (§2.8.1, §2.8.2) are decided by the lowest of the four nonces, with the side that created the redundant SA deleting it.
  - Cross-kind rekeys get `TEMPORARY_FAILURE` (§2.25.2).
  - Rekeys of an SA already replaced get `TEMPORARY_FAILURE`; unknown SPIs get `CHILD_SA_NOT_FOUND`; additional CHILD SAs get `NO_ADDITIONAL_SAS`.
  - A malformed IKE rekey response ends the tunnel. A malformed CHILD response deletes the SA the gateway may have created.
  - AUTH_LIFETIME is taken only on the current SA, with a floor of 60 s.
- **No panics or unbounded work on attacker input.**
  - Indexing is guarded (`datagram.len() > 4`, `LIVENESS_WAITS[attempt]` after its bound check).
  - SPI and transform copies happen after length checks. The `expect` in `cipher_transforms` is reached only for key lengths we offer.
  - Payload loops are bounded by the datagram. One request is outstanding at a time.
  - Retired SAs are dropped after `RETIRED_SA_LINGER`.
  - The rekey parsers have fuzz entry points (`testing/fuzz.rs`).
- **Secrets in Debug, logs and errors.**
  - `ChildKeys`, `EapPassword`, `ClientKey`, `SecretText`, `NewFile` and `ConnectConfig` all redact their secrets in `Debug`. `SessionPrompter` prints labels only.
  - Driver logs carry counters, message ids and reasons, never keys or nonces.
  - Profile errors name the field or the path, never the contents. TOML parse errors give byte spans.
- **Session rebinding.**
  - Only `TunnelLost` reconnects. A generation is published only when its `TunnelConfig` equals the first one, so a reconnect cannot quietly take new routes or DNS from a different gateway or server.
  - A dismissed prompt during reconnect ends the session as `Failed` with a reason.
  - `EACCES` counts as transient and `EPERM` stays fatal.
- **Profile files.**
  - Secret reads (`files.rs`):
    - Unix: `symlink_metadata`, then `O_NOFOLLOW|O_NONBLOCK`, then a dev/ino match between the checked entry and the opened file. Mode must have no 077 bits, and the owner must be the user or root.
    - Windows: a handle-checked `open_checked`.
    - Reads are capped at the limit plus one byte into reserved, zeroizing capacity.
  - Certificates fall under the profile-file rule.
  - Password files must be a single non-empty line of UTF-8 within the size limit.
  - On Windows, `key_path` now refuses `\??\` paths in the raw value and device or verbatim prefixes after `std::path::absolute`. This closes the relative-directory gap from the earlier review.
- **Profile writing.**
  - The staging directory is 0700 on Unix; on Windows `icacls /inheritance:r` grants only the user's SID.
  - Files are created with `create_new`, 0600 for secrets and 0644 for the profile, and synced.
  - Placement without `--force` uses `hard_link`, which never clobbers. With `--force` it uses `rename`, which replaces a symlink rather than its target.
  - File names are checked case-insensitively and Windows device names are refused.
  - The stale-staging sweep follows no symlinks and removes only directories the user owns.
- **Prompt relay.**
  - Who can see and answer prompts: only the stream of the `Connect` or `ProxyAttach` request that created the session. That stream passed the peer-uid check or the DACL, plus the HMAC proof.
  - The relay is fixed when the session is created and detached as soon as the connect returns. Other clients, and later `connect`/`proxy` calls on the same session, never see its prompts.
  - Labels come from local configuration (`OpenVPN/IPsec password for <user>` and a fixed OTP text). The daemon reduces them to printable ASCII and 200 bytes. The client does the same again and builds the `[vpn-client <profile> → <remote>]` prefix from its own profile argument.
  - Kept passwords are stored only for Secret prompts, keyed by label, as `SecretString`, and dropped with the session entry. One-time codes are never kept.
  - Without an attached client, any other prompt is dismissed and recorded as "reauthentication needed".
  - Open prompts are cancelled before the final response, and a prompt cancelled while it was queued is never shown.
  - Replies are bounded (8-slot channel, 64 KiB frames, length checked before allocation). A malformed reply frame is logged without its contents.
  - A v1 client gets an error frame in its own version, and the client never shuts down a v1 daemon unless the user asks.
  - On Unix, the terminal mode saved before the read is restored on abandon, and `shutdown_background` keeps the blocked read from holding the process.

## Unresolved questions

1. S2: what is the intended minimum interval between generations? That depends on the product (how quickly a real reconnect should happen versus resistance to a hostile server).
2. S1: should a gateway that deletes the SA our rekey created always end the tunnel, or should the client first try to rekey the old SA? Ending the tunnel is simplest and matches the "gateway deleted the child SA" path.
3. None of the Windows-specific paths (icacls staging, `open_checked` for staging directories, console mode) were exercised. Linux host, no builds.

Status: DONE
Summary: 0 Critical, 0 High, 0 Medium, 3 Low, 5 Info. No confidentiality or integrity break found; the Low items are a ~7-minute half-dead IPsec tunnel after a gateway deletes our freshly rekeyed CHILD SA, a no-backoff reconnect loop a hostile authenticated server can drive, and the outbound-on-previous SA escaping its lifetime and packet-limit checks.

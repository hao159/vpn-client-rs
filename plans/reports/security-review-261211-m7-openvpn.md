# Security review: M7 OpenVPN engine and `.ovpn` importer

Date: 2026-12-11. Branch `main` at `dda88ad`. Reviewer: code-reviewer agent, working independently of the implementer. The review was read-only: no source file was edited, and nothing was built or run, because the host is busy fuzzing. Every claim below comes from reading the source at the cited lines, its tests, and `docs/SECURITY_MODEL.md`.

Scope: `crates/vpn-openvpn` (renegotiation and key slots, `control_auth.rs`, `static_key.rs`, `control/user_auth.rs`, remote failover, the server verifier) and `crates/vpn-client/src/profile/ovpn.rs`, plus `write.rs` and the CLI file reader (`crates/vpn-cli/src/profiles.rs`) as the importer uses them.

Threat model: ADR 0011, `SECURITY_MODEL.md` and `security-review-scope.md`. In scope are a hostile or MITM server, an on-path or off-path spoofer, and a hostile `.ovpn` file. The local same user is trusted. Process memory is out of scope.

## Summary

I found no authentication bypass, no key reuse or key confusion across directions, no replay acceptance, no nonce reuse, and no panic that network input or a file can reach. Static keys, passwords and tokens stay out of logs and errors, and `Debug` output redacts them.

The tls-auth and tls-crypt wrapping matches openvpn 2.6:
- It uses the right key sets per direction.
- The HMAC is checked in constant time before the replay test.
- The replay window moves only after the packet has been matched to this session.

The data channel has one AEAD key per slot. Each key gets its own replay window and its own send counter, which refuses to wrap. The importer refuses traversal, hidden files, symlinks (with `O_NOFOLLOW` on each component on Unix), FIFOs and devices. It also refuses every option that would weaken trust or the cipher.

Findings: **0 Critical, 0 High, 1 Medium, 2 Low, 1 Info.**

- **The Medium finding** applies only without a static key. An on-path attacker who injects one control packet on the current key ends a rebinding session for good (`Failed`), when it should only lose the tunnel and reconnect.
- **The Low findings**:
  - Repeated failed renegotiations can make the next key id equal the current key id, after which no renegotiation can succeed until the key expires.
  - A hostile `.ovpn` can still turn the first line of a file next to it into the username that is sent to its server.

## Findings

| ID | Severity | File:line | Scenario | Recommended fix |
| --- | --- | --- | --- | --- |
| F1 | Medium | `crates/vpn-openvpn/src/control.rs:839` (with `:178-189`, `:821-840`); `crates/vpn-openvpn/src/driver.rs:198-201`; `crates/vpn-core/src/session.rs:703-723`; `docs/SECURITY_MODEL.md:41` | This applies with no tls-auth or tls-crypt key, which is the default. The attacker must be on path and able to see and inject packets, for example on shared Wi-Fi; it does not need to drop anything. The attacker reads both session ids and the server's last control message id, all sent in the clear. It then injects one `CONTROL_V1` on the current key id with the next message id and a garbage TLS record. `KeySlot::receive` passes the record to rustls. `process_new_packets` fails after the handshake, and `tls_error(e, false)` maps the failure to `VpnError::Handshake`. The current slot is neither pending nor the lame duck, so `handle_datagram` returns the error. The driver exits with `Handshake`, not `TunnelLost`. `run_rebinding` (`session.rs:703-723`) rebinds only on `TunnelLost`, so the session goes to `Failed` and waits there until the user disconnects. ADR 0011 says a lost tunnel rebinds. Here a single unauthenticated packet stops an always-on session, while dropping packets would only cause a reconnect after `ping-restart`. `SECURITY_MODEL.md:41` says "garbage on the current key still ends the tunnel", which hides that the whole session ends. The test `garbage_on_the_current_key_stays_fatal` asserts only `is_err()`. | After the first key is established, map `SlotError::Exchange` on the current slot to `VpnError::TunnelLost("control channel failed on the current key: …")`. Keep `SlotError::Server` (HALT, RESTART) as it is. The injected message has already taken the server's message id, so the channel cannot recover, and a reconnect is the right outcome. Have the test assert `TunnelLost`, and fix the wording in `SECURITY_MODEL.md` to say the session reconnects. Suggested test: `garbage_on_the_current_key_loses_the_tunnel_and_rebinds`. |
| F2 | Low | `crates/vpn-openvpn/src/control/rekey.rs:86-88`, `:217-223`, `:234-244`, `:321-324`; `crates/vpn-openvpn/src/control.rs:573-586` | `next_key_id` steps through 1 to 7 without skipping ids that are still in use. A failed renegotiation that the server had answered (`delivered > 0`) keeps the advanced id. After six such failures in a row, while the current key id is at least 1, `open_slot` opens a pending slot whose key id equals `current.key_id`. `find_slot` checks `current` first, so every server packet on that id goes to the current slot: its reset is acknowledged again as a duplicate, and the pending slot never receives anything. That attempt then times out at hand-window with `delivered == 0`, so `next_key_id` stays on the colliding id, and every later attempt collides again. No renegotiation can succeed until `current.must_die` (tran-window, 1 h) ends the tunnel with `TunnelLost`. Two triggers: (a) the server's certificate expires or is replaced by a non-matching one mid-session, and the client retries every hand-window; (b) without a static key, an on-path spoofer sends `SOFT_RESET_V1` and then garbage, six times. `accepts_soft_reset` does not check `rekey.not_before`, so (b) takes milliseconds. This is an availability issue only and recovers through rebind, so the impact is low. | When choosing the next key id, skip ids held by `current`, `lame_duck` and `lame_duck_data`, as openvpn does by giving each new key a fresh slot. Optionally ignore server soft resets while `not_before` is pending, and count them. Suggested test: `failed_renegotiations_never_reuse_a_live_key_id`. |
| F3 | Low | `crates/vpn-client/src/profile/ovpn.rs:856-867`, `:1021`, `:1084-1120`; `crates/vpn-cli/src/profiles.rs:119-130`, `:153` | This is what remains of the PR #40 issue. A hostile `.ovpn` with `auth-user-pass recovery-codes.txt` (any non-hidden file directly next to the `.ovpn`, at most 1 KiB, whose first line is UTF-8 with no control characters and at most 127 bytes) turns that first line into the profile's username. The username is stored in the 0644 profile and sent to the `.ovpn`'s own server in key method 2 on every connect. It travels inside TLS to a server that the `.ovpn` itself pins. Likewise, `cert`/`key` may name any non-hidden matching certificate and key pair anywhere below the `.ovpn`'s directory, for example `certs/me.crt` under `$HOME`. That makes the client present another identity's certificate (its subject is personal data) to the hostile server. The private key never leaves the machine. Mitigations already present: the CLI prints each file it reads (`reading …`) and the imported username. The attacker must also guess a file name. | Take the username from a file only together with an explicit `--username`, or only from an inline block. Otherwise refuse with "pass --username". Restrict `cert`/`key` to the top level as well, as `auth-user-pass` already is. Alternatively, print the username and the files read before writing, and ask for confirmation unless `--yes` is given. Suggested test: `auth_user_pass_from_a_file_needs_an_explicit_username`. |
| F4 | Info | `crates/vpn-client/src/profile/ovpn.rs:150-161` | `shown()` quotes any lowercase alphanumeric token of 40 characters or fewer that starts with a letter. That includes a lowercase hex line of an `OpenVPN Static key V1` (32 characters, starting with a-f in about 6 of 16 lines). Such a line is quoted only when it is the first offending line, which means a key pasted without its header line, so it is unlikely. The module doc says fragments of a pasted key are never quoted. The output goes only to the user's own stderr. | Refuse to quote names longer than 24 characters, or names made only of hex digits, or check them against the known directive set. |

## Areas checked and found sound

- **Static key parsing** (`static_key.rs:33-64`). The parser:
  - requires exactly 256 bytes;
  - refuses non-hex and odd digit counts;
  - fails before a 257th byte is stored;
  - never quotes the key in errors, and redacts it in `Debug`;
  - keeps the key in `Zeroizing`.

  The CLI caps the file size (`FileKind::StaticKey`), so the header search is bounded.
- **tls-crypt** (`control_auth.rs:212-226`, `:340-353`). The client sends with `keys[1]` and receives with `keys[0]`, and the upstream vectors match. The tag covers the opcode, session id, packet id and plaintext. Decryption runs into a zeroized scratch buffer and the tag is checked with `ring::hmac::verify`, which is constant time. The IV is the first 16 bytes of the tag: SIV-style, and our packet ids never repeat within a `ControlAuth`. Two attempts in the same second do reuse the `(id, time)` pair, but under different session ids, so the tags and IVs differ.
- **tls-auth** (`control_auth.rs:234-242`, `:294-306`, `:326-339`). The client always uses key direction 1. The digest-length HMAC key covers the opcode and key id. The importer refuses tls-auth with direction 0 or no direction (`ovpn.rs:801-816`), so the client never uses a bidirectional key.
- **Replay** (`control_auth.rs:144-181`, `control.rs:738-790`). Packet id 0 and earlier times are refused, the window holds 64 ids, and shifts cannot overflow. `verify` tests the id without recording it. `commit` runs only after the session-id and ack-session checks and after the key-id check, so an authentic packet from another session cannot move the window. Retransmissions get new ids. One window spans all key ids, as in openvpn.
- **Session pinning** (`control.rs:757-783`). The remote session id is pinned only from a `HARD_RESET_SERVER_V2` that is message 0 and acknowledges our random 64-bit id, so a blind spoofer cannot win the pin.
- **Pre-auth classification** (`control.rs:178-189`). Every TLS failure during the handshake is a retryable `Handshake` error, so the old terminal-`Rejected` path for OpenVPN is closed. `AUTH_FAILED`, `HALT` and `PUSH_REPLY` refusals happen only inside a verified TLS session.
- **Renegotiation**:
  - Each slot has its own reliability layer and its own TLS session, with resumption disabled (`tls.rs:239`), so each renegotiation verifies the server certificate and the CN pin again.
  - `export_keys` runs once per slot as the phase moves forward.
  - A post-setup `PUSH_REPLY` changes only the token (`push.rs:355-370`).
  - Pending and lame-duck exchange failures stay local (`control.rs:831-838`).
  - `promote` retires the old lame duck before `Install`, so the data channel holds at most 3 keys and the `debug_assert` in `data.rs:253` cannot fire.
  - `Switch` never moves back to an older key (`data.rs:271-277`).
- **Data channel** (`data.rs:117-210`, `:317-339`):
  - Client-to-server and server-to-client keys come from separate halves of the EKM output, and the implicit IV is taken from the HMAC part, as in openvpn.
  - Each key has its own `ReplayWindow`, which is checked before AEAD and committed only after the AEAD check passes.
  - The send counter starts at 1, refuses `u32::MAX`, and triggers a renegotiation at `0xFF000000`.
  - A new key with a recycled id gets a new `DataChannel` with new EKM keys.
- **Server verifier** (`tls.rs:98-122`, `:183-214`):
  - Only the configured CA anchors the chain.
  - The leaf must carry `KeyUsage::required(serverAuth)`, and webpki refuses a CA certificate as the leaf.
  - The CN is compared exactly, byte for byte. A Name with several CNs or trailing bytes fails closed, and a TLV with an over-long length returns `None`.
  - EMS is required for TLS 1.2 and SNI is off.
  - The client sends key method 2 (password or token) only after `is_handshaking()` turns false, and rustls has no False Start.
- **User auth** (`user_auth.rs`, `config.rs:209-248`, `push.rs:51-90`):
  - The password is required to be pinned by `verify_x509_name` unless `insecure_any_server_name` is set.
  - The token has at most 4095 graphic ASCII bytes. `auth-token-user` is valid base64 and UTF-8, has no control characters and at most 127 bytes.
  - `write_string`'s `expect` cannot fire, because every string is bounded far below 64 KiB.
  - The password is dropped when the first token arrives.
  - The credentials belong to one control channel. Each address starts again from the configured password (`engine.rs:190-197`), so a token never reaches another remote.
  - Server reasons are reduced to printable ASCII and capped at 128 bytes, and a CRV1 challenge text is never echoed.
  - Prompt labels are sanitized before they reach the terminal (`vpn-cli/src/control.rs:262-264`).
- **Failover** (`engine.rs:151-321`):
  - Each attempt resolves the remote again and tries every address.
  - The starting remote rotates, so silent remotes cannot starve the later ones.
  - Moving to the next remote before the server reset takes two ICMP errors; after the reset, ICMP errors are only counted.
  - A `Rejected` result stops the walk only for authenticated refusals.
  - Each `% n` divisor is at least 1, because the configuration requires one or more remotes.
- **Resource bounds**:
  - The reliability layer holds a receive window of 8, with deduplicated acknowledgements.
  - TLS plaintext is capped at 8 KiB, and one message at 4 KiB.
  - At most 3 key slots exist.
  - Receive buffers are capped at `MAX_IP_PACKET + 64`.
  - The `.ovpn` file is capped at 256 KiB, 16 words per line and 8 remotes.
  - `ignore-unknown-option` uses a `HashSet`, which fixes the earlier quadratic cost.
  - `setenv opt` nesting is bounded by `MAX_WORDS`.
- **Importer path policy** (`ovpn.rs:1084-1120`, `vpn-cli/src/profiles.rs:150-233`):
  - It refuses absolute paths, UNC paths, drives and streams, `..`, hidden components, trailing dots or spaces, and device names.
  - On Unix it walks each directory component with `openat` and `O_DIRECTORY|O_NOFOLLOW`, then opens the file with `O_NOFOLLOW|O_NONBLOCK`, and checks with `fstat` that it is a regular file. This makes the path check race-free and means no FIFO can hang the import.
  - The read is limited to the cap plus one byte, into a pre-reserved zeroizing buffer.
  - On Windows only the last component is checked through its handle. The earlier components get a path-based check, which is acceptable under the same-user trust model.
- **Importer directive policy** (`ovpn.rs:341-413`, `:490-757`):
  - Routes, DNS, `redirect-gateway`, `pull-filter`, pushed-only options and proxies are refused by name, even under `setenv opt` and `ignore-unknown-option`.
  - The importer also refuses `tls-*`, `verify-*`, `remote-cert-*`, `ns-cert-type`, `crl-verify` and `peer-fingerprint` instead of dropping them silently.
  - `verify-x509-name` is accepted only with the type `name`. The `subject` and `name-prefix` types are refused, so no pin is weakened.
  - `tls-version-min 1.3` is refused rather than downgraded.
  - Compression is refused.
  - A cipher list must include AES-256-GCM.
  - Scripts and plugins only produce warnings, because this client runs none.
  - The password is never copied, and the inline `auth-user-pass` body is zeroized.
- **Profile writing** (`write.rs`):
  - The profile is serialized with `toml`, so no injection is possible through `.ovpn` values.
  - File names are fixed (`<name>.ca.crt`, …) and checked.
  - Files are staged in a 0700 directory and placed with no-clobber hard links. With `force`, `rename` replaces a symlink rather than writing through it.
  - On failure, only the files this call created are removed.
  - Secret files are 0600, and the profile is 0644 with no secrets in it.
- **Liveness when the server pushes no `ping-restart`.** It is bounded at about 2 h: the client's `reneg-sec` renegotiation fails, and the tran-window expiry then raises `TunnelLost`.
- **Documented limits accepted as they are:**
  - Control-channel plaintext (PUSH_REPLY and the token) and the copies inside rustls and ring are not zeroized (`SECURITY_MODEL.md:86`).
  - With tls-crypt v1, every holder of the static key can forge control packets.
  - An on-path attacker without a static key can force renegotiations or win the pin of a new session. The result is retryable, and the server certificate is still verified.

## Unresolved questions

1. F1: should every post-setup failure on the current key be `TunnelLost`, including an authenticated server's oversized message? Rebinding favours availability. A hostile authenticated server could then make the client reconnect in a loop, limited by the session's backoff. That server can already cause the same loop with `RESTART`.
2. F3: is it acceptable to require `--username` for a file-based `auth-user-pass`, given that it changes the import workflow the user approved? This is a user decision.
3. Nothing was executed: no cargo build or test ran, because of the fuzzing load. Every disposition above comes from reading the source and tests.

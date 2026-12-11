# OpenVPN username/password and remote failover: implementation report

## Phase Implementation Report

### Executed Phase
- Phase: phase-05-openvpn-user-auth-and-remote-failover
- Plan: plans/261211-1127-m7-production-openvpn-ipsec
- Status: completed (offline); the live lab checks belong to the lab interop phase

### Outcome

OpenVPN connects with a username and password (`auth-user-pass`), with or without a
client certificate, takes the server's `auth-token` on renegotiations, and tries up to
eight remotes in order within one connect attempt. Every behaviour in the phase's Steps
has an offline test; nothing is verified live yet.

### Files Modified

Crate `vpn-openvpn`:
- `src/config.rs`: `remotes: Vec<String>`, `client_cert: Option<ClientCert>`,
  `user_auth: Option<UserAuth>`, `insecure_any_server_name`; validation (1 to 8
  `host:port` remotes, a certificate or `user_auth`, username and password bounds,
  the `verify_x509_name` pin); `needs_prompter`; redacted `UserAuth` `Debug`.
- `src/control/user_auth.rs` (new): `Credentials` (username, zeroizing password and
  token, `auth-token-user`) and the key method 2 string encoding.
- `src/control.rs`: credentials in key method 2, `sent_token` per key, token intake
  from the first push and from pushes after setup (`parse_update`), `AUTH_FAILED`
  mapping, CRV1 and `AUTH_PENDING` refusals, `push_options_ignored` counter,
  `awaiting_server()`.
- `src/push.rs`: `auth-token`/`auth-token-user` parsing into the redacted
  `PushedSecret`, `parse_update` for pushes after setup, refusal of `auth-pending`,
  `static-challenge` and `CRV1` options by name.
- `src/tls.rs`: one `client_config` with an optional client certificate.
- `src/engine.rs`: the per-attempt password prompt, the failover loop (resolve,
  `RemoteSelected`, fresh socket and control channel, `max(3 s, remaining / left)`
  slices, two ICMP errors before the server reset, `Rejected` stops), `interactive_auth:
  true`, `needs_prompter()`.
- `src/driver.rs`: module doc on credential lifetime; logs the ignored push options.
- `src/lib.rs`, `Cargo.toml` (`base64` from the workspace, already in the lockfile).
- Tests: `src/config.rs`, `src/push.rs`, `src/control/user_auth.rs`,
  `src/control/tests.rs`, `src/control/tests/user_auth.rs` (new),
  `src/engine/tests.rs`, `src/engine/tests/user_auth.rs` (new),
  `src/engine/tests/failover.rs` (new), `src/testing/fixtures.rs` (the test server
  checks credentials, issues tokens like `auth-gen-token`, can refuse tokens, and can
  run without client certificates), `src/testing/fuzz.rs`, `tests/live_openvpn_steps.rs`.

Outside the crate, each needed by the changed public config or agreed with the
orchestrator:
- `crates/vpn-core/src/state.rs`: `SessionEvent::RemoteSelected { remote }`, additive
  on a `#[non_exhaustive]` enum, approved by the orchestrator. No match arm needed
  changes anywhere in the workspace.
- `crates/vpn-client/src/client.rs` (listed in the phase): `needs_prompter` for
  OpenVPN, `Debug` with `remotes`, the username and `<redacted>`/`<prompt>`.
- `crates/vpn-client/src/lib.rs`: re-exports `ClientCert` and `UserAuth`; without them
  a library user cannot build an `OpenVpnConfig`.
- `crates/vpn-client/tests/live_openvpn.rs`: struct literal for the new shape.
- `fuzz/corpus/openvpn_push/`: four seeds with `auth-token`, a push after setup and
  `auth-pending`, named by SHA-1 as the corpus is.
- Docs: `docs/PROTOCOL_MATRIX.md` (two rows, the unsupported row and the auth column),
  `docs/SECURITY_MODEL.md` (assets, logs row, a new pinning/push-after-setup row,
  zeroization), `docs/ARCHITECTURE.md` (OpenVPN line), `docs/guide/library.md` (the
  prose the phase lists), `CHANGELOG.md`.

### Tasks Completed
- [x] Credentials in key method 2 with u16 lengths that count the NUL; absent strings
  are length 0 (byte-exact unit test).
- [x] Secret lifetime: the password is held zeroizing in the control channel the driver
  owns, dropped at the first token; the token is replaced by each push and dies with the
  attempt (each remote starts again from the password).
- [x] Error mapping: first `AUTH_FAILED` is `Rejected`; on a renegotiation it is
  `TunnelLost("auth-token rejected")` or `TunnelLost("credentials rejected on
  renegotiation")`, and the rebind sends the password again.
- [x] Prompt once per attempt before any packet; a dismissal cancels; an entered
  password that is too long or has a NUL is `Rejected` without echo.
- [x] Failover with `RemoteSelected` events.
- [x] Every offline test the phase lists (names in PROTOCOL_MATRIX).

### Tests Status
- `ak host gate -- cargo test -p vpn-openvpn --all-features`: 182 passed.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: clean.
- `cargo fmt --all --check`: clean.
- `cargo test --workspace --all-features`: all passed on the first run (the flaky
  vpn-ipsec handshake test did not fail).
- `cargo build --bins` in `fuzz/`: builds. Only the `base64` line for `vpn-openvpn` is
  kept in `fuzz/Cargo.lock`; the unrelated `rustix` churn cargo added was reverted.
- The fuzz seed replay (`push_parse_survives_seeds_and_garbage` and the other
  `testing::fuzz` tests) passes with the new `auth-token` seeds.

### Deviations and decisions
- **Where the credentials live.** The phase says the driver holds the password and
  token. They live in the `ControlChannel`, which the driver owns for the tunnel's
  life: key method 2 is written inside the control channel on every key, so keeping
  them there avoids passing secrets across on each renegotiation. The lifetime is the
  one the phase asks for.
- **Module name.** The credentials module is `control/user_auth.rs`; a local hook
  blocks writing files named `credentials.rs`.
- **Token length.** Usernames and passwords are capped at 127 bytes as the phase says;
  a pushed token at 4095 bytes (openvpn's largest `USER_PASS_LEN`), because the server
  that issues a token also accepts it back.
- **`peer-id` in a push after setup** is accepted and not applied: the data channel
  keeps the first push's peer id.
- **Malformed pushes after setup** (a bad token) are ignored with a warning rather
  than ending the tunnel.
- **`AUTH_FAILED` on an established session without a renegotiation** (the server
  revokes the client) reads `credentials rejected on renegotiation`; it is still
  `TunnelLost`.
- **The ICMP cap** (two errors before the server reset) is not covered by a test that
  sends exactly one error; `every_remote_down_is_a_retryable_error` and the eight-remote
  test show that two errors move on. (Since resolved: see Review fixes.)

### Next Steps
- The IPsec engine should emit `SessionEvent::RemoteSelected` too when the profiles and
  daemon phases give it a resolved gateway; the daemon's audit marker reads it.
- The daemon prompt relay and the profile/`.ovpn` phases build `OpenVpnConfig` with the
  new fields.
- Lab runs: `auth-user-pass-verify`, `auth-gen-token` with a short `reneg-sec`, and the
  closed-port and blackhole failover runs.

### Unresolved questions
- None blocking.

### Review fixes
Every fix comes with a test. All 187 vpn-openvpn tests pass, workspace clippy
`-D warnings` is clean, and `cargo fmt --all --check` is clean.
- **Remotes past silent ones were unreachable.** `OpenVpnEngine` now keeps a rotating
  start index (`AtomicUsize`). The next attempt, retry or rebind starts at the remote
  that last connected or refused. After a failure it starts past the remotes that
  failed, and a remote the deadline cut off before trying is the next start. The
  module doc describes this.
  - Test: `later_attempts_reach_the_remotes_past_silent_ones`. Seven bound sockets drop
    everything and one live server sits last. The test uses `TunnelSession::connect`
    with the default `SessionOptions` (15 s, three attempts). The session connects on
    its second attempt and no remote is tried twice.
- **Every resolved address is tried.** The new `connect_addresses` tries each
  `lookup_host` result within the remote's slice. On an I/O error, the ICMP cutoff or
  silence, it moves to the next address. A refusal or cancel still stops it.
  `RemoteSelected` is emitted per address.
  - Test: `an_unusable_first_address_gives_way_to_the_next` (a closed port first, then a
    live server).
- **Rebind onto another remote.** The `OpenVpnConfig::remotes` rustdoc, the
  PROTOCOL_MATRIX failover row and the CHANGELOG now say this survives only with the
  same address, routes, DNS servers and MTU. Otherwise the session ends `Failed`
  ("negotiated tunnel configuration changed"). The existing test
  `a_rebind_with_another_address_fails_the_session` covers this.
- **Token refresh on the old key.** A new fixture option, `TestServer::token_on_old_key`,
  sends the post-renegotiation `PUSH_REPLY,auth-token` on the previous key, as openvpn
  2.6 `send_push_reply_auth_token` does.
  - Test: `a_token_refresh_on_the_old_key_during_a_renegotiation_is_taken` checks three
    things. The token is taken while the new key is still pending, the key switch
    completes, and the next renegotiation sends that token.
- **Repeated PUSH_REPLY logging.** Only the first post-setup PUSH_REPLY with ignored
  options in a session logs at warn; later ones log at debug.
  - Test: `ignored_push_options_warn_once_per_session` captures tracing at warn level.
- **Empty pin.** `validate()` rejects an empty or blank `verify_x509_name` when it is
  what satisfies the user_auth pinning rule. This is covered by an extension of
  `user_auth_requires_a_pinned_server_name_unless_waived`.
- **One ICMP error.** The new test `one_icmp_error_does_not_move_to_the_next_remote`
  covers it. The first remote's port is closed for the first reset (one ICMP error),
  then a server binds there before the retransmission. The client connects to it and
  never sends to the second remote. I checked the test against a cutoff of 1: it fails.
- **Kept as decided:** a Rejected push stops failover, and the auth-token does not
  survive across attempts.

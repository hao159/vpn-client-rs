---
phase: 5
title: "OpenVPN username/password and remote failover"
status: completed
priority: P1
effort: "16h"
dependencies: [4]
---

# Phase 5: OpenVPN username/password and remote failover

## Goal

Connect to servers that need `auth-user-pass`, including servers that push `auth-token` and servers that ask for no client certificate, and try several remotes in order.

## Context

- Key method 2 writes an empty username and password today (`crates/vpn-openvpn/src/control.rs:154-168`). The engine has no prompt: `interactive_auth: false` (`engine.rs:60`), and `ConnectConfig::needs_prompter` hard-codes `false` for OpenVPN (`crates/vpn-client/src/client.rs:100-101`).
- The client certificate is required: `cert_chain_pem`/`client_key` (`config.rs:49-51`), parsed by `validate()` (`:66-68`) and always passed to `tls::client_config` (`engine.rs:44-49`). Many provider `.ovpn` files use `auth-user-pass` with no `cert`/`key`. <!-- Red Team: optional client cert decided here -->
- The connect loop is in `engine.rs:111-145`, not the driver. It builds one socket and one `ControlChannel` for `self.config.remote`, which is a `SocketAddr` (`config.rs:45`). Receive errors go through `check_io`, which swallows ICMP-caused errors (`driver.rs:32-41`). The attempt budget is `connect_timeout` 15 s (`crates/vpn-core/src/session.rs:97`) minus `CONNECT_MARGIN` (`engine.rs:24`). <!-- Red Team: failover location and budget -->
- WireGuard keeps its endpoint as a string and resolves it in the engine on every attempt (`crates/vpn-wireguard/src/engine.rs:72-76`). OpenVPN follows the same rule.
- From [research](../reports/researcher-261211-0236-openvpn-production.md) §3:
  - Each string is a u16 length that counts the trailing NUL; a missing value is length 0 with no bytes (`ssl.c:1970-1996`). The lab server accepts at most 127 bytes.
  - Every renegotiation sends credentials again: the password, or the `auth-token` once one is pushed. A server with `auth-gen-token` sends an unsolicited `PUSH_REPLY,auth-token ...` after each renegotiation; the client updates only the token.
- User decision (2026-12-11): a profile that sends a password must pin the server name (`verify_x509_name`) unless it sets `insecure_any_server_name = true`.

## Files

- Modify: `crates/vpn-openvpn/src/config.rs`:
  - `remotes: Vec<String>` (`host:port`) replaces `remote: SocketAddr`. This is a breaking change to an experimental, non-default feature, recorded in the CHANGELOG.
  - `client_cert: Option<ClientCert>` (chain plus key) replaces the two required fields.
  - `user_auth: Option<UserAuth>`, where `UserAuth { username: String, password: Option<SecretString> }`; `None` for the password means prompt.
  - `insecure_any_server_name: bool`, default false.
  - Validation:
    - at least one of `client_cert` and `user_auth`;
    - 1 to 8 remotes;
    - username: printable characters only, no control characters, up to 127 bytes;
    - password: up to 127 bytes, no NUL;
    - `user_auth` needs `verify_x509_name` unless `insecure_any_server_name`.
- Modify: `tls.rs`: a rustls client config with no client auth when `client_cert` is `None`.
- Modify: `engine.rs`:
  - The failover loop, per attempt. For each remote in order: resolve it with `lookup_host` (a resolution failure moves to the next remote), build a fresh socket and `ControlChannel`, and run the handshake within that remote's budget slice. The slice is `max(3 s, remaining / remotes_left)`.
  - ICMP unreachable during the reset phase moves to the next remote after 2 errors. The server is unauthenticated at that point, so the cap limits spoofed switching.
  - A `Rejected` error stops the attempt at once and does not try other remotes.
  - `interactive_auth: true`, and `needs_prompter()`.
  - Prompt `PromptRequest::Secret { label }` once per attempt when the password is `None`, before TLS starts. The label is `OpenVPN password for <username>`.
- Modify: `control.rs`:
  - Credentials in key method 2.
  - The `auth-token` state.
  - A post-setup `PUSH_REPLY` handler that accepts only `auth-token`, `auth-token-user` and `peer-id`, and ignores everything else with a counted warning. It never reuses the connect-time push handler. <!-- Red Team: post-setup push -->
- Modify: `push.rs` (parse `auth-token`; refuse `auth-pending`, `CRV1` and static-challenge options by name), `driver.rs` (holds the password and token across renegotiations; see step 2)
- Modify: `crates/vpn-client/src/client.rs`: `needs_prompter` for OpenVPN; the debug redaction lists `remotes`, `user_auth.username` and `<redacted>` for secrets.
- Modify every `OpenVpnConfig` constructor:
  - `crates/vpn-openvpn/src/config.rs:104`;
  - `crates/vpn-openvpn/src/engine/tests.rs:122-123`;
  - `crates/vpn-openvpn/tests/live_openvpn_steps.rs:21-22`;
  - `crates/vpn-client/tests/live_openvpn.rs:60-61, 78`;
  - `crates/vpn-client/src/client.rs:61`;
  - the prose in `docs/guide/library.md:202`.
- Modify: `crates/vpn-openvpn/src/testing/fuzz.rs` (push parser seeds with `auth-token`), `testing/fixtures.rs` (a server that asks for credentials, pushes tokens and refuses)
- Modify: `docs/PROTOCOL_MATRIX.md`, `CHANGELOG.md`

## Steps

1. Credentials in key method 2, with the exact length and NUL encoding, and a unit test against bytes from the research's source reading.
2. **Secret lifetime.** <!-- Red Team: token and password lifetime -->
   - The password is held in the driver (zeroizing) for as long as renegotiations need it. It is zeroized once the first `auth-token` arrives.
   - The token lives in the driver for the attempt's lifetime and is replaced by each unsolicited push. A token never crosses an attempt, so it is bound to the remote that issued it.
3. **Error mapping.** <!-- Red Team: AUTH_FAILED mapping -->
   - `AUTH_FAILED` during the first key method 2 is `Rejected` (terminal).
   - `AUTH_FAILED` during a renegotiation is `TunnelLost("auth-token rejected")` when a token was sent, or `TunnelLost("credentials rejected on renegotiation")` otherwise.
   - Either way, phase 2 rebinds with a fresh attempt, which uses the configured password or prompts again. In the daemon, it uses the kept relayed password (phase 10).
4. **Prompt.** When `password` is `None`, the engine asks through `EngineContext::prompt` before TLS, so the connect deadline is paused. A dismissal cancels the attempt.
5. **Failover**, as listed under Files. Status and events name the remote in use, through a `SessionEvent` the daemon can read (phase 10 uses it for the audit marker).
6. Offline tests:
   - credentials encoded; an over-long value and control characters refused at validation;
   - `user_auth` without `verify_x509_name` refused;
   - a connect without a client certificate;
   - `AUTH_FAILED` on first connect is terminal;
   - a token sent on renegotiation;
   - a token refusal giving `TunnelLost`, then a rebind through `TunnelSession` that uses the password;
   - a post-setup push carrying `route` ignored;
   - a prompt asked once per attempt, and a dismissal cancelling it;
   - the first remote blackholed (no reply), so the second connects within one attempt;
   - an unresolvable first remote;
   - eight remotes, the last one alive;
   - every remote down giving a retryable error;
   - `Rejected` on the first remote not trying the second.

## Verification

- `ak host gate -- cargo test -p vpn-openvpn -p vpn-client-rs --all-features`
- Clippy with warnings denied; the fuzz seed replay passes.

## Risk

- Splitting 15 s across several remotes leaves little time for a TLS handshake on a lossy path. Signal: the lab failover run times out on the second remote. Response: tune the slice floor, and record it in the ADR 0011 Result.

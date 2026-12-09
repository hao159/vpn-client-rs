---
phase: 6
title: "SSL VPN login and config"
status: done
priority: P1
effort: "22h"
dependencies: [2, 4]
---

# Phase 6: SSL VPN login and config

## Goal

Create the `vpn-fortissl` crate with an authenticated HTTPS session to a FortiGate. It covers:
- password login;
- token challenges (OTP, FortiToken push, HTML form);
- SAML through a browser event and a hardened localhost callback, or a pasted id;
- an injected `SVPNCOOKIE`;
- the XML tunnel configuration, mapped to `TunnelConfig`.

All of it is tested offline against an in-repo protocol fixture.

## Wire behaviour

The source is the [protocol notes](../../docs/research/fortinet-protocol-notes.md). That behaviour was observed from openconnect (LGPL) and openfortivpn (GPL); no code is taken from either.

- `POST /remote/logincheck` (form: `username`, `credential`, `realm`, `ajax=1`, `just_logged_in=1`).
  - `SVPNCOOKIE` set: success.
  - 405: bad credentials.
  - 200 with `ret=…,tokeninfo=…`: a token challenge. Re-post `code`, echoing `reqid`, `polid`, `grp`, `portal`, `peer`, with `magic` last. For `ftm_push` with a blank code, send `ftmpush=1` and no `magic`.
  - 401 with an HTML form: the form-style 2FA.
- SAML: `https://<gw>/remote/saml/start?redirect=1[&realm=]`. The browser lands on `http://127.0.0.1:<port>/?id=<id>`, then the client sends `GET /remote/saml/auth_id?id=<id>` and receives `SVPNCOOKIE`.
- `GET /remote/fortisslvpn_xml` returns `<sslvpn-tunnel>`, with `assigned-addr`, `dns`, `split-dns`, `split-tunnel-info/addr` (`negate="1"` for excludes) and the timeouts.
- `GET /remote/logout` ends the session (phase 7 owns when).

## Files to Create / Modify

- Create: `crates/vpn-fortissl/{Cargo.toml,src/lib.rs,src/config.rs,src/tls.rs,src/http.rs,src/form.rs,src/login.rs,src/saml.rs,src/xml.rs}` and test modules
- Create: `crates/vpn-fortissl/src/testing/gateway.rs` (the protocol fixture, `#[cfg(any(test, feature = "testing"))]`)
- Modify: `Cargo.toml` (workspace member and deps), `crates/vpn-client/Cargo.toml` (`fortissl` feature, off by default)

## Tasks & Steps

1. **Config.**
   - `FortiSslConfig { gateway: host + port, ca_pem, server_name, realm: Option, auth: Auth }`, where `Auth` is one of:
     - `Password { username, password, otp: vpn_core::prompt::OtpMode }`;
     - `Saml { callback_port, paste: bool }`;
     - `Cookie(SecretString)`.
   - Client certificate: optional, like OpenVPN's PEM key pair.
   - `validate()` checks the CA, the name, that `callback_port` is non-zero, and that strings carry no CR, LF or NUL. The cookie must use RFC 6265 cookie-value characters only.
   - `Debug` is redacted.
   - `needs_prompter()` is true for password+OTP and for SAML with `paste`.
2. **TLS.** <!-- Red Team: no false reuse claim -->
   - `vpn-fortissl` builds its own `rustls::ClientConfig`: the ring provider, the profile CA as the only roots, `WebPkiServerVerifier` with standard hostname verification, and TLS 1.2 and 1.3.
   - Nothing is shared with `vpn-openvpn`, whose verifier pins a CN and is TLS 1.3 only.
   - The rule is the M3 credential firewall: the password is sent only after the handshake verifies, which rustls enforces.
3. **HTTP.** A minimal HTTP/1.1 client on httparse:
   - request writing with a fixed set of headers, the `User-Agent` set as the notes say;
   - responses bounded at 64 KiB for headers plus body, with `Content-Length` or chunked bodies;
   - only `SVPNCOOKIE` is tracked;
   - redirects are followed only to the same origin, at most 5.

   `form.rs` writes `application/x-www-form-urlencoded` bodies with every name and value percent-encoded, including the values echoed from a challenge. <!-- Red Team: form encoding -->
4. **Login state machine.**
   - Password, then (`tokeninfo` or HTML form) → `ctx.prompt(Otp)`.
   - For `ftm_push`: emit `SessionEvent::PushPending`, then poll as the notes describe. Push is not paused time; the connect deadline is extended once by `push_wait` (default 60 s, 5–120 s; decided 2026-12-09).
   - Errors:
     - 405, a refused token, or an expired push is `Rejected`;
     - a network fault or timeout before the password was sent is retryable, including a failure to connect before a form carrying an appended OTP was sent (decided 2026-12-09);
     - after an OTP or push was used, every failure is `Rejected`, so no new OTP or push is requested;
     - a dismissed prompt is `Cancelled`.
   - Challenge text reaches the prompt only after `vpn_core::sanitize_text`.
5. **SAML.** <!-- Red Team: callback hardening -->
   - Bind `127.0.0.1:<callback_port>` before emitting `SessionEvent::OpenBrowser { url }`. Wait inside `ctx.interactive(..)`, so the login doesn't count against `connect_timeout`.
   - Each request on the callback is checked:
     - `Host` must be `127.0.0.1:<port>` (or `localhost:<port>`);
     - if `Sec-Fetch-Dest` is present it must be `document`;
     - the id must be 1–256 characters of `[A-Za-z0-9._~-]`.
   - Each valid id is tried with `/remote/saml/auth_id`. The listener stays open until one id yields `SVPNCOOKIE`, the interactive budget runs out, or the attempt is cancelled; ids that fail are answered with a fixed error page.
   - With `paste: true`, the engine instead prompts `Secret { label: "SAML id" }`.
   - Bind failures are retryable, because the bind happens before any login.
   - Record the residual risk in SECURITY_MODEL: there is no `state` binding, so a local process could fix a session id that is valid on the same gateway.
6. **XML.** Parse with roxmltree, with a size limit and DTDs refused. Map to `TunnelConfig`:
   - address /32;
   - DNS servers, which are kept even when outside the split includes (a host route is added for each);
   - routes from the split includes;
   - a full tunnel when there are no includes.

   Excludes are not subtracted. In Userspace mode they would not change which traffic enters the tunnel, so they are reported once as `SessionEvent::Warning` and documented. <!-- Red Team: excludes -->
7. **Fixture.** An in-process TLS gateway that implements the endpoints above, with switches for:
   - each 2FA style and SAML (a valid id, a forged id, a cross-site fetch);
   - a bad password, a malformed XML and a slow response;
   - counting logins and logouts.

   It exists only to test this client's parsing and state machines; the docs state that it proves nothing about FortiGate interop.
8. **Tests:**
   - every login path, including passwords and realms containing `& = + % ;`;
   - SAML: a fake browser task hitting the callback after `connect_timeout` (paused time) still connects; a forged id followed by the genuine one connects; a wrong `Host` or a subresource fetch is refused;
   - an injected cookie skipping login;
   - XML edge cases, and truncated or oversized input;
   - "arbitrary bytes never panic" for the HTTP and XML parsers, as in M3's EAP tests;
   - no secret in `Debug` or in error strings.

## Verification

- `ak host gate --max-wait 0 -- cargo test -p vpn-fortissl`
- `cargo clippy -p vpn-fortissl --all-features -- -D warnings`
- `cargo deny check`

## Security

- The localhost listener binds IPv4 loopback only, and has size and time limits. The SAML id and the cookie are secrets: zeroized and redacted.
- The cookie is never logged and never written to disk by the library.

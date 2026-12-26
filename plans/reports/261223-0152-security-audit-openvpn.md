# Security audit: OpenVPN engine and `.ovpn` import

Commit `9f2d662`, read-only. Everything below comes from reading and tracing source, including the pinned `rustls` 0.23.48 and `smoltcp` `7de3776`. Nothing was built, run or reproduced. Protocol comparisons use knowledge of OpenVPN 2.6; its source was not at hand.

| # | Severity | Finding | Status |
| --- | --- | --- | --- |
| 1 | High (availability) | Data after a TLS `close_notify` puts the client in an endless loop | New, confirmed by trace |
| 2 | Medium (availability) | A pushed multicast or broadcast `ifconfig` address panics the client | New, confirmed by trace |
| 3 | Low (availability) | A server can write warnings to the log without limit | New, confirmed by trace |

No finding breaks confidentiality, server authentication or key separation.

## 1. High: data after `close_notify` loops forever

`crates/vpn-openvpn/src/control.rs:451-467`

```rust
while !rd.is_empty() {
    self.tls.read_tls(&mut rd)...   // the returned byte count is ignored
```

**Trace.** After an authenticated `close_notify`, rustls sets `has_received_close_notify` (`common_state.rs:609-614`). From then on `read_tls` returns `Ok(0)` and consumes nothing (`conn.rs:800-802`, documented there). `process_new_packets` has nothing to read and returns `Ok`. So `rd` never gets shorter and the loop never ends.

**Attacker steps.** The attacker is a server that passes the certificate check, for example the provider of an imported `.ovpn`.

1. Complete the TLS handshake. rustls honours `close_notify` only once application data may arrive, so a peer without an accepted certificate cannot start this.
2. Send `close_notify` in one `CONTROL_V1` message.
3. Send any non-empty `CONTROL_V1` message on the same key id. Its content is not checked.

One message larger than 4096 bytes that starts with the `close_notify` record also works, because rustls reads at most about 4 KiB per call at that point. If a server sends `close_notify` for a harmless reason, an attacker on the path can supply step 3 when no `tls-auth` or `tls-crypt` key is set.

**Impact.** The loop is synchronous and has no await. One runtime thread stays at 100 % CPU for good. Cancellation, the connect deadline and `ping-restart` cannot interrupt it, since they run in the same task. On a current-thread runtime the whole application stops. It works during connect, on an established tunnel and on a renegotiated key.

**Confidence.** Confirmed by trace.

**Fix idea.** Treat a zero read, or `state.peer_has_closed()`, as the end of that key's exchange and return an error. The existing `SlotError::Exchange` handling then gives the right result for each kind of key. `crates/vpn-ppp-eap/src/lib.rs:433-444` already checks both.

**Regression test.** Finish the handshake with the fixture server, call `send_close_notify`, deliver it, then deliver one more `CONTROL_V1` with one byte. Expect an error within a time limit measured by a separate OS thread, because a tokio timeout cannot fire. Repeat for a pending key, a lame duck, and one message over 4096 bytes. The fuzz target `openvpn_control` cannot reach this: TLS does not complete on arbitrary input.

## 2. Medium: pushed non-unicast address panics

`crates/vpn-openvpn/src/push.rs:225-229` and `311-313`; `crates/vpn-openvpn/src/engine.rs:387-408`

**Trace.** `ifconfig` accepts any IPv4 address. `TunnelConfig::validate` checks only the number of addresses and the MTU (`vpn-core/src/tunnel.rs:29-40`). `NetStackConfig::validate` checks count, family, MTU and buffers (`vpn-netstack/src/config.rs:57-93`). `new_shared` then calls `iface.update_ip_addrs` (`vpn-netstack/src/stack.rs:328`), and smoltcp panics with "IP address ... is not unicast" (`iface/interface/mod.rs:896-902`).

**Attacker steps.** A server that passes the certificate check pushes `topology subnet,ifconfig 224.0.0.1 255.255.255.0` with otherwise valid options. `255.255.255.255` works too.

**Impact.** `Client::connect` panics in the caller's task (`vpn-client/src/client.rs:398`). An application built with `panic = "abort"` exits. With `accept_new_tunnel_config`, a reconnect can panic the session's recovery task instead (`vpn-client/src/session.rs:148`), while it holds the slot's lock.

**Confidence.** Confirmed by trace. How the panic shows up in each application was not tested.

**Fix idea.** Refuse unspecified, broadcast, multicast and loopback addresses in `push::parse`, as IPsec does (`vpn-ipsec/src/handshake.rs:1296-1303`). Also refuse non-unicast addresses in `NetStackConfig::validate`, so no engine can reach the panic.

**Regression test.** `parse` returns `Invalid` for `224.0.0.1`, `255.255.255.255`, `0.0.0.0` and `127.0.0.1`; `NetStack::spawn` returns a configuration error for the first two.

## 3. Low: unlimited warnings from a server

`crates/vpn-openvpn/src/control.rs:652`

**Trace.** After setup, every malformed `PUSH_REPLY` logs at `warn`. The warning about ignored options just above it (lines 633-648) is limited to one per session; this one is not.

**Attacker steps.** An authenticated server repeats `PUSH_REPLY,auth-token\0` (22 bytes) in control records.

**Impact.** Each 22 bytes produce a full log line, so the log can fill a disk at several times the server's bandwidth. The text is fixed and holds no secret.

**Confidence.** Confirmed by trace. The effect depends on the application's log subscriber.

**Fix idea.** Warn once per session, then count and log at `debug`.

**Regression test.** Send 100 malformed replies and expect one warning.

## Already accepted or documented (KNOWN)

- A forged certificate, alert or record can end a connect or a tunnel when no static key is set: register A3, `SECURITY_MODEL.md` line 42.
- Without `verify_x509_name`, any server of the CA is accepted. This is limited to certificate-only profiles, or needs an explicit opt-in with a password: line 39.
- Without a supplied CRL, revocation is not checked: register risk 2 and A1.
- The first line of an `auth-user-pass` file beside the `.ovpn` is sent as the username: line 67.
- The control plaintext buffer, which can hold an `auth-token`, is not zeroized: line 109.
- `auth-nocache` is accepted although a prompted password stays in memory until a token replaces it: `docs/guide/profiles.md` line 120.

## Verified as sound

Paths are under `crates/vpn-openvpn/src` unless noted.

**Server verification and credentials**
- Every handshake, renegotiations included, needs a chain to the configured CA, a CA valid now, serverAuth, and CRL status if lists are supplied. `tls.rs:111-132`, `vpn-trust/src/lib.rs` (`verify`)
- The common name must match exactly, and a certificate with several is refused. `tls.rs:125-130`, `193-224`
- TLS is 1.2 or 1.3 only. Extended Master Secret is required unless opted out, and sessions are not resumed. `tls.rs:255-268`
- The password or token is written only after the handshake finished. `control.rs:469-481`
- A token stays with the control channel that received it. `control/user_auth.rs:69-77`, `engine.rs:195-202`

**Control channel**
- The tls-auth and tls-crypt HMACs cover opcode, session id, packet id and time, and are compared in constant time. `control_auth.rs:318-363`
- Send and receive keys differ, so our own packets reflected at us fail. `control_auth.rs:231-247`
- The replay window moves only after the HMAC and session checks. `control.rs:930-1002`
- The server session is pinned only by a packet that acknowledges our random session id. `control.rs:949-995`
- tls-crypt-v2 is not implemented, and the importer refuses it. `ovpn.rs:369`
- Receive windows, ACK counts, message sizes and the early reset are bounded. `reliable.rs:127-146`, `wire.rs:112-124`, `control.rs:490-545`
- rustls limits warning alerts, TLS 1.2 renegotiation requests and key updates, so they cannot grow the send queue without bound. `common_state.rs:1024-1094`

**Data channel**
- A nonce is never reused: ids start at 1 for each fresh key, only increase, and stop before wrapping. `data.rs:205-236`
- The AAD, tag position and `DATA_V1`/`DATA_V2` formats are right. The peer id is checked and authenticated. `data.rs:173-278`
- The replay window moves only after authentication, one window per key. `data.rs:250-270`
- Key ids still in use are skipped, and retire events come before install events. `control/rekey.rs:263-334`
- An injected soft reset starts at most one renegotiation, with full certificate checks. `control/rekey.rs:218-256`

**Negotiation**
- Only AES-256-GCM is accepted, and compression is refused. TLS 1.0 PRF keys need the opt-in, and an attacker on the path cannot force them because the push is inside TLS. `push.rs:215-219`, `303-307`; `control.rs:595-625`
- After setup, only the token can change. `control.rs:628-652`

**TCP framing**
- A zero or oversized length ends the connection, buffers are bounded, and reads yield to other tasks. `link.rs:53-71`, `113-160`

**Import** (`crates/vpn-client/src/profile/ovpn.rs`)
- Unsupported security directives are refused, even under `setenv opt` or `ignore-unknown-option`. This includes `crl-verify`, `peer-fingerprint`, `tls-version-min 1.3`, `tls-cipher` and the other types of `verify-x509-name`. Lines 366-420, 577-601, 671-690, 736-764
- File directives must name a plain file beside the `.ovpn`. Lines 1098-1135
- The CLI opens those files without following links or blocking. `vpn-cli/src/profiles.rs:150-240`
- `Debug` output and errors hide passwords, tokens and keys. `config.rs:39-43`, `108-120`; `push.rs:35-39`; `static_key.rs:88-96`

## Not covered

- Any build, test, fuzzing or live run; the findings are not reproduced.
- The inside of rustls, webpki and ring beyond the paths named above.
- CRL parsing in `vpn-trust` in depth, and the Windows ACL code.
- Timing side channels in the RustCrypto AES-CTR code used by tls-crypt.
- Whether other engines can also pass a non-unicast address to the network stack; only IPsec's check was read.

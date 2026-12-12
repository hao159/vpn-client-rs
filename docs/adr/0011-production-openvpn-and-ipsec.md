# ADR 0011: Production OpenVPN and IPsec

## Status

Accepted, 2026-12-11, when M7 closed. See [Result](#result).

## Context

The OpenVPN ([ADR 0006](0006-openvpn-rust-native.md)) and IKEv2/IPsec ([ADR 0007](0007-ipsec-rust-native.md)) prototypes work for about an hour against stock servers:
- OpenVPN ends the tunnel at the server's first `SOFT_RESET_V1`.
- IPsec answers a gateway `CREATE_CHILD_SA` with `NO_ADDITIONAL_SAS`.

Neither engine can be loaded from a profile or used from the CLI, which handles WireGuard only ([ADR 0010](0010-cli-control-daemon.md)). A tunnel that ends after it is established also ends its session, because only WireGuard sessions rebind (`crates/vpn-client/src/client.rs`, `connect_rebinding`).

M7 takes both engines to long-lived sessions reachable from profiles and the CLI. The protocol facts come from two research reports: [OpenVPN production](../../plans/reports/researcher-261211-0236-openvpn-production.md) and [IKEv2 rekey](../../plans/reports/researcher-261211-0236-ikev2-rekey.md). The plan is [M7](../../plans/261211-1127-m7-production-openvpn-ipsec/plan.md). The user made the decisions below on 2026-12-11.

## Decision

### Sessions

- Session rebinding covers OpenVPN and IPsec. A tunnel that ends with `TunnelLost` reconnects on the same `Session`, as WireGuard sessions do.
- The CLI daemon and `proxy` use the rebinding connect for every protocol, WireGuard included.
- A reconnect whose negotiated address or routes differ from the first connect ends the session with an error, as today.
- When a renegotiation or rekey fails, traffic keeps using the old keys until they expire or the peer deletes them. The tunnel then ends with `TunnelLost`, and the session rebinds.

### OpenVPN

- **Renegotiation by either side.**
  - `SOFT_RESET_V1` starts it, with key ids 1 to 7 wrapping to 1.
  - The client holds at most three key slots (current, lame duck, negotiating), each with its own reliability layer and TLS session.
  - The client switches its send key by OpenVPN's rule: `min(hand-window, reneg-sec/2)` after the start, or the first authenticated packet on the new key.
  - A client `reneg-sec` of 3600 s by default, measured from each key's establishment, plus a packet-id trigger at `0xFF000000`.
- **tls-crypt v1** (authenticated and encrypted control packets) and **tls-auth** (HMAC with the digest named by `auth`: SHA1, SHA256 or SHA512), from an "OpenVPN Static key V1" file.
- **Credentials.** `auth-user-pass` with `auth-token`.
  - **Client certificate.** It is optional when a username is set.
  - **Pinning.** A configuration that sends a password must set `verify_x509_name` unless it sets `insecure_any_server_name = true`.
  - **Refusals.** `AUTH_FAILED` on the first connect is a terminal `Rejected`. During a renegotiation it ends the tunnel with `TunnelLost`, so the session rebinds with the password.
  - **After setup.** A `PUSH_REPLY` changes only `auth-token`, `auth-token-user` and `peer-id`.
- **Remotes.** An ordered list of `host:port` strings, resolved on each attempt and tried in turn within the attempt's deadline.

### IPsec

- **Rekey as responder and initiator.** The client answers CHILD SA and IKE SA rekeys that the gateway starts, and starts its own.
  - Lifetimes are fixed: CHILD at 72 min ± 3 min or 2^31 outbound packets, IKE at 4.5 h ± 10 min. `IpsecConfig` has no lifetime field. Tests shorten them through a `#[doc(hidden)]` `IpsecEngine::with_test_lifetimes`, available only with the `testing` feature.
  - A client CHILD rekey offers the IKE group with a key exchange, and the same cipher without one. Collisions follow RFC 7296 §2.8.1.
- **Reauthentication.** A gateway `AUTH_LIFETIME` ends the tunnel at 90 % of the lifetime, and the session rebinds.
- **Gateway address.** The gateway is a `host:port` string resolved on each attempt.
- **Password.** It may be absent from the configuration, and is then prompted.

### Profiles

- OpenVPN and IPsec profiles are TOML, like WireGuard ones. Every secret lives in its own file under the key-file rules of [ADR 0005](0005-profiles-and-credentials.md): the client key, the static key and the password. A missing password file means the password is prompted.
- `.ovpn` is an import format only. `vpn-client profiles import` converts it into a TOML profile and secret files.
  - It reads only files inside the `.ovpn`'s directory, never copies a password, and refuses each unsupported directive by name.
  - The runtime never reads `.ovpn`.

### Prompt relay

- The daemon's control protocol moves to version 2. The daemon forwards a prompt to the client that issued `connect` or `proxy`.
- That client answers from its terminal without echo, after a fixed prefix (`[vpn-client <profile> → <remote>]`) the server cannot control. Without a terminal, the command fails with a clear error.
- The relayed answer is the only secret that crosses the control channel.
- The daemon keeps a relayed password, zeroized on drop, for the session's life and reuses it on reconnect. A reconnect that needs a fresh one-time code ends the session with `reauthentication needed: run vpn-client connect <profile>`.

### Out of scope

- **OpenVPN:** TCP transport, tls-crypt-v2, other ciphers, compression, challenge and web authentication, `<connection>` blocks, proxies, PKCS#11 and PKCS#12.
- **IPsec:** IKE fragmentation, MODP groups, RSA signatures, client certificates, PSK, EAP-TLS/TTLS, MOBIKE, and make-before-break reauthentication.
- **Common:** a reconnect that accepts a changed address, and configurable IPsec lifetimes.

## Consequences

- Sessions of every protocol reconnect without the application's help. CLI WireGuard sessions also rebind now instead of failing.
- The `openvpn` and `ipsec` features stay experimental under [ADR 0009](0009-versioning-and-releases.md). `OpenVpnConfig` and `IpsecConfig` change shape: remotes and the gateway become strings, the client certificate and the EAP password become optional. The CHANGELOG records each change.
- The daemon holds a password in memory for a prompted session. A process that can read the daemon's memory can read it. That is the same user, who could read a `password_file` too.
- A CLI from M7 cannot talk to a daemon from M6. `disconnect --all --stop` falls back to the old protocol's shutdown request, and other commands tell the user to run it.
- Each new parser gets a fuzz target: the control-packet unwrap, the static key file, `CREATE_CHILD_SA`, `.ovpn` and both profile sections.
- `vpn-cli` gains `rpassword` and the `openvpn` and `ipsec` features. M7 adds no `unsafe` code.

## Alternatives considered

- **Load `.ovpn` at connect time.** Rejected: inline keys would make the profile file a secret, against ADR 0005.
- **Configurable IPsec lifetimes.** Rejected by the user: fixed lifetimes above strongSwan's defaults suit default gateways, and the gateway's own rekey comes first.
- **End the tunnel at once when a rekey fails.** Rejected by the user: keeping the old keys avoids an outage when the failure is transient.
- **Re-prompt on reconnect through a later command**, or a waiting "needs authentication" state. Rejected by the user in favour of keeping the password, because a later command could be any command and the waiting state adds protocol and state work.

## Result

M7 closed on 2026-12-11. Evidence: the [M7 interop report](../reports/interop-openvpn-ipsec-m7-2026-12.md), the [M7 leak-audit runs](../reports/leak-audit-0.1.0.md#m7-runs), and the [M7 security review](../../plans/reports/security-review-261211-m7.md).

- **Sessions.** OpenVPN and IPsec sessions rebind on the same `Session`, offline and live, through the library, the daemon and `proxy`. An IPsec `AUTH_LIFETIME` reconnect went Reconnecting then Connected at 63 s in every lab run. The security review added a backoff for tunnels lost soon after they connect, so a hostile server cannot drive reconnects at round-trip speed.
- **OpenVPN.** Against OpenVPN 2.6.23 the session survived 10 server renegotiations in 105 s (key id wrapping 7 to 1) with no echo gap over 104 ms, and client-initiated renegotiations; tls-crypt, tls-auth, `auth-user-pass` (good, wrong and over-long passwords), `auth-gen-token` with one verify-script run, and failover to a second remote after a closed (1.0 s) or silent (14.8 s) first remote all passed. The keep-the-old-key decision held live: the server keeps the old key after an unanswered renegotiation, and when it retires the key the client recovers through its 60 s ping timeout, as the stock client does.
- **IPsec.** Against strongSwan 6.0.1, gateway and client CHILD and IKE rekeys passed with and without PFS, including a group mismatch. The lab found one client bug, fixed in PR #43: the CHILD rekey offer named only the IKE SA's group, so a gateway with another PFS group refused it. A known-answer test reproduces every key of a captured strongSwan rekey. When strongSwan rejects our rekey response it deletes both CHILD SAs (from its source, not reproduced live), so the client ends the tunnel and reconnects.
- **Profiles and CLI.** TOML profiles load both protocols with secrets in checked files or prompted; `vpn-client profiles import` converts `.ovpn` files, and after the security review reads referenced files only from directly beside the `.ovpn`. `connect`, `status`, `disconnect` and `proxy` ran live for both protocols with a prompted password through a pty, and the password reached no log, status output or error.
- **Security review.** Two independent reviewers found no Critical, High or open Medium issue. One Medium and five Low findings were fixed with tests (PRs #46 and #47); the rest are recorded as known limits or accepted risks in [SECURITY_MODEL](../SECURITY_MODEL.md) and [security-review-scope](../security-review-scope.md).
- **Deviations from the decision.** The reauthentication message reads `run vpn-client connect --profile <name>`, because the CLI requires `--profile`. A kept password answers only a prompt with the same label. On Windows, a prompt abandoned when the CLI exits leaves the console mode as `rpassword` set it.


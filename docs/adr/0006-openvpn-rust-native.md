# ADR 0006: OpenVPN as a Rust-native engine

## Status

Accepted, 2026-12-08 (proposed the same day; see [Result](#result-2026-12-08))

The status moves to Accepted when the prototype completes a handshake and one verified TCP echo against a stock OpenVPN 2.6 server, or this ADR records the stop reason. Either result is added to this ADR as an amendment; the decision and its alternatives are not rewritten.

## Context

The roadmap asks whether and how to support OpenVPN, comparing a Rust-native implementation with FFI to an existing library, with decrypted IP packets delivered to the packet channel of [ADR 0004](0004-engine-contract.md) and no TUN device ([ROADMAP](../ROADMAP.md)). Two research records collected the evidence on 2026-12-07: the [Rust-native path](../../plans/reports/researcher-261207-2324-openvpn-rust-native.md) and the [FFI, licensing and lab path](../../plans/reports/researcher-261207-2324-openvpn-ffi-and-lab.md). The scope and acceptance criteria of the prototype are in the [OpenVPN feasibility plan](../../plans/261208-0741-m2-openvpn-feasibility/plan.md).

- No OpenVPN client crate can be adopted as a dependency. The only client crate on crates.io, [`openvpn-connect`](https://crates.io/crates/openvpn-connect), is an MPL-2.0 wrapper around the C++ OpenVPN 3 Core. The pure-Rust client in [Omnitun](https://github.com/GarageDeveloper/omnitun) (`crates/vpn-openvpn`, Apache-2.0) is unpublished and coupled to Omnitun's own crates, and this repository copies no Omnitun code ([omnitun.md](../research/omnitun.md)).
- The protocol surface a client needs against a stock 2.6 server is specified by the work-in-progress wire protocol draft in [OpenVPN/openvpn-rfc](https://github.com/OpenVPN/openvpn-rfc) and by the [OpenVPN 2.6 sources](https://github.com/OpenVPN/openvpn/tree/release/2.6). OpenVPN exports data-channel keys with the RFC 5705 label `EXPORTER-OpenVPN-datakeys` and no context (`src/openvpn/ssl_openssl.c`), uses a default replay window of 64 packets (`src/openvpn/packet_id.h`), defaults to `reneg-sec 3600` (`src/openvpn/options.c`), and defaults to `allow-compression no` (`Changes.rst`).
- rustls 0.23 (`Apache-2.0 OR ISC OR MIT`) is sans-IO, so TLS records can travel inside OpenVPN control packets, and it can export keying material. ring 0.17.14 (`Apache-2.0 AND ISC`) is already in `Cargo.lock` through boringtun and provides AES-GCM with a detached tag, which the OpenVPN AEAD packet layout needs. Both licenses pass the allow list in [`deny.toml`](../../deny.toml), which checks all features.

## Decision

- Implement OpenVPN as a new engine crate, `vpn-openvpn`, written in Rust against the wire protocol draft and the 2.6 sources.
- TLS uses rustls 0.23 with `default-features = false`, the ring crypto provider and the `tls12` feature. The data channel uses ring 0.17 for AEAD. The default aws-lc-rs provider is not used.
- The engine is compiled only with a new, non-default `openvpn` cargo feature of `vpn-client-rs` while it is experimental.
- `deny.toml` is unchanged; no new license or license exception is added.
- The prototype implements this envelope and nothing more:
  - UDP transport only.
  - Client certificate authentication against a profile CA.
  - TLS 1.3, and TLS 1.2 only with the Extended Master Secret extension. A TLS 1.2 server that does not negotiate EMS is refused, because without EMS the TLS 1.2 exporter is not bound to the full handshake (RFC 7627).
  - Data-channel keys from TLS keying material export (TLS-EKM) only. The client aborts the connect when the server does not agree to EKM.
  - AES-256-GCM as the only data-channel cipher.
  - `DATA_V2` packets with the pushed peer-id. (Amended 2026-12: `DATA_V1` when the server pushes none; same cipher, keys and replay window.)
  - A 64-packet replay window.
  - `ping` keepalives and `ping-restart` detection.
  - Compression is refused: any pushed `comp-lzo` or `compress` option fails the connect.
- Refusals by the server or by this client's policy (for example `AUTH_FAILED`, no shared cipher, no EKM, missing EMS, a compression push) are terminal. They are reported as a new `VpnError::Rejected` variant, which the session does not retry. Retrying cannot change the outcome, and today the session retries every connect error except cancellation (`crates/vpn-core/src/session.rs`).

## Consequences

- The server certificate verifier is hand-written and security-critical. OpenVPN server certificates do not carry the server's hostname, so the verifier chains the certificate to the profile CA, enforces the serverAuth extended key usage by default and performs no hostname check. Without the EKU check, any client certificate issued by the same CA could impersonate the server. The verifier goes on the independent security review list of the hardening milestone ([ROADMAP](../ROADMAP.md), [SECURITY_MODEL](../SECURITY_MODEL.md)).
- Some servers cannot connect:
  - servers that allow only non-ECDHE TLS suites, because the client offers only ECDHE key exchange;
  - servers without TLS-EKM support; the research places that boundary at OpenVPN 2.5, which it did not verify;
  - TLS 1.2 servers that do not negotiate EMS;
  - servers whose configuration pushes compression in any form.
- Without tls-auth or tls-crypt, control packets are not authenticated before TLS processes them. An on-path or spoofing attacker can tear down the tunnel with forged control packets. The client limits this to denial of service by pinning the session ids, but it cannot prevent it.
- Without renegotiation, the tunnel ends when the server's `reneg-sec` expires, which is one hour by default. Long-lived sessions need renegotiation in production.
- Key zeroization is partial. The EKM output buffer and the client private key loaded from configuration are zeroized on drop; copies held inside rustls and ring are not. This is the same limit that `crates/vpn-wireguard/src/keys.rs` states for boringtun.
- The prototype adds rustls and its dependencies to builds that enable `openvpn`, but no new C toolchain; ring already builds in CI for WireGuard.
- These are production follow-ups and not part of the prototype: TCP transport; tls-auth and tls-crypt; the TLS 1.0 PRF key derivation with MD5; renegotiation with `SOFT_RESET_V1`; username/password and challenge authentication; `.ovpn` and TOML profile loading; CLI support; session rebinding for OpenVPN; IPv6 inner traffic; ChaCha20-Poly1305 and other ciphers; Mode B.
- Stop conditions: work stops and the reason is recorded in this ADR, which the roadmap accepts as "a documented reason to stop", if:
  - rustls cannot export keying material that the server accepts;
  - the stock server rejects a client that follows the wire draft after the server has passed an oracle check with a stock `openvpn` client, and the cause cannot be isolated within the prototype budget;
  - the lab cannot host the server.

## Alternatives considered

License statements below are a reading of license text, not legal advice. The decision does not depend on them, because the chosen path adds no license.

- OpenVPN 3 Core through FFI, under its MPL-2.0 option. The core is a library and its external TUN factory hands decrypted IP packets to the host on Linux, macOS and Windows (`openvpn/client/cliopt.hpp`, `openvpn/tun/client/tunbase.hpp` in [OpenVPN/openvpn3](https://github.com/OpenVPN/openvpn3)). Its license is `MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception` (`LICENSE.md`, [COPYRIGHT.md](https://github.com/OpenVPN/openvpn3/blob/master/COPYRIGHT.md)). Reading of license text, not legal advice: MPL-2.0 §3.3 lets the combined work keep our license. Not chosen because it needs crate-scoped cargo-deny exceptions for MPL-2.0 and for asio's BSL-1.0, a C++17, CMake and asio toolchain in CI on all three operating systems, and an in-process C++ surface with a blocking, single-threaded `connect()` per session.
- The `openvpn-connect` crate ([crates.io](https://crates.io/crates/openvpn-connect)). It packages the FFI route above under MPL-2.0. Not chosen because of the same license exception, a single publisher, no repository link in its metadata, a patched core and a crypto backend that upstream does not test.
- A stock `openvpn` 2.7 binary run as a subprocess with `--dev-node unix:<helper>`, which passes IP packets over an `AF_UNIX` datagram socketpair without root (`src/openvpn/tun_afunix.c`, `doc/man-sections/vpn-network-options.rst` in [OpenVPN/openvpn](https://github.com/OpenVPN/openvpn)). Reading of license text, not legal advice: a separate process is generally mere aggregation under the GPL ([FSF GPL FAQ](https://www.gnu.org/licenses/gpl-faq.html#MereAggregation)), so no OpenVPN license reaches our crate. Not chosen because the mode does not exist on Windows, requires OpenVPN 2.7.0 or newer on every host (2.6 lacks it), and adds child-process lifecycle and orphan handling to every session.
- OpenVPN 2.x linked into the process. It is GPL-2.0 (`COPYING` in [OpenVPN/openvpn](https://github.com/OpenVPN/openvpn)) and a daemon without an embeddable API. Reading of license text, not legal advice: linking would make the combined binary GPL-2.0. Not chosen.
- OpenVPN 3 Core under its AGPL-3.0 option. Reading of license text, not legal advice: every application that embeds this crate would become subject to the AGPL. Not chosen.
- Depending on an existing Rust protocol crate such as [`corevpn-protocol`](https://github.com/quinnjr/corevpn). It is written for a server and may pass a non-empty EKM context where OpenVPN passes none, which the research read in the source but did not test. Not chosen; the remaining Rust repositories are reference reading only ([Rust-native research](../../plans/reports/researcher-261207-2324-openvpn-rust-native.md)).

## Result (2026-12-08)

Amendment recorded after the prototype ran; the sections above are unchanged.

**Proven.** Against a stock OpenVPN 2.6.23 server in Docker, one `VpnClient` session with a single connect attempt completed reset, TLS 1.3, key method 2 and the push, derived its data keys with TLS-EKM, and echoed a TCP marker byte for byte through the unchanged netstack; disconnect sent the exit notification the server logged. Against the same server limited to TLS 1.2, the handshake (Extended Master Secret required) and an ICMP round trip through the tunnel also passed, so EKM-derived keys match OpenSSL's on both TLS versions. The server log showed no data-channel authentication, decryption or replay errors. Offline tests cover the wire format, session binding, reliability, the server certificate verifier including handshake signatures and missing EMS, push refusals (including the push captured from a stock server configured with `compress stub-v2`), the replay window and the driver timers. Evidence: [OpenVPN M2 interop report](../reports/interop-openvpn-m2-2026-12.md).

**Not proven.** Known-answer vectors: the `verb 7` server log prints neither the EKM output nor the AEAD implicit IVs, so the live runs are the only independent evidence for key derivation and packet format. Interop with servers other than 2.6.23, macOS and Windows live runs, bulk or lossy live traffic, and a pushed `tun-mtu` were not exercised. Every limitation and non-goal listed under Consequences still applies.

**Effort.** The prototype took one working session on 2026-12-08, against the research estimate of 7–10 engineer-days. The crate has about 2,200 lines of non-test code including doc comments, above the 1,200–1,600 estimate, plus about 2,100 lines of tests and test harness. The estimate was for one engineer without tooling assistance; this session was AI-assisted, so the two figures are not directly comparable.

**Defect found live.** The first full run showed that a session which retires its netstack before cancelling the tunnel skipped the exit notification; the driver now notifies on both shutdown paths.

**Recommendation for production.** Continue on this path. The production milestone should, in order: add renegotiation (`SOFT_RESET_V1`, key ids 1–7) so tunnels outlive `reneg-sec`; add tls-crypt and tls-auth to authenticate control packets; add the remaining data-channel ciphers; add TCP transport, `auth-user-pass` and `.ovpn` profile loading; fuzz the wire, push and key method parsers; and put the server certificate verifier on the security review list.

## Amendment, 2026-12-11: production follow-ups

[ADR 0011](0011-production-openvpn-and-ipsec.md) takes up these follow-ups in M7: renegotiation, tls-crypt and tls-auth, `auth-user-pass` with `auth-token`, an optional client certificate, several remotes, TOML profiles with an `.ovpn` importer, CLI support and session rebinding. The decisions above stay as the record of the prototype.

## Amendment, 2026-12-21: two legacy opt-ins

The defaults above are unchanged: TLS 1.2 only with the Extended Master Secret, and data keys only from TLS-EKM. [ADR 0013](0013-secure-by-default-compatibility-by-opt-in.md) adds two exceptions, each allowed per connection and separately, because they are different weaknesses:

- `openvpn-tls12-without-ems` accepts a TLS 1.2 handshake without the Extended Master Secret (RFC 7627). Certificate verification, the ECDHE requirement and the cipher suites do not change.
- `openvpn-tls1-prf-data-keys` accepts data keys from the TLS 1.0 PRF over the key method 2 random values when the server does not offer TLS-EKM. With a server that offers TLS-EKM, the client still uses it, also when the other opt-in let a handshake without EMS through; [ADR 0013](0013-secure-by-default-compatibility-by-opt-in.md#tls-ekm-without-the-extended-master-secret) gives the reasons.

RouterOS 7.24.8 needs both. Allowing one does not allow the other, neither is tried as a fallback, and the session reports each one it used as a `SecurityWarning`.

## Amendment, 2026-12-22: TCP transport

- A remote written `tcp://host:port` uses openvpn's TCP framing: a 16-bit length before each packet. Plain `host:port` stays UDP. The client never changes the transport by itself; a list of remotes may hold both.
- Only `crates/vpn-openvpn/src/link.rs` knows the transport. The control channel, TLS, key derivation, data channel and renegotiation are the same code, except that the options string names TCP and that no exit notification is sent, because the end of the connection says it.
- Unsent bytes are bounded. Above 64 KiB the driver stops taking packets from the tunnel's stack, whose TCP then slows down; control packets still pass, up to 256 KiB. A length of zero or above the buffer ends the connection.
- A tunnel over TCP carries TCP inside TCP. On a lossy path both retransmit, so UDP stays the recommendation.
- RouterOS sends its reset before it acknowledges the client's. Over UDP the client waited for the retransmission; over TCP there is none. The client keeps one such reset and uses it only after an acknowledgement has proven the session.

Data keys are renegotiated at 7/8 of 2^36 AES blocks and packets and never used beyond that number; a key that failed to authenticate 2^36 packets ends the tunnel. Both directions count. A server certificate that fails validation is a final refusal, no longer a retryable error. An alert that refuses the client's certificate is final once it is authenticated; before that it is an `AuthenticationFailed`, and an alert that comes before the server's first TLS message is an ordinary failed attempt, because the server cannot have seen the certificate.

## Amendment, 2026-12-28: full tunnel

A pushed `redirect-gateway` was refused, because only pushed routes reached the tunnel and all other traffic would have been lost without an error. It now adds the route `0.0.0.0/0` to the session.

- When the server pushes it, it needs no opt-in. The server could already push any route, also `route 0.0.0.0 0.0.0.0`, and only traffic that the application sends through the session is concerned. The host's routes, DNS and other programs are not.
- Nothing goes around the tunnel. The flags about a host (`def1`, `local`, `bypass-dhcp`, `block-local` and so on) mean nothing here, and a `route ... net_gateway` that a stock client sends outside goes through the tunnel.
- `!ipv4` leaves the default route out. `ipv6` is ignored, because the tunnel carries only IPv4; an IPv6 destination fails.
- As with other routes, a reconnect that changes between split and full ends the session unless it accepts a new configuration.

## Amendment, 2026-12-30: full tunnel asked for by the client

A `.ovpn` file with `redirect-gateway` was refused, although many files have the line. `OpenVpnConfig::redirect_gateway`, the profile field of the same name and the importer now accept it.

- It adds the same route `0.0.0.0/0` as the pushed option, once, whoever asks for it. It is off by default.
- The client's own setting wins over a pushed `redirect-gateway !ipv4`. In a file, `!ipv4` is refused, because the tunnel carries only IPv4, and an unknown flag is refused too. `ipv6` is ignored with a warning.
- A file from someone else can turn it on. That gives the server nothing new: it could push the same route.

## Amendment, 2026-12-30: IPv6 inside the tunnel

The tunnel ignored every IPv6 option of the push. It now carries IPv6 beside IPv4 when the server assigns an address with `ifconfig-ipv6`.

- It needs no setting, like the stock client. The server decides the routes for IPv4 too, and only traffic that the application sends through the session is concerned.
- `route-ipv6`, `dhcp-option DNS` with an IPv6 address, `dhcp-option DNS6` and `redirect-gateway ipv6` are taken. Without an assigned IPv6 address they are left out with a warning.
- Malformed values refuse the connect. So does an assigned address that is not a host: unspecified, loopback, multicast, link-local or IPv4-mapped.
- Below an MTU of 1280 (RFC 8200) IPv6 is left out with a warning, and IPv4 goes on.
- `redirect_gateway` still means IPv4 only, as it was documented. `redirect_gateway_ipv6` is the setting for IPv6, off by default. The importer sets it for the flag `ipv6`, and accepts `!ipv4`.
- An IPv4 address stays required. A server that assigns only IPv6 is refused.

# OpenVPN in Rust: native implementation path (M2 research)

Date: 2026-12-07. Scope: Rust-native path only (the FFI path is touched only where a Rust crate turned out to be FFI). Read-only research; no code changed.

## Bottom line

1. **No crate can be adopted as a dependency.** Only one OpenVPN client crate is on crates.io (`openvpn-connect`), and it wraps the C++ OpenVPN 3 Core and is licensed MPL-2.0, which `deny.toml` does not allow. The best pure-Rust client, Omnitun's `vpn-openvpn` (Apache-2.0), is not published and is tied to Omnitun's own `vpn-core`/`vpn-tls` crates. Use it as a reference only.
2. **A native client is feasible and small.** Omnitun's client is 2,750 lines including tests. It covers UDP and TCP, tls-auth, tls-crypt, AES-GCM, ChaCha20-Poly1305, EKM and PRF key derivation, and renegotiation. Its README says it passes 19 server scenarios against OpenVPN 2.6.20 [UNVERIFIED: claim read from the README; tests not run]. Its stack is rustls with the ring provider, plus RustCrypto `hmac`/`md-5`/`sha1`. Every license in that stack is on our allow list, and `ring` 0.17.14 is already in our `Cargo.lock`.
3. **Recommendation, ranked:**
   1. Write our own client against the OpenVPN wire-protocol draft and the 2.6 sources, using Omnitun's design as a guide.
   2. Use FFI to OpenVPN 3 Core through `openvpn-connect`. This needs an MPL-2.0 license exception and a C++17/CMake/libclang toolchain on all three OSes.
   3. Depend on `corevpn-protocol`. It is server-oriented and may contain an EKM context bug (see the table).

   The ADR should weigh option 1 against the FFI findings.
4. **Effort:** about 1,200–1,600 lines and roughly 1.5–2 engineer-weeks for the M2 prototype. Production-grade work is roughly 6–9 more weeks. The main risk is unverified interop corners, not cryptography.

## 1. Existing Rust crates and repos

| Candidate | License | Maturity | tls-auth / tls-crypt | AEAD data | P_DATA_V2 | Packet I/O without TUN | Verdict |
|---|---|---|---|---|---|---|---|
| `openvpn-connect` 0.1.2 (crates.io, publisher `richerfu`, created 2026-07-31, 1,133 downloads, no repository URL) | **MPL-2.0** (the bundled OpenVPN 3 is AGPL-3.0 or MPL-2.0) | 7.5k lines of safe wrapper code over `openvpn-connect-sys`. The sys crate builds OpenVPN 3 Core 3.11.7 and Asio from source and needs C++17, CMake, libclang and LZ4. | Yes, inherited from OpenVPN 3 Core | Yes (Core) | Yes (Core) | **Yes.** The `external-tun` feature exposes the `ExternalTun` trait, which transfers complete IP packets (`src/external_tun.rs`). | This is the **FFI path, not a native one.** It cannot be a dependency without a `deny.toml` exception. Notably, its README says TLS and crypto are backed by rustls and RustCrypto, not OpenSSL. |
| Omnitun `crates/vpn-openvpn` ([GarageDeveloper/omnitun](https://github.com/GarageDeveloper/omnitun), created 2026-10-27, 3 stars) | Apache-2.0 (workspace: MIT OR Apache-2.0) | 2,750 lines over 9 modules (`wire`, `reliable`, `tls`, `control`, `crypto`, `options`, `session`, `link`). Has a Docker interop bench (`interop/openvpn/`, 19 server configs) and was last touched 2026-10-30. | Both (`crypto.rs` `Wrap`); no tls-crypt-v2 | AES-128/256-GCM and ChaCha20-Poly1305 via `ring::aead` | Yes (`wire.rs` `DATA_V2 = 9`) | Yes. The engine exchanges packets over `PacketIo`, a channel; the daemon owns the TUN device. | **Learn from it; do not depend on it.** It is not on crates.io and is coupled to Omnitun's `vpn_core::{OpenVpnProfile, PacketIo, Prompter}` and `vpn_tls`. Our repo's stated policy is that no Omnitun code is copied (`docs/research/omnitun.md`). |
| `corevpn-protocol` 0.6.0 ([quinnjr/corevpn](https://github.com/quinnjr/corevpn)) | MIT OR Apache-2.0 | 3,302 lines. Written for a server; has `new_client` and `create_hard_reset_client` helpers. Depends on `corevpn-core`, `corevpn-crypto` and `tokio-rustls`. | tls-auth yes; tls-crypt not found by grep | Yes (`data.rs`) | Yes | Sans-I/O-ish; no TUN in the protocol crate | **Not recommended as a dependency.** `control.rs:410` says random1 is "used as EKM context", but OpenVPN exports with no context (`ssl_openssl.c:168`, `SSL_export_keying_material(..., NULL, 0, 0)`). That is a likely client interop bug [UNVERIFIED: not tested]. |
| [mfil/oxide-vpn](https://github.com/mfil/oxide-vpn) | MIT | 12 files, 0 stars. Its README says it is "very far from being ready" and Linux only. | [UNVERIFIED] | Requires the **aead-epoch** data format | n/a | No; it uses a TUN device | It cannot talk to a stock 2.6 server because the epoch format is a newer extension (IV_PROTO bit 10). Learn only. |
| [oltur/just-another-vpn-server](https://github.com/oltur/just-another-vpn-server) | MIT | A server binary; its README says it was verified against a stock OpenVPN 2.6.14 client | Both | AES-256-GCM | Yes | No (`tun_dev.rs`) | Useful as a second reading of the server side (`prf.rs`, `tls_crypt.rs`, `replay.rs`). Not a dependency. |
| `openvpn-parser` 0.6.0 (rusticata) | MIT/Apache-2.0 | Passive parser, last released 2021 | n/a | n/a | n/a | n/a | Could serve as a fuzz or test oracle at most. |
| wyvpn, tunray, WarrenVPN, others from `gh search repos "openvpn client" --language=rust` | various | Front ends that drive the `openvpn` binary (for example wyvpn's `apps/daemon/src/openvpn/binary.rs`) | n/a | n/a | n/a | n/a | Not relevant. |

Sources: crates.io API (`/api/v1/crates/{openvpn-connect,corevpn-protocol,vpn-openvpn}`); crate tarballs read under the scratchpad; the GitHub API trees for the repos above; `gh search code "P_DATA_V2" --language=rust`; OpenVPN 3 license from [openvpn3 COPYRIGHT.md](https://github.com/OpenVPN/openvpn3/blob/master/COPYRIGHT.md).

## 2. Minimum protocol surface for a stock OpenVPN 2.6 server

The primary references are listed below. The 2.6 source files were fetched from `release/2.6` at https://github.com/OpenVPN/openvpn/tree/release/2.6.

- The wire protocol draft `draft-openvpntech-openvpn-wire-protocol-01` ([OpenVPN/openvpn-rfc](https://github.com/OpenVPN/openvpn-rfc), `openvpn-wire-protocol.xml`, marked "work in progress").
- The 2.6 sources `src/openvpn/{ssl_pkt.h,ssl.c,ssl_openssl.c,ssl_backend.h,ping.c,packet_id.h,comp.h,options.c}`.
- The man pages `doc/man-sections/{cipher-negotiation,tls-options}.rst`, the release notes in `Changes.rst`, and the developer notes in `doc/doxygen/doc_*.h`.

| Area | Prototype needs | Source |
|---|---|---|
| Transport | **UDP**: one OpenVPN packet per datagram. **TCP** adds a 2-byte length prefix (`pkt_len`). Use UDP for the prototype; TCP is cheap to add later. | draft §"TCP and UDP transport modes", §"Field: pkt_len" |
| Opcodes | 7 `HARD_RESET_CLIENT_V2` (send), 8 `HARD_RESET_SERVER_V2` (receive), 4 `CONTROL_V1`, 5 `ACK_V1`, 9 `DATA_V2` (and accept 6 `DATA_V1`). 3 `SOFT_RESET_V1` is needed only for renegotiation. Opcode 10 (`CLIENT_V3`) and opcode 11 are used **only with tls-crypt-v2**. The header byte is `opcode<<3 \| key_id`. | `ssl_pkt.h:38-65`; draft §"Control Channel OPCODEs" |
| Control header | `session_id`(8), `ack_len`(1), `acks`(4·n), the peer `session_id`(8) if n>0, `message_id`(4) (absent in an ACK), then the payload. With tls-auth or tls-crypt, the HMAC or encryption fields and `replay_packet_id` + time are added. | draft §"Control channel wire packet structure"; Omnitun `wire.rs` |
| Reliability | Numbered messages, retransmit with backoff over UDP, in-order delivery, piggybacked ACKs. Omnitun uses a send window of 6, a receive window of 12, and a 2 s → 16 s timeout; it also notes that SoftEther reads at most 4 ACKs. | draft §"Acknowledgements"; Omnitun `reliable.rs`; `doc_reliable.h` |
| TLS | rustls is **sans-I/O**: `ClientConnection::read_tls`/`write_tls`/`process_new_packets` take any `io::Read`/`io::Write`, so TLS records ride inside the reliable `CONTROL_V1` payloads (Omnitun `control.rs:227-261`). The 2.6 default `tls-version-min` is **1.2** (`options.c:3619-3622`; `tls-options.rst:565`). TLS 1.3 is used when both sides support it. Session resumption must be off, since every key negotiation authenticates in full (Omnitun `tls.rs`). | rustls docs [UNVERIFIED: not re-read; usage seen in two codebases]; OpenVPN sources |
| Certificate checks | A custom `ServerCertVerifier` is required. OpenVPN server certificates do not carry the server's hostname, so chain-verify against the profile CA, check `remote-cert-tls server` (EKU serverAuth), and optionally `verify-x509-name`. Client cert auth uses `with_client_auth_cert` / a resolver. TLS 1.2 in rustls offers ECDHE AEAD suites only; servers limited to RSA key exchange or DHE fail [UNVERIFIED for real-world configs]. | Omnitun `tls.rs` |
| Key method 2 | The client sends `u32 0`, `u8 2`, `key_random[48]`, `random1[32]`, `random2[32]`, then length-prefixed null-terminated strings: options (OCC), username, password, peer-info. The server replies with the same layout but no key_random. | draft §"Key exchange message"; Omnitun `control.rs:312-350` |
| Peer-info | **MUST** contain `IV_CIPHERS` and `IV_PROTO`. Set bits 1 (DATA_V2/peer-id), 2 (push without request), 3 (TLS key export) and optionally 7 and 8. Also `IV_VER`, `IV_PLAT`, `IV_TCPNL=1`, and the stub flags `IV_LZO_STUB`/`IV_COMP_STUB`/`IV_COMP_STUBv2`. | draft §"Peerinfo"; `ssl.c:2102-2151` |
| Key derivation | **Preferred: TLS-EKM**, RFC 5705 export, label `EXPORTER-OpenVPN-datakeys`, **no context**, 256 bytes (`ssl_backend.h`; `ssl_openssl.c:168`). It is used when the server pushes `key-derivation tls-ekm` or `protocol-flags ... tls-ekm`. **Fallback: the TLS 1.0 PRF** (P_MD5 ⊕ P_SHA1) with seeds "OpenVPN master secret" and "OpenVPN key expansion", which needs MD5. The prototype can require EKM and abort otherwise, which the draft explicitly allows. rustls provides `export_keying_material(out, label, None)`. | draft §"Data channel key generation", §"OpenVPN data channel PRF" |
| Key block | 256 bytes = 2 × {cipher 64, hmac 64}, split client→server and server→client. For AEAD, the first 8 bytes of each HMAC part are the **implicit IV**. | draft §"OpenVPN Key", §"AEAD encrypted data channel packet"; Omnitun `crypto.rs:14-20,140-200` |
| Push | After the key exchange, send the control message `PUSH_REQUEST` (null-terminated text in TLS plaintext), repeated until a reply arrives. Parse `PUSH_REPLY,` options: `ifconfig` (subnet vs net30 topology), `route`, `route-gateway`, `dhcp-option DNS/DOMAIN`, `peer-id`, `cipher`, `ping`, `ping-restart`, `key-derivation`/`protocol-flags`, `comp-lzo`/`compress`, `topology`, `tun-mtu`, and `push-continuation 2` (multi-message replies). Also handle `AUTH_FAILED`, `RESTART` and `HALT`. | draft §PUSH_REQUEST/PUSH_REPLY; Omnitun `options.rs` |
| NCP | The server picks the first cipher in its `data-ciphers` list that also appears in the client's `IV_CIPHERS`. The 2.6 default is `AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305` and the chosen cipher is pushed as `cipher X`. With no common cipher the server answers `AUTH_FAILED,...no shared cipher`. | `cipher-negotiation.rst`; `options.c:3530` |
| AEAD data packet | Layout: `[op<<3\|kid][peer_id:24][packet_id:32][tag:16][ciphertext]`. Nonce = `packet_id(4) ‖ implicit_iv(8)`. AAD for V2 = opcode/key_id/peer_id ‖ packet_id; AAD for V1 = packet_id. The tag is always 16 bytes. **The tag sits before the ciphertext**, so ring's `open_in_place_separate_tag` / `seal_in_place_separate_tag` are needed. | draft §"AEAD encrypted data channel packet" |
| Replay | Sliding window. The 2.6 defaults are **64 packets / 15 s** (`packet_id.h:100,109`). The outgoing packet_id must never wrap; renegotiate before 2^32. | draft §"Replay protection" |
| Keepalive | A data-channel payload equal to the 16-byte magic `2a 18 7b f3 64 1e b4 cb 07 ed 2d 0a 98 1f c7 48` is a ping (`ping.c:42-45`). Send one when idle for `ping` seconds; restart the tunnel after `ping-restart` seconds of silence. | `ping.c`; Omnitun `session.rs:20,409-420` |
| Renegotiation | The server default is `reneg-sec 3600` (`options.c:878`). A new TLS session runs on key_id+1, which wraps 7→1 and never returns to 0; it starts with `SOFT_RESET_V1`. The old key stays valid for `transition-window`. **A prototype can skip this**; production cannot. | draft §CONTROL_SOFT_RESET_V1; Omnitun `control.rs:147-160` |
| tls-crypt v1 | An optional wrapper: AES-256-CTR + HMAC-SHA256 SIV-style, with a pre-shared 2048-bit key. The `aes` and `ctr` crates are needed (ring has no raw CTR). tls-auth is HMAC with key-direction. | draft §"Encrypting control channel packets"; Omnitun `crypto.rs:299-490` |
| Compression | 2.6 defaults `allow-compression no` (`Changes.rst:1555-1559`). Servers may still push `comp-lzo no` or `compress stub-v2`, which change the **framing**: LZO uses a no-compress byte `0xFA` before the IP packet, and v2 has its own swap/escape rules (`comp.h:46-58,104`). Keep the framing, never compress, drop compressed packets (VORACLE), and refuse `compress lz4`/`lzo` with real algorithms. | `comp.h`; Omnitun `session.rs:342-380`, `options.rs:140-147` |

Mapping to our contract (ADR 0004): after decrypting and stripping the compression framing, each packet is an IP packet. It goes as `Bytes` into `NetstackPackets`. `TunnelConfig` is filled from `ifconfig`, `route`, `dhcp-option DNS` and `tun-mtu`. The driver task owns the UDP socket, the reliable layer, the key states and the timers. No TUN device is involved, which matches how Omnitun's `PacketIo` works.

## 3. Crypto crates and their build impact

| Need | Crate | License | Already in our tree? | Notes |
|---|---|---|---|---|
| TLS 1.2/1.3, client auth, EKM | `rustls` 0.23.x | Apache-2.0 OR ISC OR MIT | No | Use `default-features = false, features = ["ring","std","tls12","logging"]`. The default `aws-lc-rs` provider pulls in `aws-lc-sys`, which needs CMake, a C compiler and NASM on Windows [UNVERIFIED for 0.47], and has a long compound license expression; avoid it. |
| Certificate path validation | `rustls-webpki` 0.103 | ISC | No | Used by the custom verifier; `x509-parser` (MIT/Apache) is only needed for EKU and name checks. |
| AEAD (AES-GCM, ChaCha20-Poly1305), HMAC-SHA256/512 | `ring` 0.17.14 | Apache-2.0 AND ISC | **Yes** (via boringtun) | No new native build; ring's C and assembly already build in our CI. |
| tls-crypt AES-256-CTR | `aes` 0.8 + `ctr` 0.9 | MIT OR Apache-2.0 | No | Only needed when tls-crypt is in scope. |
| PRF fallback | `hmac` 0.12.1 (present) + `md-5` + `sha1` | MIT OR Apache-2.0 | `hmac` yes | Only needed for servers without EKM support (older than 2.5 [UNVERIFIED version cut]). Skip in the prototype. |
| PEM parsing | `rustls-pki-types` `PemObject` | MIT OR Apache-2.0 | No | Bundled with rustls 0.23; `rustls-pemfile` is no longer needed. |

All of these pass `deny.toml`'s allow list (`MIT, Apache-2.0, BSD-2/3, ISC, 0BSD, Unicode-3.0, Zlib`). The `ring` license "Apache-2.0 AND ISC" already passes today. Compile time grows mostly from rustls (pure Rust), with no new C toolchain requirement. `chacha20poly1305` 0.10.1 is already in the lock file via boringtun, so the RustCrypto AEAD crates are an alternative to `ring::aead`. Pick one AEAD backend, not both.

## 4. Effort and risks

The estimates are for one engineer familiar with this codebase. They are based on Omnitun's per-module line counts plus our existing engine scaffolding and are [UNVERIFIED] as forecasts.

| Deliverable | Contents | Size | Effort |
|---|---|---|---|
| **M2 prototype** | UDP transport, reliable layer, rustls with cert auth, key method 2, EKM only, PUSH parsing (ifconfig, route, DNS, peer-id, cipher), AES-256-GCM DATA_V2, replay window, ping, keep compression framing but refuse compression, Docker `openvpn` 2.6 server, one TCP echo through smoltcp | ~1,200–1,600 LoC + Docker bench | **7–10 days** |
| **Production-grade** | Adds TCP, ChaCha20 and AES-128, renegotiation and key transition, tls-auth and tls-crypt, the PRF fallback, `auth-user-pass` and CRV1 challenges, auth-token, `push-continuation`, net30, IPv6 `ifconfig-ipv6`/`route-ipv6`, `AUTH_FAILED`/`RESTART`/`HALT` handling, `.ovpn` profile parsing, fuzzing of the parsers, an interop matrix like Omnitun's 19 scenarios | ~3,500–5,000 LoC | **+6–9 weeks** |

Main risks:

1. **Interop corners not in the draft.** The draft is marked work-in-progress. Real servers include SoftEther, which reads at most 4 ACKs, Access Server, and old 2.4 servers without EKM. Mitigation: a Docker matrix, and cross-checking against Omnitun's bench configs.
2. **Compression pushes.** `comp-lzo` (even `comp-lzo no`) and `compress stub-v2` change the data framing. Getting the framing wrong breaks every packet silently. Real compression must be refused, both for VORACLE and because 2.6 defaults to `allow-compression no`.
3. **Certificate verification is hand-written.** Because webpki's hostname check cannot be used, a custom verifier is security-critical code. It needs EKU enforcement on by default; otherwise any client certificate from the same CA can impersonate the server (Omnitun `lib.rs` doc comment). This must be in the M5 security review.
4. **TLS compatibility of rustls.** There are no TLS 1.0/1.1, no CBC suites and no static-RSA or FFDHE key exchange in TLS 1.2 [UNVERIFIED: FFDHE status in rustls 0.23]. Old servers with `tls-cipher` restricted to DHE fail. That is acceptable for "modern config" but needs documenting.
5. **Renegotiation timing.** A stall during key transition drops traffic. The bounded packet channel must not block the timers (ADR 0004 consequence).
6. **Rapid protocol evolution.** OpenVPN 2.7 adds epoch keys (IV_PROTO bit 10), `PUSH_UPDATE` (bit 12) and CONTROL_V2/AUX opcodes. These are opt-in extensions, so a 2.6-level client should keep working [UNVERIFIED against 2.7 servers].
7. **Packet_id exhaustion and AEAD usage limits.** With 32-bit IDs, the client must rekey before wrap. The draft's §"AEAD cipher usage limits" is a related constraint.

## Limitations of this research

- No code was compiled or run. Omnitun's interop pass, javs's interop claim and `corevpn-protocol`'s EKM behavior were read, not tested.
- The FFI path was not evaluated beyond `openvpn-connect`'s license, build requirements and external-TUN API. OpenVPN 2.x itself is GPL-2.0, so FFI to it is excluded.
- `openvpn-connect`'s upstream repository and its `openvpn-connect-sys` license were not located (crates.io has no repository URL).
- The rustls API claims rely on usage in two codebases, not on a fresh read of the rustls docs.

## Unresolved questions

1. Will the ADR allow an MPL-2.0 exception for the FFI comparison, or is FFI rejected on license alone? This is a user decision.
2. Should the prototype require TLS-EKM, which is simpler and rejects pre-2.5 servers, or include the PRF fallback with MD5 from day one?
3. Does the "OpenVPN server in Docker" exit criterion mean `kylemanna/openvpn`-style defaults with `comp-lzo`, or a minimal 2.6 config like Omnitun's `common.conf`? This decides whether compression framing is in the prototype.
4. Is TCP transport in scope for M2, or deferred?

Status: DONE_WITH_CONCERNS
Summary: No Rust OpenVPN client crate is adoptable as a dependency (openvpn-connect is MPL-2.0 FFI to OpenVPN 3; Omnitun's Apache-2.0 native client is unpublished and coupled to its own crates). A native rustls+ring client is feasible (~7–10 days for the M2 prototype, +6–9 weeks to production) and is the recommended path; interop claims of reference implementations are unverified by execution.

---
phase: 3
title: "Control channel"
status: completed
priority: P1
effort: 30h
dependencies: [1, 2]
---

# Phase 3: Control channel

## Goal

Create `vpn-openvpn` with a sans-I/O control channel that takes a UDP datagram stream from HARD_RESET through TLS, key method 2 and PUSH_REPLY to a validated tunnel description and 256 bytes of EKM key material, proven against the stock lab server, not only against itself.

## Context

- Protocol surface with citations: [Rust-native research §2](../reports/researcher-261207-2324-openvpn-rust-native.md). Primary references: `draft-openvpntech-openvpn-wire-protocol-01` and openvpn `release/2.6` `src/openvpn/{ssl_pkt.h,ssl.c,ssl_openssl.c,options.c}`.
- Omnitun's Apache-2.0 client is a design reference only; [omnitun.md](../../docs/research/omnitun.md) records that no Omnitun code is copied.
- Crate rules: [ADR 0001](../../docs/adr/0001-workspace-layout.md), [ADR 0005](../../docs/adr/0005-profiles-and-credentials.md) (secrets never in Debug, logs or errors; wrap with `secrecy`/`zeroize` like [`keys.rs`](../../crates/vpn-wireguard/src/keys.rs), including its partial-zeroization disclosure).
- `deny.toml` checks dev-dependencies with `all-features = true`.

## Files

- Create: `crates/vpn-openvpn/Cargo.toml`, `src/lib.rs`, `src/config.rs` (`OpenVpnConfig`: remote `SocketAddr`, CA PEM, client cert chain PEM, client key as secret, optional `verify_x509_name`, MTU default), `src/wire.rs`, `src/reliable.rs`, `src/tls.rs`, `src/control.rs`, `src/push.rs`, `tests/fixtures/` (sanitized PUSH_REPLY captures, known-answer vectors).
- Modify: root `Cargo.toml` (workspace member; `rustls` with `default-features = false, features = ["ring", "std", "tls12", "logging"]`, `rustls-webpki`; dev-dependency `rcgen = { default-features = false, features = ["ring", "pem"] }`), `Cargo.lock`.

## Tasks

<!-- Red team: verifier handshake signatures, session-id pinning, push secrets and bounds, non-self-referential evidence, EMS -->

- [x] `wire.rs`: encode/decode opcode/key_id byte, session ids, ACK arrays, message id, payload for `HARD_RESET_CLIENT_V2` (send), `HARD_RESET_SERVER_V2`, `CONTROL_V1`, `ACK_V1`, `SOFT_RESET_V1` (recognised only); reject unknown opcodes, truncated headers and ACK counts beyond the datagram. Unit tests with hand-built vectors from the draft layout.
- [x] Session binding: pin the server session id from the first valid `HARD_RESET_SERVER_V2`; silently drop (count, do not error) any later control packet whose remote session id differs or whose acknowledged local session id is not ours, a second `HARD_RESET_SERVER_V2`, and message ids outside the receive window. Tests for each.
- [x] `reliable.rs`: numbered sends, retransmit with exponential backoff (1 s initial during connect, capped so that the whole handshake fits the connect budget in phase 4), bounded send/receive windows, in-order delivery, duplicate suppression, piggybacked and standalone ACKs, at most 4 ACKs per packet. Deterministic tests with an injected clock: loss, reordering, duplication, window full.
- [x] `tls.rs`: rustls `ClientConfig` with the ring provider, TLS 1.2 and 1.3, resumption disabled, `require_ems = true`, client auth from the configured chain and key. Custom `ServerCertVerifier`: chain + EKU serverAuth via `webpki::EndEntityCert::verify_for_usage` against the configured CA only, no hostname check; optional CN match on the same DER after chain validation; `verify_tls12_signature`/`verify_tls13_signature` delegate to `rustls::crypto::verify_tls12_signature`/`verify_tls13_signature` with the provider's `signature_verification_algorithms`, and `supported_verify_schemes` returns the provider's schemes. Verifier tests take `now` as an input, never the wall clock.
- [x] Mandatory verifier tests (rcgen, ring only): valid server accepted; client-EKU cert as server rejected; no-EKU cert rejected; leaf with `CA:TRUE` rejected; other-CA cert rejected; expired cert rejected; CN mismatch rejected; valid certificate but handshake signed with a different key rejected on TLS 1.2 and on TLS 1.3; a TLS 1.2 server without EMS rejected.
- [x] `control.rs`: client state machine HardReset → TLS → KeyMethod2 → PushRequest → Established; key method 2 message with fresh randoms and peer-info containing `IV_VER`, `IV_PLAT`, `IV_PROTO` (DATA_V2, TLS key export; push-without-request is not advertised, so `PUSH_REQUEST` retries are the only trigger), `IV_CIPHERS=AES-256-GCM` <!-- Updated: Validation Session 1 - single cipher -->, `IV_TCPNL=1`, no compression stub flags. Cap reassembled control plaintext at 4 KiB per message and fail closed beyond it. `AUTH_FAILED`, `RESTART`, `HALT` map to the terminal `VpnError` variant added in phase 4, with the server reason sanitized (printable ASCII, at most 128 bytes). After TLS completes, export 256 bytes with label `EXPORTER-OpenVPN-datakeys` and context `None` (not `Some(&[])`), held in a zeroizing buffer.
- [x] `push.rs`: parse `PUSH_REPLY,` options `ifconfig` (subnet topology; net30 rejected), `route`, `route-gateway`, `topology`, `dhcp-option DNS`, `peer-id`, `cipher`, `ping`, `ping-restart`, `tun-mtu`, `key-derivation tls-ekm` / `protocol-flags … tls-ekm`. Unknown options log their name only, never arguments. Fail closed on: any `comp-lzo` or `compress`; a missing, duplicate or unoffered `cipher`; missing or duplicate `ifconfig` or `peer-id`; a non-contiguous netmask; `peer-id ≥ 2^24`; `ping` outside 1..=3600; `ping-restart ≤ ping`; missing EKM agreement; `push-continuation 2`. Table-driven tests including the phase 2 server's real reply and the captured `compress stub-v2` reply (the offline proof of compression refusal), plus a test that a pushed `auth-token` value never appears in captured log output.
- [x] Sans-I/O API (`handle_datagram(&[u8], now)`, `poll_transmit(now)`, `next_timeout()`) so phase 4's driver owns the socket and tests run without network.
- [x] Offline TLS-over-reliable test against an in-test rustls server over an in-memory lossy pipe, with one case forced to TLS 1.2; plus known-answer tests from phase 2's capture: EKM for the captured TLS 1.2 session matches OpenSSL's output (catches context `None` vs empty), and the key-block split (directions, implicit IV) matches.
- [x] Mandatory live smoke (ignored test, run by `run-m2.sh smoke`): reach `Established` against the lab server; the server log shows the session using `tls-ekm` and the prototype's peer-id; the parsed push options are printed sanitized.

## Verification

- `ak host gate --max-wait 0 -- cargo test -p vpn-openvpn`
- `ak host gate --max-wait 0 -- cargo clippy -p vpn-openvpn --all-targets -- -D warnings`
- `ak host gate --max-wait 0 -- cargo deny check` passes with no new exception, and `! cargo tree -e normal,dev -i aws-lc-sys` (no aws-lc in the graph).
- `bash scripts/interop/run-m2.sh smoke` with `VPNRS_VM` set.

## Risk

- If the live smoke fails at TLS or EKM and the oracle passes, compare against the oracle's server log; an incompatibility that cannot be isolated within this phase triggers the plan's stop condition.
- The verifier is security-critical; its negative tests are mandatory.

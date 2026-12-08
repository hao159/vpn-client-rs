# OpenVPN M2 interop evidence (2026-12)

Date: 2026-12-08. Decision: [ADR 0006](../adr/0006-openvpn-rust-native.md). Runner: `scripts/interop/run-m2.sh`, fixture `scripts/interop/m2-fixture.sh`. The client ran as a non-root user on Linux. All values below come from the runner's sanitized output and the stock server's own log; no key material was recorded.

## Result

The Rust-native prototype (`vpn-openvpn`, feature `openvpn` of `vpn-client-rs`) meets the M2 exit criterion. One `VpnClient` session completed the handshake against a stock OpenVPN 2.6.23 server in Docker and echoed a TCP marker byte for byte through the unchanged netstack, using one connect attempt.

## Server and lab

| Item | Value |
| --- | --- |
| Server | OpenVPN 2.6.23, image `alpine:3.23` (Alpine 3.23.8), run-labelled container on the shared Docker test VM |
| Server config | `scripts/interop/m2-server.conf`: UDP, `topology subnet`, `server 10.208.0.0/24`, `dh none`, `data-ciphers AES-256-GCM:CHACHA20-POLY1305`, `remote-cert-tls client`, `keepalive 10 60`, `explicit-exit-notify 1`, no compression, `verb 3` |
| PKI | Throwaway per run: ECDSA P-256 CA, server certificate (EKU serverAuth), separate client certificates for the prototype (`vpnrs-proto`, pinned to `10.208.0.2`) and the stock oracle client (`vpnrs-oracle`, `10.208.0.3`). The CA key is deleted after signing; teardown checks that no key remains locally or in the repository. |
| Reachability | The runner sends `HARD_RESET_CLIENT_V2` to the Docker-assigned published UDP port and requires `HARD_RESET_SERVER_V2`: answered (opcode 8, key id 0, 26 bytes, acknowledges the probe's session id). |
| Oracle | A stock OpenVPN 2.6 client in a run-labelled container connects through the published VM port and echoes a run-scoped marker over `10.208.0.1:7`: passed before every Cargo case. |

## Live cases

`bash scripts/interop/run-m2.sh all` (run `m2-20261208110714-…`): exit 0.

| Case | Test (exact, one test per run) | Client evidence | Server-log check |
| --- | --- | --- | --- |
| smoke | `live_smoke` (`crates/vpn-openvpn/tests/live_openvpn_steps.rs`) | Established in 32 ms; address `10.208.0.2/24`, DNS `10.208.0.1`, MTU 1400 (no `tun-mtu` pushed), route `10.208.0.0/24` | `SENT CONTROL [vpnrs-proto]: 'PUSH_REPLY,…,peer-id 0,cipher AES-256-GCM,key-derivation tls-ekm'`; `Control Channel: TLSv1.3, TLS_AES_256_GCM_SHA384`; peer info `IV_PROTO=10`, `IV_CIPHERS=AES-256-GCM` |
| data | `live_data` (same file) | An ICMP echo request to `10.208.0.1` was decrypted by the server, answered by its kernel and the reply decrypted here (43 bytes, marker intact); the tunnel stayed up for 11 s across a ping interval | No `Authenticate/Decrypt packet error`, `AEAD Decrypt error`, `bad packet ID` or replay lines |
| echo | `live_openvpn_echo` (`crates/vpn-client/tests/live_openvpn.rs`) | `VpnClient::connect` with `max_attempts: 1` and `connect_timeout` 15 s: `Connected`, handshake 34 ms, address and DNS as pushed; TCP marker (21 bytes) echoed byte for byte from `10.208.0.1:7`; `disconnect` ended in `Disconnected` | The exit-notification count grew (`OCC exit message received by peer`) |

Engine log of the echo run: `openvpn handshake completed elapsed_ms=32 retransmits=0 tls=Some(TLSv1_3)`.

`bash scripts/interop/run-m2.sh tls12` (run `m2t12-20261208110752-…`, server with `tls-version-max 1.2`): exit 0. `live_smoke` (established in 30 ms) and `live_data` (ICMP echo through the tunnel) passed, and the server log shows `Control Channel: TLSv1.2`. With rustls requiring Extended Master Secret, this is the live proof that EKM-derived data keys match OpenSSL's on TLS 1.2 as well as TLS 1.3.

Every run tore down all run-labelled VM resources, passed the key leak check, and left the runner's routes, addresses, links, resolver and tun devices unchanged (host snapshot `PASS`).

## Known-answer vectors

A `verb 7`, TLS 1.2 oracle capture (`run-m2.sh capture-kat`) prints the data-channel cipher keys but not the EKM output or the AEAD implicit IVs. Offline EKM and `DATA_V2` vectors could not be derived from it, so, as the plan allows, the live `smoke`, `data` and `tls12` cases are the independent evidence for key derivation and packet format.

## Offline evidence

`cargo test -p vpn-openvpn`: 78 tests, including:

- Wire and reliability: `rejects_truncated_headers`, `rejects_ack_count_beyond_datagram_or_limit`, `lossy_pipe_delivers_everything`, `send_window_limits_messages_in_flight`.
- Session binding: `foreign_sessions_are_dropped_silently`, `retransmitted_server_reset_is_reacknowledged`, `first_packet_must_be_a_server_reset`.
- Server certificate verifier: `client_certificate_as_server_is_rejected`, `certificate_without_eku_is_rejected`, `ca_flagged_leaf_is_rejected`, `other_ca_is_rejected`, `expired_certificate_is_rejected`, `common_name_mismatch_is_rejected`, `handshake_signed_by_another_key_is_rejected` (TLS 1.2 and 1.3), `tls12_server_without_ems_is_rejected`.
- Compression refusal: `captured_compression_reply_is_refused` uses the `PUSH_REPLY` captured once from a stock 2.6 server configured with `push "compress stub-v2"` (`crates/vpn-openvpn/tests/fixtures/push-reply-compress-stub-v2.txt`); the stock 2.6 client accepted that push, while this client refuses it. Also `pushed_compression_is_rejected` through the engine.
- Data channel: `tag_precedes_ciphertext_and_aad_covers_header`, `forged_high_id_does_not_advance_the_window`, `replay_and_too_old_are_rejected`, `packet_id_exhaustion_fails_before_wrap`.
- Driver: `ping_restart_fires_under_busy_outbound_traffic`, `idle_tunnel_sends_pings`, `unanswered_connect_fails_inside_the_budget`, `closed_packet_channel_notifies_the_server`.
- Secrets: `auth_token_value_never_logged`, `key_debug_is_redacted`.

`cargo test -p vpn-core --features mock --test session_lifecycle rejected_connect_is_not_retried`: a `VpnError::Rejected` connect makes exactly one attempt.

## CI

[CI run 48059584730](https://github.com/hao159/vpn-client-rs/actions/runs/48059584730) on commit `4868509`: `check` on ubuntu-latest, macos-latest and windows-latest, and `deny`, all passed.

## Defects found by the live runs

- The first full run failed its server-log check: the server never logged the echo client's exit notification. `Session::disconnect` retires the netstack before cancelling the tunnel, so the driver left through its closed-channel branch, which did not notify the server. Fixed in `driver.rs` (both shutdown paths notify), covered by `closed_packet_channel_notifies_the_server`, and the rerun passed.

- Independent code review ([review report](../../plans/reports/261208-code-reviewer-m2-openvpn-prototype.md)) found that the session pin accepted a server reset that acknowledged nothing, so a blind UDP spoofer could win the pin. The pin now requires message 0 and an acknowledgement of our reset (`first_packet_must_be_a_server_reset`). The live `all` suite was rerun after the change (run `m2-20261208111652-…`) and passed every step, including the host snapshot.

## Not verified

- macOS and Windows: build, Clippy and offline tests pass in CI; no live run.
- Servers other than OpenVPN 2.6.23; behaviour across renegotiation (`reneg-sec`, default 3600 s), which ends the tunnel by design.
- Long-running or bulk traffic, packet loss on the live path, and a pushed `tun-mtu` (the lab server pushed none).

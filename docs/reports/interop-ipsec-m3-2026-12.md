# IKEv2/IPsec M3 interop evidence (2026-12)

Date: 2026-12-08. Decision: [ADR 0007](../adr/0007-ipsec-rust-native.md). Runner: `scripts/interop/run-m3.sh`, fixture `scripts/interop/m3-fixture.sh`. The client ran as a non-root user on Linux. All values below come from the runner's sanitized output and the stock gateway's own log. No password, private key or session key from these runs was recorded.

## Result

The Rust-native prototype (`vpn-ipsec`, feature `ipsec` of `vpn-client-rs`) meets the M3 exit criterion. One `VpnClient` session completed IKEv2 with EAP-MSCHAPv2 against a stock strongSwan 6.0.1 gateway in Docker. The gateway used userspace ESP. The session echoed a TCP marker byte for byte through ESP in UDP and the unchanged netstack, with one connect attempt. The runner's host snapshot and the VM's kernel modules were unchanged.

## Gateway and lab

| Item | Value |
| --- | --- |
| Gateway | strongSwan 6.0.1 (`6.0.1-6+deb13u8`), image `debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, run-labelled container on the shared Docker test VM |
| Loaded plugins | `charon random nonce openssl pem pkcs1 pkcs8 x509 pubkey constraints kernel-libipsec kernel-netlink socket-default vici eap-identity eap-mschapv2` |
| Gateway config | `scripts/interop/m3-swanctl.conf` and `m3-strongswan.conf`: one published UDP port mapped to 4500, `encap = yes`, ECDSA P-256 gateway certificate, `eap-mschapv2` per typed user connection, a one-address pool per user in `10.209.0.0/24`, default ESP proposals. The lab connection uses the default IKE proposals; the retry variant uses `aes256gcm16-prfsha256-prfsha384-ecp384-x25519` with cookies forced. |
| Userspace ESP | `kernel-libipsec` is loaded ahead of `kernel-netlink`, and the seccomp profile (`m3-seccomp.json`) blocks XFRM netlink. Positive proof: the gateway's `ipsec0` packet counter grew during every data-carrying case, for example from 14 to 16 in `data` and from 16 to 23 in `echo`. |
| VM kernel modules | `xfrm_algo xfrm_user` before the run, after charon started and after teardown, in every run |
| PKI | Throwaway per run: an ECDSA P-256 CA and a gateway certificate for `vpnrs-m3-gw.test`. Per-user EAP passwords live in 0600 files and are deleted at teardown. The leak check compares the exact run values against the tree. |
| Reachability | The runner sends an IKE_SA_INIT probe to the published port and requires a full SA response (189 bytes) from the lab gateway, or a COOKIE (64 bytes) from the retry gateway. |
| Oracle | A stock strongSwan client in a run-labelled container establishes IKE and CHILD SAs through the published VM port, gets `10.209.0.3`, and echoes a run-scoped marker through ESP. It runs before the Cargo cases. |

## Live cases

`bash scripts/interop/run-m3.sh all` exited 0. It ran the lab fixture (run `m3-20261208163143-…`: oracle, probe, smoke, data, echo), then the retry fixture (run `m3rt-20261208163305-…`). An earlier `all` run (`m3-20261208162901-…`, `m3rt-20261208163033-…`) passed the same steps.

| Case | Test (exact, one test per run) | Client evidence | Gateway evidence |
| --- | --- | --- | --- |
| smoke | `live_ipsec_handshake` (`crates/vpn-ipsec/tests/live_ipsec_steps.rs`) | Handshake 28 ms, address `10.209.0.2`, DNS `10.209.0.1`, 1 attempt, no COOKIE, no KE retry | `IKE_SA rw-proto[…] established`, `CHILD_SA net{…} established`, virtual IP assigned, `received DELETE for IKE_SA` |
| data | `live_ipsec_data` (same file) | Established in 27 ms. `TunnelConfig`: address `10.209.0.2/32`, DNS `10.209.0.1`, MTU 1400, route `10.209.0.1/32`. An ICMP echo carrying a run marker came back from `10.209.0.1` in 4 ms. | `ipsec0` packets 14 → 16; no ESP failure, replay or invalid lines; DELETE received |
| echo | `live_ipsec_echo` (`crates/vpn-client/tests/live_ipsec.rs`) | `VpnClient::connect` with `max_attempts: 1` and a 15 s `connect_timeout` reached `Connected`. Handshake 28–29 ms. Address and DNS as assigned. A 56-byte TCP marker line was echoed byte for byte from `10.209.0.1:7`. `disconnect` ended in `Disconnected`. | `ipsec0` packets 16 → 23; DELETE received; no SA left for the user |
| retry | `live_ipsec_retry` (`live_ipsec_steps.rs`, retry fixture) | Handshake 43 ms, address `10.209.0.4`. One COOKIE echoed, then `INVALID_KE_PAYLOAD` answered with group 20 (ECP-384). Still 1 attempt. | `N(COOKIE)` in the parsed request, `requesting ECP_384`, then established |

The runner checks before and after every case that no gateway SA remains for that case's user. Every case passed both checks.

The engine logs each handshake at debug level, for example `ikev2 handshake completed elapsed_ms=28 attempts=1 cookies=0 ke_retry_group=None`.

### What the gateway negotiated

The gateway log is shared by the oracle, the probe and this client. The lines below belong to this client. It offers only AES-GCM, and it sends an ECP-256 key share first, so any other selection would have needed a KE retry, which the smoke case did not do.

- **IKE (lab):** `AES_GCM_16_128/PRF_HMAC_SHA2_256/ECP_256`.
- **IKE (retry):** `AES_GCM_16_256/PRF_HMAC_SHA2_256/ECP_384`, after the INVALID_KE retry.
- **ESP:** `AES_GCM_16_128/NO_EXT_SEQ`.
- **Authentication:** the gateway authenticated itself with `ECDSA_WITH_SHA256_DER`, then logged `EAP method EAP_MSCHAPV2 succeeded, MSK established` and `authentication of 'vpnrs-proto@vpnrs-m3.test' with EAP successful`.
- **IKE_SA_INIT notifies:** the client's request is `[ SA KE No N(NATD_S_IP) N(NATD_D_IP) N(HASH_ALG) ]`.
- **UDP encapsulation:** the gateway logged `remote host is behind NAT` and `local host is behind NAT, sending keep alives`. ESP reached the client only in UDP on the IKE socket, as the data and echo cases show. The lab gateway forces encapsulation on its own (`encap = yes`), so this does not prove that the client's NAT-D forcing works against a gateway that does not.

## Known-answer test

`keys::tests::strongswan_capture_reproduces_every_key` reproduces SKEYSEED and all seven SK_* keys. It uses the committed capture `crates/vpn-ipsec/tests/fixtures/kat-strongswan-6.0.1.txt`, taken from a torn-down `run-m3.sh kat` run (`aes256gcm16-prfsha256-ecp256`, gateway log level 4).

`testing::tests::fixture_holds_only_schema_keys` and `parser_rejects_anything_outside_the_schema` keep the fixture limited to its schema. The capture's MSK only checks the 64-byte length; the MSCHAPv2 challenges were not logged, so it cannot fix the half order.

The half order rests on two pieces of evidence:

- the RFC 3079 §3.5.3 vector, in `eap::tests::rfc3079_master_and_start_keys_fill_the_msk`;
- the gateway accepting the MSK-keyed AUTH live in every case above.

## Offline evidence

`cargo test -p vpn-ipsec`: 112 tests, including:

- **Gateway verifier:**
  - `valid_p256_gateway_is_accepted`, `p384_key_with_sha384_is_accepted`, `chain_through_intermediate_is_accepted`;
  - `other_ca_is_rejected`, `expired_and_not_yet_valid_are_rejected`, `ca_flagged_leaf_is_rejected`;
  - `client_auth_only_eku_is_rejected`, `ipsec_ike_only_eku_is_accepted`;
  - `san_mismatch_is_rejected`, `idr_mismatch_with_valid_san_is_rejected`, `same_ca_certificate_for_another_identity_is_rejected`;
  - `bad_auth_signature_is_rejected`, `disallowed_signature_algorithms_are_rejected`, `non_signature_auth_methods_are_rejected`.
- **Credential firewall and EAP binding:**
  - `no_eap_leaves_before_the_gateway_authenticates`, `forged_reply_failing_auth_is_followed_by_a_genuine_one`;
  - `eap_success_before_the_authenticator_is_refused`, `wrong_authenticator_response_is_refused`, `other_methods_are_refused`, `out_of_order_requests_are_refused`;
  - `cookie_and_invalid_ke_then_auth_covers_the_final_request`.
- **Error classification:**
  - `spoofed_refusal_does_not_stop_the_genuine_reply`, `refusal_before_the_gateway_authenticates_restarts`, `a_second_invalid_ke_is_refused`;
  - `authenticated_failures_are_rejected`;
  - `silent_gateway_times_out_before_the_budget`, `silence_after_the_init_reply_restarts_within_the_budget`.
- **MSCHAPv2 vectors:** `rfc2759_hash_example`, `rfc2759_des_key_generation`, `rfc3079_master_and_start_keys_fill_the_msk`, `magic_constants_match_the_rfc_arrays`.
- **Wire and SK:** `every_truncation_fails_cleanly`, `corrupted_bytes_never_panic`, `tampering_anywhere_fails_authentication`, `iv_is_a_counter_independent_of_message_ids`, `refuses_to_seal_before_the_counter_wraps`.
- **ESP:** `round_trip_with_rfc4303_padding`, `replays_and_foreign_spis_are_dropped`, `forged_high_sequence_does_not_move_the_window`, `padding_and_next_header_are_checked`, `sequence_numbers_never_wrap`.
- **Driver:**
  - `gateway_liveness_checks_are_answered_and_retransmits_get_the_cached_response`;
  - `silent_gateway_is_declared_lost_after_the_retransmits`, `a_busy_socket_does_not_starve_the_liveness_timer`;
  - `gateway_delete_and_rekey_end_the_tunnel`, `exit_sends_exactly_one_delete_on_both_paths`;
  - `forged_and_unexpected_gateway_messages_do_not_end_the_tunnel`, `icmp_errors_on_the_socket_are_counted_not_fatal`.
- **Engine:** `one_packet_echoes_through_connect_and_the_packet_channel`, `a_failure_after_the_handshake_deletes_the_ike_sa`, `traffic_selectors_become_routes`.
- **Secrets:** `password_debug_is_redacted`, `debug_output_hides_secrets`, `debug_shows_no_keys`, `mschapv2_failure_text_is_sanitized`.

`cargo test --workspace --all-features`: 333 tests pass. The default build's dependency tree contains no `vpn-ipsec`, `md4` or `des`. CI builds `vpn-client-rs` with only the `ipsec` feature.

## OpenVPN after the helper migration

The replay window, IPv4 filters and text sanitizer moved from `vpn-openvpn` into `vpn-core`. The OpenVPN exit notification now uses a direct send, and ICMP-caused receive errors are classified in one shared place. After these changes `bash scripts/interop/run-m2.sh all` passed `live_smoke`, `live_data` and `live_openvpn_echo` (run `m2-20261208162610-…`), with an unchanged host snapshot.

## CI

[CI run 48111841303](https://github.com/hao159/vpn-client-rs/actions/runs/48111841303) on commit `a1a4f51` passed:

- `check` on ubuntu-latest, macos-latest and windows-latest;
- `deny`.

The first attempt's macOS job never got a runner and was rerun.

Earlier runs on this branch found these defects:

- **Windows clippy.** `needless_bool` fired once the Unix-only errno block compiled away.
- **Windows tests.** The test gateway panicked on WSAECONNRESET, which Windows reports for an ICMP port unreachable caused by an earlier datagram.
- **macOS tests.** An elapsed-time bound under paused time could not hold while real socket I/O was in flight.

All three are fixed.

## Defects found by the live runs

- **The exit DELETE never left the socket.** tokio's `UdpSocket::try_send` returns `WouldBlock` without a syscall until the socket has been polled writable, so the fire-and-forget DELETE was dropped. The gateway kept the SA until its own timeout, and the runner's SA check caught it. The fix is a direct `socket2` send. OpenVPN's exit notification had the same bug and is fixed the same way.
- **The data case's evidence line was missed.** libtest prints test output on the same line as the test name, so the runner's evidence grep now extracts the match only.

## Defects found by review

Independent reviews ([handshake](../../plans/reports/261208-0743-code-reviewer-ikev2-handshake-auth.md), [ESP, driver and engine](../../plans/reports/261208-0756-code-reviewer-ipsec-esp-driver-engine.md)) found these defects, all fixed before the runs above:

- A forged IKE_SA_INIT reply followed by silence could use up the connect budget.
- An authenticated failure left the gateway's SA in place.
- A spoofed ICMP error could end either driver.
- Several error exits sent no DELETE.

## Not verified

- macOS and Windows: build and offline tests run in CI; there was no live run.
- Gateways other than strongSwan 6.0.1, and gateways that do not force encapsulation (NAT-D forcing).
- Rekeying (the tunnel ends at the gateway's first CHILD SA rekey, about an hour with strongSwan defaults), long-running or bulk traffic, and loss on the live path.
- UDP sockets and tunnel DNS through an IPsec session: implemented through the shared netstack, unverified live.

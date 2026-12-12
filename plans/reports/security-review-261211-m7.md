# M7 security review: production OpenVPN and IPsec

Date: 2026-12-11. Scope: the code M7 added (session rebinding for OpenVPN and IPsec, OpenVPN renegotiation, tls-crypt/tls-auth, `auth-user-pass` and `auth-token`, failover, IPsec rekeying and `AUTH_LIFETIME`, OpenVPN and IPsec profiles, the `.ovpn` importer, and the daemon prompt relay).

## Outcome

No Critical or High finding. Two independent agent reviewers, each given the code and the threat model but not our conclusions, found one Medium and five Low issues worth fixing; all six are fixed with regression tests in PRs #46 and #47, merged with CI green on Linux, macOS and Windows. The remaining items are informational and are recorded below with their disposition.

Reviewer reports:
- [OpenVPN and the `.ovpn` importer](security-review-261211-m7-openvpn.md)
- [Rebinding, IPsec, profiles and the prompt relay](security-review-261211-m7-ipsec-profiles-relay.md)

## Dispositions

| Finding | Severity | Disposition | Evidence |
| --- | --- | --- | --- |
| Without a static key, one injected bad TLS record on the current OpenVPN key ended a reconnecting session as `Failed` | Medium | Fixed: once the first key is up, a control failure on the current key is `TunnelLost`, so the session reconnects; during the first handshake it stays a retryable handshake error | PR #47; `garbage_on_the_current_key_loses_the_tunnel`, `garbage_during_the_first_handshake_stays_a_handshake_error` |
| A new OpenVPN key id could equal one still in use after six failed renegotiations | Low | Fixed: key ids skip the current and lame-duck keys | PR #47; `failed_renegotiations_never_reuse_a_live_key_id` |
| A `.ovpn` could pull a certificate and key from a subdirectory | Low | Fixed: every file directive must sit directly beside the `.ovpn` | PR #47; `every_file_directive_must_sit_beside_the_ovpn`, `a_certificate_or_key_in_a_subdirectory_is_never_read` |
| A `.ovpn` names an `auth-user-pass` file beside it whose first line becomes the username | Low | Accepted by the user (2026-12-11): the import prints the files it reads and the username, and the user chose the file | SECURITY_MODEL, "A hostile `.ovpn` file at import" |
| An importer error could quote a hex line of a pasted static key | Info | Fixed: hex-only directives are never quoted | PR #47; `errors_never_quote_values_or_key_fragments` |
| `profiles import` accepted a profiles directory the loader refuses | Info | Fixed: the import checks it with the loader's rule first | PR #47; `a_directory_the_loader_refuses_is_refused_before_writing` |
| A gateway DELETE of the CHILD SA our rekey created rolled back to the SA we had asked it to delete | Low | Fixed: only a gateway-created SA rolls back; otherwise the tunnel ends and the session reconnects | PR #46; `a_gateway_that_deletes_the_sa_our_rekey_created_ends_the_tunnel` |
| A hostile authenticated server could drive reconnects with no backoff | Low | Fixed: a tunnel lost less than `max_backoff` after it came up counts as a failed attempt | PR #46; `a_tunnel_lost_right_after_each_reconnect_backs_off`, `a_tunnel_that_stayed_up_resets_the_backoff` |
| Outbound could stay on an old CHILD SA past its lifetime and packet limit | Low | Fixed: outbound moves to the new SA at either limit | PR #46; `outbound_leaves_the_old_child_sa_when_it_expires`, `outbound_leaves_the_old_child_sa_at_the_packet_limit` |
| serde_json and rpassword copies of a prompt answer are not wiped | Info | Known limit, already in SECURITY_MODEL (control daemon, relayed secret) | — |
| On Windows the console mode is not restored when the CLI exits mid-prompt | Info | Known limit; question 10 in security-review-scope | — |
| Rekey traffic selectors are not compared with the negotiated ones | Info | Rejected as a risk: `inbound_allowed` and `outbound_allowed` keep filtering on the routes fixed at setup, so a changed rekey selector admits nothing | `crates/vpn-ipsec/src/rekey.rs`, reviewer report S7 |
| IKE responses are decrypted before the message id is matched to our request | Info | Rejected as a risk: an on-path sender who knows the SPIs can make the client run one AEAD verification per datagram; the work is bounded and a forged response changes no state, as for any forged IKE packet | `crates/vpn-ipsec/src/driver.rs` `inbound_response`, reviewer report S8 |

The test-only lifetime hook `IpsecEngine::with_test_lifetimes` is reachable only with `vpn-ipsec`'s `testing` feature, which no product crate enables; no profile field or CLI flag sets lifetimes.

## Fuzzing

Each new or extended target ran for 30 minutes (1801 s) on 2026-12-11 with `cargo +nightly-2026-12-01 fuzz run <target> <scratch corpus> fuzz/corpus/<target> -- -max_total_time=1800`, so each run started from the committed seeds. None found a crash, timeout or out-of-memory input, and `fuzz/artifacts/` stayed empty.

| Target | What it covers | Runs | Result |
|---|---|---|---|
| `openvpn_control_auth` | Server control datagrams unwrapped under each control-channel wrapping, twice so the second pass meets the replay window | 15,199,359 | No finding |
| `openvpn_static_key` | Parsing an "OpenVPN Static key V1" file | 93,446,533 | No finding |
| `ike_create_child_sa` | A gateway's CREATE_CHILD_SA request as the driver answers it, including building the new ESP or IKE SA keys and encoding the response | 49,546,147 | No finding |
| `ovpn_import` | `.ovpn` import, including referenced files and the beside-the-`.ovpn` path rule | 15,608,002 | No finding |
| `profile_toml` | A profile file and the files it names, through conversion | 10,799,528 | No finding |

One committed `ovpn_import` seed still named its key file `keys/client.key`, which the import now refuses at the `key` directive. The seed now names `client.key`, so it reaches a full import again.

## Unresolved questions

- Is printing the imported username enough, given that users may import `.ovpn` files from untrusted providers (security-review-scope question 8)?
- Does any gateway other than strongSwan delete only the new CHILD SA when it rejects our rekey response (question 9)?

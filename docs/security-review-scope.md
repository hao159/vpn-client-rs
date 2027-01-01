# Security review scope

This is the starting packet for a human security reviewer of the current beta, 0.2.0-beta.4. Each area below was reviewed by AI agents on 2026-12-09, with the areas from E on added on the dates in their headings; no human has reviewed it yet. The agents verified every finding against the source or a test, and the fixes listed here landed with regression tests. Mitigations, their tests and the known limits are in [SECURITY_MODEL.md](SECURITY_MODEL.md); this file does not repeat them.

## Threat model in brief

- **Assets:** WireGuard keys, the OpenVPN client key and data-channel keys, the EAP-MSCHAPv2 password and the keys derived from it, the Fortinet password, one-time codes, SAML id and `SVPNCOOKIE`, the SSTP EAP-TLS client key and the MSK and HLAK derived from it, the CSTP session cookie, and the plaintext tunnel traffic inside the process.
- **Untrusted:** the network path (on-path and off-path attackers), the VPN server or gateway until it has authenticated, and every packet that arrives from the tunnel. An authenticated peer is still untrusted for availability: it must not be able to crash or exhaust the client.
- **Local:** other local users can reach loopback listeners (the proxy and the SAML callback). Profiles and key files are protected by owner and permission checks. An attacker who can read process memory is out of scope.

## Scope by area

### A. Transport and stack

- WireGuard driver and boringtun integration: `crates/vpn-wireguard/src/driver.rs`, `engine.rs`, `filter.rs`.
- Userspace TCP/IP stack exposed to the peer: `crates/vpn-netstack/src/stack.rs`, `tcp.rs`, `udp.rs`, smoltcp at the patched revision pinned in the root `Cargo.toml`.
- UDP error classification shared by every engine: `crates/vpn-core/src/packet.rs` (`is_transient_udp_error`).
- Session retry and liveness rules: `crates/vpn-core/src/session.rs`.
- Loopback proxies: `crates/vpn-cli/src/proxy.rs`, `crates/vpn-client/src/proxy.rs`.

### B. Profiles and local surfaces

- Profile parsing, key path resolution and Unix checks: `crates/vpn-client/src/profile.rs`.
- ACL interpretation: `crates/vpn-client/src/profile/acl.rs` (added by PR #9).
- The only `unsafe` code in the repository, the Windows ACL module: `crates/vpn-client/src/profile/windows_acl.rs` (added by PR #9).
- SAML localhost callback listener: `crates/vpn-fortissl/src/saml.rs`.

### C. Certificates and cryptographic glue

- OpenVPN server verifier: `crates/vpn-openvpn/src/tls.rs`.
- IKEv2 gateway verifier and the credential firewall: `crates/vpn-ipsec/src/verifier.rs`, `crates/vpn-ipsec/src/handshake.rs`.
- FortiGate compatibility: `crates/vpn-ipsec/src/legacy_sig.rs`, `cbc_hmac.rs`, `sk.rs`, `esp.rs`, `proposal.rs`.

### D. Parsers and session state

- IKE, EAP and ESP parsers: `crates/vpn-ipsec/src`.
- OpenVPN wire, push and control channel: `crates/vpn-openvpn/src/control.rs`, `push.rs`, `reliable.rs`, `data.rs`.
- Fortinet SSL VPN HTTP, XML, form, framing and PPP: `crates/vpn-fortissl/src/http.rs`, `xml.rs`, `login.rs`, `frame.rs`, `ppp.rs`; cookie logout in `logout.rs`.

### E. CLI control daemon (added 2026-12-10)

- Runtime directory, endpoints and locks: `crates/vpn-cli/src/daemon/transport.rs` (Unix socket with peer-uid check; Windows named pipe with a user-and-SYSTEM DACL).
- Daemon identity proof: `crates/vpn-cli/src/daemon/auth.rs` (HMAC-SHA256 over a client nonce, keyed by `daemon.secret`).
- Request framing: `crates/vpn-cli/src/daemon/protocol.rs`; session table, lifetime and shutdown: `crates/vpn-cli/src/daemon/mod.rs`; client side and daemon start: `crates/vpn-cli/src/control.rs`.
- The Windows `SetHandleInformation` helper in the ACL module, which keeps the CLI's standard handles out of the daemon ([ADR 0010](adr/0010-cli-control-daemon.md)).
- The agent review and its dispositions: [security-review-261209-m6-daemon](../plans/reports/security-review-261209-m6-daemon.md).

### F. M7: production OpenVPN and IPsec (added 2026-12-11)

- Session rebinding for every protocol and its backoff: `crates/vpn-core/src/session.rs` (`connect_managed`, `ReconnectPolicy`).
- OpenVPN renegotiation and key slots: `crates/vpn-openvpn/src/control/rekey.rs`; tls-auth/tls-crypt: `control_auth.rs`, `static_key.rs`; `auth-user-pass` and `auth-token`: `control/user_auth.rs`; remote failover: `engine.rs`.
- IPsec rekeying as responder and initiator, collisions, rollback and `AUTH_LIFETIME`: `crates/vpn-ipsec/src/driver.rs`, `rekey.rs`, `proposal.rs`, `keys.rs`.
- OpenVPN and IPsec profiles and their secret files: `crates/vpn-client/src/profile/{openvpn,ipsec,files,write}.rs`; the `.ovpn` importer: `profile/ovpn.rs`.
- The daemon prompt relay and the kept password: `crates/vpn-cli/src/daemon/prompt_relay.rs`, `protocol.rs`, `control.rs`, `proxy.rs`.
- The agent review and its dispositions: [security-review-261211-m7](../plans/reports/security-review-261211-m7.md).

### G. Pre-release delta: SSTP, CSTP, L2TP and recovery (added 2026-12-16)

- SSTP: framing, HTTPS and the crypto binding: `crates/vpn-sstp/src/lib.rs`, `https.rs`; PPP negotiation and the managed engine: `link.rs`, `link/engine.rs`; EAP-TLS: `crates/vpn-ppp-eap/src/lib.rs`; the profile: `crates/vpn-client/src/profile/sstp.rs`.
- AnyConnect-compatible CSTP: CONNECT and route policy: `crates/vpn-anyconnect/src/metadata.rs`, `policy.rs`; TLS, cookie and recovery: `transport.rs`, `engine.rs`; the nonsecret profile reader: `crates/vpn-client/src/profile/anyconnect.rs`.
- FortiSSL fresh-cookie recovery and TLS error classes: `crates/vpn-fortissl/src/recovery.rs`, `driver.rs`, `tls.rs`.
- L2TP/IPsec lab path: `crates/vpn-l2tp`, ESP transport mode `crates/vpn-ipsec/src/esp/transport.rs`, the child policy `l2tp_policy.rs` and the protected handshake under `crates/vpn-ipsec/src/handshake/transport/`. Lab only, `#[doc(hidden)]`.
- The agent reviews: [TLS and PPP engines](../plans/reports/261216-2055-security-review-delta-tls-ppp-engines.md), [IPsec, L2TP and core](../plans/reports/261216-2055-security-review-delta-ipsec-l2tp-core.md); fixes in [the TLS record recovery report](../plans/reports/261216-2244-fix-tls-record-recovery.md).

### H. Legacy opt-ins and L2TP/IPsec (added 2026-12-21, agent-reviewed 2026-12-22)

- The policy and its warnings: `crates/vpn-core/src/security.rs`, `crates/vpn-client/src/profile/`.
- OpenVPN: TLS 1.2 without EMS (`crates/vpn-openvpn/src/tls.rs`) and the TLS 1.0 PRF (`legacy_keys.rs`).
- MS-CHAPv2 in PPP and the keys it gives SSTP: `crates/vpn-ppp-eap/src/chap.rs`, `crates/vpn-sstp/src/link.rs`.
- IKEv2 EAP-TLS and pre-shared keys: `crates/vpn-ipsec/src/handshake.rs`, `config.rs`.
- L2TP through a translator: `crates/vpn-ipsec/src/l2tp_policy.rs`, `handshake/transport/`, `l2tp_engine.rs`.
- IKEv1 main and quick mode: `crates/vpn-ipsec/src/ikev1/`. MODP-2048 uses `crypto-bigint`; the CBC chaining of IVs across messages and the acceptance rules in `phase1.rs` and `phase2.rs` deserve the closest look.
- Reconnecting with a new address: `crates/vpn-core/src/session.rs`, `crates/vpn-client/src/client.rs`, `session.rs`.
- The agent reviews: [OpenVPN](../plans/reports/261222-0231-security-review-openvpn-legacy.md), [PPP and SSTP](../plans/reports/261222-0231-security-review-ppp-sstp.md), [IKEv2 and the policy](../plans/reports/261222-0231-security-review-ikev2-policy.md), [IKEv1 and L2TP](../plans/reports/261222-0231-security-review-ikev1-l2tp.md), and [the fixes and the reconnect option](../plans/reports/261222-1130-security-review-reconnect-and-fixes.md).

### I. Trust store, OpenVPN over TCP and recoveries (added 2026-12-22)

- CA certificates and CRLs for every verifier: `crates/vpn-trust`, with its own DER reader for validity dates; how each engine maps its refusals.
- OpenVPN: stream framing and send limits `crates/vpn-openvpn/src/link.rs`, the reset kept before the session is known and the error classes in `control.rs`, usage limits in `data.rs` and `driver.rs`.
- Recoveries: `crates/vpn-core/src/recovery.rs`, `session.rs` (`supervise_managed`), and which engine errors mean `TunnelLost`, `ServerClosed` or `Rejected`.

### J. Changes since 0.2.0-beta.1 (added 2026-12-28)

- An EAP login name without a domain, sent as an opaque `ID_KEY_ID`: `eap_id` in `crates/vpn-ipsec/src/config.rs`.
- SSTP: an orderly PPP close by the server in `crates/vpn-sstp/src/link/engine.rs`, and which HTTP answers before the login count as passing in `https.rs`.

### K. Changes since 0.2.0-beta.3 (added 2027-01-01)

- The packet filters that every engine shares, now for both address families and with a check of the source address: `inbound_allowed` and `outbound_allowed` in `crates/vpn-core/src/packet.rs`.
- OpenVPN: pushed IPv6 addresses, routes and DNS servers in `crates/vpn-openvpn/src/push.rs`, and how the session uses them in `engine.rs`.
- IKEv2: the request for IPv6, the answer and the traffic selectors in `crates/vpn-ipsec/src/handshake.rs`, the inner version check in `esp.rs`, and the refusal of a CHILD SA rekey that loses an address in `engine.rs` and `driver.rs`.
- Our IKE SPI and IKEv1 cookie never start with a zero byte: `ike_spi` in `handshake.rs`.

## Testing behind this review

- **Fuzzing:** 38 cargo-fuzz targets, one per parser plus the netstack ingress path. The first 22 each ran for 30 minutes on 2026-12-09 with no crash, timeout or out-of-memory input. Results per target are in `plans/reports/261209-fuzz-campaign.md`. The five targets added or extended for production OpenVPN and IPsec (`openvpn_control_auth`, `openvpn_static_key`, `ike_create_child_sa`, `ovpn_import`, `profile_toml`) ran 30 minutes each on 2026-12-11, also with no finding; see `plans/reports/security-review-261211-m7.md`. Before 0.1.0, the nine targets added for SSTP, CSTP, L2TP, PPP EAP-TLS and transport-mode ESP, plus `esp_open`, `ike_auth_reply` and `profile_toml`, ran 30 minutes each on 2026-12-16/17 with no finding; see `plans/reports/261217-0116-fuzz-campaign-0-1-0.md`. CI replays the committed corpora on every pull request and fuzzes each target for 10 minutes weekly (`.github/workflows/fuzz.yml`). `ikev1_message` (2026-12-21) and `ppp_chap` (2026-12-22) have had no 30-minute run.
- **Traffic leaks:** a syscall-level audit checks that tunnel traffic never reaches the host network directly. The offline results and the remaining live runs are in [reports/leak-audit-0.1.0.md](reports/leak-audit-0.1.0.md).
- **Interop:** live runs against WireGuard, OpenVPN 2.6 and strongSwan are linked from the [README](../README.md).

## Findings fixed during the agent review

| Area | Finding | Fix |
| --- | --- | --- |
| A | A spoofed ICMP error (protocol unreachable, host down, parameter problem) permanently ended a WireGuard session | `fix(wireguard)`: the driver uses the shared transient-error rule; test `icmp_caused_errors_do_not_end_the_driver` |
| A | ICMPv6 administratively prohibited (`EACCES`) ended the tunnel in every UDP engine | `fix(core)`: `EACCES` counts as transient, `EPERM` stays fatal; tests in `packet.rs` |
| A | A panic inside smoltcp poisoned the stack lock and spread into application tasks and disconnect | `fix(netstack)`: the stack closes instead; test `a_panic_under_the_stack_lock_closes_sockets_instead_of_spreading` |
| B | Key paths from a profile reached Windows file APIs unfiltered (NTLM leak to a share, named-pipe impersonation) | PR #9: UNC, device, `\\?\` and `\??\` key paths are refused; opens use identification-level impersonation |
| B | Unix checks ignored the owner; profile and key reads could block on a FIFO or read unbounded input | PR #9: owner must be the current user or root; non-blocking, size-capped, handle-checked reads |
| B | A write handle opened while the ACL was loose outlived the ACL check on Windows | PR #9: files open with read-only sharing; test `windows_key_file_with_an_open_write_handle_is_refused` |
| C | OpenVPN accepts any server the configured CA certified when `verify_x509_name` is unset | Kept optional by decision; the engine now logs a warning, documented as a known limit |
| C | Documentation overstated the IKEv2 identity rule and the "no custom crypto" claim; two tests could not tell failures apart | Documentation corrected; tests strengthened (`the_1024_bit_signature_is_valid_and_only_its_key_size_is_refused`, `a_same_ca_certificate_for_another_server_gets_no_eap_response`) |
| D | A forged failure before the server authenticated ended OpenVPN and IKEv2 sessions as terminal `Rejected`, stopping all retries | `fix(openvpn,ipsec)`: these failures stay retryable until the retry budget is spent |
| D | A replayed copy of the gateway's last IKE request kept the IPsec liveness check from running | `fix(ipsec)`: retransmitted requests are answered but do not count as liveness; test `a_replayed_gateway_request_does_not_postpone_the_liveness_check` |
| F | Without a static key, one injected bad TLS record on the current OpenVPN key ended a reconnecting session as `Failed` | PR #47: it loses the tunnel instead, so the session reconnects; test `garbage_on_the_current_key_loses_the_tunnel` |
| F | Six failed OpenVPN renegotiations could give the next key the current key's id, blocking renegotiation until expiry | PR #47: new key ids skip ids in use; test `failed_renegotiations_never_reuse_a_live_key_id` |
| F | A `.ovpn` could pull a certificate and key from any subdirectory beside it | PR #47: every file directive must sit directly beside the `.ovpn`; test `every_file_directive_must_sit_beside_the_ovpn` |
| F | A gateway DELETE of the CHILD SA our own rekey created rolled back to the SA we had asked it to delete (tunnel half-dead until expiry) | PR #46: only a gateway-created SA rolls back; test `a_gateway_that_deletes_the_sa_our_rekey_created_ends_the_tunnel` |
| F | A hostile authenticated server could end every new tunnel and drive reconnects with no backoff | PR #46: a tunnel lost soon after it came up counts as a failed attempt; test `a_tunnel_lost_right_after_each_reconnect_backs_off` |
| F | Outbound traffic could stay on an old CHILD SA past its lifetime and packet limit | PR #46: outbound moves to the new SA at either limit; tests `outbound_leaves_the_old_child_sa_when_it_expires`, `outbound_leaves_the_old_child_sa_at_the_packet_limit` |
| G | One TLS record injected on-path ended a managed SSTP, CSTP or FortiSSL session as `Failed` | PR #65: a record rustls refuses on an established tunnel loses the tunnel and the session reconnects; alerts and certificate failures stay terminal; injected-record tests per engine |
| G | A TLS record injected after the handshake but before the SSTP tunnel was up ended the attempt as `Rejected` | PR #69: the HTTP exchange and PPP negotiation report it as an interruption, so the attempt is retried; FortiSSL already retried in the tunnel upgrade and PPP negotiation and now has a test; tests `managed_sstp_retries_after_an_injected_tls_record_before_the_tunnel_is_up`, `an_injected_tls_record_before_the_tunnel_is_up_retries_the_attempt` |
| G | SSTP and EAP-TLS used the process-default rustls provider, which panics when the application also enables aws-lc-rs | PR #65: explicit ring provider and verifier; test `crypto_provider` asserts no process default is installed |
| G | Managed CSTP recovery could replay a cached cookie, and a gateway without DPD left idle sessions undetected | PR #65: keyed-digest history refuses reused cookies (64 per session); probe after at most 60 s; tests in `vpn-anyconnect` |
| H | A failed connect after an MS-CHAPv2 response or a pre-shared key proof gave no warning | Reported at the point of use; tests `a_pre_shared_key_is_reported_even_when_the_connect_then_fails`, `only_our_own_chap_response_is_reported` |
| H | The client's own IKEv1 messages, sent back to it, kept a dead gateway alive and blocked rekeys; replayed messages of the gateway were accepted | Message ids of both sides count once; tests `a_dead_gateway_ends_the_tunnel_though_our_messages_come_back`, `our_messages_sent_back_do_not_stop_the_rekeys`, `replayed_gateway_messages_change_nothing` |
| H | One lost datagram in an IKEv1 rekey started by the gateway stopped inbound traffic | The answer is repeated until confirmed; test `a_lost_confirmation_of_the_gateways_rekey_is_asked_for_again` |
| H | One forged message ended a running IKEv1 tunnel during the replacement of its ISAKMP SA | The current SAs stay in use; tests `a_failed_isakmp_sa_replacement_keeps_the_tunnel_and_is_retried`, `forged_address_detection_in_a_replacement_changes_nothing` |
| H | `INITIAL_CONTACT` was sent with a pre-shared key that several clients may share | Not sent with a pre-shared key |
| G | The `l2tp-lab` re-exports had no API classification | PR #64: `#[doc(hidden)]`, ADR 0009 lab row without promise |

Lower-severity findings that were not fixed are recorded as known limits in SECURITY_MODEL: gateway sessions left open after some cancelled attempts, the quadratic HTTP re-parse, unwiped response buffers, FIN-WAIT socket pinning, proxy and SAML listener denial of service by local users, and revocation not being checked. Since then, revocation is checked against the CRLs the caller supplies ([ADR 0014](adr/0014-certificate-revocation-by-supplied-crls.md)).

## Questions for the human reviewer

1. Is a smoltcp panic reachable from peer input at the pinned revision? The netstack fuzz target found none in 30 minutes; the client now contains one, but a reviewer should judge the smoltcp ingress code itself.
2. Which errors does Windows report on a connected UDP socket after ICMP errors (for example `WSAENETRESET`), and are they all classified as transient? No Windows host was available to the agents.
3. Is accepting wildcard DNS names on IKEv2 gateway certificates, and checking revocation only against the CRLs the caller supplies ([ADR 0014](adr/0014-certificate-revocation-by-supplied-crls.md)), acceptable for the intended deployments? The shared trust code is `crates/vpn-trust`.
4. An on-path attacker can strip the AES-GCM proposal so the client runs EAP under AES-CBC/HMAC-SHA2; the gateway catches the tampering only when it checks the client's AUTH. AES-CBC/HMAC-SHA2 is in the default offer since [ADR 0013](adr/0013-secure-by-default-compatibility-by-opt-in.md). Is that acceptable?
5. Does FortiGate's SAML `auth_id` endpoint answer with a cookie-setting redirect or a direct response? This decides how often a cancelled SAML attempt leaves a gateway session open.
6. The Windows ACL module is the only `unsafe` code. It was reviewed by reading against the Win32 contracts and is exercised on the Windows CI runner; a reviewer with Windows security experience should confirm the handle, buffer and descriptor handling.
7. The CLI daemon's Windows checks (pipe DACL, squatting, impersonation level) were reviewed by reading the code and the tokio and interprocess sources, and run only on the Windows CI runner. Is a same-user, any-elevation boundary right for the deployments in mind, and is denial of service by another user squatting the predictable pipe or `/tmp` name acceptable?
8. The `.ovpn` importer takes the username from an `auth-user-pass` file beside the `.ovpn` and prints it (accepted by the user on 2026-12-11). Is printing it enough, given that the user may import a file from an untrusted provider?
9. When strongSwan rejects our CHILD rekey response, its source (`child_rekey.c`) deletes both the new and the old CHILD SA, and the client then ends the tunnel and reconnects. The client cannot corrupt its own response, so this was not reproduced live. Does another gateway delete only the new SA, and would the rollback then be right?
10. On Windows, a prompt abandoned when the CLI exits leaves the console mode as `rpassword` set it; restoring it needs console API calls the crate does not make. Is that acceptable?
11. The SSTP crypto binding (HLAK from the first 32 bytes of the EAP-TLS MSK, the CMK derivation and the compound MAC) is checked only by the project's own Go peer; SoftEther passes it without demonstrably checking the MAC, and no Windows RRAS run exists. Does the derivation match MS-SSTP as RRAS implements it?
12. A corrupted TLS record during the TLS handshake itself still ends a managed SSTP or FortiSSL attempt as a refusal, because only transport loss is retried there; after the handshake, including before the tunnel is up, it is retried (PR #69). Is that acceptable?

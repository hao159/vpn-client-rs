# Security review scope

This is the starting packet for a human security reviewer of version 0.1.0. Each area below was reviewed by AI agents on 2026-12-09; no human has reviewed it yet. The agents verified every finding against the source or a test, and the fixes listed here landed with regression tests. Mitigations, their tests and the known limits are in [SECURITY_MODEL.md](SECURITY_MODEL.md); this file does not repeat them.

## Threat model in brief

- **Assets:** WireGuard keys, the OpenVPN client key and data-channel keys, the EAP-MSCHAPv2 password and the keys derived from it, the Fortinet password, one-time codes, SAML id and `SVPNCOOKIE`, and the plaintext tunnel traffic inside the process.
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
- FortiGate compatibility: `crates/vpn-ipsec/src/legacy_sig.rs`, `cbc_hmac.rs`, `sk.rs`, `esp.rs`, `proposal.rs` (`fortigate_compat`).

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

## Testing behind this review

- **Fuzzing:** 22 cargo-fuzz targets, one per parser plus the netstack ingress path, each run for 30 minutes on 2026-12-09 with no crash, timeout or out-of-memory input. Results per target are in `plans/reports/261209-fuzz-campaign.md`. CI replays the committed corpora on every pull request and fuzzes each target for 10 minutes weekly (`.github/workflows/fuzz.yml`).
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

Lower-severity findings that were not fixed are recorded as known limits in SECURITY_MODEL: gateway sessions left open after some cancelled attempts, the quadratic HTTP re-parse, unwiped response buffers, FIN-WAIT socket pinning, proxy and SAML listener denial of service by local users, and revocation not being checked.

## Questions for the human reviewer

1. Is a smoltcp panic reachable from peer input at the pinned revision? The netstack fuzz target found none in 30 minutes; the client now contains one, but a reviewer should judge the smoltcp ingress code itself.
2. Which errors does Windows report on a connected UDP socket after ICMP errors (for example `WSAENETRESET`), and are they all classified as transient? No Windows host was available to the agents.
3. Is accepting wildcard DNS names on IKEv2 gateway certificates, and not checking revocation in either verifier, acceptable for the intended deployments?
4. With `fortigate_compat`, an on-path attacker can strip the first proposal so the client runs EAP under AES-CBC/HMAC-SHA2; the gateway catches the tampering only when it checks the client's AUTH. Is that acceptable for compat profiles?
5. Does FortiGate's SAML `auth_id` endpoint answer with a cookie-setting redirect or a direct response? This decides how often a cancelled SAML attempt leaves a gateway session open.
6. The Windows ACL module is the only `unsafe` code. It was reviewed by reading against the Win32 contracts and is exercised on the Windows CI runner; a reviewer with Windows security experience should confirm the handle, buffer and descriptor handling.
7. The CLI daemon's Windows checks (pipe DACL, squatting, impersonation level) were reviewed by reading the code and the tokio and interprocess sources, and run only on the Windows CI runner. Is a same-user, any-elevation boundary right for the deployments in mind, and is denial of service by another user squatting the predictable pipe or `/tmp` name acceptable?

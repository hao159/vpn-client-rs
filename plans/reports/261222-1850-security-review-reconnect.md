# Security and correctness review: reconnecting

Date: 2026-12-22. Reviewed tree: `138ddae`, commit `3a3c8b4` in full. All paths are relative to that tree.

**This is an AI review, not a professional audit.** It read source and ran throwaway tests against scripted engines. No live server was contacted.

## Result

No critical or high finding. The supervisor in `vpn-core` is sound on races, cancellation, address changes and leaks. The problems are in how engines classify errors, and in extreme policy values.

| # | Severity | Finding | Evidence |
| --- | --- | --- | --- |
| 1 | Medium | IKEv2 retries failed certificate, identity and pre-shared key checks; docs say never | source, existing test |
| 2 | Medium | `after_server_close = false` does not cover IKE DELETE, L2TP or OpenVPN closes | source |
| 3 | Medium | OpenVPN `AUTH_FAILED` on a live session logs in once more with the refused password | source, ADR 0011 |
| 4 | Medium | An SSTP or CSTP gateway that answers 503 while it restarts ends the recovery as `Refused` | source |
| 5 | Medium | A non-transient UDP socket error ends the session as `Internal`, with no reconnect | test |
| 6 | Medium | `max_backoff = 0` disables both the attempt and the time limit | test |
| 7 | Low | Huge durations panic the supervisor; the state can stay `Connected` for ever | test |
| 8 | Low | A time limit shorter than the first delay gives up with no attempt | test |
| 9 | Low | A server that closes during setup ends an L2TP or OpenVPN recovery | source |
| 10 | Low | Some transient TCP error kinds are refusals during SSTP, CSTP and FortiSSL setup | source |
| 11 | Low | An unsupported L2TP control message ends the session as `Internal` | source |
| 12 | Info | The timed-out reason names the wrong limit | test |
| 13 | Info | A driver's own `Cancelled` is reported as `PromptDismissed` | test |
| 14 | Info | The stop cause is lost when the event queue is full | source |
| 15 | Info | "Cannot hold it in a loop" holds only for tunnels shorter than `max_backoff` | test |

Findings 1, 2 and 3 conflict with earlier deliberate choices. They need an owner decision, not a silent fix.

## Findings

### 1. Medium: IKEv2 retries failed gateway checks

- **Where:** `crates/vpn-ipsec/src/handshake.rs:968-1019` (certificate, identity, AUTH), `:1073-1110` (pre-shared key), `:1561-1563` (conversion to `Handshake`), `:62` (`MAX_ATTEMPTS = 3`).
- **Scenario:** The gateway certificate is revoked or names another host, or the pre-shared key is wrong. Each failure is `Unauthenticated(Rejected)`, which becomes the retryable `Handshake`. One connect attempt restarts up to 3 times and the default policy allows 10 attempts, so up to 30 handshakes follow, within the 5-minute limit. The session then reports `AttemptsExhausted` or `TimedOut`, not `Refused`.
- **Evidence:** `refusal_before_the_gateway_authenticates_restarts_and_stays_retryable` asserts this for `AUTHENTICATION_FAILED`, with `init_count == MAX_ATTEMPTS`.
- **Contradicts:** `RecoveryPolicy` rustdoc ("never retries ... a certificate that fails validation"), `library.md` ("failed certificate checks ... are never retried"), and SECURITY_MODEL row 63 ("in every engine"). SECURITY_MODEL row 48 describes the real behaviour.
- **Exploitability:** No bypass. No EAP data leaves before the gateway is verified. With a pre-shared key, each handshake gives whoever answers another AUTH value to test guesses against, but one is already enough. The practical harm is repeated failed logins and a misleading cause.
- **Decision needed:** The current rule stops an on-path attacker from ending a session with one forged reply. OpenVPN chose the opposite (`control.rs:191-230`).
  - Option A: keep it and correct the three documents.
  - Option B: make certificate and identity failures final once every restart of one attempt failed the same way.

### 2. Medium: the server-close option covers only SSTP and CSTP

- **Where:** `crates/vpn-ipsec/src/driver.rs:1096` and `:1140`; `crates/vpn-ipsec/src/l2tp_session.rs:669`, `:682`, `:787`; `crates/vpn-openvpn/src/control.rs:658`; `crates/vpn-openvpn/src/driver.rs:199`.
- **Scenario:** An administrator terminates the user's IKE SA, or clears the L2TP call. The application left `after_server_close` off. The client still returns within about a second, because these closes are `TunnelLost`.
- **Evidence:** `supervise_managed` (`session.rs:1015`) treats every `TunnelLost` as recoverable without looking at the option.
- **Exploitability:** Not a bypass: the client authenticates in full, and a removed account is refused. An administrator who only disconnects the user sees the client come back.
- **Documentation:** `library.md` and SECURITY_MODEL name only SSTP and CSTP for the option. The `RecoveryPolicy` rustdoc does not say that other protocols always return.
- **Fix:** Report these closes as `ServerClosed`, and let `connect_rebinding` keep treating them as lost so that it behaves as before. SSTP and CSTP closes must stay final there. The smaller alternative is to document the limit on the option itself.

### 3. Medium: OpenVPN retries once after `AUTH_FAILED` on a live session

- **Where:** `crates/vpn-openvpn/src/control.rs:1058-1074`.
- **Scenario:** The account is disabled or its password changed. The server refuses the next renegotiation with `AUTH_FAILED`. The engine returns `TunnelLost("credentials rejected on renegotiation")`, and the session logs in again with the same password.
- **Evidence:** `was_established` selects `TunnelLost`. ADR 0011 line 37 records this as intended.
- **Exploitability:** One extra refused login for each recovery; the fresh connect then gets a final `Rejected`. That extra login counts towards an account lockout.
- **Fix:** Keep `TunnelLost` when the refused secret was the `auth-token`, because the password may still work. Return `Rejected` when the password itself was sent. `sent_token` already tells them apart. Servers that verify one-time passwords without a token would then end the session at a renegotiation, so this needs a decision.

### 4. Medium: a restarting SSTP or CSTP gateway ends the recovery

- **Where:** `crates/vpn-sstp/src/https.rs` `validate_response`, mapped at `crates/vpn-sstp/src/link/engine.rs:216`; `crates/vpn-anyconnect/src/metadata.rs:117`, mapped at `crates/vpn-anyconnect/src/engine.rs:334`.
- **Scenario:** The gateway restarts and `after_server_close` is on. The web front end or a load balancer is up first and answers 502 or 503. Any status other than 200 becomes `Rejected`, so the recovery stops as `Refused` on that attempt.
- **Evidence:** Both parsers have one error for every status. Read from source; not run against a server.
- **Exploitability:** Availability only. It defeats the case the option was added for.
- **Fix:** Treat 5xx, and 429 if wanted, as `Handshake`. Keep 401, 403 and other statuses final. Each CSTP retry uses a fresh cookie, so check that cost.

### 5. Medium: a UDP socket error ends the session without a reconnect

- **Where:** `crates/vpn-openvpn/src/link.rs:268`, `crates/vpn-ipsec/src/driver.rs:544`, `crates/vpn-wireguard/src/driver.rs:42`; decision at `crates/vpn-core/src/session.rs:1022` and `:235`.
- **Scenario:** A send fails with an error outside `is_transient_udp_error`. The engine returns `VpnError::Io`, and the session goes to `Failed` with cause `Internal`. On Linux a firewall reload that briefly drops output gives `EPERM`.
- **Evidence:** Throwaway test: a driver ending with `Io(PermissionDenied)` gave `Failed`, `ReconnectStopped { cause: Internal }` and one connect. TCP engines map the same kind of error to `TunnelLost`.
- **Checked and ruled out:** On Linux 6.12, in a network namespace, removing the address, taking the link down and deleting the link all give `ENETUNREACH`, which is transient. Ordinary roaming on Linux does not hit this.
- **Not verified:** `ENOBUFS` and `EADDRNOTAVAIL` on macOS, `WSAENETRESET` and `WSAENOBUFS` on Windows. None is in the transient list.
- **Fix:** In `supervise_managed`, treat `Io` from an established driver as a lost tunnel under a `RecoveryPolicy`. The attempt and time limits bound it.

### 6. Medium: `max_backoff = 0` removes both limits

- **Where:** `crates/vpn-core/src/session.rs:1044-1052`; `RecoveryPolicy::validate` (`recovery.rs:58`) accepts it, and so does a profile with both backoff keys at 0.
- **Scenario:** `elapsed() < 0` is never true, so every loss starts a new recovery with new limits and no delay. A server that accepts and drops the client keeps it logging in without pause.
- **Evidence:** Throwaway test with 3 attempts, a 5 s limit and tunnels living 10 ms: 6000 connects in 60 s, and still running.
- **Exploitability:** Needs this configuration and a server, or an attacker able to break the tunnel, that ends each tunnel.
- **Fix:** Refuse `max_backoff` below one second, or use a fixed minimum lifetime, such as `max_backoff.max(30 s)`, to decide that a recovery is over.

### 7. Low: huge durations panic the supervisor

- **Where:** `session.rs:1053` (`lost_at + timeout`), `session.rs:1057` (`now + delay`), `recovery.rs` `delay_with` (`mul_f64`).
- **Scenario:** An application passes `timeout: Some(Duration::MAX)` to mean "no limit". At the first loss the supervisor task panics.
- **Evidence:** Throwaway tests. With that timeout: "overflow when adding duration to instant"; the state stayed `Connected` with no driver, and still read `Connected` after `disconnect()`. With both backoffs at `Duration::MAX`, `mul_f64` panicked and the state stayed `Connecting`.
- **Exploitability:** Library callers only. Profile values are `u32` seconds; `u32::MAX` for the limit and longest delay worked.
- **Impact:** The stack is already retired, so nothing leaks, but the application is told the tunnel is up.
- **Fix:** Use `checked_add` and treat overflow as no limit; cap delays in `validate`.

### 8. Low: a short time limit gives up without trying

- **Where:** `session.rs:1053-1069`.
- **Scenario:** `timeout` is below `initial_backoff`. The random first delay often exceeds the limit, so the session fails with zero attempts and the reason "lost again too soon", though the tunnel had been up for an hour.
- **Evidence:** Throwaway test: one connect in total, cause `TimedOut`, that reason.
- **Fix:** Refuse `timeout <= initial_backoff`, or cap the first delay to the time left. Use another text when no tunnel was short-lived.

### 9. Low: a server that closes during setup is a refusal

- **Where:** `l2tp_session.rs:395`, `:488`, `:493`; OpenVPN `RESTART` before the push, `control.rs:664`; IKEv1 "gateway deleted the ISAKMP SA", `ikev1/mod.rs:284`.
- **Scenario:** The server shuts down, or is short of resources, while a reconnect is in progress. StopCCN, CDN, PPP terminate or `RESTART` then ends the recovery as `Refused`.
- **Fix:** Return `Handshake`, except where the message carries an authentication or policy result. PPP authentication failures already have their own error.

### 10. Low: some network errors are refusals during setup

- **Where:** `crates/vpn-sstp/src/link/engine.rs:208-219`, `crates/vpn-anyconnect/src/transport.rs:169-176`, `crates/vpn-fortissl/src/tls.rs` `is_transport_loss` (managed mode).
- **Scenario:** `HostUnreachable`, `NetworkUnreachable` and `NetworkDown` are missing from the lists of interruptions, so they fall through to `Rejected`. For CSTP this affects only the TLS handshake.
- **Evidence:** Source only. Linux usually reports these on an open TCP connection only after a long timeout. I did not reproduce it.
- **Fix:** Decide by the presence of an inner `rustls::Error`, as the established paths do, and treat plain socket errors as interruptions.

### 11. Low: an unsupported L2TP control message ends as `Internal`

- **Where:** `l2tp_session.rs:363-368` with `:632`; `crates/vpn-l2tp/src/lib.rs` `receive_control` (`Error::Unsupported` closes the call).
- **Scenario:** The gateway sends a control message the client does not support. `call_error` returns `Handshake` from an established driver, which is terminal there.
- **Exploitability:** Only the authenticated gateway can send it, inside ESP.
- **Fix:** Map it to `TunnelLost` once the call is open.

### 12 to 15. Info

- **12.** `session.rs:437-443`: when the recovery limit cuts an attempt, the reason is "reconnect timed out after 15s", which is `connect_timeout`. The earlier, useful error is lost.
- **13.** `session.rs:234`: `Cancelled` from an established driver is reported as `PromptDismissed`. No current engine does this without a request.
- **14.** `give_up` uses `try_send`. If the queue is full, `ReconnectStopped` is lost, and there is no accessor for the cause. SSTP and CSTP emit one `PacketsDropped` event for each dropped packet, which fills the queue faster. A stored last cause would solve it.
- **15.** ADR 0004 says a server "cannot hold it in a loop". With the defaults, a server that drops each tunnel after 31 s caused 2788 connects in a simulated day. The rate is bounded and this matches the documented definition of a recovery, but the sentence is too strong.

## Error classification

"Retry" means that a rebinding or recovering session reconnects. "OK" means the decision fits the product rules.

### End of an established tunnel

| Engine | Event | Class | Decision | Verdict |
| --- | --- | --- | --- | --- |
| WireGuard | Expiry (rebinding mode) | `TunnelLost` | Retry | OK |
| WireGuard, OpenVPN UDP, IPsec, L2TP | ICMP and network-down errors | counted | Tunnel stays, liveness decides | OK |
| Same | Other socket error (`EPERM`) | `Io` | Stop, `Internal` | Finding 5 |
| OpenVPN | `ping-restart`, key expiry, TCP loss | `TunnelLost` | Retry | OK |
| OpenVPN | Injected TLS record, no static key | `TunnelLost` | Retry | OK, documented |
| OpenVPN | `RESTART`, exit notification | `TunnelLost` | Retry | Finding 2 |
| OpenVPN | `HALT` | `Rejected` | Stop | OK |
| OpenVPN | `AUTH_FAILED`, token refused | `TunnelLost` | Retry | OK |
| OpenVPN | `AUTH_FAILED`, password refused | `TunnelLost` | Retry once | Finding 3 |
| OpenVPN | `AUTH_FAILED` with CRV1, `AUTH_PENDING` | `Rejected` | Stop | OK |
| IPsec | No answer, SA expiry, `AUTH_LIFETIME` | `TunnelLost` | Retry | OK |
| IPsec | DELETE of the IKE or child SA | `TunnelLost` | Retry | Finding 2 |
| IPsec | `AUTHENTICATION_FAILED` notification | ignored | Tunnel stays | OK |
| IPsec | Random generator failure | `Engine` | Stop | OK |
| IKEv1 | Rekey reaches a gateway with another identity | `TunnelLost` | Retry; the fresh connect refuses it | OK |
| L2TP | LCP echo or Hello unanswered | `TunnelLost` | Retry | OK |
| L2TP | StopCCN, CDN, PPP terminate | `TunnelLost` | Retry | Finding 2 |
| L2TP | Unsupported control message | `Handshake` | Stop, `Internal` | Finding 11 |
| SSTP | Transport loss, bad record, no echo | `TunnelLost` | Retry | OK |
| SSTP | Call Disconnect | `ServerClosed` | Stop unless opted in | OK |
| SSTP | TLS alert, invalid framing, Call Abort | `Rejected` | Stop | OK |
| CSTP | Transport loss, bad record, no DPD answer | `TunnelLost` | Retry | OK |
| CSTP | Disconnect, terminate | `ServerClosed` | Stop unless opted in | OK |
| CSTP | TLS alert, framing error | `Rejected` | Stop | OK |
| FortiSSL, managed | Transport loss, bad record, no echo | `TunnelLost` | Retry | OK |
| FortiSSL, managed | Stream end, LCP terminate, auth or idle timeout | `Rejected` | Stop, `Refused` | OK; `ServerClosed` would name it better |
| Any | Driver panic or clean exit | none | Stop, `Internal` | OK |

FortiSSL has no `connect_with_recovery` path: it returns `Unsupported`. `connect_fortissl_rebinding` uses the older rules.

### A failed attempt

| Engine | Event | Class | Decision | Verdict |
| --- | --- | --- | --- | --- |
| Session | Connect deadline | `Timeout` | Retry | OK |
| Session | Changed configuration, not accepted | `Config` | Stop, `ConfigurationChanged` | OK |
| Any | Name lookup, TCP connect, unreachable | `Handshake` or `Io` | Retry | OK |
| Any | Prompt dismissed | `Cancelled` | Stop, `PromptDismissed` | OK |
| WireGuard | No answer | `Timeout` | Retry | OK; a wrong key looks the same |
| OpenVPN | Certificate, name or policy refusal | `Rejected` | Stop | OK; an on-path attacker can forge it, documented |
| OpenVPN | First `AUTH_FAILED` | `Rejected` | Stop | OK |
| OpenVPN | `RESTART` before the push | `Rejected` | Stop | Finding 9 |
| IKEv2 | Certificate, identity or key failure | `Handshake` | Retry | Finding 1 |
| IKEv2 | EAP refusal, unanswered password | `Rejected` | Stop | OK |
| IKEv1 | Wrong key | `Handshake` | Retry | Silence cannot be told from loss |
| IKEv1 | Quick mode refused | `Rejected` | Stop | OK, except an ISAKMP DELETE (finding 9) |
| L2TP | PPP authentication or address refused | `Rejected` | Stop | OK |
| L2TP | StopCCN, CDN or terminate in setup | `Rejected` | Stop | Finding 9 |
| SSTP | Certificate, PPP refusal | `Rejected` | Stop | OK |
| SSTP, CSTP | HTTP status other than 200 | `Rejected` | Stop | Finding 4 |
| SSTP, FortiSSL | Damaged record in the TLS handshake | `Rejected` | Stop | Documented limit; CSTP does the same, but SECURITY_MODEL omits it |
| CSTP, FortiSSL | Cookie reused, declined or over budget | `Rejected` | Stop | OK |

## Checked and found sound

- **Opt-in:** `connect` uses `monitor_raw`, which never reconnects. SSTP, CSTP and L2TP stay single-attempt there.
- **`connect_rebinding`:** The diff keeps its delays, per-loss attempt count and stop conditions. It uses no jitter, no time limit and no return after a server close. It does emit the new events, so its queue fills sooner.
- **Shutdown races:** Shutdown is tested first in every `select!`. `Connected` is published under the state lock, after testing the shutdown token. A tunnel that is up but not published is retired and its driver joined.
- **Time limit:** Cutting an attempt cancels its token and drops the connect future. L2TP, the only engine with a task before the tunnel is up, has a drop guard for this. No driver was left in any test.
- **Prompts:** The limit cancels an open prompt exactly once (tested). A disconnect during a prompt ends as `Disconnected`.
- **Address change:** Refused by default as a terminal error. When accepted, the configuration changes in the same step as `Connected`.
- **No traffic between tunnels:** The old stack is retired before any attempt, and sockets and lookups return `Closed`. The one lookup outside the tunnel is the gateway's own name.
- **No duplicate stack:** `install` runs only after `retire`, under one lock, and refuses while closing.
- **Counters:** They saturate. The backoff shift is capped at 31.
- **Jitter:** `RandomState` is seeded by the system for each thread, so clients spread. It protects nothing secret.
- **Event order:** `TunnelLost`, state changes and failures, then `TunnelConfigChanged`, `Reconnected`, `Connected`. `ReconnectStopped` follows `Failed`, with one `Warning` between them.
- **Reason strings:** Server text from OpenVPN, IPsec, PPP and SSTP is reduced to printable ASCII and bounded. No credential reaches a reason.
- **TLS resumption:** Disabled in OpenVPN, SSTP, CSTP, inner EAP-TLS and managed FortiSSL.
- **Unauthenticated packets:** None ends an established IPsec, L2TP or WireGuard session. A TCP reset, or a TLS record injected into a TLS engine, loses the tunnel, and that is retried.
- **Public API against `b31ad5b`:** No public item was removed or changed in the library crates, and no field was added to an existing public struct in `vpn-core` or the client and engine configuration files checked. New enum variants are on `#[non_exhaustive]` enums. Two `vpn_cli` functions changed signature; that crate declares itself not a public API.
- **Existing tests:** All `vpn-core` tests pass with `--features mock`.

## Not checked

- Live servers, and any behaviour on macOS or Windows.
- Findings 1 to 4 and 9 to 11 end to end. They rest on source, and finding 1 also on an existing test I read but did not run.
- Engine test suites, which other reviewers cover.
- `cargo-semver-checks`. The API comparison was a diff of public lines.
- Memory use over many real reconnects.
- The `.ovpn` importer changes in the same commit, beyond the `[reconnect]` table.

Throwaway tests and `target-core` were removed from the worktree.

## Questions for the owner

1. Should IKEv2 certificate, identity and key failures be final (finding 1), or should the documents describe the retries?
2. Should `after_server_close = false` also stop after an IKE DELETE, an L2TP close and an OpenVPN `RESTART` (finding 2)?
3. Is one extra login after a refused OpenVPN password acceptable (finding 3)?

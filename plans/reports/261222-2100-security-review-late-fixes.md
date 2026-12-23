# Security review: revocation-list detection, recovery rules, UDP receive buffer

**This is an AI review, not a professional audit.** The reviewer did not write the code.

- **Commits:** `e77d217` (revocation lists), `33b2027` (recovery), `e422ad9` (UDP sockets), with the code around them.
- **State:** probes ran on `c17000b`. `020d665` landed during the review and changes the IKE retry code. I checked finding 2 against it by reading; I did not review it in full. Line numbers are those of `020d665`.
- **Method:** source reading (also smoltcp at the pinned revision and the PEM reader of `rustls-pki-types`), and throwaway tests in a worktree that is removed. "Probe" means such a test was run.

## Result

No critical or high finding. One medium: **a supplied revocation list can still be ignored silently**, so the first required behaviour is not met. Six low findings follow.

| # | Severity | Finding |
| --- | --- | --- |
| 1 | Medium | A list with another kind of damaged marker, or under an ignored label, is dropped silently |
| 2 | Low | A failed certificate check or refused key is retried if one of the three IKE tries ends differently |
| 3 | Low | The passing IKE refusals still end a recovery once the gateway has authenticated |
| 4 | Low | `connect` and `connect_rebinding` now retry an OpenVPN `RESTART` during setup; before they did not |
| 5 | Low | The time limit alone no longer bounds a recovery |
| 6 | Low | Full UDP sockets can hold about 90 MiB, or 560 MiB at an MTU the server chooses; this is not documented |
| 7 | Low | The UDP buffer holds one batch, not "a whole burst": the stack can take several batches before a reader runs |

| Required behaviour | Met? |
| --- | --- |
| A supplied list is never silently ignored | **No** (1) |
| Failed credentials, certificate checks, revoked access and policy refusals are never retried by a recovery | Yes, except for mixed IKE tries (2) |
| Passing network errors may be retried | Yes; 3 is a gap in availability |
| `connect` and `connect_rebinding` behave as before | **No**, in one case (4) |
| Every recovery is bounded | Yes, by attempts; by time alone no longer (5) |
| No public API break | None found |
| Memory stays bounded | Yes, but the bound grew and is not documented (6) |

## Findings

### 1. Medium: some supplied revocation lists are still ignored

- **Where:** `crates/vpn-trust/src/lib.rs:35` (`PEM_BEGIN`), `:39` (`holds_no_list`), `:147`. The same marker is used in `crates/vpn-client/src/profile/files.rs:288` (`pem_blocks`).
- **Cause:** a block counts only if the text `-BEGIN ` appears exactly. Any damage inside that text makes it invisible to the PEM reader and to the check. Separately, a block under an ignored label is skipped without a look at its content.
- **Evidence:** probe with a CA and a list that revokes the server's certificate.

  | List block | Bundle |
  | --- | --- |
  | `----- BEGIN X509 CRL-----` (space before `BEGIN`) | **Accepted, 0 lists** |
  | `-----BEGINX509 CRL-----` | **Accepted, 0 lists** |
  | Tab or no-break space after `BEGIN` | **Accepted, 0 lists** |
  | Dashes turned into em dashes by an editor | **Accepted, 0 lists** |
  | No dashes, or `BEGN` | **Accepted, 0 lists** |
  | First line missing, the rest intact | **Accepted, 0 lists** |
  | Label `TRUSTED CERTIFICATE` or `PUBLIC KEY` | **Accepted, 0 lists** |
  | Two spaces after `BEGIN`; byte order mark before it | Refused |
  | Line ends of a lone CR | List read |

  For the first row I also verified the server's certificate: `CertRevoked` with the intact list, **accepted** with the damaged one.
- **Failure scenario:** an administrator pastes a list through an editor or a mail client that changes the dashes. The client starts without a warning. Someone on the path who holds the key of the revoked certificate can pose as the gateway.
- **Exploitability:** needs such a file and that key. An attacker cannot cause the damage from the network.
- **Affected:** `ca_pem` of OpenVPN, IPsec and FortiSSL (probe). The CA files of SSTP and EAP-TLS share the marker cases (source only); they refuse other labels.
- **Fix:** stop listing kinds of damage. Two checks cover every row above:
  1. Refuse any text outside a complete block that contains `BEGIN` or `END` next to a dash of any kind, or `X509 CRL`. An `END` line without its `BEGIN` is then an error too.
  2. For each block that is ignored because of its label, refuse the bundle if its content parses as a list.

  Use one function for both crates. Until then, ADR 0014 ("It is never ignored") promises more than the code does.

### 2. Low: a failed IKE authentication is retried when the tries differ

- **Where:** `crates/vpn-ipsec/src/handshake.rs:216`, `:1543`, `:1577`.
- **Problem:** the error is `AuthenticationFailed` only if all three tries were refused. The new rule adds three notifications that do not count as refusals. If try 1 and 2 fail the certificate check and try 3 gets `TEMPORARY_FAILURE`, the result is the retryable `Handshake`, and the certificate failure no longer appears in it.
- **Evidence:** source. The committed test `a_passing_refusal_or_a_silent_try_is_no_failed_authentication` fixes the same outcome for one silent try and two `AUTHENTICATION_FAILED`. `020d665` improves only the case of a gateway that no longer answers IKE_SA_INIT.
- **Failure scenario:** someone on the path without a valid certificate answers one try in three with `TEMPORARY_FAILURE`. The recovery continues to its limit, and every try discloses the username in IDi. That disclosure is a documented limit for a single attempt.
- **Exploitability:** on the path only. No password leaves the client, and the limits apply.
- **Fix:** if a try failed a certificate, identity or AUTH check, or got `AUTHENTICATION_FAILED`, prefer that error over a passing one, as `telling` does for OpenVPN remotes. This lets one forged reply end a recovery, so the owner should choose. Otherwise document it next to the rule in SECURITY_MODEL.

### 3. Low: passing refusals after authentication end a recovery

- **Where:** `handshake.rs:1061` (`on_eap`), `:1126` (`on_final`), `:1156` (`accept_child`).
- **Problem:** `INTERNAL_ADDRESS_FAILURE` and `TEMPORARY_FAILURE` are retryable only before the gateway has authenticated. With EAP the address is assigned in the last response, and with a pre-shared key in the response that carries the gateway's AUTH. So an exhausted address pool normally takes the path that is still `Rejected`.
- **Evidence:** the committed test `authenticated_failures_are_rejected` expects `Rejected` for `INTERNAL_ADDRESS_FAILURE` there.
- **Failure scenario:** a gateway restarts, all clients return, and its pool is full for a minute. Always-on sessions end for good.
- **Exploitability:** none; availability only. SECURITY_MODEL does say that refusals after authentication are final.
- **Fix:** return `Handshake` for the same three notifications there, and still send the DELETE. Weigh that a retry repeats the login, and with a one-time code or push asks the user again.

### 4. Low: `connect` and `connect_rebinding` changed for `RESTART`

- **Where:** `crates/vpn-openvpn/src/control.rs:684`.
- **Problem:** a `RESTART` during setup was `Rejected` in `v0.1.0`. It is now `Handshake` for every caller. `connect` and `connect_rebinding` therefore retry it within their `ReconnectPolicy`, and the engine goes on to the next remote, where it logs in again.
- **Evidence:** source of both versions. The changelog names the change; ADR 0004 still says `connect_rebinding` "behaves as before".
- **Exploitability:** none. The notice is authenticated and the retries are bounded.
- **Fix:** the new behaviour is sensible. Accept it as an exception to the requirement and correct ADR 0004, or make it depend on the session's rules.

### 5. Low: the time limit alone no longer bounds a recovery

- **Where:** `crates/vpn-core/src/session.rs:1063`.
- **Problem:** the time a young tunnel was up is added back to the limit. A server that accepts the client and drops it after 29 s uses up almost none of it. Then only `max_attempts` and the delays end the recovery.
- **Evidence:** probe with a 15 s limit, no delays and a very high `max_attempts`: five such tunnels in a row, 145 s, did not end the recovery.
- **With the defaults it is bounded:** 10 attempts, each tunnel under 30 s, and 300 s without a tunnel, so about 10 minutes.
- **Exploitability:** needs a server the client trusts and a policy that relies on `timeout` alone. Each cycle is a full login.
- **Fix:** say in the rustdoc of `timeout` and `max_attempts` that `timeout` does not limit a server that keeps dropping tunnels.

### 6. Low: the memory bound of UDP sockets grew and is not documented

- **Where:** `crates/vpn-netstack/src/udp.rs:27`, `:120`.
- **Problem:** the receive buffer grew from 8 to 256 full datagrams per socket. `NetStackConfig` can lower the TCP buffers but not this one, and `VpnClient` applications can set neither. SECURITY_MODEL gives only the TCP figure, about 256 MiB.
- **Evidence:** probe with 256 sockets that nobody reads.

  | Tunnel MTU | Sockets bound | All full | After reading everything | Calculated maximum |
  | --- | --- | --- | --- | --- |
  | 1420 | +8 MiB | +92 MiB | +92 MiB | 87 MiB of payload |
  | 9000 | +3 MiB | +484 MiB | +484 MiB | 561 MiB of payload |

  The second row reused memory from the first, so its growth is below the maximum. Memory once used is kept until the socket closes. An OpenVPN server can push `tun-mtu` up to 9000, whatever the client configured.
- **Failure scenario:** an application with many UDP sockets reads slowly. A hostile server pushes MTU 9000 and fills each socket, about 2.2 MiB apiece.
- **Exploitability:** needs an authenticated server and open sockets whose ports it knows. The bound holds. With few sockets the effect is small.
- **Fix:** limit the buffer in bytes as well, for example 256 datagrams but at most 512 KiB, and add the figure to SECURITY_MODEL. A setting in `NetStackConfig` would break applications that build that struct with a literal.

### 7. Low: several batches can arrive before a reader runs

- **Where:** `crates/vpn-netstack/src/stack.rs:399` and `:427`; the claim is in `udp.rs:24-26`.
- **Problem:** after a full batch the loop takes the next packet and starts another batch without yielding. One turn can also hold 257 packets: one from `recv` and 256 from the batch. The packet channel holds 1024.
- **Evidence:** probe on a single-threaded runtime:

  | Burst | Datagrams the reader got |
  | --- | --- |
  | 256 | 256 |
  | 257 | 256 |
  | 300 | 256 |

- **Impact:** silent loss of UDP datagrams in larger bursts. `netstack_drops` does not count them, because smoltcp drops them inside the socket. No security effect.
- **Fix:** yield to the runtime after a full batch (`tokio::task::yield_now`), and add one place. Correct the comment.

### Notes

- **Forged TLS 1.2 answer:** the change for TLS 1.3 is right, but an attacker on the path can answer with a ServerHello for TLS 1.2 and then an alert. That still ends a recovery. SECURITY_MODEL documents it, and a forged certificate does the same.
- **Order of OpenVPN remotes:** `telling` lets a refused certificate at one remote end the recovery even if another remote is only restarting. This is documented and the safe choice.
- **Larger datagrams:** a UDP socket can now receive a reassembled datagram of up to 64 KiB; before, about 11 KiB at MTU 1420. A shorter read buffer gets `DatagramTruncated`, which the DNS client handles.

## Checked and found right

- **List counting:** every list the reader returns is also counted, so a dropped one cannot be offset by another. A list swallowed by an unfinished block is refused. Unknown labels now fail closed.
- **`.ovpn` import:** `crl-verify` is refused, also under `ignore-unknown-option`.
- **TLS alert classes:** in TLS 1.3 the client sends its certificate as its handshake ends, so an earlier alert cannot be about it. A later one is authenticated and stays `Rejected`. Certificates this client refuses are `Rejected` at every stage.
- **OpenVPN refusals:** `AUTH_FAILED` during setup, `HALT` and unsupported challenges stay final. `RESTART` on a live session stays a lost tunnel.
- **First connect:** with a `RecoveryPolicy` it no longer retries `AuthenticationFailed`. Sessions without one still do.
- **Recovery limits:** attempts still count each tunnel lost early, an overflowing limit does not panic, and a running attempt stops at the limit. Disconnecting ends each wait.
- **SSTP:** moving the error kinds into `interrupted` changed no class.
- **Public API:** these commits add, remove or change no `pub` item.
- **UDP sockets:** the send buffer is unchanged, the socket limit is checked before the allocation, and the buffers go when a socket or the stack closes.
- **Text and secrets:** no new message contains a secret, and the `RESTART` text is still sanitised.

## Not checked

- Live servers, the lab, Docker, Windows and macOS. Zeroed buffers may count as used memory at once on Windows.
- The committed test suites as a whole. The unit tests of `vpn-core` passed; its lifecycle tests did not complete, because a probe of mine in the same run looped, and I did not repeat them.
- The SSTP and EAP-TLS profile path of finding 1, and findings 2 to 4, were read and not run.
- Fuzz targets, clippy, `cargo-semver-checks` and throughput.
- `020d665` beyond its effect on finding 2.

## Questions for the owner

1. Finding 2: should one failed certificate check among three tries end a recovery, although a single forged reply could then do it?
2. Finding 3: may a recovery repeat the login after a full address pool?
3. Finding 4: is the new `RESTART` behaviour of `connect` and `connect_rebinding` accepted?

## What was done about it

Written by the author of the fixes, after the review. An independent second look at these changes is still open.

| # | Status | Change |
| --- | --- | --- |
| 1 | Fixed | Base64 lines or the label of a list outside a complete block are refused, and so is a list under an ignored label. This holds for `ca_pem`, for the CA files of SSTP and EAP-TLS, and for certificate files. The profile path accepted a damaged marker too: a test showed it before the fix. |
| 2 | Fixed | Two refused tries of three are a failed authentication. One alone still is not, because a single forged reply could cause it. |
| 3 | Kept, documented in ADR 0004 | Another try would send the password again, and perhaps a one-time code or push request. |
| 4 | Kept, documented in ADR 0004 | The changelog already named it. The owner should confirm it. |
| 5 | Documented | Rustdoc of `RecoveryPolicy::timeout` and ADR 0004. |
| 6 | Fixed and documented | At most 512 KiB of received datagrams per socket; the total is in SECURITY_MODEL. |
| 7 | Fixed | The stack takes smaller batches and lets readers run between them. A reader that keeps up gets a burst of 1000 datagrams on one thread without loss. |

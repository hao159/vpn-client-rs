# Security risk register

State of 2026-12-23, commit `194d763`. An [audit of the whole library](261223-0215-security-audit-summary.md) found one High and four Medium risks that did block a release candidate. They are fixed, and no other such risk is known. A stable release still needs a review by a person who does this work professionally. All reviews so far were done by AI and are not a professional audit.

**Severity** is the damage if it happens. **Exploitability** is what an attacker needs. "On path" means able to read and change the packets between client and server.

## The seven risks left by the first phase

| # | Risk | Severity | Exploitability | Status | How |
| --- | --- | --- | --- | --- | --- |
| 1 | An expired CA certificate was accepted | Medium | On path, with a key of the expired CA | **Fixed** | Every protocol checks the CA's validity at each connect ([ADR 0014](../../docs/adr/0014-certificate-revocation-by-supplied-crls.md)) |
| 2 | Revocation was not checked | High | On path, with the key of a revoked certificate | **Fixed for callers who supply a CRL**, otherwise accepted | Lists beside the CA cover the whole chain. A missing, stale or badly signed list refuses the server. Without a list nothing is checked, as before |
| 3 | OpenVPN could use an AES-GCM key too long | Low | Very large traffic on one key | **Fixed** | Renegotiation at 7/8 of 2^36 blocks or packets, end of the tunnel at the limit, both directions |
| 4 | `INITIAL_CONTACT` can end another session of the same identity | Low | A valid login of that identity | Accepted, documented | Without it, a reconnecting client can get another address |
| 5 | Weak IKE pre-shared keys got no warning | Medium | On path, then guessing offline | **Mitigated** | Short keys give a warning event. A long but guessable key cannot be detected |
| 6 | SSTP accepts TLS 1.2 without Extended Master Secret | Low | A server with a valid certificate already | Accepted, documented | No session is resumed, no key is exported from it, and the certificate is always verified |
| 7 | An attacker on the path can stop IKEv1 | Low | On path | Accepted, documented | Part of the protocol. IKEv1 is an explicit opt-in. No access is gained |

## Risks found in this phase

### Fixed

| Risk | Severity | Fix |
| --- | --- | --- |
| A profile dropped a revocation list without a word when files were joined without a line break | High | `bcda5c1` |
| A server that floods an OpenVPN TCP connection could starve the whole client | High | `202d3ca` |
| A revoked intermediate CA in the bundle, or a newer partial list, hid a revocation | Medium | `bcda5c1` |
| A revocation list under another label or with a damaged marker was skipped, so a revoked server was accepted | Medium | `e77d217` closed part of it, `53a4efd` the rest |
| A recovery repeated logins that the server had refused, or had no working limit | Medium | `d3d71fb`, `33b2027` |
| One forged alert ended an OpenVPN connect | Medium | `202d3ca`, `33b2027`; see A3 for the rest |
| A failed IKE certificate check became a retryable timeout when the gateway stopped answering, or when one try of three ended otherwise | Medium | `020d665`, `53a4efd` |
| Slow UDP readers could hold up to 560 MiB if a server pushed a large MTU | Low | `935a4a9` and later: 600 KiB per socket |
| Fortinet SSL VPN resumed TLS sessions without checking the certificate again | Low | `edeec8d`, `bcda5c1` |

Found by the audit of the whole library on 2026-12-23:

| Risk | Severity | Fix |
| --- | --- | --- |
| An OpenVPN server could keep the client in an endless loop with data after a TLS close | High | `c305358` |
| A host in the tunnel could compute sequence numbers and ports of later TCP connections | Medium | `5360cb6` |
| A profile from someone else could have any file sent to its server as a password | Medium | `90ae489` |
| A multicast or broadcast address from a server panicked the client | Medium | `5360cb6` |
| An extreme IKEv1 lifetime panicked the driver | Medium | `00fbc8b` |
| A network failure during the IKEv2 password check ended the session for good | Low | `00fbc8b` |
| Held fragments kept whole read buffers, about 127 MiB instead of 1 MiB with Fortinet SSL VPN | Low | `5360cb6` |

### Accepted

| # | Risk | Severity | Exploitability | Why, and what limits it |
| --- | --- | --- | --- | --- |
| A1 | No CRL is downloaded and OCSP, stapled or not, is not evaluated | Medium | As risk 2 | A download happens before the tunnel is up, so it would leave outside it. The application downloads the list and supplies it |
| A2 | A stale list refuses every server | Availability | None | Deliberate: an unavailable revocation service must not switch the check off |
| A3 | A forged certificate or alert during the handshake, or a forged record later, can end a connect or a recovery | Low, availability | On path | An attacker there can also drop all packets. The alternative is repeating refused logins. A `tls-auth` or `tls-crypt` key closes it for OpenVPN |
| A4 | After an IKE DELETE, an L2TP close or an OpenVPN restart notice the client logs in again, even without `after_server_close` | Low | None | None of them says whether the client may return. A removed user is refused at the login |
| A5 | A server that closes while a tunnel is set up ends the recovery | Low, availability | None | It cannot be told from a refusal. The application can connect again |
| A6 | A CA without the `cRLSign` right may sign lists if the caller configured it | Low | The key of the configured CA | That key could issue any certificate anyway |
| A7 | `ReconnectStopped` is lost if the event queue is full | Info | None | The state `Failed` is never lost |
| A8 | MS-CHAPv2 can be broken offline | High | The tunnel around it must be broken first | Only inside a verified tunnel; an opt-in in SSTP and L2TP |
| A9 | Everyone who knows an IKE pre-shared key can pose as the gateway | High | Knowledge of the key | Explicit opt-in with a warning. Certificates are the default |
| A10 | The userspace TCP stack (smoltcp) has three open defects at the pinned revision, [#1234](https://github.com/smoltcp-rs/smoltcp/issues/1234), [#1275](https://github.com/smoltcp-rs/smoltcp/issues/1275), [#1276](https://github.com/smoltcp-rs/smoltcp/issues/1276) | Low, availability | A peer inside the tunnel, or plain packet loss | None damages or leaks data. A connection whose FIN was lost ends after 130 s. Uploads are slower after a loss. [ADR 0003](../../docs/adr/0003-smoltcp-userspace-stack.md) says why there is no fork |

| A11 | A recovery ends if an IKE gateway refuses the client after it authenticated, also for a full address pool | Low, availability | None | Another try would send the password again |
| A12 | The time limit of a recovery does not bound a server that keeps accepting and dropping the client | Low | A server the client trusts | The number of attempts does, about 10 minutes with the defaults |
| A13 | Eight recorded WireGuard handshake initiations, replayed into a new connect, stop its traffic for about 15 s | Low, availability | On path | The fix belongs in boringtun. No key or data is exposed |
| A14 | On macOS an extended access list that lets another user read a key file is not noticed | Low | An access list the user set | The owner and mode are checked. Not tried on a Mac |
| A15 | A profile can name a password file of another profile in the same directory | Low | The author of a profile the user installs | Read a profile before you install it |
| A16 | An IKEv2 gateway that pushes without `push_wait` in the profile may push once for each attempt | Low | None | The owner chose it. `push_wait` prevents it |

### Open, not security

- WireGuard and IPsec serve incoming packets first and have no guaranteed turn for outgoing ones. Over UDP the receive buffer limits the effect. It is part of the performance work.
- FortiGate is untested (**blocked**: no licence).

## Kept refusals

- **SHA-1 and MD5 signatures** on certificates and revocation lists: refused, without an option.
- **SHA-1 inside MS-CHAPv2 and as an HMAC** in protocols that define it: not a signature. These uses exist only where the protocol needs them, and the weak ones are opt-ins.
- **Two opt-ins that use them** existed before this phase and are off by default, each with a warning: `ike-rsa-sha1-auth`, where the gateway signs the IKE login with SHA-1 (FortiGate), and `openvpn-tls1-prf-data-keys`, where MD5 and SHA-1 derive the data keys (RouterOS). Neither relaxes a certificate check.
- **HMAC-SHA2 with AES-CBC** is an integrity check, not legacy, and is on by default after AES-GCM.
- **Fallback:** no mechanism is enabled because a stronger one failed.

## Decisions for the owner

1. Is A4 acceptable, or should such a close stop the recovery unless the application asks otherwise?
2. Is it acceptable that a connection without a CRL says nothing about the missing check (risk 2)? A warning event would be possible without breaking the API.
3. An OpenVPN restart notice during the setup is now a failed attempt for `connect_rebinding` too, where it used to end the session. Is this change accepted?

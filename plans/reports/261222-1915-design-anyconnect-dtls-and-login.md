# Design proposal: AnyConnect DTLS and login

Status: proposal only. Nothing here is implemented, and implementing any of it needs the owner's approval.

## Recommendation

1. Build the **login first**, limited to a password, a one-time code and a group choice, against ocserv. It removes the largest gap: today the application must bring a cookie from a stock `openconnect` login.
2. Build **DTLS second, and only as a prototype** until a DTLS library has been reviewed. TCP stays the channel that carries the session.
3. Do **not** implement the older Cisco key transport (a master secret sent in an HTTP header), and do not claim Cisco support from ocserv results.

ocserv is PARTIAL in the compatibility matrix for these two reasons alone: the library has neither a login of its own nor DTLS. CSTP over TLS itself passes.

## Basis

| Statement | Source |
| --- | --- |
| Message types, headers and the exporter label below | [draft-mavrogiannopoulos-openconnect-04](https://www.ietf.org/archive/id/draft-mavrogiannopoulos-openconnect-04.txt), an informational draft that expired in January 2024. It describes ocserv and openconnect, not Cisco products |
| `dimpl` 0.9.0 (2026-10-25), DTLS 1.2 and 1.3, sans-IO, PSK listed as a keyword, MIT or Apache-2.0 | [crates.io](https://crates.io/crates/dimpl). Metadata only: its code was not reviewed |
| `webrtc-dtls` 0.12.0, last published 2025-05-14 | [crates.io](https://crates.io/crates/webrtc-dtls). Metadata only |
| rustls has no DTLS | the version in this workspace |

Not checked: whether ocserv 1.3.0 in the lab follows the draft in every detail, which PSK cipher suites it accepts, and any Cisco ASA or FTD behaviour.

## Part 1: login

### Exchange

The client posts `config-auth` XML of type `init` to `/`. The server answers with `auth-request` and a form. The client answers with `auth-reply`. The server ends with `complete`, or sends another form for a second factor. HTTP 401 means that the login failed.

The draft defines no cookie and prefers a login and tunnel in one TLS session or a resumed one. This library never resumes TLS sessions. The first step is therefore to observe, in the lab, what ocserv returns to a client that opens the tunnel on a new connection.

### Security rules

- No credential is sent before the gateway's certificate chain, name and revocation status are verified. The login uses the same `vpn-trust` verifier as the tunnel.
- The client only sends fields it knows: user name, password, one-time code, group. A form that asks for anything else is refused, and its text is shown sanitised and shortened.
- A redirect to another host is refused. The form's action must stay on the verified gateway.
- SAML, client certificate enrolment, posture scripts ("CSD", "host scan") and downloads offered by the gateway are out of scope. The client never runs what a gateway sends.
- XML is parsed with a size and depth limit, without entities or DTD. `vpn-fortissl` already has such a parser; share it instead of writing a second one.
- `X-Pad` hides the length of the credentials, as the draft recommends.
- A refused login is `Rejected`. A recovery never repeats it. A one-time code is asked for again through the existing prompter and never replayed.

### API

Additive: a second constructor of `AnyConnectConfig` that takes credentials instead of a cookie, and `ProfileSection` fields for the user name and password file. The cookie path stays as it is. `AnyConnectConfig` has no public fields, so nothing breaks.

## Part 2: DTLS

### How the key is agreed

The client sends `X-DTLS-CipherSuite: PSK-NEGOTIATE` in its CONNECT request. The server answers with a UDP port and an `X-DTLS-App-ID`, which the client puts into the session id field of its DTLS ClientHello. Both sides derive a 256-bit key from the CSTP TLS session with the exporter label `EXPORTER-openconnect-psk`. The key never travels, and the DTLS channel inherits the authentication of the verified TLS session.

### Security rules

- Only `PSK-NEGOTIATE`. If the server offers only the older master-secret method, the session stays on TCP and says so once.
- AEAD cipher suites only. DTLS 1.2 at least.
- Over TLS 1.2, only when the TLS session uses the Extended Master Secret. Without it, an exported key is not bound to the verified session.
- Compression stays off.
- Losing UDP is not a downgrade: both channels carry the same authentication and equal ciphers. The change is still reported by an event.

### Behaviour

- Traffic starts on TCP at once and moves to UDP when the DTLS handshake is done. It moves back when DPD fails on UDP. CSTP keeps carrying control messages.
- Each channel has its own DPD. A session is lost only when TCP is lost, because the server ends the DTLS session with it.
- After a recovery, both channels are new. No key or App-ID is reused.
- The tunnel MTU must fit both channels. DPD packets with padding can probe the path; until that exists, the MTU of the server's answer is used.

### The library question

Writing DTLS ourselves is not proposed: it would be new cryptographic protocol code at a security boundary. `dimpl` fits the engine model (sans-IO) and is maintained, so it is the candidate. Conditions before use:

1. PSK with an exporter key and AEAD suites works against ocserv 1.3.0.
2. The caller can set the session id of the ClientHello. Without that, ocserv cannot match the DTLS session to the login, and this option fails.
3. Its cryptography comes from `ring`, or passes `cargo deny` with our licences.
4. Replay protection, handshake fragment limits and cookie exchange pass a review and fuzzing.

## Tests each part needs

| Part | Tests |
| --- | --- |
| Login | Right and wrong password, one-time code, group choice, unknown form field, redirect to another host, oversized and nested XML, untrusted certificate (nothing is sent), dismissed prompt |
| DTLS | Traffic over UDP proven on the server, UDP blocked before and during the session, loss, reordering, replayed and forged records, rekey, NAT rebinding, server restart, no TCP or UDP socket left at the end |

## Order of work

1. Record what ocserv 1.3.0 sends for login and `PSK-NEGOTIATE`, with the stock client.
2. Login, with a security review.
3. A throwaway DTLS prototype that answers conditions 1 and 2.
4. Decision on the library, then the DTLS implementation and its own review.

Each step can stop the next one. A Cisco claim needs an authorised ASA or FTD and its own row in the matrix.

## Unresolved questions

1. Is AnyConnect with ocserv a goal for the first stable release, or may it stay PARTIAL?
2. Is a dependency on a DTLS library acceptable in principle, given that this project prefers `ring` and `rustls`?

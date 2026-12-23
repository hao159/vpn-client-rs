# Security audit of the whole library

**State of 2026-12-23, later: findings 1 to 7, 9, 11, 12 and 13 are fixed**, with the owner's consent for 3 and 6. Findings 8 and 10 stay as documented limits. A [second review](261223-1000-security-rereview-audit-fixes.md) found no way around the fixes it called complete; its further findings were fixed or documented afterwards and were not reviewed again.

| # | Fixed in |
| --- | --- |
| 1, 9 | `c305358` |
| 2, 4, 7 | `5360cb6` |
| 5, 6, 12 | `00fbc8b` |
| 3 | `90ae489` |
| 13 | `f188bf3` |
| 11 | `194d763` |

The rest of this report describes the code before the fixes.

**Outcome: fix findings 1 to 5 before calling this a release candidate.** The audit found one High and four Medium problems. No way was found to get past a certificate check, read tunnel traffic, reuse a key or make the client use a weaker mechanism.

- **Scope:** all 13 crates at `9f2d662` (same library code as `ed31f9a`), CI workflows, dependencies, scripts. Report only: no source file was changed.
- **Method:** five independent AI reviewers with separate areas, who did not see earlier conclusions until they had their own list. The author read the shared certificate code and traced findings 1 to 6 again. Findings 1, 2, 4 and 5 were reproduced with tests or a program in a throwaway copy.
- **This is an AI review. It is not a professional security audit.**

| Category | Critical | High | Medium | Low | Info |
| --- | --- | --- | --- | --- | --- |
| Secrets in the tree and the history | 0 | 0 | 0 | 0 | 0 |
| Dependencies (`cargo deny`: advisories, licences, sources) | 0 | 0 | 0 | 0 | 0 |
| Code | 0 | 1 | 4 | 5 | 2 |
| CI | 0 | 0 | 0 | 1 | 0 |

## Must be fixed

| # | Severity | Where | Problem | Who can do it | Evidence |
| --- | --- | --- | --- | --- | --- |
| 1 | High | `crates/vpn-openvpn/src/control.rs:451` | Data after a TLS `close_notify` makes the client loop forever. One thread stays at 100 % CPU, and neither cancelling nor a timeout ends it. On a single-threaded runtime the whole application stops | An OpenVPN server that passed the certificate check | Reproduced: the call did not return within 5 s |
| 2 | Medium | `crates/vpn-netstack/src/stack.rs:235`, `ports.rs:42` | TCP sequence numbers come from a generator that is not cryptographic, and source ports count up by one. Someone who sees three connections can predict the next and forge data in connections without TLS | A host inside the tunnel that the client connects to and that can send packets with false source addresses | Generator reproduced: full state found from three values in 15 s on one core, next value predicted. The forged connection itself was not tried |
| 3 | Medium | `key_path` in `crates/vpn-client/src/profile.rs:678`, `profile/openvpn.rs:119` | A profile may name any file as `password_file`. OpenVPN then sends its line to the server that the profile names, for example an access token of up to 127 bytes | The author of a profile that the user installs and connects with | Traced, not run. ADR 0005 says that a profile's author is not trusted. The `.ovpn` import already refuses such paths |
| 4 | Medium | `crates/vpn-openvpn/src/push.rs:311`, `crates/vpn-netstack/src/config.rs:57` | A pushed multicast or broadcast address panics the client | An OpenVPN server that passed the certificate check | Reproduced |
| 5 | Medium | `crates/vpn-ipsec/src/ikev1/driver.rs:629` | A very long lifetime in a notify overflows the clock and panics the driver. The session ends and is not recovered | The IKEv1 gateway, or someone on the path who knows the pre-shared key | Reproduced; an ordinary value passes |

Fixes:

1. End the exchange when `read_tls` takes no bytes, as `crates/vpn-ppp-eap/src/lib.rs:434` does.
2. A random port for each connection and a keyed or cryptographic sequence number. smoltcp draws the number itself, so this may need `random_seed` replaced for each connection or a change upstream; decide after a look at its API. `SECURITY_MODEL.md` line 35 calls this mitigated and must be corrected in any case.
3. Accept `password_file` and `psk_file` only inside the profiles directory, unless the user opts out. **This breaks profiles that point elsewhere, so the owner decides.**
4. Refuse such addresses in `push::parse`, and in `NetStackConfig::validate` for every protocol.
5. Limit the value to our own lifetime and add with `checked_add`.

## Should be fixed

| # | Severity | Where | Problem |
| --- | --- | --- | --- |
| 6 | Low | `crates/vpn-ipsec/src/handshake.rs:1561` | If the network fails while an IKEv2 gateway checks the password, the session ends for good instead of reconnecting. This was chosen so that a user is not asked twice for a push approval, but it also applies without push or one-time code. Traced; an existing test asserts it. **Owner decides** |
| 7 | Low | `crates/vpn-netstack/src/reassembly.rs:210` | With FortiSSL, held fragments keep whole read buffers in memory, about 127 MiB instead of the 1 MiB limit. Calculated by the reviewer |
| 8 | Low | `crates/vpn-wireguard/src/engine.rs:111` | Eight recorded handshake messages, replayed into a new connect, replace every session of it. Traffic stops for about 15 s. Traced by the reviewer |
| 9 | Low | `crates/vpn-openvpn/src/control.rs:652` | A server can write warnings to the log without limit |
| 10 | Low | `check_unix_owner_and_mode` in `profile.rs` | On macOS, an access list that lets another user read a key file is not noticed. Not tried on a Mac |
| 11 | Low | `deny.toml`, `fuzz.yml` | CI does not check that the pinned smoltcp revision belongs to upstream. Today's revision does: it is on upstream `main` and its signature is valid |
| 12 | Info | `crates/vpn-ipsec/src/driver.rs:771` | A replaced IKEv2 child SA still receives after its lifetime |
| 13 | Info | `crates/vpn-anyconnect/src/engine.rs:361` | One event for each dropped packet can crowd out warnings |

Documentation gaps: EAP-TLS inside L2TP does not protect against someone who holds the IKE pre-shared key; one hostile tunnel host can use all 256 sockets, which also stops DNS.

## Checked and sound

- **Certificates:** only the configured CA, its validity, revocation of the whole chain when a list is supplied, the gateway's name for IKEv2, no SHA-1 or MD5 certificate signatures.
- **Credentials:** no password or EAP answer leaves before the server is verified.
- **Keys and packets:** no nonce or sequence number is reused, integrity is checked before use, replay windows hold, rekeys leave no unprotected traffic.
- **Downgrade:** no weaker mechanism is used without its own opt-in.
- **Leaks:** no path for application traffic or tunnel DNS outside the tunnel; no secret in logs or `Debug` output.
- **CLI:** socket, pipe and proof of the daemon's identity; the only `unsafe` code, on Windows.
- **CI:** read-only permissions, no secrets, every action pinned to a commit.

## Not covered

The inside of ring, rustls, webpki, boringtun and smoltcp beyond the traced functions; timing attacks; real Windows and macOS machines; FortiGate (no licence); GitHub repository settings.

## Consequence for the release

- The running 24 hour test uses the code before these fixes. It still shows stability, but the fixed code needs its own run.
- The risk register and the readiness report say that no known risk blocks a release candidate. That is no longer true and changes with the fixes.

## Area reports

[OpenVPN](261223-0152-security-audit-openvpn.md), [IKEv2 and ESP](261223-0152-security-audit-ikev2.md), [IKEv1, L2TP, PPP, SSTP](261223-0152-security-audit-ikev1-l2tp-sstp.md), [network stack and TLS VPNs](261223-0152-security-audit-netstack-tls-vpns.md), [CLI, profiles, supply chain](261223-0152-security-audit-cli-profiles-supply-chain.md).

## Questions for the owner

1. May `password_file` and `psk_file` be limited to the profiles directory (finding 3)?
2. Should an IKEv2 login that timed out be tried again when neither push nor one-time code is set (finding 6)?

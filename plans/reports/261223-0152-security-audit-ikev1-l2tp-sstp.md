# Security audit: IKEv1, L2TP/IPsec, PPP authentication, SSTP

Date 2026-12-23, commit `9f2d662`, branch `test/routeros-interop-lab`. Read-only: every statement comes from reading code. Nothing was built, run or tested, and no lab host was touched. AI review, not a professional audit.

**Result:** no authentication bypass, no plaintext L2TP path and no method downgrade found. One new defect (F1, Medium): an authenticated IKEv1 gateway can panic the client's IPsec driver with one message. One known protocol limit (F2, Low) is not spelled out in the docs.

## Findings

### F1. Medium: a lifetime notify from the IKEv1 gateway panics the driver (new)

**Where:** `crates/vpn-ipsec/src/ikev1/driver.rs:628-629`, arithmetic at `driver.rs:66-72`.

**Attacker:** the authenticated gateway, or anyone on the path who holds the pre-shared key and poses as the gateway.

**Steps**

1. Complete main mode and quick mode as usual, so `driver::run` is running.
2. Send one authentic INFORMATIONAL message under the ISAKMP SA, with a fresh message id. Its notify is RESPONDER-LIFETIME (24576), protocol ISAKMP. The data is life type 1 (seconds) and an 8-byte life duration of `ff ff ff ff ff ff ff ff`.

**Trace**

- `wire.rs:292-297` accepts attribute values of up to 8 bytes, so the value is `u64::MAX`.
- `phase1.rs:298-311` (`responder_lifetime`, `isakmp_lifetime`) returns `Duration::from_secs(u64::MAX)` without a limit.
- `driver.rs:480-482` checks the hash and the message id, then calls `on_informational`.
- `driver.rs:629` calls `Schedule::new(now, lifetime, ..)` before line 631 compares it with the current schedule.
- `driver.rs:70` computes `since + lifetime / 100 * 85`, about 1.6e19 s. `Instant + Duration` panics when the clock cannot hold the result (tokio 1.54.1 passes it to std).

The other lifetime inputs are safe, because each takes the minimum with ours first: `phase1.rs:468`, `phase1.rs:758-760`, `phase2.rs:182`, `phase2.rs:360-361`, `mod.rs:286`. The IKEv2 driver already uses `checked_add` for this (`crates/vpn-ipsec/src/driver.rs:556-563`).

**Impact**

- The driver task dies without sending its DELETE messages (`driver.rs:821` is not reached).
- `l2tp_engine.rs:298-300` and `:330` turn the panic into `VpnError::Engine`. `vpn-core/src/session.rs:1022-1049` recovers from `TunnelLost`, not from `Engine`, so a managed session gives up for good instead of reconnecting.
- An application built with `panic = "abort"` ends as a whole.
- No key or plaintext is exposed.

**Confidence:** confirmed by trace, not run.

**Fix:** limit the value at the source, for example `lifetime.min(self.parties.lifetimes.isakmp)` at `driver.rs:628`. Also make `Schedule::new` use `checked_add`, so that no later caller can repeat this.

**Regression test:** in `ikev1/tests/driver.rs`, use `Order::Inform` to send that notify with duration `u64::MAX`, then check that `echo` still works and that `stop` sees the deletes. Repeat with `i64::MAX`, which overflows at line 71. The fuzz harness calls `isakmp_lifetime` (`ikev1/fuzz.rs:102`) but never builds a `Schedule` from it, so it cannot find this; it should.

### F2. Low: EAP-TLS inside L2TP does not protect against a holder of the IKE pre-shared key (KNOWN in part)

**Where:** `crates/vpn-l2tp/src/ppp.rs:651-654`.

**Steps:** an attacker on the path who knows the pre-shared key poses as the gateway, and opens an L2TP/IPsec connection of its own to the real gateway. It relays the PPP frames in both directions. EAP-TLS completes between the client and the real server. The attacker then reads and changes the inner IP packets.

**Why it works:** the EAP-TLS key is discarded, because L2TP/IPsec (RFC 3193) has no crypto binding like SSTP's. Nothing ties the PPP login to the IPsec SA.

**Status:** risk register A9 accepts that a key holder can pose as the gateway. The security model names the consequence for MS-CHAPv2 only. A user can wrongly expect certificates in PPP to close the gap.

**Confidence:** confirmed by trace. It is a limit of the protocol, not a coding error.

**Fix:** one sentence in `docs/SECURITY_MODEL.md` (rows on the pre-shared key and on EAP-TLS): with a shared pre-shared key, PPP EAP-TLS proves the user to the server but does not protect the traffic. Use IKEv2 with a gateway certificate.

**Test:** none; documentation only.

## Already accepted (KNOWN)

| Behaviour seen in the code | Where it is accepted |
| --- | --- |
| Whoever answers main mode gets HASH_I and can guess the key offline (`phase1.rs:713-727`) | Register 5, A9; security model, pre-shared key row |
| An attacker on the path can stall or stop IKEv1 | Register 7 |
| A forged TLS alert or certificate during the SSTP handshake ends the connect or recovery (`link/engine.rs:208-216`) | Register A3 |
| SSTP allows TLS 1.2 without Extended Master Secret (`https.rs:39-42`) | Register 6 |
| MS-CHAPv2 can be broken offline once the outer tunnel is broken | Register A8 |
| Two clients behind one translator, both on port 1701 | Security model, "Cleartext L2TP" |
| One spoofed datagram ends an `l2tp-lab` session (`socket.rs:126-133`) | Security model, "Lab code in production builds" |
| `vpn_l2tp::Call` is a public plaintext codec | Security model, "Cleartext L2TP" |

## Verified as sound

### IKEv1

Paths are in `crates/vpn-ipsec/src/ikev1/`.

| Property | Where |
| --- | --- |
| HASH_R covers both public values, both cookies, our SA body and the gateway's identity body, in responder order; compared in constant time before the identity is used | `phase1.rs:730-744`, `765-781` |
| The configured `gateway_id` is checked after HASH_R, and again when the ISAKMP SA is replaced | `phase1.rs:752-757`; `driver.rs:508-510` |
| Our own key exchange values sent back are refused; there is no main mode responder to reflect to | `phase1.rs:647-656` |
| MODP values must have 256 bytes and lie in 2..=p-2; ECP values have a fixed length and ring checks the point. Our exponent has 512 random bits | `dh.rs:66-105`; `keys.rs:237-251` |
| SKEYID, SKEYID_d/a/e and the truncation to the AES key; KEYMAT per direction, by SPI | `phase1.rs:680-692`; `phase2.rs:202-248` |
| IV chaining: phase 1 from the public values, then the last block; each later exchange from the last phase 1 block and its message id | `phase1.rs:144-147`, `700`, `724`, `751` |
| Quick mode and INFORMATIONAL act only after HASH(1), (2) or (3) verifies; a gateway's rekey is installed only after HASH(3) | `phase2.rs:329-334`, `402-407`, `464-468`; `driver.rs:568-582` |
| Unprotected notifies never end an exchange | `phase1.rs:558-566`; `driver.rs:473-475` |
| Replayed and reflected messages are dropped by a record of message ids that includes ours | `driver.rs:101-122`, `480-485`, `591-594` |
| Both directions can never share a KEYMAT: equal SPIs are refused | `phase2.rs:345-348`, `423-428` |
| Only offered suites, UDP-encapsulated transport mode and exactly our UDP flow are accepted; a key exchange nobody offered is refused | `phase1.rs:440-470`; `phase2.rs:134-185`, `349-358` |
| Forged NAT detection only relaxes the address in the identities and the inner UDP checksum. Port, protocol and ESP integrity still hold, and a rekey does not take over new values | `phase2.rs:87-90`; `driver.rs:426-430`, `517-519` |
| Parsers: lengths checked, at most 64 payloads or attributes | `wire.rs:103-117`, `230-309` |
| Bounded state: 4 SAs of each kind, 4096 message ids, SA replaced no sooner than 60 s by lifetime | `driver.rs:39-44`, `406`, `525` |

### ESP transport and L2TP

| Property | Where |
| --- | --- |
| Integrity and replay are checked before anything is read; the window moves only after authentication; sequence numbers do not wrap | `esp.rs:187`, `239-296` |
| Only UDP between the negotiated ports is accepted from ESP | `esp/transport.rs:128-156` |
| No plaintext L2TP: the session has only the driver's channel, both drivers seal everything they take from it, and a lost driver ends the session | `l2tp_session.rs:249-273`, `572`; `ikev1/driver.rs:706-728`; `driver.rs:1540-1568` |
| IKEv2 must confirm transport mode and the exact selectors, also when rekeying | `l2tp_policy.rs:203-239`; `driver.rs:206-229` |
| L2TP messages for other ids are dropped; AVP lengths are checked; hidden or unknown mandatory AVPs are refused | `vpn-l2tp/src/lib.rs:134-138`; `wire.rs:82-152`, `235-254` |
| Gateway addresses and routes: the client's networks come only from the configuration, and packets are filtered in both directions. A DNS server outside them is unreachable, not leaked | `l2tp_session.rs:237-246`, `690-713` |

### PPP, EAP-TLS and MS-CHAPv2

| Property | Where |
| --- | --- |
| Only the configured method is acknowledged. PAP, CHAP-MD5, MS-CHAPv1 or no authentication get a Nak or end the link | `vpn-l2tp/src/ppp.rs:559-592`; `vpn-sstp/src/link.rs:171-195` |
| IPCP starts only after authentication; earlier IPCP and IPv4 are discarded or refused | `ppp.rs:460-472`, `682-693`; `vpn-sstp/src/lib.rs:175-188` |
| MS-CHAPv2: the authenticator response is required and compared in constant time; one challenge gets one response; a second challenge ends the link | `chap.rs:175-202`; `mschapv2.rs:41-67` |
| MS-CHAPv2 and MPPE key derivation follow RFC 2759 and RFC 3079, with the RFC examples as tests | `mschapv2.rs:92-227` |
| EAP-TLS: success needs a finished handshake, a client certificate the server asked for and, with TLS 1.3, the protected success byte. No resumption; TLS 1.2 needs Extended Master Secret | `vpn-ppp-eap/src/lib.rs:233-243`, `353-362`, `431-479` |
| EAP-TLS messages are limited to 64 KiB, and to 256 (SSTP) or 512 (L2TP) packets | `lib.rs:403-416`; `link.rs:251`; `ppp.rs:263` |

### SSTP

| Property | Where |
| --- | --- |
| The HTTP request and every credential come after the certificate chain, name, revocation lists and the server EKU were checked | `vpn-sstp/src/https.rs:202-253` |
| The crypto binding cannot be skipped: `bind` needs the server's nonce and a key that is not zero, and IPCP and IP are refused in both directions before it | `lib.rs:175-188`, `208-230`; `link.rs:212-219`, `454-459` |
| The binding covers the leaf certificate of this TLS connection; a server offering only SHA-1 is refused | `lib.rs:142-147`, `221-228` |
| Frames are at most 4095 bytes, the HTTP response 8 KiB, and the negotiation 60 s | `lib.rs:24`, `55-66`; `https.rs:126-135`; `link.rs:447` |
| DNS servers outside the configured networks are dropped | `link/engine.rs:220-226` |

### Secrets

- `Debug` output hides the pre-shared key, SA keys, NT hash and private key: `config.rs:89-93`, `phase1.rs:114-123`, `chap.rs:56-64`, `vpn-ppp-eap/src/lib.rs:170-179`, `l2tp_engine.rs:145-162`.
- Text from the peer is reduced to printable characters and cut: `mod.rs:69-77`, `chap.rs:246-252`, `https.rs:99-114`.
- Shared secrets, SKEYID keys, KEYMAT, the EAP-TLS key and the MS-CHAPv2 keys are in `Zeroizing` buffers. Working copies inside `crypto-bigint`, ring and rustls are not.

## Not covered

- Runtime behaviour: no build, test, fuzz run or live check. F1 needs its test to be confirmed.
- Constant-time behaviour of `crypto-bigint`, `des`, `aes` and ring below their interfaces.
- The certificate and CRL code in `vpn-trust`, and the IKEv2 handshake and driver except where transport mode touches them.
- How the server side treats the SSTP binding or L2TP messages.
- CPU cost under a packet flood; only memory and packet limits were checked.
- The `l2tp-lab` code (`handshake/transport/`) was read for message acceptance and rekeying only, since it is not in production builds.

# Security review: interop fixes since 7c3dd43

This is an AI review, not a professional audit. It covers `git diff 7c3dd43 HEAD` (HEAD `8799171`) for `vpn-netstack`, `vpn-openvpn`, `vpn-anyconnect` and `vpn-sstp`.

## Outcome

No critical, high or medium finding. None of the four changes weakens authentication, encryption or the split-tunnel filters, and none adds a fallback that ADR 0013 forbids. There are five low findings and one informational one. The two worth fixing first are L1, because the documented memory bound is false, and L2, because it gives users a wrong diagnosis.

| ID | Severity | Where | Finding |
| --- | --- | --- | --- |
| L1 | Low | `vpn-netstack/src/reassembly.rs:247`, `:262` | The 1 MiB limit counts trimmed lengths, not the memory held: 12 MB at MTU 1400, 74 MB at MTU 9000 |
| L2 | Low | `vpn-sstp/src/https.rs:65`, `link/engine.rs:216` | An error of the inner EAP-TLS server is reported as an error of the outer gateway |
| L3 | Low | `vpn-sstp/src/https.rs:73` | Certificate names enter the error unbounded and with raw control characters |
| L4 | Low | `vpn-netstack/src/reassembly.rs:173` | An IPv6 atomic fragment is not handled on its own, contrary to RFC 6946 |
| L5 | Low | `vpn-netstack/src/reassembly.rs:184` | After an overlap, later fragments of the same packet start a new reassembly |
| I1 | Info | `vpn-netstack/src/reassembly.rs:194` | Some discarded fragments are missing from the drop counter |

"Verified by test" means a throwaway test in a copy of HEAD outside the repository. The repository source was not changed.

## Findings

### L1: the memory limit does not count what is held

`parse_v4` and `parse_v6` cut trailing bytes with `Bytes::truncate`, which keeps the whole allocation. `Reassembler::bytes` then adds only the shortened length.

- **Input:** a hostile gateway sends inner IPv4 packets as long as the MTU, each with `total_len` 28, `MF` set and eight data bytes. It sends 127 fragments for each of 64 identifiers and never completes a packet.
- **Result:** the reassembler counts 227,584 bytes, so `MAX_BYTES` never applies. Live heap growth was 12,037,632 bytes at MTU 1400 and 73,810,432 bytes at MTU 9000, the largest MTU allowed.
- **Reach:** `vpn_core::inbound_allowed` does not compare `total_len` with the packet length, and the OpenVPN and ESP drivers pass on the decrypted buffer unchanged. AnyConnect requires equal lengths, so it is not affected. The memory is held until another fragment arrives after 30 s or the stack closes. It is finite, which is why this is low.
- **Verified by:** a test with a counting allocator, and reading the OpenVPN and ESP receive paths.
- **Fix:** when `total` is less than `packet.len()`, copy the used part with `Bytes::copy_from_slice(&packet[..total])`. Add a test with padded fragments.

### L2: inner EAP-TLS errors are blamed on the gateway

`tls_refusal` accepts any `rustls::Error` in the I/O error. The comment on `is_unauthenticated_record` says that the EAP-TLS peer reports its errors without a rustls source. That is not so: `vpn-ppp-eap/src/lib.rs:426` wraps the rustls error directly.

- **Input:** the outer TLS connection succeeds. The authentication server behind the gateway then answers the inner ClientHello with a `handshake_failure` alert.
- **Result:** `Rejected("SSTP TLS: the gateway accepts none of our cipher suites; ...")`, although the gateway had just accepted one. An inner `unknown_ca` alert, which can mean that the client certificate was refused, reads `SSTP TLS: received fatal alert: UnknownCA`.
- **Impact:** a wrong diagnosis that could lead someone to weaken the gateway's TLS settings. No check is bypassed.
- **Verified by:** a loopback test through `SstpEngine::connect`.
- **Fix:** add the reason only to errors from `TlsConnector::connect` in `open`, for example with a private error type. Correct the comment too.
- **Older defect with the same cause:** an unparsable inner TLS record becomes `Handshake("SSTP negotiation interrupted")`, which is retryable, although it arrived inside the authenticated outer stream. The same test showed this. The code predates this branch.

`handshake_failure` is also a general alert (RFC 8446 section 6.2: no acceptable set of security parameters). "Probably accepts none of our cipher suites" would be more accurate.

### L3: certificate names reach the error text unbounded and unescaped

For a name mismatch, `other.to_string()` lists every name in the certificate, and webpki prints DNS names without escaping them.

- **Input:** a certificate that chains to the configured CA, carries other names, and is presented by the gateway or by someone on the path.
- **Result:** 900 names gave an error of 68,531 bytes. The name `a\x1b[2J\nerror: forged` arrived with its escape character and line break intact, so an application that prints the error can have its terminal or log manipulated.
- **Limits:** the certificate chain is checked before the name. A certificate from an unknown CA gave only `BadSignature`, without names. The configured CA must therefore have issued the certificate. rustls limits a handshake message to 64 KiB.
- **Secrets:** no password, key, cookie or PPP data can reach this text.
- **Verified by:** a loopback test through `SstpEngine::connect`.
- **Fix:** give `NotValidForNameContext` a fixed text with the expected name only, or escape control characters and cut the text at about 200 characters.

### L4: atomic IPv6 fragments share state with ordinary fragments

RFC 6946 section 4 requires a packet with a Fragment header, offset 0 and no further fragments to be processed on its own, even if other fragments have the same identifier. `push` looks up the pending packet first.

- **Input:** the first fragment of packet 7, then an atomic fragment with the same addresses and identifier 7, then the rest of packet 7.
- **Result:** neither packet is delivered. The atomic fragment alone is delivered.
- **Impact:** someone who can forge the peer's address inside the tunnel, and guess the identifier, can discard a packet. They can do the same with an overlap, so little is gained. Only tunnels with inner IPv6 are affected.
- **Verified by:** a unit test.
- **Fix:** in `push`, join a fragment with `offset == 0 && !more` at once, without touching `pending`.

### L5: an overlap does not discard fragments that arrive later

RFC 5722 section 4 also discards the fragments of an overlapping packet that have not yet arrived. Here the entry is removed and its identifier forgotten.

- **Input:** genuine first fragment, forged first fragment, genuine last fragment, forged first fragment again.
- **Result:** the last push delivers a packet made of forged and genuine data.
- **Impact:** someone who can forge fragments can also send theirs first, without any overlap, so this gives them no new ability. The transport checksum still applies, and it is not a security control.
- **Verified by:** a unit test.
- **Fix:** keep the entry as a marker without fragments until its timeout, or correct the module comment, which cites RFC 5722 without this limit.

### I1: some discarded fragments are not counted

If a push expires old packets and also completes one, `Inbound::Packet` carries no count. In the test, ten expired fragments went unreported. A packet that fails in `join` counts as one drop, however many fragments it had. Only the statistics are affected.

## Checked and found sound

### Fragment reassembly

- **Limits:** the limits on packets, fragments and counted bytes held after every step of 400,000 mutated inputs. The counted bytes always matched the stored fragments, and nothing panicked. L1 is about what is counted.
- **Correct joining:** up to 20,000 random IPv4 and IPv6 packets, shuffled and partly duplicated, were each delivered exactly once with the right content.
- **Header lengths:** the pinned smoltcp revision refuses IPv4 headers shorter than 20 bytes before the reassembler uses the length. Packets over 65,535 bytes are refused.
- **Filters:** the engines check source and destination on every fragment, and both are part of the key. A joined packet therefore cannot carry addresses that were not allowed.
- **Nesting:** a joined packet is not parsed for fragments again, so there is no recursion.
- **Large replies:** smoltcp drops outbound packets above the MTU for both IP versions, and automatic echo replies are not compiled in. A large joined packet cannot cause an oversized reply.
- **Time:** the timeout uses a monotonic clock, and later fragments do not extend it.
- **Remaining limit:** 64 small incomplete packets push out everyone else's. A peer behind the gateway can thus suppress fragmented traffic. Before this change all of it was lost, so this is not a regression.

### OpenVPN without a peer id

- **Format:** it matches OpenVPN 2.6.14. `tls_prepend_opcode_v1` adds the one-byte header after encryption, and `handle_data_channel_packet` starts the additional data after that byte. I compared both functions with the source.
- **Nonces:** each key has one packet counter that only rises and fails before it wraps. The format is fixed for the session, so a key never seals both formats.
- **Replay:** the window is checked first and advances only after the tag verifies. Each key has its own window.
- **Key ids:** the first byte is not authenticated, but it only selects a key. A changed key id finds no key or fails the tag, and sending moves to a new key only after a packet verified on it.
- **Downgrade:** the peer id comes from the push reply inside TLS, so an attacker on the path cannot remove it. A later push reply cannot change the format. A session with a peer id refuses `DATA_V1`, and the reverse.
- **Strength:** cipher, keys and tag are the same in both formats, so this is not a legacy mechanism in the sense of ADR 0013. The peer id is not authenticated because there is none.
- **Size:** `OVERHEAD` is now an upper limit, three bytes too high for `DATA_V1`. It is used only for a buffer assertion and for capacity.

### AnyConnect IPv6 records

- **Never delivered:** the engine passes each IPv6 record to `policy::allowed6`, which needs an IPv6 address and an IPv6 route in the tunnel configuration. `policy::tunnel` adds those only when IPv6 was negotiated, and the IPv4-only parser refuses IPv6 metadata.
- **Sending:** the codec still refuses to send IPv6 on an IPv4-only channel.
- **Framing:** a malformed or oversized IPv6 record still ends the session.
- **Public API:** direct users of `Cstp` can now receive `Event::Ipv6` on an IPv4-only channel. The documentation says that they must drop it.

### SSTP retry classification

Only the text in the last match arm changed. That arm returned `Rejected` before and still does. The arms for interrupted, unsupported and refused connections are the same, and so are `is_unauthenticated_record` and `interrupted_by_record`.

## Tests run

- In the repository, the full suites of `vpn-netstack`, `vpn-anyconnect` and `vpn-sstp` passed, as did the 22 `vpn-openvpn` library tests that match `data`.
- No containers, network interfaces or live gateways were used. The SSTP tests used loopback TCP.

## Documentation to update

- `docs/SECURITY_MODEL.md:42` says that the peer id is always checked. `docs/ARCHITECTURE.md:18` and `:36`, `docs/PROTOCOL_MATRIX.md:162` and `docs/adr/0006-openvpn-rust-native.md:29` name only `DATA_V2`.
- `docs/SECURITY_MODEL.md` has no entry for hostile fragments inside the tunnel.

## Unresolved questions

1. Should the 1 MiB limit cover real memory use (fix L1 in code), or is a higher documented limit acceptable?
2. Should SSTP errors show the names in a gateway's certificate at all? They help with a wrong host name, but the gateway controls them.

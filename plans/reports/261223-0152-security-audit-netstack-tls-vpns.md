# Security audit: network stack, WireGuard, FortiSSL, AnyConnect, client session

Date: 2026-12-23. Commit: `9f2d662`. Method: reading the code only. No build, test, fuzz run or network traffic was used, because a stability measurement runs on this machine. One small script checked the arithmetic of finding 1.

Scope: `vpn-core`, `vpn-netstack`, `vpn-wireguard`, `vpn-fortissl`, `vpn-anyconnect`, and `client`, `session`, `dns` and `proxy` of `vpn-client`.

## Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | Medium | TCP sequence numbers and source ports can be predicted from earlier connections | New; contradicts `SECURITY_MODEL.md` line 35 |
| 2 | Medium (availability) | A non-unicast tunnel address panics the network stack | Also finding 2 of the OpenVPN audit; the cause is in this area |
| 3 | Low | The 1 MiB limit on held fragments does not hold for FortiSSL | New |
| 4 | Low | Replayed WireGuard initiations can replace the live session | Part KNOWN, part new |
| 5 | Low | A hostile server in the tunnel can use up all sockets | KNOWN |
| 6 | Info | CSTP sends one event per dropped packet | New |

No critical or high finding.

### 1. Medium: predictable TCP sequence numbers and source ports

`crates/vpn-netstack/src/stack.rs:235-242, 325-327`; `crates/vpn-netstack/src/tcp.rs:124-128`; `crates/vpn-netstack/src/ports.rs:42-52`; smoltcp `src/rand.rs:14-26`, `src/socket/tcp.rs:1148, 1161`

**Trace.** The stack gives smoltcp 64 random bits once. Every initial sequence number (ISN) is then the next output of smoltcp's generator, a PCG with public constants. It is not a cryptographic generator. One output hides 29 bits of the state for each of 8 possible shifts, so about 2^32 states fit it. A second or third output leaves the right one. The TCP port allocator starts at a random port and then counts up by one. UDP draws a random port for each socket.

**Attacker steps.**
1. The attacker runs a host in the tunnel that the client connects to two or three times, and reads the ISNs and source ports.
2. It recovers the generator state and computes the next ISN and port. Connections to other hosts in between only skip a few outputs.
3. When the client opens a connection to another server in the tunnel, the attacker sends a forged SYN-ACK from that server's address, with the right acknowledgement number.

**Impact.** The attacker answers in place of the real server without being on the path. This gives content injection for protocols without TLS, and a reset for all others. Predictable ports help on their own: a forged SYN without an acknowledgement is accepted while the client waits (simultaneous open, `src/socket/tcp.rs:1720`), needs no ISN, and can plausibly make the connect fail. They also make blind resets cheaper: smoltcp accepts any RST inside the window, so about 8,200 packets cover the 32-bit space with a 512 KiB window.

**Condition.** The attacker must be able to send packets with another tunnel host's source address. The client cannot detect this; gateways with source checks prevent it.

**Confidence.** The weak generator and the counting ports are confirmed by trace. A script with the same constants recovered the state and predicted the next three outputs. It was given 11 of the 29 hidden bits and the shift, so the full 2^32 search was not run. The attack on a live connection was not run.

**Fix idea.** Draw a random port per connection, as UDP does. For the ISN, use a keyed function as in RFC 6528, or a cryptographic generator, in smoltcp. Without a smoltcp change, `connect` can be called with the context of a temporary `Interface` that has the same addresses and a fresh random seed. Listening sockets take their ISN inside smoltcp (`src/socket/tcp.rs:2004`) and need the upstream change. Correct line 35 of the security model until then.

**Regression test.** Open several connections, recover the generator state from the first ISNs (the test may know the hidden bits), and require that it does not predict the next ISN. Require that ports of consecutive connections do not form a sequence. The present test `two_stacks_use_different_isn` compares two stacks and cannot find this.

### 2. Medium (availability): a non-unicast tunnel address panics the network stack

`crates/vpn-netstack/src/config.rs:57-93`; `crates/vpn-core/src/tunnel.rs:29-40`; `crates/vpn-netstack/src/stack.rs:328`; smoltcp `src/iface/interface/mod.rs:896-902`

**Trace.** Neither `validate` function looks at the kind of address. smoltcp's `update_ip_addrs` panics on a multicast or broadcast address.

**Attacker steps.** An authenticated OpenVPN server pushes `ifconfig 224.0.0.1 255.255.255.0`. `261223-0152-security-audit-openvpn.md` has the full path.

**Other engines.** That audit left this question open. FortiSSL (`xml.rs:142`), CSTP (`metadata.rs:46-68`), IKEv2 (`handshake.rs:1295-1303`), SSTP (`link.rs:348-350`) and L2TP (`ipcp.rs:28-30`) refuse such an address, so only OpenVPN lets a server reach the panic. The WireGuard configuration does not check it either, but the address there comes from the user's own profile.

**Impact.** `connect` panics in the caller's task; an application built with `panic = "abort"` exits.

**Confidence.** Confirmed by trace.

**Fix idea.** Return a configuration error from `NetStackConfig::validate`. That covers every engine and the WireGuard profile.

**Regression test.** `NetStack::spawn` with `224.0.0.1/24`, `255.255.255.255/32` and `ff02::1/64` returns an error.

### 3. Low: the limit on held fragments does not hold for FortiSSL

`crates/vpn-netstack/src/reassembly.rs:195, 210, 220, 258-266`; `crates/vpn-fortissl/src/frame.rs:76, 128-130`; `crates/vpn-fortissl/src/ppp.rs:406`

**Trace.** The FortiSSL decoder returns each packet as a slice of its shared read buffer of about 16 KiB. The reassembler keeps that slice and counts only the packet's length. `trimmed` copies only when bytes follow the packet, so an exact slice still holds the whole buffer.

**Attacker steps.** A host in the tunnel sends 28-byte fragments of 64 packets, up to 127 each, with about 16 KiB of other traffic between them.

**Impact.** About 8,100 fragments hold about 127 MiB, while the counter shows about 230 KB. It takes the same amount of traffic within the 30 s limit, about 36 Mbit/s. Held fragments are freed only when another fragment arrives. This matters mainly on small devices.

**Confidence.** Confirmed by trace, including `bytes` 1.12.2, which allocates a new buffer while a slice is alive. The memory figure is calculated. The other engines hand over a copy of each packet.

**Fix idea.** Always copy a fragment that is kept.

**Regression test.** Push a fragment that is an exact slice of a 16 KiB `Bytes`, drop the other handles, and require that the buffer is released (`Bytes::is_unique` on a kept handle).

### 4. Low: replayed WireGuard initiations

`crates/vpn-wireguard/src/engine.rs:111-118, 131`; boringtun 0.7.1 `src/noise/handshake.rs:430, 543-547`, `src/noise/mod.rs:42, 330-336`

**Trace.** Each connect builds a new `Tunn`, whose newest peer timestamp starts at zero. An old initiation from the server is therefore accepted again. boringtun stores the new session at once in one of 8 slots, over the session that is there.

**Attacker steps.** On the path, record initiations the server sent earlier, then replay them in the order of their timestamps.

**Impact.**
- KNOWN (`SECURITY_MODEL.md` line 38): a default-mode connect can report `Connected` without a live server. `connect_rebinding` is not affected, because it needs a response to its own initiation (`engine.rs:128-162`).
- New: 8 replays on a connected tunnel overwrite every slot, the live one too, in both modes. Traffic fails until boringtun starts a new handshake, after about 15 s without an answer. Each recorded set works once per connect.

No key or plaintext is exposed. An attacker who can drop packets gains nothing; one who can only read and inject does.

**Confidence.** Confirmed by trace, not run.

**Fix idea.** Keep the newest peer timestamp across connects, which needs a boringtun change, or report the early overwrite upstream. Otherwise add the second effect to line 38.

**Regression test.** Record 8 initiations from the loopback peer, connect a new engine, replay them, and require that traffic continues.

### 5. Low, KNOWN: a hostile server in the tunnel can use up all sockets

`crates/vpn-netstack/src/tcp.rs:121, 331`; `crates/vpn-netstack/src/stack.rs:487-517`

A server that acknowledges the client's FIN, never sends its own, and keeps acknowledging holds each released socket. After 256 such connections, every new connection fails, DNS sockets included. `SECURITY_MODEL.md` line 29 accepts this, up to about 256 MiB. It does not say that one server can block all other destinations. A lifetime for released sockets (Linux uses 60 s) would close it. Test: a peer that never sends FIN and keeps acknowledging.

### 6. Info: CSTP sends one event per dropped packet

`crates/vpn-anyconnect/src/engine.rs:361-366, 394, 399, 416`

WireGuard and FortiSSL report drops once per second. Here a tunnel host that sends refused packets can fill the event queue (64 by default), and other events, such as a warning, are lost. The session state and the list of legacy mechanisms stay right, because they do not use this queue. Fix: count and report once per second. Test: 1,000 refused packets, then require that a later event arrives.

## Other KNOWN items

- A forged certificate, alert or record can end a CSTP or managed FortiSSL attempt: register A3.
- Open smoltcp defects #1234, #1275 and #1276: register A10.
- The first valid SAML id wins, and other local users can fill the callback's slots: `SECURITY_MODEL.md` line 59.
- A FortiSSL cookie from a failed redirect or a cancelled SAML farewell is not logged out, and responses are parsed again after each read: line 60.
- The operating system resolves the gateway's name outside the tunnel: line 30.
- The loopback proxy has no authentication: line 33.

## Verified as sound (by reading)

**WireGuard**
- Inbound source and outbound destination are checked against the allowed networks (`filter.rs:44-53`, `driver.rs`).
- The socket is connected to one endpoint, so there is no roaming. The preshared key reaches boringtun (`engine.rs:111-118`).
- Key types hide their value in `Debug`.

**Network stack**
- Overlapping fragments discard the packet. Offsets and lengths are checked, and the joined length must fit 16 bits (`reassembly.rs`).
- A panic while polling closes the stack instead of spreading (`stack.rs:58-79, 153-159`).

**DNS**
- Each query has a random id and a fresh random port. Source, id, flags, question and trailing bytes are checked. CNAME hops, questions, discarded answers and total time are limited (`dns.rs`).
- Lookups use only the tunnel, and a result is dropped if the tunnel changed meanwhile (`session.rs:305-312`).

**Session**
- TCP, UDP and DNS go only through the current tunnel's stack. The old stack is stopped before a new one is installed (`session.rs:125-170`).
- Refused credentials are not sent again: `Rejected` is final, and `AuthenticationFailed` is final under a `RecoveryPolicy`.

**FortiSSL**
- Redirects must stay on the same https origin. The login POST and the tunnel request follow none.
- Form values are encoded; line breaks are refused in configuration; cookie bytes are checked.
- Responses, headers, XML nodes and entries are limited, and XML with a DTD is refused.
- The SAML listener binds only `127.0.0.1` and checks `Host`, `Sec-Fetch-Dest` and the form of the id.
- PPP lengths cannot overflow. The IPCP address must match the XML address.

**AnyConnect**
- The cookie is sent once, after the certificate check, and no redirect is followed.
- Routes are the local allow-list narrowed by the server's list, never a default route. IPv6 source and destination are checked.
- Response head, record size and write time are limited.

**TLS**
- FortiSSL and AnyConnect use only the caller's CA. Chain, name and signature checks stay on, session resumption is off, and an unknown revocation status is refused when CRLs are configured (`vpn-trust/src/lib.rs`).

## Not covered

- Nothing was executed. Timing and memory figures are calculated.
- smoltcp, boringtun, rustls, hickory and `bytes` beyond the functions named here.
- `vpn-trust/src/der.rs`, `vpn-core/src/capabilities.rs` and `mock.rs`; `security.rs` was read only in part.
- Whether the tests and fuzz targets prove what the security model says they do.
- Profile loading, the daemon and the CLI's proxies, and the other engines beyond their address checks.
- Windows and macOS socket behaviour.

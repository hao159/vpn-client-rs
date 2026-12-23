# Security review: OpenVPN over TCP, key limits, final TLS failures

This is an AI review, not a professional audit.

- **Code:** detached worktree at `138ddae`. Commit `c2b382e` in full, plus the `.ovpn` TCP import of `3a3c8b4`.
- **Method:** source reading (also rustls 0.23.48 and tokio 1.54.1) and throwaway tests in release mode on Linux loopback. The tests were removed afterwards; the unmodified library suite then passed (228 tests).
- **Paths:** relative to the repository root. `src/` means `crates/vpn-openvpn/src/`.

## Summary

| # | Severity | Finding |
| --- | --- | --- |
| 1 | High | A TCP peer that keeps sending stops the application's tokio runtime, the connect deadline and all outbound tunnel traffic |
| 2 | Medium | One forged plaintext TLS alert ends a session for good and stops failover; SECURITY_MODEL promises the opposite |
| 3 | Low | The inbound AES-GCM usage limit is not enforced and the forgery limit does not end the tunnel, although the documents say both |

No finding weakens replay protection, data integrity, or certificate and key-usage checks. No transport fallback was found.

## Findings

### 1. High: a flooding TCP peer starves the runtime, the deadline and outbound traffic

**Where:** `src/link.rs:121` (`TcpLink::recv`), `src/driver.rs:290-291` (`biased` select), `src/engine.rs:260-264` (handshake select; the deadline is tested only inside the sleep arm).

**Cause, two parts:**

- **No yield.** `recv` returns a buffered packet without any await, and otherwise uses `TcpStream::ready` and `try_read_buf`. Neither spends tokio's cooperative budget: `Registration::readiness` has no budget check, while `async_io`, which `UdpSocket::recv` uses, does (`tokio/src/runtime/io/registration.rs:215-245`). While bytes keep arriving, the task never yields.
- **No fairness.** The driver's select is `biased` and polls `link.recv` before `from_netstack.recv()`, so outbound packets are taken only when nothing is readable.

**Who can do it:** before authentication, any host that answers the TCP connection, or an attacker who controls the path. After it, a malicious server or the same on-path attacker. The frames need no valid content: a data opcode is ignored during the handshake, and fails the header check afterwards. An off-path attacker cannot.

**Evidence, before authentication.** The engine's own deadline came to 1 s (session timeout 1.5 s), with an outer 2 s `tokio::time::timeout`. The flood was set to stop after 8 s.

| Client runtime | Frame | `connect` returned after |
| --- | --- | --- |
| current-thread | 1 byte | 8.33 s |
| current-thread | 100 bytes | 1.82 s |
| current-thread | 1400 bytes | 8.00 s |
| 4 workers | all three | 0.99 s |

The 1-byte case needed 63 MB in 8 s, about 63 Mbit/s. Neither the engine's deadline nor the outer timeout fired in the two 8 s cases. The multi-thread case ran `connect` in `block_on`, not on a worker.

**Evidence, established driver.** `driver::run` over a real TCP connection, 4 s flood, one outbound packet offered per millisecond:

- Outbound packets taken during one flooded second: 0 in every run (about 145 in the 300 ms before it).
- An unrelated 1.7 s `tokio::time::sleep` took 4.52 s with 1-byte frames, on a current-thread runtime **and** on one with 4 workers. With 1400-byte frames it took 1.79 s and 4.20 s.
- A cancellation from an OS thread was obeyed at once. The driver does check it; what starves is every other task that would request it.

The driver's own timers (ping, ping-restart, renegotiation) are safe, because the loop tests the clock itself.

**Impact:** a remote denial of service against the whole embedding application, not only its tunnel. `docs/SECURITY_MODEL.md:64` covers a peer that stalls, not one that floods. 1400-byte frames needed loopback rates (over 1 GB/s); 1-byte frames need only an ordinary link.

**Fix, both parts are needed:**

1. Spend budget per packet: `tokio::task::consume_budget().await` at the start of `TcpLink::recv`. It is cancel safe there, because nothing has been taken yet. Tested: every 1.7 s sleep then took 1.70 s.
2. Add fairness. With part 1 alone, outbound packets taken in the flooded second stayed at 0 to 10. For example, after a bounded number of inbound packets, take up to as many outbound ones with `try_recv` while `has_room()`.
3. In `handshake`, also test `Instant::now() >= until` on every pass of the loop.

Add a regression test with 1-byte frames on a current-thread runtime. Part 2 probably helps UDP as well, since its driver uses the same select; that was not measured.

### 2. Medium: one forged alert ends the session for good

**Where:** `src/control.rs:208` (`tls_error`); consumed at `src/engine.rs:208` and `src/engine.rs:320`, and `crates/vpn-core/src/session.rs:480`.

**Problem:** during the handshake, `InvalidCertificate`, `PeerIncompatible`, `NoCertificatesPresented` and eight alerts now give `VpnError::Rejected`. That stops retries, the recovery policy and failover. Before the server has authenticated, all of these can be forged:

- An alert before the ServerHello is plaintext. `access_denied` or `unknown_ca` is taken as "the server refused our certificate" although the client has not sent one yet.
- A forged ServerHello without Extended Master Secret gives `PeerIncompatible`.
- A forged certificate gives `InvalidCertificate`.

**Evidence:** a UDP host that knew no key sent one server reset and one 7-byte alert record. `connect` returned `Rejected("tls: received fatal alert: AccessDenied")`, and the second, working remote received 0 datagrams. The committed test `an_alert_about_our_certificate_is_final` asserts the same classification.

**Who can do it:**

- On-path, UDP, no static key: yes. The attacker reads the client's session id and needs two packets that win one race.
- On-path, TCP: needs an injected segment or control of the path.
- With tls-auth or tls-crypt: only a holder of the static key. In many deployments that is every client.
- Off-path: no. It needs the random 64-bit session id, or the TCP sequence numbers.

**Why it matters:** the comment in `tls_error` says such an attacker "could as well drop every packet". That is a weaker attack: it lasts only as long as the attacker stays, and needs control of the path. Here a brief attacker who can only inject stops an always-on session until someone restarts it. A recovery after a network change repeats the exposure.

**The documents disagree:**

- `docs/SECURITY_MODEL.md:42` still states that every TLS failure before the handshake completes is "a retryable handshake error rather than a terminal `Rejected`", and names three tests that no longer exist: `alert_before_server_authentication_is_retryable`, `server_from_other_ca_is_refused_and_retryable`, `tls12_server_without_ems_is_refused_and_retryable`. Line 39 names removed tests too.
- The last amendment of ADR 0006 makes only a server certificate that fails validation final. It mentions neither alerts nor `PeerIncompatible`.

**Suggested fix:**

- **Alerts (no conflict with the ADR):** treat an alert about our certificate as final only when it is authenticated, or at least only once our certificate has been sent. In TLS 1.3 the server's refusal arrives encrypted after the client's handshake is complete, so the `!handshaking` branch already covers it. In TLS 1.2 a plaintext alert can still be forged after our certificate was sent.
- **Certificates and `PeerIncompatible`: decision for the maintainer.** The recorded decision is that certificate failures are final. Options: (a) keep it and correct SECURITY_MODEL, naming the attack; (b) keep it for the first connect of a session, but retry within the policy's limits during a recovery, where the same configuration has already worked; (c) retry a small fixed number of times before it becomes final.
- In every case, correct lines 39 and 42.

### 3. Low: inbound key limits do not do what the documents say

**Where:** `src/data.rs:191` (`wants_renegotiation`), `src/data.rs:200` (`exhausted`) and `src/data.rs:235` (`DataChannel::open`).

**Stated:** `docs/SECURITY_MODEL.md:65`: a key "ends the tunnel at that number; 2^36 packets that fail authentication end it too". ADR 0006: "never used beyond that number".

**Actual:**

- Only sending has a hard stop. `open` never compares `rx_usage` with `KEY_USAGE_LIMIT`. A unit test opened a packet at four times the limit: `Ok(Packet(..))`.
- At `FORGERY_LIMIT`, `open` refuses everything, genuine packets included, but returns an ordinary `DropReason::Auth`. The tunnel stays up and can still send. The same unit test showed both.

**Exploitability:** very low. The client asks for a renegotiation at 7/8 of the usage limit and at half of the forgery limit. If none succeeds, the current key expires `tran-window` (3600 s) after the first attempt and the tunnel ends with `TunnelLost`. So only a server that refuses renegotiation and sends over 128 GiB within that hour passes the inbound limit. Reaching the forgery limit takes 2^36 injected packets.

**Fix:** end the tunnel with `TunnelLost` when `rx_usage` reaches `KEY_USAGE_LIMIT` or `forged` reaches `FORGERY_LIMIT` on the current key, or correct both documents.

## Checked and found sound

**Framing and buffers (`link.rs`)**

- Zero length ends the stream. The receive buffer (65,599 bytes) is larger than any 16-bit length, so the "too long" check cannot trigger in production. The receive side holds one incomplete packet and one read.
- `recv` is cancel safe: its only await is `ready()`, and state stays in `self`. Partial writes advance the buffer by what was written.
- Above `HARD_LIMIT` whole frames are dropped, never parts, so framing survives. A dropped control message is retransmitted; a dropped ACK is sent again when the server repeats its message. The limit is checked before appending, so the buffer can pass 256 KiB by one frame.
- A slow or silent server is bounded by the connect deadline, which covers the TCP connect too (outside finding 1). Closing waits at most 500 ms.

**Early server reset (`early_reset`)**

- One datagram is kept. It cannot pin a session, and its payload is discarded.
- It is replayed through the full path: authentication, replay window, session id. Its packet id is recorded only then, so it counts once with tls-auth and tls-crypt.
- Recursion is one level deep, because the session is pinned before the replay.
- A forged reset of another session is dropped. Over UDP a spoofer can overwrite the slot, but the real server retransmits.

**Keys, nonces, renegotiation**

- The nonce is the packet id plus a per-key, per-direction IV. Ids start at 1 for each new key, and sealing stops before the 32-bit id wraps.
- `usage` cannot overflow in practice. Outbound use stops at the limit, with at most one packet over.
- A renegotiation request while one runs does nothing; after a failure it waits one `hand-window`. An exhausted send key moves to a newer installed key, otherwise the tunnel ends.
- The lame duck has its own replay window and is dropped at its end of life.

**TLS classification**

- Every error of the certificate verifier, including revocation, stale lists and an invalid CA, becomes `InvalidCertificate` and is final on the first key. During a renegotiation it fails that attempt and the current key stays, as documented.
- Damaged records and general alerts stay retryable.

**Memory under a malicious authenticated server**

- 40,000 TLS KeyUpdate requests, none of the client's messages acknowledged: the send queue stayed at 0 messages. rustls keeps one pending reply until the next write.

**Configuration, import, shutdown, logs**

- `tcp://`, `udp://`, bracketed IPv6, nested schemes, paths and port 0 are handled as documented. The import uses `proto` only for remotes that name no transport, and refuses `<connection>`, proxies and server-side protocols.
- The transport never changes by itself; a mixed list is the user's choice.
- The TCP options string matches openvpn's form as far as I know it from its source; I did not compare it with a live server.
- No exit notification is sent over TCP; the stream's end replaces it. A closed stream is `TunnelLost`, or a retryable failure during the handshake.
- The new code logs lengths, addresses and I/O errors only, no secrets.

## Not checked

- A stock OpenVPN server, RouterOS or any lab machine. All peers were in-process or raw sockets on loopback.
- Windows and macOS socket behaviour, real links with loss, and flooding through the CLI or daemon.
- The fuzz targets were read, not run.
- Reaching 2^36 blocks or packets for real; the counters were set directly.
- rustls, ring and tokio beyond the functions named above.

## Unresolved questions

1. Should a certificate failure stay final during a recovery, given finding 2?
2. Should the inbound limits end the tunnel, or should the documents change?

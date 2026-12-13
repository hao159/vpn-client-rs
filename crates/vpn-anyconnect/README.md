# CSTP v1 offline foundation

**Not a VPN engine.** The starting point is a synthetic response to CONNECT,
not an authenticated connection. This workspace-only crate is deliberately
absent from the engine registry, public facade, profiles and CLI. It has no
network, TLS, authentication, credential or OS configuration code.

`Cstp::receive` takes one CONNECT response or one record at a time, returning
the unconsumed suffix via its input argument. Only feed the next record when
the consumer has capacity. A failure is terminal. Call `finish` at EOF:
a truncated stream is not a graceful disconnect. The in-memory checks cover:

- HTTP/1.1 200, CSTP v1, an IPv4 address/netmask and the TLS channel MTU
  (576–9000); optional ordered DNS servers, split inclusions and exclusions,
  keepalive and DPD intervals. A response head is limited to 16 KiB and
  96 headers. No routes are synthesized or installed. Unused headers,
  including DTLS attributes, are not included in the result.
- One uncompressed IPv4 packet per data record; control messages for DPD
  requests/responses, keepalive, disconnect and server termination. Each
  payload is bounded by the negotiated MTU. IPv4 length, version and header
  size are checked; checksum and source/destination policy belong elsewhere.
- Synthetic split reads at every chunk size, coalescing, independent parsers,
  partial inbound data during an outbound write, full MTU and clean shutdown.

Run `cargo test --locked -p vpn-anyconnect --test stream` at the repository root.
Fixtures are invented, not captures or proof of peer compatibility.

## Before calling this a connection

1. Add authenticated, identity-verified TLS and supported group/login flows
   before sending CONNECT. Use per-session, in-memory credentials with
   cancellation and logout. Require explicit handling of any mandatory policy,
   XML or posture requests; never equate parsed metadata with authentication.
2. Integrate per-session IPv4 policy (including exclusions), DNS, timeouts,
   rekey/reconnect and bounded writes. Add parser checks to the repository's
   network-input testing pipeline before handling live data. Compression,
   IPv6 and DTLS are not implemented.
3. **NOT RUN:** a pinned isolated ocserv peer, then an authorized Cisco ASA
   or FTD lab with firmware and authentication mode recorded separately.
   Verify assignment, TCP/UDP echo and DNS through the session, idle detection,
   teardown and host invariants. Passing ocserv would not prove Cisco support.

## Protocol references

- [Cisco connection flow, CSTP CONNECT](https://www.cisco.com/c/en/us/support/docs/security/anyconnect-secure-mobility-client-v4x/222430-understanding-the-anyconnect-ssl-vpn-con.html):
  stage ordering and distinction between CSTP and optional DTLS.
- [OpenConnect protocol overview](https://www.infradead.org/openconnect/anyconnect.html)
  and [ocserv server behavior](https://gitlab.com/openconnect/ocserv/-/blob/master/src/worker-vpn.c):
  post-authentication metadata and control messages.
- OpenConnect [record layout](https://gitlab.com/openconnect/openconnect/-/blob/f96dae3307be20e59b31a19b37a479567f5727f8/cstp.c)
  and [record type numbers](https://gitlab.com/openconnect/openconnect/-/blob/f96dae3307be20e59b31a19b37a479567f5727f8/openconnect-internal.h)
  used as interoperability references, not a Cisco specification. No source
  code or fixtures imported.

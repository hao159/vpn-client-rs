# Experimental IPv4 and dual-stack CSTP v1 engine over TLS

**Not verified against a vendor gateway.** The userspace `AnyConnectEngine`
opens one TCP connection per attempt to a caller-selected numeric endpoint, never resolves
the gateway through host DNS, and does not change OS settings, drive a browser,
or acquire a login token. It has no CLI, profile writer or automatic login.

To use the library, enable feature `anyconnect` on `vpn-client-rs`. Wrap
`AnyConnectConfig::new(endpoint, tls_name, ca_der, cookie, allowed_routes)?`
in `ConnectConfig::AnyConnect` and pass it to `VpnClient::connect`. The
resulting `Session` exposes `tcp_connect`, `udp_bind`, `resolve`, events and
`disconnect`. Supply the unquoted cookie value,
not a cookie header, and obtain a new one for each connection.

`config.with_crls(crls)?` adds DER certificate revocation lists. With at least
one, every certificate of the gateway's chain needs a current list that does not
name it. The error of a refused gateway does not say why; an expired CA
certificate is named.

A new `AnyConnectConfig` requires a fresh authorized cookie, TLS identity,
DER CA and 1–64 explicit non-default local IPv4 routes. The engine intersects
these routes with the peer's split includes, subtracts split exclusions and
keeps only reachable DNS servers. It rejects an empty policy, a missing include
list, or a result larger than 256 CIDRs. This is an intentionally narrow
split-tunnel subset. It never infers a full tunnel. It checks source and
destination in both directions and uses bounded packet queues. A peer probe
gets a reply. Dead-peer detection and keepalives follow the negotiated timers.
One attempt consumes one login. A single-use configuration alone cannot rebind.

### Optional managed recovery

Use `VpnClient::connect_rebinding` only if the application can supply **fresh**
credentials. Pass a cancellation-safe asynchronous callback before wrapping the
config: `let cfg = cfg.with_cookie_refresh(provider);`. The callback implements
`Fn() -> Fut` with `Fut: Future<Output = Option<Vec<u8>>> + Send + 'static`.
Each retry asks for another authorized cookie value. Return `None` to stop;
do not cache, replay or log old values. A cookie the session already used is
refused without being sent and ends the session, as does a 65th cookie. An
in-progress request is dropped on cancellation or attempt deadline. Origin,
trust and split policy stay fixed. A received disconnect/terminate, TLS alert,
certificate failure or refused login ends the session. An interrupted
transport, a TLS record the connection cannot authenticate (which an on-path
attacker can inject), or a missed DPD probe can initiate recovery. The engine
probes after at most 60 s of silence, even when the gateway negotiates a longer
DPD interval or none.
After recovery reopen application sockets. Different tunnel parameters fail
closed. This is not TLS renegotiation, a vendor login or a transparent TCP resume.

## Nonsecret named policy (library only)

With the same `anyconnect` feature,
`Profile::load_anyconnect(dir, name, endpoint, server_name, ca_der, cookie)?`
returns a `ConnectConfig` for one attempt. Use the **independently authorized**
numeric endpoint, exact TLS name and DER CA from the caller's login context,
not values copied from the file. For example, `name = "office"` reads a
trusted `<dir>/office.toml` under the usual profile name, file size and
ownership/permission checks:

```toml
protocol = "anyconnect"
[anyconnect]
endpoint = "192.0.2.10:443"
server_name = "gateway.test"
allowed_routes = ["198.51.100.0/24"]
# Optional. If present, IPv6 is mandatory:
allowed_ipv6_routes = ["2001:db8:1::/64"]
```

A different IP, port or TLS name is refused. Only the listed keys are
accepted. No credential, auth command, CA override or cookie path belongs in
this file. Supply a fresh cookie in memory even on retry. Generic
`Profile::load` does not authorize an AnyConnect session. The dedicated
reader uses the existing TLS and split-policy validation; loading a profile
by itself does not open a socket.

## Optional inner IPv6

IPv4 remains the default. For a dual-stack session, call
`config.with_ipv6_routes(allowed_ipv6_routes)?` before wrapping the configuration.
Supply 1–64 canonical, non-default IPv6 networks in addition to the IPv4 list.
Both families must get an address and a nonempty route intersection after
exclusions. The combined route limit is 256. Missing IPv6, an inner MTU below
1280 or an unusable policy fails setup rather than downgrading to IPv4.
The session lists authorized DNS servers in IPv4-then-IPv6 order, preserving
peer order within each family. Check `session.tunnel_config().addresses`
for the active families; the engine capability flag describes support.

The dual-stack request advertises `IPv6,IPv4` and
`X-CSTP-Full-IPv6-Capability: true`. Only the CIDR form of
`X-CSTP-Address-IP6` with `X-CSTP-Split-Include-IP6` and optional
`X-CSTP-Split-Exclude-IP6` is supported. IPv6 resolvers may use
`X-CSTP-DNS-IP6` or `X-CSTP-DNS`. The engine checks the assigned IPv6
address and routed unicast peer in both directions. No IPv6-only mode,
legacy address/netmask pair for IPv6, mapped IPv4 or link-local endpoints.
Some servers restrict IPv6 provisioning by client type; the client identifies
itself as `vpn-client-rs` and does not claim to be a vendor client.

## Lower-level transport and codec

`Connect::new` takes a gateway name, port and an already authorized caller's
opaque cookie value for that origin. `establish` consumes it, a supplied byte
transport and one DER trust root; rustls verifies the certificate chain and
gateway name over TLS 1.2 or 1.3 before sending the HTTP/1.1 CONNECT. No
ambient roots, automatic redirects, early data or reconnects. The request
offers IPv4 by default or both families after `Connect::with_ipv6`. It sends
a conservative `X-CSTP-Base-MTU` estimate of 1406 as well as the legacy
`X-CSTP-MTU` ceiling of 1406. Peers may subtract overhead and negotiate a
smaller inner MTU. This is not path MTU discovery; an offer above 1406 is
still rejected. There is no compression or DTLS. Both
application-owned copies of the secret are zeroized when no longer needed.
Never provide a real cookie to the test fixture or print credentials.

The returned `Channel` sends and receives bounded CSTP events. The caller
decides when to probe or reply. Connection setup has a 20-second deadline,
writes have a 15-second deadline, and the caller supplies a read budget.
Interrupting a write is terminal. Cancelling an in-progress receive leaves
any partial record buffered; a read timeout closes the channel.

`Cstp::receive` takes one CONNECT response or one record at a time, returning
the unconsumed suffix via its input argument. Only feed the next record when
the consumer has capacity. A failure is terminal. Call `finish` at EOF:
a truncated stream is not a graceful disconnect. The in-memory checks cover:

- HTTP/1.1 200, CSTP v1, an IPv4 address/netmask and the TLS channel MTU
  (576–9000); optional ordered DNS servers, split inclusions and exclusions,
  keepalive and DPD intervals. A response head is limited to 16 KiB and
  96 headers. No routes are synthesized or installed. Unused headers,
  including DTLS attributes, are not included in the result.
- One uncompressed IP packet per data record. `Cstp::dual_stack()` accepts
  IPv4 and IPv6 after both leases are negotiated, checking IPv6 version and
  payload length against its fixed 40-byte header. Control messages for DPD
  requests/responses, keepalive, disconnect and server termination. Each
  payload is bounded by the negotiated MTU. IPv4 length, version and header
  size are checked; checksum and source/destination policy belong elsewhere.
- Synthetic split reads at every chunk size, coalescing, independent parsers,
  partial inbound data during an outbound write, full MTU and clean shutdown.

Run `cargo test --locked -p vpn-anyconnect` at the repository root.
`tests/verified_transport.rs` runs a rustls server with a disposable CA on an
in-memory duplex stream. It checks TLS 1.2 and 1.3, wrong name or root,
a CONNECT refusal, coalesced/fractured messages, a DPD reply, IPv4 roundtrip,
timeouts, backpressure and close. It does not test independent implementations.
All packets and cookies in the fixtures are synthetic.

The facade smoke test uses a loopback TCP listener, ephemeral TLS CA, and
a second in-process IP stack instead of a gateway. It exercises the public
session's TCP and UDP echo, DNS, DPD response, route enforcement, disconnect,
and rejection of disjoint policies and credential-less rebinding. Managed tests cover fresh cookies, cancellation, DPD expiry, refused login, changed leases, an injected TLS record (recovers) and an untrusted certificate on reconnect (ends the session). The dual-stack case runs
IPv6 TCP echo, IPv4 and IPv6 UDP echo on the same local port, and an AAAA
lookup through an IPv6-only DNS resolver. It checks that excluded and
out-of-policy IPv6 packets do not cross TLS and that a disjoint IPv6 policy
closes the connection even if IPv4 would work. These tests use synthetic
inner addresses, not a host IPv6 route. Run them with:

```sh
cargo test --locked -p vpn-client-rs --no-default-features --features anyconnect --test anyconnect_offline
```

## Before claiming gateway compatibility

1. Add supported group/login flows to obtain per-session credentials before
   CONNECT; provide cancellation and logout. Require explicit handling of any mandatory policy,
   XML or posture requests; never equate parsed metadata with authentication.
2. Verify managed recovery against independent peers, add rekey and further parser checks
   to the repository's network-input testing pipeline before live trials. Compression,
   IPv6-only mode and DTLS are not implemented.
3. The [isolated Linux ocserv 1.3.0-2 lab](../../scripts/interop/ocserv/README.md)
   passed IPv4 and dual-stack sessions at `c9102e2`: OpenConnect login,
   Rust TLS, tunnel DNS, TCP/UDP echo,
   short idle continuity and teardown. A fresh disjoint IPv6 policy was
   refused with no downgrade. This does not prove native Rust login,
   rekey or DTLS. Cisco ASA and FTD are **NOT RUN**; verify each firmware
   and login policy separately, including host invariants.

## Protocol references

- [Cisco connection flow, CSTP CONNECT](https://www.cisco.com/c/en/us/support/docs/security/anyconnect-secure-mobility-client-v4x/222430-understanding-the-anyconnect-ssl-vpn-con.html):
  stage ordering and distinction between CSTP and optional DTLS; see also the
  [CONNECT exchange](https://www.cisco.com/c/en/us/support/docs/security/anyconnect-secure-mobility-client-v4x/222430-understanding-the-anyconnect-ssl-vpn-con.pdf#page=13).
- [OpenConnect protocol draft](https://github.com/openconnect/protocol/blob/master/draft-openconnect.xml)
  and [ocserv IPv6 exchange](https://github.com/openconnect/ocserv/blob/master/src/worker-vpn.c):
  full IPv6 assignment, route and DNS header forms.
- [RFC 8200 §§3,5](https://www.rfc-editor.org/rfc/rfc8200#section-3):
  IPv6 payload length and minimum link MTU.
- [RFC 6265 §4.1.1](https://www.rfc-editor.org/rfc/rfc6265#section-4.1.1):
  unquoted cookie value syntax.
- [OpenConnect protocol overview](https://www.infradead.org/openconnect/anyconnect.html)
  and [ocserv server behavior](https://gitlab.com/openconnect/ocserv/-/blob/master/src/worker-vpn.c):
  post-authentication metadata and control messages.
- OpenConnect [record layout](https://gitlab.com/openconnect/openconnect/-/blob/f96dae3307be20e59b31a19b37a479567f5727f8/cstp.c)
  and [record type numbers](https://gitlab.com/openconnect/openconnect/-/blob/f96dae3307be20e59b31a19b37a479567f5727f8/openconnect-internal.h)
  used as interoperability references, not a Cisco specification. No source
  code or fixtures imported.

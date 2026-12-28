# SSTP v1: experimental userspace IPv4 via HTTPS and EAP-TLS

The optional `sstp` library feature adds a Mode A engine and
[TOML profile](../guide/profiles.md#sstp) to `vpn-client-rs`, not a CLI
or system VPN. The [Linux stock lab](../../scripts/interop/softether/README.md)
verified two certificate-only sessions and a UDP round trip through
SoftEther Developer Edition 5.2.5192 in an isolated container.
A later run [passed against Windows RRAS](../reports/interop-windows-rras-2026-12.md)
with MS-CHAPv2, not with EAP-TLS.
The standalone library still accepts a caller-supplied byte transport. The
[landscape](protocol-landscape.md#sstp) describes the earlier research snapshot.

## What runs

- [vpn-sstp](../../crates/vpn-sstp/src/lib.rs) is a client call state machine
  with no I/O. The driver supplies a verified TLS leaf hash. Call Connect ACK
  permits uncompressed LCP, CHAP and EAP framing, not IP. The driver must verify
  inner PPP authentication and deliver its own resulting higher-layer key.
  The call constructs a SHA-256 Call Connected packet with ring, permits PPP
  framing, handles echo messages and either direction of normal disconnect.
  An invalid inbound frame terminates the call. The caller must discard the
  call on transport failure. No server acceptance is inferred from sending a
  packet. SHA-1-only and zero-key binding are intentionally unsupported.
- [Wire tests](../../crates/vpn-sstp/tests/wire.rs) replay Microsoft's public
  [MS-SSTP §4.7](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/251f37d7-0261-4086-92bc-30761c4ce8f7)
  SHA-256 vector end to end, including an exact 112-byte result. The key in
  that example is a published test value, not a client credential.
- [`vpn_sstp::connect`](../../crates/vpn-sstp/src/link.rs) is the managed path.
  It verifies the HTTPS server and CA, requires a serverAuth EKU, and starts
  PPP only after an HTTP/1.1 duplex response. LCP negotiates EAP and MRU;
  no password, compression or no-auth fallback is implemented.
  [EAP-TLS](../../crates/vpn-ppp-eap/src/lib.rs) uses a fresh rustls TLS 1.3
  handshake with a client certificate and a separately configured server CA
  and name. Key export requires the protected success indication and matching
  EAP-Success. The first 32 MSK bytes bind the verified HTTPS leaf and nonce.
  The session is returned only once both directions of IPCP have completed
  and an IPv4 address has been assigned.
- [Authenticated peer fixture](../../crates/vpn-sstp/tests/eap_link.rs):
  the two sides use fresh test certificates over a Tokio in-memory duplex.
  The peer checks the client certificate, derives its own EAP exporter,
  verifies the compound MAC, negotiates the IPv4 address and DNS and returns
  a UDP datagram through the resulting link. Tests cover unprotected
  success, absent mutual authentication and a silent server. A lower-level
  [HTTPS test](../../crates/vpn-sstp/src/https.rs) separately checks
  fragmented and coalesced frames, synthetic key binding and disconnect.
  No TUN, network, machine credentials or VM are needed.

## Experimental client

Enable `sstp` in `vpn-client-rs`. Build `SstpConfig::new(endpoint, gateway,
auth, routes)` with a numeric TCP address, `SstpGateway` (HTTPS server name
and DER CA), `SstpEapTls` (identity, separate authentication server name and
CA, client chain and key) and explicit IPv4 split networks. Pass it through
`VpnClient::connect(ConnectConfig::Sstp(config), options)`. Supply a fresh
configuration for each new session. For opt-in recovery use
`VpnClient::connect_rebinding` instead. Each fresh authentication uses its own
certificate-selection state, outer TLS, inner EAP-TLS, binding and IPCP. IPCP
DNS servers are exposed only if covered by the client's routes.

Alternatively, `Profile::load(dir, "office")?.into_connect_config()?` reads
the [certificate-only profile](../../crates/vpn-client/src/profile/sstp.rs).
The [profile tests](../../crates/vpn-client/tests/sstp/profile.rs) exercise
the writer, checked file reads, independent HTTPS and EAP roots, mutual
authentication and negotiated IPCP over loopback. Invalid profile fields,
multiple CA certificates, mismatched or oversized keys and permissive
Unix modes are rejected. The temporary credentials never enter the tree.

The [facade tests](../../crates/vpn-client/tests/sstp.rs) use loopback TLS,
the certificate fixture and a second userspace IP stack for payload traffic.
They check split control framing amid outbound traffic, route filtering,
IPCP configuration, bidirectional UDP and TCP data and disconnect.
`Session::resolve("service.sstp.test")` sends A and AAAA queries to the
IPCP resolver on UDP port 53. The peer answers A, sets TC on the AAAA
reply, and supplies the AAAA record **only** on a length-prefixed TCP retry.
Both transports are IPv4. Excluding the offered resolver from the split
route yields an empty DNS list and `DnsError::NoServers`; the first frame
after IPCP is the disconnect, not an IP packet. Neither test configures
a host DNS service or establishes system-wide leak protection.

The [driver](../../crates/vpn-sstp/src/link/engine.rs) keeps partial reads intact
across outbound writes; idle links send an echo after 60 seconds without an
inbound frame and expire after another 60 seconds without a frame.
[Loopback engine tests](../../crates/vpn-sstp/tests/driver.rs) advance Tokio
time between real socket operations to check reset on inbound frames, an
answered probe, a silent probe producing a single `ConnectionExpired` event,
and a peer-requested disconnect with an acknowledgement and no expiry.
Writes are bounded; local close is best effort.

The [scripted Go peer](../../scripts/interop/sstp/README.md) separately
uses Go TLS and X.509 for both layers and verifies the exported key binding,
a small IPv4 UDP exchange and a real-time idle probe. It is a test fixture,
not evidence of compatibility with a stock server.

- [RFC 3748 §4.1](https://www.rfc-editor.org/rfc/rfc3748.html#section-4.1):
  inside the existing SSTP authentication budget, the client answers only
  a byte-identical duplicate of the latest EAP Request from a one-entry
  per-attempt zeroizing cache. Changed requests with the same ID still fail.
  Protected success and a matching EAP-Success remain mandatory.
- [RFC 1661 §5.7](https://www.rfc-editor.org/rfc/rfc1661.html#section-5.7):
  after authentication and binding, concurrent CCP or IPv6CP packets
  elicit LCP Protocol-Reject, bounded by the negotiated peer MRU, without
  aborting the IPv4 link. Neither protocol is enabled by this behavior.

Run after fetching dependencies:

```sh
cargo test --offline --locked -p vpn-sstp
cargo test --offline --locked -p vpn-client-rs --no-default-features --features sstp --test sstp
cargo test --offline --locked -p vpn-client-rs --all-features --test sstp
cargo clippy --offline --locked -p vpn-sstp --all-targets -- -D warnings
cargo clippy --offline --locked -p vpn-client-rs --no-default-features --features sstp --test sstp -- -D warnings
```

## Limits and next checks

The standalone API owns its verified stream and exposes IPv4 datagrams only.
It is serial: echo replies are processed on reads; dropping a pending
operation closes the link. No reconnect, active liveness timer on the serial API,
PPP reconfiguration, IPv6 or non-EAP-TLS method.
Keep the HTTPS and EAP-TLS names and trust roots explicit. An application
must enforce its route policy and callers must impose data-path deadlines.
There is a 60-second overall negotiation timeout and a five-second disconnect
timeout for the serial API. Independent evidence is limited to the
[SoftEther virtual hub run](https://github.com/hao159/vpn-client-rs/actions/runs/49139704011/job/151161537357):
two distinct IPv4 leases, UDP exchange and teardown. TCP or DNS through
a stock gateway, stock reconnect, stock gateway idle soak, RRAS, host leak checks
and live desktop runs: **NOT RUN**.

## Protocol references

- [MS-SSTP control packets, §2.2.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/a961ef2b-daeb-4d1e-bf28-45f10c8ba565)
  and [Call Connect ACK, §2.2.10](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/841f9ae3-ad6d-400f-b73a-f377b1899325).
- [Tunnel establishment, §3.2.4.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/60a4676f-7eec-495e-926f-af7b22a72a40)
  and [HTTPS example, §4.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/7e5b2134-b4bf-435a-85bf-bfe0313fd889).
- [Crypto binding, §3.2.5.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/89a68310-0b1e-451b-af9c-0c9ce500bb2e)
  and [SHA-256 key derivation, §3.2.5.2.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/75cb037c-caf5-4364-9897-a8638c1f74ac).

- [PPP LCP, RFC 1661](https://www.rfc-editor.org/rfc/rfc1661),
  [IPCP, RFC 1332](https://www.rfc-editor.org/rfc/rfc1332) and
  [DNS options, RFC 1877](https://www.rfc-editor.org/rfc/rfc1877).
- [EAP-TLS fragmentation and key ordering, RFC 5216](https://www.rfc-editor.org/rfc/rfc5216)
  and [TLS 1.3 protected success and exporter, RFC 9190](https://www.rfc-editor.org/rfc/rfc9190).

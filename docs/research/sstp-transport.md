# SSTP v1: wire foundation, not a VPN backend

**Offline only.** This work does not enable a profile, command, or VPN client
feature. No Windows RRAS server, other SSTP implementation, real PPP
authenticator or routed traffic was used. The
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
- The [test-only handshake](../../crates/vpn-sstp/src/https.rs) uses two
  rustls endpoints over a bounded in-memory Tokio pipe with a fresh CA and
  server certificate. It requires the configured CA, a matching hostname,
  explicit serverAuth EKU and HTTP/1.1 duplex response before sending the
  connect request. It exercises fragmented and coalesced frames, LCP delivery,
  a **synthetic** PPP key, the actual TLS leaf digest and disconnect. This is
  not a production TLS driver. No TUN, network, machine credentials or VM
  are needed.

Run after fetching dependencies:

```sh
cargo test --offline --locked -p vpn-sstp
cargo clippy --offline --locked -p vpn-sstp --all-targets -- -D warnings
```

## Before claiming a usable session

Implement and verify a real PPP authenticator with key export; confirm the
server's authentication result before supplying the key. Handle IPCP addresses,
DNS, packet limits and traffic policy, then wire up a feature-gated engine and
profiles. Implement a cancellable verified transport with bounded timers,
keepalives, concurrent reads and writes, error cleanup and reconnect handling.
A final integration must enforce the binding and PPP state in one owner; never
accept a caller-supplied key in a user profile. Exercise it on an independently
configured, isolated gateway with TCP/UDP, tunnel DNS, ordinary session
recovery, teardown and a host-network leak check. **NOT RUN** until those
components and an authorized gateway are available.

## Protocol references

- [MS-SSTP control packets, §2.2.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/a961ef2b-daeb-4d1e-bf28-45f10c8ba565)
  and [Call Connect ACK, §2.2.10](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/841f9ae3-ad6d-400f-b73a-f377b1899325).
- [Tunnel establishment, §3.2.4.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/60a4676f-7eec-495e-926f-af7b22a72a40)
  and [HTTPS example, §4.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/7e5b2134-b4bf-435a-85bf-bfe0313fd889).
- [Crypto binding, §3.2.5.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/89a68310-0b1e-451b-af9c-0c9ce500bb2e)
  and [SHA-256 key derivation, §3.2.5.2.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/75cb037c-caf5-4364-9897-a8638c1f74ac).

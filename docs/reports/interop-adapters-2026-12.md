# Experimental IPv4 adapters · 2026-12-13

All new sessions ran on disposable Linux x86_64 fixtures with Rust 1.100.1.
No external appliance, pre-existing VM or credentials were used. A scripted
peer is not equivalent to an independent product. The two new library
features are **off by default** and neither supports a CLI profile,
automatic reconnect or system routing.

## Executed checks

| Case | Evidence | Limits |
| --- | --- | --- |
| AnyConnect-compatible CSTP | [Three consumer tests](../../crates/vpn-client/tests/anyconnect_offline.rs) passed in each of 10 runs. Real TCP loopback, verified TLS and a separate userspace stack exercised TCP, UDP, tunnel DNS, disconnect and split-route filtering. Two simultaneous sessions reused the same inner subnet, DNS name and UDP binding but got distinct DNS answers; closing one left the other usable. | One caller-authorized cookie, one attempt. No login acquisition, DTLS, compression, IPv6 or vendor session. [Transport details](../../crates/vpn-anyconnect/README.md). |
| SSTP | [Consumer test](../../crates/vpn-client/tests/sstp.rs) passed in each of 10 runs. Real TCP loopback carried verified HTTPS, mutual EAP-TLS, PPP/IPCP, split control messages, TCP and UDP echo and teardown. | DNS assignment is not a DNS query. No independent server, RRAS, IPv6 or non-EAP-TLS proof. [Protocol details](../research/sstp-transport.md). |
| L2TP/IPsec | [11 framing/IPCP and five synthetic ESP transport tests](l2tp-transport-offline.md) passed, including separate address negotiation for each PPP endpoint. | Not a registered engine. No PPP authentication or real IKE transport-mode negotiation. |
| WireGuard | `scripts/interop/run-loopback.sh soak` against the [independent local peer](interop-behavior-2026-12.md): 100 MiB byte-checked echo in 9.12 s; a separate 200 s stream completed 2,001 round trips, with a fresh handshake at 120.4 s. | Host-wide UDP `RcvbufErrors` rose by 80 during the transfer; the counter does not attribute drops to a particular socket. This is neither a zero-loss nor an external-network performance claim. |

The soak used the `42985fe` client plus the harness change now in `665acde`.
The [standalone feature gate](../../scripts/interop/check-features.sh) built
each of WireGuard, OpenVPN, IPsec, Fortinet SSL, CSTP, SSTP and mock without
default features. All seven individual registry checks and the combined
registry check passed. They assert order, advertised address families,
interactive-auth support and userspace-only operation, not interoperability.

The [workspace command](interop-behavior-2026-12.md#workspace) at `e49b411`
included both adapters: **952 passed, 21 failed, 41 ignored**. The 21
failures match the baseline daemon tests exactly (Unix-domain sockets denied).
The final test-only addition in `096dded` was checked separately: the four
combined consumer/registry targets below passed 11 tests, including the new
SSTP case. Do **not** add this number to the workspace count. Formatting,
strict workspace Clippy and rustdoc passed. The full workspace is not green.

## Reproduce

Use a checkout with pinned dependencies cached. For the separate WireGuard
soak use the [POSIX loopback prerequisites](interop-behavior-2026-12.md).

```sh
scripts/interop/check-features.sh
cargo test --offline --locked -p vpn-client-rs --all-features \
  --test anyconnect_offline --test sstp --test fortissl_offline --test registry
cargo test --offline --locked -p vpn-client-rs --no-default-features --features anyconnect --test anyconnect_offline
cargo test --offline --locked -p vpn-client-rs --no-default-features --features sstp --test sstp
cargo test --offline --locked -p vpn-l2tp --lib
cargo test --offline --locked --all-features -p vpn-ipsec --lib esp::l2tp::
scripts/interop/run-loopback.sh soak
```

## NOT RUN

- Independent SSTP and CSTP gateways: Windows RRAS, ocserv, Cisco ASA/FTD.
  Reproduce the flow with a compatible isolated peer and a disposable account;
  record firmware, authentication method, assigned selectors, socket results,
  DNS query, orderly close and unchanged host networking for each peer.
- Live L2TP/IPsec: blocked on the remaining engine work described in
  [the transport report](l2tp-transport-offline.md). A synthetic association
  does not replace IKE or an authenticated PPP login.
- [Prior unresolved checks](interop-behavior-2026-12.md#remaining-checks):
  daemon recovery, stock OpenVPN password-only, client-requested IPsec NAT-T,
  licensed FortiGate, new macOS/Windows results and host leak audits. Existing
  reports and CI on other revisions are not evidence for this revision.

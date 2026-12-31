# Interop: IPv6 inside OpenVPN and IKEv2 tunnels (2026-12-30)

OpenVPN and IKEv2 sessions carry IPv6 beside IPv4 against stock servers, from Linux and from
macOS, also across new keys and a server restart. A gateway without IPv6 that is asked for
it leaves the session with IPv4 and a warning; none of the four tested refused the tunnel.

Setup and reproduction: [Debian interop lab](../guide/debian-interop-lab.md) and
[RouterOS lab README](../../scripts/interop/routeros/README.md). Tests: module `ipv6` of
[`debian_lab.rs`](../../crates/vpn-client/tests/debian_lab.rs).

## Both families in one tunnel

A stock client in a container passed the same IPv4 and IPv6 checks against each service first.

| Server | Service | Library |
| --- | --- | --- |
| OpenVPN 2.6.14 | UDP and TCP, pushed address, `route-ipv6` and an IPv6 DNS server | pass |
| OpenVPN 2.6.14 | UDP, `redirect-gateway ipv6` | pass |
| strongSwan 6.0.1 | EAP-MSCHAPv2, a pool and selectors for each family, `ipv6 = true` | pass |

The traffic was HTTP and UDP at the tunnel MTU over IPv6, to a target that only the tunnel
reaches, and an unrouted IPv6 destination was refused. For the services other than
`redirect-gateway ipv6`, DNS queries also arrived from the tunnel's IPv6 address, and the
routes, addresses and DNS settings of the host were the same before and after.

| Event | Result on Linux |
| --- | --- |
| New OpenVPN keys every 60 s, about 130 s of traffic in both families | 508 rounds over UDP and 512 over TCP, and each got its answers. A round may send its IPv6 datagram three times, so a single lost datagram would not show |
| New IKEv2 keys, asked for by the gateway | both families go on |
| OpenVPN server restart | both families back after 2.0 s |
| strongSwan restart | both families back after 1.0 s |

macOS 27.2.1 on a MacBook Air M1 passed the same nine tests.

## Gateways without IPv6, asked with `ipv6 = true`

| Gateway | Answer |
| --- | --- |
| strongSwan 6.0.1, IPv4 pool only | narrows to IPv4 |
| Libreswan 5.2 | narrows to IPv4 |
| RouterOS 7.24.8 | narrows to IPv4 |
| RouterOS 6.49.18 | narrows to IPv4 |

## The rest of the lab

The whole Debian and RouterOS suites ran again on Linux. A review during that run led to a
last change: a rekey that loses an address family is refused. The IKEv2, L2TP and IPv6 tests
of the Debian servers, the IKEv2 and the all-protocol tests of RouterOS 7, and all tests of
RouterOS 6 then ran again on the final code, and all passed. The tests of the other
protocols ran before that change only.

Two tests failed in the first run:

- `openvpn::over_tcp_and_ipv6_carries_traffic` needs a client with an IPv6 address on the
  LAN, and the Linux machine had none at the time. The test passed on the Mac.
- `l2tp::ikev2_transport_through_nat_carries_traffic` timed out in the IKEv2 handshake. See
  below.

`together::download_rate` and `together::one_session_over_the_given_path` measure a shaped
path and were not part of this run.

## Rare L2TP connect failures

Repeated connects showed two rare failures of L2TP. Neither involves IPv6, and both causes
are known since 2026-12-31.

- **RouterOS 7:** 1 of 150 connects in a row timed out: the first IKE message went out four
  times and got no answer. RouterOS 7 drops an IKE request on port 4500 whose initiator SPI
  starts with a zero byte, which a random SPI does once in 256 times. The client now avoids
  such SPIs: see [the RouterOS report](interop-routeros-2026-12.md#an-ike-spi-that-starts-with-a-zero-byte).
- **xl2tpd 1.3.18:** 1 of 4789 connects ended with `L2TP control refused: Format`. xl2tpd
  takes a random tunnel ID from 0 to 65535, and its log shows that it had given this
  connection the ID 0. RFC 2661 reserves 0 for "not assigned yet", so no client can use such
  a tunnel, and refusing it is right. The next connect gets another ID.

IKEv2 without L2TP had no failed connect in 17 585: 1531 to RouterOS 7, 3982 to RouterOS 6,
9949 to strongSwan and 2123 to Libreswan. The SPI affected it with RouterOS 7 as well, but
its second attempt, after about 14 s, used a new SPI and worked.

## Not covered

- A client on Windows, IPv6 as the only family, and a FortiGate.
- A live gateway that refuses the request for both families, and a live rekey that loses a
  family. Both have offline tests.
- A long soak with IPv6 sessions; the soak test has two of them since 2026-12-31.

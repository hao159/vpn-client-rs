# Interop: stock Debian VPN servers and RouterOS 6 (2026-12-22)

The library carries traffic with seven stock VPN servers on Debian 13 and, for IKEv2 and
L2TP, with RouterOS 6.49.18. Three services stay unsupported because the server offers only
SHA-1 or MD5 protection: L2TP/IPsec of SoftEther, and SSTP and OpenVPN of RouterOS 6. The
client refuses them with a clear reason.

Setup and reproduction: [Debian interop lab](../guide/debian-interop-lab.md) and
[RouterOS lab README](../../scripts/interop/routeros/README.md). Tests:
[`debian_lab.rs`](../../crates/vpn-client/tests/debian_lab.rs) and
[`routeros6_lab.rs`](../../crates/vpn-client/tests/routeros6_lab.rs).

A row passes only when TCP, UDP, HTTP and DNS crossed the tunnel to a host that is
reachable no other way. Its DNS log must show the query arriving from the tunnel address.
No certificate, host name or identity check was turned off in any run.

## Compatibility matrix

All servers run on Debian 13.8 with kernel 6.12.122 unless the row says otherwise.
Transport is over IPv4 through address translation. Tested on 2026-12-22 from Linux.

| Server | Protocol, transport | Authentication | Negotiated | Opt-ins | Stock client | Library |
| --- | --- | --- | --- | --- | --- | --- |
| WireGuard, kernel; tools 1.0.20210914 | WireGuard, UDP | keys; keys and PSK | ChaCha20-Poly1305 | none | pass | **PASS** |
| OpenVPN 2.6.14 | OpenVPN, UDP | certificate | TLS 1.3, AES-256-GCM | none | pass | **PASS** |
| OpenVPN 2.6.14 | OpenVPN, TCP | certificate | TLS 1.3, AES-256-GCM | none | pass | **PASS** |
| OpenVPN 2.6.14 | OpenVPN, UDP, tls-crypt | password | TLS 1.3, AES-256-GCM | none | pass | **PASS** |
| OpenVPN 2.6.14 | OpenVPN, UDP, tls-auth | certificate and password | TLS 1.2 ECDHE, AES-256-GCM | none | pass | **PASS** |
| strongSwan 6.0.1 | IKEv2, ESP in UDP | EAP-MSCHAPv2; EAP-TLS | IKE AES-128-CBC with SHA-256, ESP AES-128-GCM | none | pass | **PASS** |
| strongSwan 6.0.1 | IKEv2, ESP in UDP | pre-shared key | as above | `ike-preshared-key` | pass | **PASS** |
| Libreswan 5.2 | IKEv2, ESP in UDP | pre-shared key | IKE and ESP AES-256-GCM | `ike-preshared-key` | pass (strongSwan) | **PASS** |
| Libreswan 5.2 | IKEv2, ESP in UDP | certificate | | | pass (strongSwan) | **BLOCKED**: the library has no certificate login without EAP, and the EAP login of Libreswan 5.2 aborts ([issue 2036](https://github.com/libreswan/libreswan/issues/2036)) |
| xl2tpd 1.3.18, pppd 2.5.2, strongSwan 6.0.1 | L2TP over IKEv2 | pre-shared key, MS-CHAPv2 | ESP AES-128-GCM, transport mode | `ike-preshared-key`, `ppp-mschapv2` | pass (strongSwan, xl2tpd) | **PASS** |
| the same | L2TP over IKEv1 | the same | transport mode | the same and `ikev1` | pass (strongSwan, xl2tpd) | **PASS** |
| SoftEther 5.2.5192 | SSTP, TCP | EAP-TLS | TLS 1.3 | none | not tested | **PASS** |
| SoftEther 5.2.5192 | SSTP, TCP | MS-CHAPv2 | TLS 1.3 | `ppp-mschapv2` | pass | **PASS** |
| SoftEther 5.2.5192 | OpenVPN, UDP | password | AES-256-GCM, `DATA_V1` | `openvpn-tls1-prf-data-keys` | pass | **PASS** |
| SoftEther 5.2.5192 | OpenVPN, TCP | password | as over UDP | the same | pass | **PASS** |
| SoftEther 5.2.5192 | L2TP/IPsec | pre-shared key | ESP offers only HMAC-MD5 and HMAC-SHA1 | | not tested | **UNSUPPORTED** |
| ocserv 1.3.0 | CSTP, TCP | cookie from a stock `openconnect` login | TLS 1.3 | none | pass | **PARTIAL**: no DTLS, no login of its own |
| RouterOS 6.49.18 | IKEv2 | pre-shared key | | `ike-preshared-key` | not tested | **PASS** |
| RouterOS 6.49.18 | IKEv2 | EAP-MSCHAPv2 | | none | not tested | **PASS** |
| RouterOS 6.49.18 | L2TP over IKEv2 and IKEv1 | pre-shared key, MS-CHAPv2 | | as for xl2tpd | not tested | **PASS** |
| RouterOS 6.49.18 | SSTP | MS-CHAPv2 | server has only TLS 1.2 CBC with SHA-1 | | pass | **UNSUPPORTED** |
| RouterOS 6.49.18 | OpenVPN, TCP | | server has only CBC with SHA-1 or MD5 | | not tested | **UNSUPPORTED** |
| RouterOS 7.24.8 | five protocols | | | | | **PASS**, [own report](interop-routeros-2026-12.md) |
| FortiGate | IKEv2, SSL VPN | | | | | **BLOCKED**: no licence |

### Behaviour

| Test | WireGuard | OpenVPN | strongSwan | Libreswan | xl2tpd | SoftEther SSTP | ocserv |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Wrong credentials refused | pass | pass | pass | pass | pass | pass | pass |
| Unproven server refused | keys | pass | pass | keys | keys | pass | pass |
| Idle session, then traffic | pass | pass | pass | not run | not run | not run | not run |
| Traffic after the server restarts | pass | pass | pass | pass | pass, SAs lost | pass, crash | pass, fresh cookie |
| Changed address after a reconnect: refused by default, taken with the opt-in | static | not run | not run | not run | pass | pass | not run |
| Rekey started by the server, under traffic | not run | not run | pass | not run | not run | none | not run |
| IPv6 inside the tunnel | pass | no support | no support | no support | no support | no support | pass |
| IPv6 outside the tunnel | pass | not run | pass | not run | not run | pass | not run |
| Double address translation | pass | pass | pass | not run | pass | pass | not run |

OpenVPN, IPsec, L2TP and SSTP carry only IPv4 inside the tunnel in this library.

## Bad paths

One session per cell behind two address translations. The impairment applies in each
direction, so 5 % loss is about 10 % per round trip. Each cell sends 100 UDP echoes, one
at a time, and echoes 256 KiB over TCP. Every session connected and every TCP transfer
arrived intact, 42 of 42. A cell shows lost datagrams of 100, then the time of the TCP echo.
`scripts/interop/debian-lab/paths.sh` repeats the table.

| Path | WireGuard | OpenVPN | OpenVPN over TCP | IKEv2 | L2TP over IKEv2 | SSTP |
| --- | --- | --- | --- | --- | --- | --- |
| Clean | 0, 0.6 s | 0, 0.5 s | 0, 0.1 s | 0, 0.8 s | 1, 0.3 s | 0, 0.2 s |
| 1 % loss | 2, 1.3 s | 1, 1.7 s | 0, 0.3 s | 0, 0.9 s | 3, 0.4 s | 0, 0.3 s |
| 5 % loss | 10, 4.8 s | 8, 2.6 s | 0, 0.5 s | 9, 1.7 s | 7, 3.2 s | 0, 0.6 s |
| 10 % loss | 21, 16.0 s | 22, 17.3 s | 0, 1.6 s | 15, 7.1 s | 18, 4.6 s | 0, 3.2 s |
| 60 ms delay, 15 ms jitter | 0, 6.9 s | 0, 6.8 s | 0, 2.1 s | 0, 6.3 s | 0, 7.1 s | 0, 2.4 s |
| 10 % duplicated | 0, 1.2 s | 0, 0.5 s | 0, 0.1 s | 1, 0.1 s | 1, 0.4 s | 0, 0.2 s |
| 25 % reordered by 10 ms | 0, 0.6 s | 0, 1.0 s | 0, 0.3 s | 0, 1.2 s | 1, 1.0 s | 0, 0.3 s |

- OpenVPN over TCP and SSTP lose no datagram because they run over TCP. The kernel's TCP also repairs loss
  faster than the TCP of the userspace stack, which the other columns measure.
- **L2TP loses the first datagram.** A capture on the server shows the datagram arriving
  5 ms after the last IPCP message and never reaching `ppp0`: pppd has not enabled its
  interface yet. A wait of 300 ms after connecting avoids it. TCP repeats the packet.

## Many sessions

- Eleven sessions at once, to every server except ocserv, ran for 30 minutes. All 88,073
  TCP echoes succeeded, 8 of 88,073 UDP echoes were lost, and no session reconnected.
  Memory stayed between 22 and 24 MiB, with 20 open file descriptors throughout.
- 165 sessions in 15 rounds: after three warm-up rounds, the next 132 sessions added no
  file descriptor and no thread, and 0.4 MiB of memory.

## Speed

See the [benchmark report](benchmark-stock-clients-2026-12.md).

## Defects found in the library, all fixed

1. **Fragmented packets inside a tunnel vanished.** Once a gateway reports a narrower
   path, a sender fragments inside the tunnel, and the userspace stack dropped every
   fragment. They are now joined, with bounded memory. Tests:
   `crates/vpn-netstack/src/reassembly.rs`.
2. **OpenVPN refused a server that assigns no peer id,** as SoftEther does. The client now
   uses the `DATA_V1` format, with the same cipher and replay window. A session with a
   peer id still refuses it.
3. **AnyConnect ended an IPv4-only session at the first IPv6 packet,** which a Linux
   gateway sends by itself. The packet is now dropped.
4. **SSTP gave no reason when TLS refused a gateway.** It now does.
5. **SSTP blamed the gateway for a TLS error of the EAP server behind it,** and retried
   after a malformed EAP-TLS record. Such an error is now named as such and final.

## Server behaviour worth knowing

- SoftEther gives up on a DHCP lease after five seconds and closes the SSTP call. dnsmasq
  probes an address for three seconds first, so two logins at once can fail. The lab sets
  `no-ping`.
- SoftEther accepts no client certificate with an RSA key longer than 2048 bits.
- An orderly SSTP disconnect by the server ends the session without a reconnect, unless the
  application sets `after_server_close`. A crash or a lost connection leads to a reconnect.
- strongSwan answers no more than five half-open IKE SAs of one address. A client that
  refuses the server's certificate leaves one for each try, for 30 s.
- SoftEther ignores the stop request of systemd and is killed after 40 s.

## Revocation

With a list beside the CA, OpenVPN over UDP and TCP, IKEv2 and SSTP connect if the list is
current and does not name the server. They refuse the server, and say why, if it is revoked
or the list has expired. Tested against the stock servers of the lab.

## Lab from nothing

Each of the seven servers was torn down, provisioned, provisioned again and checked. All
steps succeeded on every server; the second provision changed nothing that broke a service.

| Server | Teardown and provision | Second provision |
| --- | --- | --- |
| strongSwan, WireGuard | 3 s, 3 s | 3 s |
| Libreswan | 3 s, 5 s | 4 s |
| L2TP | 4 s, 5 s | 4 s |
| ocserv | 4 s, 6 s | 6 s |
| OpenVPN | 4 s, 9 s | 16 s |
| SoftEther | 42 s, 50 s | 89 s |

## Why ocserv is only partial

The library takes a cookie that a stock `openconnect` login obtained, and carries traffic
over TLS only. It has no login of its own and no DTLS, which needs a DTLS library that is
not among the dependencies. A [design proposal](../../plans/reports/261222-1915-design-anyconnect-dtls-and-login.md)
exists; nothing of it is implemented.

## Not covered

- Clients on macOS and Windows against this lab, Windows RRAS, Cisco gateways, FortiGate.
- Networks that block UDP.

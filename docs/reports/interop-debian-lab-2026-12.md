# Interop: stock Debian VPN servers and RouterOS 6 (2026-12-22)

The library carries traffic with seven stock VPN servers on Debian 13 and, for IKEv2 and
L2TP, with RouterOS 6.49.18. Two services stay unsupported because the server offers only
SHA-1 or MD5 protection: L2TP/IPsec of SoftEther and SSTP of RouterOS 6. The client
refuses both with a clear reason.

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
| OpenVPN 2.6.14 | OpenVPN, UDP, tls-crypt | password | TLS 1.3, AES-256-GCM | none | pass | **PASS** |
| OpenVPN 2.6.14 | OpenVPN, UDP, tls-auth | certificate and password | TLS 1.2 ECDHE, AES-256-GCM | none | pass | **PASS** |
| strongSwan 6.0.1 | IKEv2, ESP in UDP | EAP-MSCHAPv2; EAP-TLS | IKE AES-128-CBC with SHA-256, ESP AES-128-GCM | none | pass | **PASS** |
| strongSwan 6.0.1 | IKEv2, ESP in UDP | pre-shared key | as above | `ike-preshared-key` | pass | **PASS** |
| Libreswan 5.2 | IKEv2, ESP in UDP | pre-shared key | IKE and ESP AES-256-GCM | `ike-preshared-key` | pass (strongSwan) | **PASS** |
| xl2tpd 1.3.18, pppd 2.5.2, strongSwan 6.0.1 | L2TP over IKEv2 | pre-shared key, MS-CHAPv2 | ESP AES-128-GCM, transport mode | `ike-preshared-key`, `ppp-mschapv2` | not tested | **PASS** |
| the same | L2TP over IKEv1 | the same | transport mode | the same and `ikev1` | not tested | **PASS** |
| SoftEther 5.2.5192 | SSTP, TCP | EAP-TLS | TLS 1.3 | none | not tested | **PASS** |
| SoftEther 5.2.5192 | SSTP, TCP | MS-CHAPv2 | TLS 1.3 | `ppp-mschapv2` | pass | **PASS** |
| SoftEther 5.2.5192 | OpenVPN, UDP | password | AES-256-GCM, `DATA_V1` | `openvpn-tls1-prf-data-keys` | pass | **PASS** |
| SoftEther 5.2.5192 | L2TP/IPsec | pre-shared key | ESP offers only HMAC-MD5 and HMAC-SHA1 | | not tested | **UNSUPPORTED** |
| ocserv 1.3.0 | CSTP, TCP | cookie from a stock `openconnect` login | TLS 1.3 | none | pass | **PARTIAL**: no DTLS, no login of its own |
| RouterOS 6.49.18 | IKEv2 | pre-shared key | | `ike-preshared-key` | not tested | **PASS** |
| RouterOS 6.49.18 | L2TP over IKEv2 and IKEv1 | pre-shared key, MS-CHAPv2 | | as for xl2tpd | not tested | **PASS** |
| RouterOS 6.49.18 | SSTP | MS-CHAPv2 | server has only TLS 1.2 CBC with SHA-1 | | pass | **UNSUPPORTED** |
| RouterOS 6.49.18 | OpenVPN | | server has only TCP | | not tested | **UNSUPPORTED** |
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
at a time, and echoes 256 KiB over TCP. Every session connected, every TCP transfer
arrived intact, and no session reconnected. A cell shows lost datagrams of 100, then the
time of the TCP echo.

| Path | WireGuard | OpenVPN | IKEv2 | L2TP over IKEv2 | SSTP |
| --- | --- | --- | --- | --- | --- |
| Clean | 0, 0.7 s | 0, 0.6 s | 0, 0.6 s | 2, 0.6 s | 0, 0.2 s |
| 1 % loss | 2, 1.0 s | 0, 0.9 s | 2, 0.3 s | 2, 0.4 s | 0, 0.2 s |
| 5 % loss | 8, 8.6 s | 9, 3.4 s | 11, 1.2 s | 13, 1.5 s | 0, 1.5 s |
| 10 % loss | 15, 7.6 s | 16, 14.8 s | 23, 4.2 s | 26, 4.6 s | 0, 1.5 s |
| 60 ms delay, 15 ms jitter | 0, 8.8 s | 0, 9.1 s | 0, 13.5 s | 0, 10.3 s | 0, 2.2 s |
| 10 % duplicated | 0, 1.3 s | 0, 1.1 s | 0, 0.3 s | 1, 0.1 s | 0, 0.2 s |
| 25 % reordered by 10 ms | 0, 2.2 s | 0, 2.4 s | 0, 1.6 s | 1, 1.5 s | 0, 0.5 s |

- SSTP loses no datagram because it runs over TCP. The kernel's TCP also repairs loss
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

## Download rate

One TCP connection fetches 64 MiB, two runs each, release build, over a routed path with
about 4.5 ms round trip. The two runs differ by up to a third, so read this as "in the
same range", not as a ranking. The server has one virtual CPU. There is no measurement
without a tunnel, because the test host has no other route to the file.

| Service | Library, Mbit/s | Stock client, Mbit/s |
| --- | --- | --- |
| WireGuard | 109, 70 | 132, 112 (wireguard-go) |
| OpenVPN, certificate | 105, 108 | 144, 149 |
| strongSwan, EAP-MSCHAPv2 | 174, 170 | 135, 126 (strongSwan) |
| Libreswan, pre-shared key | 186, 133 | 150, 160 (strongSwan) |
| L2TP over IKEv2 | 131, 128 | not measured |
| SoftEther SSTP | 151, 175 | 133, 124 (sstpc, pppd) |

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
- An orderly SSTP disconnect by the server ends the session without a reconnect, by
  design. A crash or a lost connection leads to a reconnect.

## Not covered

- Clients on macOS and Windows against this lab, Windows RRAS, Cisco gateways, FortiGate.
- Libreswan with certificates, IKEv2 with EAP on RouterOS 6, and a stock L2TP client.
- Networks that block UDP, and runs longer than the one above.

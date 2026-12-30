# Interop: a macOS client against the lab servers (2026-12-30)

The library and the CLI work on macOS as they do on Linux. Every protocol of the lab
carried traffic, every wrong credential and unproven server was refused, and the network
configuration of the Mac never changed. All 101 selected live tests passed: 51 against the
Debian servers, 44 against RouterOS 7 and 6 against RouterOS 6. The run found no defect in
the library.

## What ran

The client was a MacBook Air with an M1 processor, 8 GB of memory and macOS 27.2.1, on the
Wi-Fi of the network the servers are in. The programs were release builds of 0.2.0-beta.3
made on the Mac, run by an ordinary user without administrator rights.

| Peer | Protocols | Live tests |
| --- | --- | --- |
| RouterOS 7.24.8 | WireGuard, OpenVPN, SSTP, L2TP over IKEv1 and IKEv2, IKEv2 with EAP and a pre-shared key | 44 of 44 |
| RouterOS 6.49.18 | IKEv2, L2TP; OpenVPN and SSTP refused [by design](interop-debian-lab-2026-12.md) | 6 of 6 |
| WireGuard on Debian 13 | WireGuard over IPv4 and IPv6 | 7 of 7 |
| OpenVPN | UDP, TCP, IPv6 transport, full tunnel, renegotiation | 14 of 14 |
| strongSwan, Libreswan | IKEv2 with EAP-MSCHAPv2, EAP-TLS and a pre-shared key | 10 of 10 |
| xl2tpd with strongSwan | L2TP over IKEv1 and IKEv2 | 4 of 4 |
| SoftEther | SSTP, OpenVPN; L2TP refused [by design](interop-debian-lab-2026-12.md) | 8 of 8 |
| ocserv | AnyConnect with a cookie | 4 of 4 |
| All servers | revocation lists, sessions to every server at once, repeated sessions | 4 of 4 |

The tests include idle sessions, server restarts, rekeys under traffic, a WAN outage of the
server, packet loss, a changed tunnel address, and wrong logins, keys, CAs and host names.
Each traffic test compares the routes, addresses and DNS settings of the host before and
after. On macOS the comparison leaves out the route entries that the system adds and
removes for each neighbour.

After 132 sessions in a row the process had 10 open files and 10 threads, as before them,
and its resident memory had grown from 11.1 to 12.2 MiB.

## Through the CLI

`vpn-client connect`, `proxy`, `status --json` and `disconnect` ran with 20 profiles, 16 for
the Debian servers and 4 for RouterOS. 19 connected and carried a page, and seven of them a
64 MB file with the right checksum. The twentieth is SoftEther's L2TP, refused as designed.
Twelve profiles with a wrong secret, CA, name or revoked certificate were all refused.
Afterwards no process was left, and the runtime directory held only the log and the lock
files.

## Download rate over Wi-Fi

One 64 MB download through the library for each protocol:

| Protocol | Mbit/s |
| --- | --- |
| SSTP | 181 |
| OpenVPN over UDP | 134 |
| OpenVPN over TCP | 104 |
| L2TP | 100 |
| WireGuard | 87 |
| IKEv2, pre-shared key | 72 |

Nothing stalled. The runs are single and share a radio link whose own rate was not measured,
so they neither rank the protocols nor compare macOS with another system.

## Not covered

- Sleep and wake, a change of Wi-Fi network, and loss of the link. The Mac was reachable only
  over its Wi-Fi. The [guide for a real machine](../guide/test-on-a-real-machine.md) has the
  steps for someone in front of it.
- `together::one_session_over_the_given_path`, which needs a path shaped by a Linux script.
- Macs with an Intel processor, and other versions of macOS outside CI.

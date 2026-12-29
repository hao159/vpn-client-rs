# Interop: a Windows client against the lab servers (2026-12-28)

The library and the CLI work on Windows Server 2022 as they do on Linux. Every protocol of
the lab carried traffic, every wrong credential and unproven server was refused, and the
network configuration of the Windows host never changed. All 30 selected live tests against
RouterOS passed, and 50 of 53 against the Debian servers; the other three cannot run
on Windows without changes to the tests.

The run found one defect in the library, which is not specific to Windows and is fixed.

## What ran

The client was a virtual machine with Windows Server 2022, on the same network as the
servers. This is not a desktop Windows on its own hardware, and no address translator, loss
or suspend lay between client and server. The programs were release builds of GitHub's
`windows-2022` runner with the C runtime linked in.

| Peer | Protocols | Live tests |
| --- | --- | --- |
| RouterOS 7.24.8 | WireGuard, OpenVPN, SSTP, L2TP over IKEv1 and IKEv2, IKEv2 with EAP and a pre-shared key | 30 of 30 |
| WireGuard on Debian 13 | WireGuard over IPv4 and IPv6 | 7 of 7 |
| OpenVPN | UDP, TCP, IPv6 transport, full tunnel, renegotiation | 14 of 14 |
| strongSwan, Libreswan | IKEv2 with EAP-MSCHAPv2, EAP-TLS and a pre-shared key | 10 of 10 |
| xl2tpd with strongSwan | L2TP over IKEv1 and IKEv2 | 4 of 4 |
| SoftEther | SSTP, OpenVPN; L2TP refused [by design](interop-debian-lab-2026-12.md) | 8 of 8 |
| ocserv | AnyConnect with a cookie | 4 of 4 |
| All servers | revocation lists, sessions to every server at once | 3 of 3 |

The tests include idle sessions, server restarts, rekeys under traffic, a changed tunnel
address, and wrong logins, keys, CAs and host names. Each traffic test compares the routes,
addresses, links and DNS settings of the host before and after.

Not run on Windows:

- `together::download_rate` and `together::one_session_over_the_given_path` need a path set
  up by a Linux script. The CLI downloads below cover part of the first.
- `together::repeated_sessions_release_what_they_used` reads `/proc`. Whether many sessions
  in a row leave handles or memory behind on Windows is therefore not measured.
- `pppoe_wan_outage` and the tests of path limits against RouterOS were left out.

## Through the CLI

`vpn-client connect`, `proxy`, `status --json` and `disconnect` ran with 20 profiles. 19
connected and carried a page and, for several of them, a 64 MB file with the right checksum. The
twentieth is SoftEther's L2TP, refused as designed. Twelve profiles with a wrong secret,
CA, name or revoked certificate were all refused. Afterwards no process was left, and the
runtime directory held only the log and the lock files.

| Protocol | 64 MB through the proxy |
| --- | --- |
| WireGuard | 0.56 s |
| IKEv2, pre-shared key | 0.58 s |
| L2TP | 0.80 s |
| SSTP | 0.85 s |
| OpenVPN | about 1.9 s |

These are single downloads on one virtual network. They show that nothing stalls and are no
benchmark.

## The defect

An IKEv2 connect to a gateway with an untrusted or revoked certificate ended with "timed
out". strongSwan limits half-open connections for each address, so it stopped answering the
later attempts, and the last error hid the reason. The connect now reports the refused
identity: `authentication failed: gateway certificate: …`. The number of attempts and the
rules for a retry did not change, and the connect was refused before as well.

## Facts about Windows

- A binary built with the default settings needs the Visual C++ runtime. Without it Windows
  ends the program with `0xC0000135` and no message. The
  [installation guide](../guide/install.md) names both remedies.
- The `ssh.exe` of Windows hangs when its stdout or stderr is a pipe, and also when the
  remote command writes about a kilobyte to a stderr that is a file: 16 of 16 tries hung,
  against none of 8 with stderr on `NUL`. Earlier runs of the live tests stopped there.
  The test harness now writes stdout to a file and drops stderr on Windows. The library does
  not use ssh.
- An earlier run failed four IKEv2 tests against RouterOS because the lab's RADIUS server
  was off. With it on, they passed.

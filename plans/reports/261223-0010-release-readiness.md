# Release readiness

**Not yet a release candidate.** An audit of the whole library found five problems that had to be fixed. They are fixed, but the live labs and the 24 hour run have to be repeated on the fixed code. The 24 hour run that is going now uses the code before the fixes. A stable release additionally needs a security review by a professional person and a test on real macOS and Windows machines.

State of 2026-12-23. Library code: `194d763`. **The live, benchmark and trial results below are from the code before the audit fixes** (`ed31f9a` or earlier). Nothing was merged, released or published.

## Evidence

| Gate | Result |
| --- | --- |
| Workspace tests, all features | 1423 pass, 0 fail, 162 need a lab, on `194d763` |
| CI on Linux, macOS, Windows; licences and advisories; documentation; leak audit | pass, [run 51263501341](https://github.com/hao159/vpn-client-rs/actions/runs/51263501341) on `ed31f9a` |
| Live, seven Debian servers | 49 pass. Two more only run inside `path.sh`, next row. One needs an IPv6 route that this host does not have: **not run** |
| Live, bad paths | 42 of 42, on `c17000b` |
| Live, RouterOS 6 and 7 | 6 of 6 and 44 of 44 |
| Fuzzing | Five targets for a minute each after the last changes to their code, no finding |
| Security reviews | Six AI reviews, an AI [audit of the whole library](261223-0215-security-audit-summary.md) and a [review of its fixes](261223-1000-security-rereview-audit-fixes.md); all findings fixed or recorded in the [risk register](261222-1935-risk-register.md). The last corrections after that review were tested, not reviewed again |
| Teardown and provision, all seven servers | pass, [lab report](../../docs/reports/interop-debian-lab-2026-12.md) |
| Benchmark | done, [report](../../docs/reports/benchmark-stock-clients-2026-12.md) |
| Trial of the long run, 11 and 64 sessions | 62 of 62 lost tunnels came back, none was lost without a fault, nothing left behind |
| 24 hours, 11 to 64 sessions | **running** |

## Blocked

| What | Why | Way out |
| --- | --- | --- |
| Real macOS and Windows machines | none here | [Guide and script](../../docs/guide/test-on-a-real-machine.md), ten minutes a profile |
| FortiGate | no licence | a licensed device; nothing was bypassed |
| Libreswan with certificates | Libreswan 5.2 aborts its EAP login, and the library has no certificate login without EAP | a fixed Libreswan, or a new login method if the owner wants it |
| Professional security review | needs a person | [Checklist](261222-1935-human-review-checklist.md) |

## Known limits

- Uploads over WireGuard, OpenVPN over UDP and IPsec reach 30 to 60 % of the stock clients' rate on a path that loses packets. The cause is the userspace TCP stack; downloads are not affected.
- Without a revocation list from the application, nothing is checked for revocation, and nothing says so.
- AnyConnect needs a cookie from another client and has no DTLS. A [proposal](261222-1915-design-anyconnect-dtls-and-login.md) exists.
- IPsec, L2TP, SSTP and OpenVPN carry only IPv4 inside the tunnel.
- RouterOS 6 OpenVPN and SSTP, and SoftEther L2TP, offer only SHA-1 or MD5 protection and are refused.
- If an address translation gives a flow a new port every few seconds, sessions with Libreswan and with SoftEther's OpenVPN are lost and come back repeatedly. WireGuard, OpenVPN and strongSwan sessions stayed up in the same test. The cause was not examined.

## Decisions for the owner

1. Who does the human security review?
2. Should the slow uploads wait for smoltcp, or is a maintained fork acceptable?
3. Is AnyConnect in its partial state part of the first stable release, and is a dependency on a DTLS library acceptable?
4. Should there be a warning event if no revocation list is supplied?
5. Should a close by an IKE, L2TP or OpenVPN server stop a recovery unless the application asks otherwise?
6. An OpenVPN restart notice during the setup is now retried by `connect_rebinding` as well. Is that accepted?
7. The pre-shared key of the test lab was printed once into a local transcript. Should it be replaced? It protects only the lab.

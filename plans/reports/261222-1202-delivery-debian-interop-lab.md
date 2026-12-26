# Debian VPN lab and RouterOS 6: delivery report

The library now carries real traffic with all seven Debian VPN servers and, for IKEv2 and L2TP, with RouterOS 6. RouterOS 7 still
passes completely. The live tests found five defects in the library, and all five are fixed. The work is on the branch
`test/routeros-interop-lab`. It is not merged, and nothing is released.

- Results per server, bad paths, rates and limits: [Debian interop report](../../docs/reports/interop-debian-lab-2026-12.md)
- Build and run the lab: [Debian interop lab](../../docs/guide/debian-interop-lab.md)

## Library changes

| Defect | Commit |
| --- | --- |
| Fragmented packets inside a tunnel were dropped | `3e15d89` |
| SSTP gave no reason when TLS refused the gateway | `f7ca26f` |
| AnyConnect ended an IPv4-only session at the first IPv6 packet | `a82a865` |
| OpenVPN refused a server that assigns no peer id | `4a5220f` |
| SSTP blamed the gateway for TLS errors of the EAP server, and retried after a malformed one | `ec2802f` |

`ec2802f` also contains the fixes from the review: the memory limit for fragments now counts what is really held, a
single-fragment IPv6 packet is handled alone, and text from a certificate is shortened and made printable.

No check was weakened and no opt-in was added. No existing public function changed its signature.

## Checks

| Check | Result |
| --- | --- |
| Debian live tests, one module per server | 36 of 36 |
| WireGuard with IPv6 inside the tunnel | pass |
| RouterOS 6.49.18 live tests | 4 of 4, two of them for refusals |
| RouterOS 7.24.8 live tests | 43 of 43 |
| Bad paths through two address translations | 35 of 35: five protocols, seven kinds of path |
| WireGuard, IKEv2 and SSTP with IPv6 outside the tunnel | pass |
| Eleven sessions at once for 30 minutes | pass: 88,073 TCP echoes without a failure, 8 UDP echoes lost, no reconnect, flat memory |
| 132 repeated sessions | no file descriptor or thread left behind |
| Workspace tests | 1323 passed, 0 failed; 143 need a lab or are skipped |
| Clippy, rustfmt, dependency and licence audit | clean |
| Secrets | none of the lab's generated secrets appears in the branch |
| Fuzzing, 45 s each: `netstack_ingress`, `openvpn_data_open`, `anyconnect_stream` | no finding |
| Security review by an AI agent that did not write the code | nothing above Low; [report](261222-1130-security-review-interop-fixes.md) |
| CI | passed on Linux, macOS and Windows on `1b8f6bb`, macOS on the second attempt because GitHub had no machine for the first |

The review is not a professional audit and does not replace the human review in `docs/security-review-scope.md`. It covered
the code before `ec2802f`. The fixes in that commit have tests but no second review.

One review finding was settled in the documentation instead of the code: after an overlap, later fragments of the same packet
start a new one. Linux behaves the same, and an attacker gains nothing by it.

## The lab

- All seven servers were installed from Debian packages, except SoftEther, which was compiled from a pinned release. No server runs
  in Docker.
- `lab.sh teardown` followed by `provision` was tested on the Libreswan and L2TP servers. The other five share the script, but
  their teardown was not run.
- The L2TP server now runs Debian's standard kernel, because the cloud kernel has no PPP.
- CT 104 has two more private networks with their return routes. Its default gateway and its IP forwarding are unchanged.
- The production router, Pi-hole, the FortiGate machine and Proxmox were not touched.

## Not done

- FortiGate is blocked by its licence. Windows RRAS and Cisco gateways are not part of the lab.
- Not tested: a stock L2TP client, Libreswan with certificates, IKEv2 with EAP on RouterOS 6, and macOS or Windows clients
  against this lab.

## Decisions for you

1. **Who does the human review before a merge to `main`?**
2. **SHA-1-only servers stay refused:** L2TP/IPsec of SoftEther and SSTP of RouterOS 6. Supporting them would weaken the security
   policy, so I recommend leaving them unsupported.
3. **An orderly SSTP disconnect by the server ends the session** and is not followed by a reconnect. This is the present design. A
   planned server restart therefore ends managed sessions.
4. **OpenVPN over TCP** would be a new feature. RouterOS 6 offers nothing else.
5. **The QEMU guest agent** needs a device that only you can enable in Proxmox. Nothing depends on it.
6. **Seven risks from the [previous report](261222-0536-delivery-reconnect-address-and-security-review.md)** are still open, among them no revocation check and no AES-GCM
   usage limit in OpenVPN.

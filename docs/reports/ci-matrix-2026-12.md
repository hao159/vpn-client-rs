# Hosted verification by revision · 2026-12-13

**Read a result against its commit, not the latest branch tip.** These are
GitHub-hosted jobs. They did not connect to a user's VM or a FortiGate.
A scripted peer on a real TCP socket is still an offline test, not an
independent implementation.

## Guarded IKE review

At [`792fc83`](https://github.com/hao159/vpn-client-rs/commit/792fc830b4a6c268f68f966c4ef7a6d06ac5f5e1)
all six [CI jobs](https://github.com/hao159/vpn-client-rs/actions/runs/49113627965)
passed. Counts below are the sum of the 51 libtest summaries **within the
`cargo test --workspace --all-features` step only**, including workspace
doctests. They exclude the subsequent default-feature IPsec doctest, the
memory harness and all separately run peers. Do not add OS rows together to
count unique tests.

| Runner and log | Passed | Failed | Ignored | Ignored breakdown |
| --- | ---: | ---: | ---: | --- |
| [ubuntu-latest](https://github.com/hao159/vpn-client-rs/actions/runs/49113627965/job/151078837491) | 984 | 0 | 41 | 37 live cases + 4 leak controls |
| [macos-latest](https://github.com/hao159/vpn-client-rs/actions/runs/49113627965/job/151078837674) | 983 | 0 | 40 | 37 live cases + 3 leak controls |
| [windows-latest](https://github.com/hao159/vpn-client-rs/actions/runs/49113627965/job/151078837735) | 983 | 0 | 40 | 37 live cases + 3 leak controls |

Each OS log includes these **subsets**, not additional passes:

- [Registry](../../crates/vpn-client/tests/registry.rs) (1), [Fortinet SSL](../../crates/vpn-client/tests/fortissl_offline.rs)
  (6), [SSTP](../../crates/vpn-client/tests/sstp.rs) (1) and [CSTP](../../crates/vpn-client/tests/anyconnect_offline.rs)
  (3) through the public library. At this revision SSTP verified IPv4 TCP/UDP,
  not a DNS lookup. CSTP verified IPv4 policy, tunnel DNS and isolation.
- Five [ESP transport fixtures](../../crates/vpn-ipsec/src/esp/l2tp.rs), five
  [child-policy cases](../../crates/vpn-ipsec/src/l2tp_policy/tests.rs) and
  five [guarded IKE exchanges](../../crates/vpn-ipsec/src/handshake/tests/transport_review.rs).
  The review did not install a live SA or connect a PPP client.

All three jobs also ran fmt, strict all-feature Clippy, a daemon process check,
a benchmark **build**, standalone `mock`, `ipsec` and `fortissl` library builds,
and a no-default CLI build. The [earlier Linux check](interop-adapters-2026-12.md)
tested all seven single-feature registries and the combined registry.
An all-features build by itself does not check feature isolation.

Only Linux ran the release memory profile. The separate [leak job](https://github.com/hao159/vpn-client-rs/actions/runs/49113627965/job/151078837614)
ran [four offline scenarios](../../scripts/leak/audit.sh) (WireGuard, OpenVPN,
IKEv2 and Fortinet SSL), the checker self-test and four negative controls.
This does **not** audit the SSTP, CSTP or L2TP paths. [Docs](https://github.com/hao159/vpn-client-rs/actions/runs/49113627965/job/151078837881)
covers warning-free workspace rustdoc and offline README/guide links.
[Dependency checks](https://github.com/hao159/vpn-client-rs/actions/runs/49113627965/job/151078837805)
also passed. The [restricted local workspace](interop-behavior-2026-12.md#workspace)
had 21 Unix-socket failures; that historical result is not the hosted run.

## Desktop WireGuard loopback

[`2e4c1de`](https://github.com/hao159/vpn-client-rs/commit/2e4c1de2e2e4e7632edc7490377130603fd84631)
changed workflows only from `792fc83`. The [desktop run](https://github.com/hao159/vpn-client-rs/actions/runs/49124863341)
passed on both hosts. Each job individually checked the five names, result
count and the peer's `HANDSHAKE ok` marker:

| OS | Passed | Failed | Ignored | Filtered out | Test time |
| --- | ---: | ---: | ---: | ---: | ---: |
| [macOS 26](https://github.com/hao159/vpn-client-rs/actions/runs/49124863341/job/151114245841) | 5 | 0 | 0 | 7 | 167.79 s |
| [Windows Server 2025](https://github.com/hao159/vpn-client-rs/actions/runs/49124863341/job/151114245581) | 5 | 0 | 0 | 7 | 169.54 s |

[Tests](../../crates/vpn-client/tests/live_wireguard.rs): `live_echo`,
`live_dropped_packets_low`, `live_stalled_reader`, `live_single_peer_udp_dns`
and `live_dual_stack`. The last uses both TCP families, same-port UDP sockets
(including a 1,232-byte IPv6 payload), and A/AAAA over an IPv6 resolver.
The [wireguard-go netstack peer](../../scripts/interop/netstack-peer/main.go)
is independent but on the same host. **Outer transport is IPv4 loopback**,
not IPv6, physical NAT, a routed path or a native driver. No manual native
spike or wrong-key control was part of this run.

At the same revision, all six [standard CI jobs](https://github.com/hao159/vpn-client-rs/actions/runs/49124863406)
passed. Each of [Linux](https://github.com/hao159/vpn-client-rs/actions/runs/49124863406/job/151114246118),
[macOS](https://github.com/hao159/vpn-client-rs/actions/runs/49124863406/job/151114246193)
and [Windows](https://github.com/hao159/vpn-client-rs/actions/runs/49124863406/job/151114246074)
built `vpn-client-rs` with `--locked --no-default-features` and exactly one
of `wireguard`, `openvpn`, `ipsec`, `fortissl`, `sstp`, `anyconnect` or `mock`:
**21/21 builds**, not 21 gateway tests. This predates the new SSTP resolver
cases and opt-in CSTP dual stack.

## Desktop stock peers

[Run 50581470011 at `e5a5da1`](https://github.com/hao159/vpn-client-rs/actions/runs/50581470011)
passed all six cases on [macOS 26](https://github.com/hao159/vpn-client-rs/actions/runs/50581470011/job/156075369591)
and [Windows Server 2025](https://github.com/hao159/vpn-client-rs/actions/runs/50581470011/job/156075369452).
The peers are stock OpenVPN 2.6.14 and strongSwan 6.0.1 in a Debian 13 guest under QEMU's
emulator on the same runner. The cases are `live_openvpn_echo`, `live_openvpn_udp_dns`,
`live_openvpn_key_expiry_rebind`, `live_ipsec_echo`, `live_ipsec_udp_dns` and
`live_reauth_rebind`. After each case the server's log, the gateway's SA list or the DNS
counters confirmed the peer's side. The guest was ready in 193 s on macOS and 126 s on
Windows. Method and limits: [desktop stock peers](interop-desktop-stock-peer.md).

## Linux daemon recovery

[`53ef176`, Ubuntu 24.04](https://github.com/hao159/vpn-client-rs/actions/runs/49125491830/job/151116175155)
passed `scripts/interop/run-loopback.sh daemon` as a non-root user. The
[fixture](../../scripts/interop/wg-cli-rebind.py) paused its own wireguard-go
process. The stale relay closed after **94.9 s**; the daemon retained the
session ID during recovery. After resume the peer reported a fresh handshake
and a new IPv6 echo passed through the **original listener**. Explicit
disconnect removed the session, and the runner's final process check passed.
This resolves the earlier [local setup failure](interop-behavior-2026-12.md)
on a host permitting Unix sockets. It is pause/resume, not a peer process
restart or a new physical network.

## Linux peer process restart

[`0d42890`, Ubuntu 24.04](https://github.com/hao159/vpn-client-rs/actions/runs/50459655199/job/155696055159)
passed `scripts/interop/run-loopback.sh daemon-restart` as a non-root user, in
the same job as the pause/resume case above (which again closed its stale relay
after 95.1 s). The fixture stopped its wireguard-go peer with SIGTERM and started
a new process with the same keys and port but no WireGuard session and no TCP
state behind the tunnel. The client's next handshake completed with the new
process, which then reset the old relayed TCP connection: the stale relay closed
after **6.2 s**, well inside the 90 s failed-rekey window, so the daemon session
stayed `connected` with the same session ID and never reconnected. A new IPv6
echo passed through the **original listener**, and explicit disconnect removed
the session. The same result (6.2 s, foreground and daemon) was seen locally.
It is a loopback peer restart, not a new physical network or NAT rebinding.

## Linux NAT lab

[`f363024`, Ubuntu 24.04](https://github.com/hao159/vpn-client-rs/actions/runs/50483287666) passed all eight Linux peer lab jobs,
including the two [NAT lab](interop-nat-lab.md) cases, as a non-root user
(the [run at `a989bac`](https://github.com/hao159/vpn-client-rs/actions/runs/50482330826), before review hardening, gave the same result):

| Case | Result |
| --- | --- |
| [IKEv2 `nat`](https://github.com/hao159/vpn-client-rs/actions/runs/50483287666/job/155769828927) | strongSwan 6.0.1 saw the stock control as `172.18.0.3:20640` and the Rust client as `172.18.0.3:20757`, both with remote NAT and ESP-in-UDP. The router's `conntrack` table mapped those ports to `172.19.0.3:4500` and to the client's own connected socket `172.19.0.3:50388`. Echo, SA teardown, IPsec module and host snapshot checks passed. |
| [WireGuard `nat-wireguard`](https://github.com/hao159/vpn-client-rs/actions/runs/50483287666/job/155769829085) | Client socket `172.19.0.3:46253` was first seen by the peer as `172.18.0.3:20991`. After the router moved to `172.18.255.254` and dropped its UDP translations, the peer saw the same socket (same port and inode) as `172.18.255.254:30185`. The original TCP stream echoed 0.7 ms after the change, with no reconnect or expiry; teardown and host snapshot passed. |

The translator is a Linux router in a container, not a home or carrier NAT.
No IKEv2 rebinding across a changed translation was tested.

## Stock Linux peers

[`8955dac`](https://github.com/hao159/vpn-client-rs/actions/runs/49125628473)
passed three independent jobs. These are per-case results, not a repeat of
every M2/M3/M7 case.

| Case | Required observation and result |
| --- | --- |
| [Client-requested IKEv2 encapsulation](https://github.com/hao159/vpn-client-rs/actions/runs/49125628473/job/151116609278) | strongSwan 6.0.1-6+deb13u9: the control used native ESP. The gateway saw remote NAT and ESP-in-UDP for the Rust client on the direct path; the verified client endpoint matched the SA during a 58-byte echo, gateway packet count rose 12 → 19 and no client SA remained. |
| [Password-only OpenVPN library](https://github.com/hao159/vpn-client-rs/actions/runs/49125628473/job/151116609679) | Stock 2.6.14, verified server, no client certificate, 19-byte TCP echo. |
| [Password-only OpenVPN CLI](https://github.com/hao159/vpn-client-rs/actions/runs/49125628473/job/151116609596) | Stock 2.6.14, profile import, prompt, connection status, 30-byte proxy echo, disconnect and daemon audit. |

Host snapshots passed. The IPsec result tests client-requested UDP
encapsulation in **tunnel mode**, not a real address translator, L2TP
transport mode or FortiGate. The [preceding run](https://github.com/hao159/vpn-client-rs/actions/runs/49125032586)
had two successful OpenVPN jobs but a failed IPsec endpoint check; its echo
alone was not counted as proof.

[`718f5d8`](https://github.com/hao159/vpn-client-rs/actions/runs/49125829704)
repeated the three jobs and passed a fourth, [password-only token renewal](https://github.com/hao159/vpn-client-rs/actions/runs/49125829704/job/151117244888).
With no client certificate, the stock server verified the password once and
issued two token updates. Both renegotiations completed; the 36-second
ICMP stream returned **360 of 360** echoes with a maximum gap of 102 ms.
The earlier short login/echo tests did not exercise renewal. See the
[OpenVPN report](openvpn-password-only.md) and [IPsec report](interop-ipsec-client-natt.md)
for the independent controls and how to interpret them.

For runner prerequisites and the exact isolated commands see the
[Linux peer lab report](linux-peer-lab-2026-12.md).

## ocserv IPv4

[Separate Linux job `60495a4`](https://github.com/hao159/vpn-client-rs/actions/runs/49129730930/job/151129746197)
passed one IPv4 split session after stock OpenConnect login: Rust TLS,
DNS, TCP and UDP echoes, disconnect and listener/TUN cleanup.
See [versions, scope and earlier failures](../../scripts/interop/ocserv/README.md).

The [first dedicated job, `d3bb23e`](https://github.com/hao159/vpn-client-rs/actions/runs/49126014593/job/151117822006)
failed during the stock OpenConnect login stage, **before** the Rust CSTP
session. This is a fixture failure, neither a passing session nor a failure
of the Rust engine. Do not infer compatibility with a Cisco appliance.

## Earlier evidence

| Revision | Passing job | Scope |
| --- | --- | --- |
| `f3152e6` | [CI](https://github.com/hao159/vpn-client-rs/actions/runs/48923164512), [Desktop](https://github.com/hao159/vpn-client-rs/actions/runs/48923164325), [Fuzz](https://github.com/hao159/vpn-client-rs/actions/runs/48923164381) | Pre-expansion baseline. Desktop: four WireGuard loopback tests on macOS/Windows, no native spike. Fuzz: seed replay, not the scheduled campaign. |
| `42985fe` | [CI](https://github.com/hao159/vpn-client-rs/actions/runs/49108767982) | [Behavior changes](interop-behavior-2026-12.md); Linux peer runs reported separately. |
| `65d0f79` | [CI](https://github.com/hao159/vpn-client-rs/actions/runs/49109899451) | Standalone foundations checkpoint with versioned local dependency. |
| `460f940` | [CI](https://github.com/hao159/vpn-client-rs/actions/runs/49109900438) | [Opt-in library adapters](interop-adapters-2026-12.md); no vendor interop. |
| `c184050` | [CI](https://github.com/hao159/vpn-client-rs/actions/runs/49112450388) | [Initial IKEv2 transport child policy](l2tp-transport-offline.md#initial-ikev2-child-policy-separate-offline-check); no driver. |

For reproduction, use the matching revision, the [workflow](../../.github/workflows/ci.yml)
and the [offline commands](interop-adapters-2026-12.md#reproduce). Inspect each
requested test by name. A zero-match filter, skipped job or successful compile
does not verify a session. See the [protocol matrix](../PROTOCOL_MATRIX.md)
for the separate question of interoperability.

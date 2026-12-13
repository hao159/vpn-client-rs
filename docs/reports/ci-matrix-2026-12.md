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

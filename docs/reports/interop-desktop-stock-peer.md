# Desktop client checks with independent OpenVPN/IKEv2 peers

This runbook exercises the public `VpnClient` using a stock peer. It is not an OS VPN-client or driver test. Hosted Desktop interop currently runs WireGuard only; passing those jobs does not prove these two protocols.

## Evidence and gaps

| Case | Stock peers on Linux | macOS client | Windows client |
| --- | --- | --- | --- |
| OpenVPN 2.6.23 / strongSwan 6.0.1 handshake, IPv4 lease and TCP payload | Reported PASS | **NOT RUN** | **NOT RUN** |
| UDP payload and tunneled DNS A/AAAA | Reported PASS | **NOT RUN** | **NOT RUN** |
| Long OpenVPN key-expiry rebind / IKEv2 AUTH_LIFETIME rebind with echo before/after | Reported PASS | **NOT RUN** | **NOT RUN** |
| Rekey, gateway SA cleanup and Linux leak/host-snapshot audit | Reported PASS on applicable M7 cases | **NOT RUN** (Linux audit is not portable) | **NOT RUN** (Linux audit is not portable) |
| IPv6-inner TCP/UDP payload, default-route and actual host DNS/route/socket cleanup on desktop | Not established by dual DNS records or a printed route list | **NOT RUN** | **NOT RUN** |

References: [M7 Linux evidence](interop-openvpn-ipsec-m7-2026-12.md), [desktop WireGuard workflow](../../.github/workflows/interop-desktop.yml), [OpenVPN public cases](../../crates/vpn-client/tests/live_openvpn.rs), [IKEv2 public cases](../../crates/vpn-client/tests/live_ipsec.rs).

## Run only in a disposable desktop lab

1. On a disposable desktop/VM, install Python 3 and the repository Rust toolchain. Provision the versioned stock peer and echo/DNS responder in a local guest/container; expose only the loopback ports required by the selected case. For IKEv2, verify the chosen peer publishing forwards both IKE and the negotiated encapsulated data path, not just an initial UDP listener. Transport a fresh, fixture-only CA/client credential into the host with restrictive local permissions. Never copy production configurations or accounts. The existing [M2 fixture runner](../../scripts/interop/run-m2.sh) and [M3 fixture runner](../../scripts/interop/run-m3.sh) define the peer variants; their Linux namespace controls are not installed by this desktop script.
2. Set the environment documented by the linked Rust cases. Use `echo` for the normal lease/payload test, `dns`/`udp-dns` for DNS, `tran-window` for OpenVPN long rebind and `reauth` for strongSwan long rebind. The selected peer must include its independent echo/resolver. For the long OpenVPN scenario, reproduce the unanswered-renegotiation injection in a **Linux guest on the peer side**, not on the desktop host.
3. Run these individually, with the matching fixture installed. An unmatched or skipped test cannot count as a passing run:

   ```text
   python scripts/interop/desktop-stock-peer.py openvpn-echo --disposable-loopback-fixture
   python scripts/interop/desktop-stock-peer.py openvpn-dns --disposable-loopback-fixture
   python scripts/interop/desktop-stock-peer.py openvpn-rebind --disposable-loopback-fixture
   python scripts/interop/desktop-stock-peer.py ikev2-echo --disposable-loopback-fixture
   python scripts/interop/desktop-stock-peer.py ikev2-dns --disposable-loopback-fixture
   python scripts/interop/desktop-stock-peer.py ikev2-rebind --disposable-loopback-fixture
   ```

   Use `python3` if the local launcher requires it. `--preflight` validates opt-in plus the literal loopback endpoint and prints **NOT RUN**; it does not build or connect. A PASS only certifies the exact client case, not peer-log cleanup.
4. Record client OS/build/version, peer version, fixture variant, and sanitized gateway lifecycle. Compare host routes, DNS configuration, interfaces and **test process** socket inventory before/after. Watch the stock peer for its clean disconnect/SA removal and stop local fixture services. Do not count a userspace `session.tcp_connect` echo as a native application routing or host socket test; exercise the adapter/CLI on a separate disposable case and require measured results. Do not count a returned AAAA record as an inner IPv6 payload.

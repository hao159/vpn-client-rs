# IKEv2 and WireGuard through a real address translator

**Linux status: PASS** on a developer Docker host (three runs of each case) and
on [GitHub-hosted Ubuntu 24.04](https://github.com/hao159/vpn-client-rs/actions/runs/50483287666) at `f363024` (see [hosted results](ci-matrix-2026-12.md#linux-nat-lab)).
The translator is a Linux router in a container, not a home or carrier NAT box.
Nothing here tests a FortiGate, a desktop OS or a NAT that changes behaviour
by itself (timeouts, port-preserving or symmetric mapping policies).

## Topology

[`nat-lib.sh`](../../scripts/interop/nat-lib.sh) builds it for each run, with
every container and network labelled for that run:

- The peer and the router share the run's WAN bridge.
- The client sits alone on an `--internal` LAN bridge. Its only route to the WAN
  goes via the router, which checks that `ip route get <peer>` names it.
- The router masquerades the LAN. UDP leaves from ports 20000-20999, below
  Linux's ephemeral range, so a translated port never equals the client's own.
- The peer has no route back to the LAN: a reply reaches the client only
  through the router's translation.
- The client test runs as the runner's own uid with no capability
  (`CapEff` 0), from a prebuilt test binary. Only the setup shell that adds its
  route has `NET_ADMIN`.

## IKEv2: `run-m3.sh nat`

A stock strongSwan 6.0.1 gateway (the M3 fixture's `nat` variant) sits on the
WAN. Neither the gateway nor the control forces UDP encapsulation (`encap = no`,
raw ESP enabled), exactly as in the [direct-path case](interop-ipsec-client-natt.md).

1. **Control.** A stock strongSwan client behind the router. The gateway's SA,
   captured during its TCP echo, must show the router's address, a port in the
   translated range, remote NAT and ESP-in-UDP, with no fake or local NAT. On the
   direct path the same control negotiated raw ESP, so here the NAT detection
   comes from the translation alone.
2. **Rust client.** `live_ipsec_echo` behind the router. The gateway's SA must
   show the same NAT fields. The test records its own connected UDP socket
   before and after the echo; the router's `conntrack` table must map exactly that
   socket to the address and port the gateway saw.

The Rust client always sends a mismatching source NAT-D hash, so for it the
gateway's NAT flag is not new evidence. The new evidence is the translated
tuple matched against the router's own table.

## WireGuard: `run-nat-wireguard.sh`

A wireguard-go netstack peer (`netstack-peer -listen`) sits on the WAN.
`live_nat_rebinding` connects through the router and echoes on one TCP stream.

1. **Before.** The peer's first datagram must come from the router's address and
   a port in the first range. That port must map to the client's only UDP socket
   connected to the peer (Docker's own resolver on 127.0.0.11 is ignored).
2. **Rebinding.** The router adds a second WAN address, translates UDP to it on
   ports 30000-30999, and deletes every UDP translation. Its rules live in a
   chain of their own, so Docker's embedded-DNS rules are never touched.
3. **After.** The same TCP stream must echo again and a new stream must echo.
   The client's socket (port and inode) must not change. The router must map it to the
   second address and range, and the peer must log exactly one source change, to
   that address and port. The session must stay `Connected`, with no
   reconnecting, connecting or expiry event.

The original stream echoed within 1 ms of the rebinding (0.7-0.8 ms in every run).
WireGuard needed no new handshake: the peer roamed on the next authenticated
datagram.

## Run it

Use a disposable native Linux host you control. Run as a non-root user with
access to a rootful Docker daemon at `/var/run/docker.sock` and Debian package
mirrors. The client test binary is built on the host and runs in a pinned Debian
trixie container, so the host's glibc must not be newer than trixie's (2.41).
Never use an application host: the run creates bridges and
`NET_ADMIN` containers, and removes them afterwards. The WireGuard case also needs Go.

```sh
VPNRS_DISPOSABLE_DOCKER=1 bash scripts/interop/verify-local.sh --lab nat
VPNRS_DISPOSABLE_DOCKER=1 bash scripts/interop/verify-local.sh --lab nat-wireguard
```

Require exit 0, `teardown: PASS` and `host-snapshot: PASS` in
`target/interop-m3/<run-id>/summary.txt` or
`target/interop-nat/<run-id>/summary.txt`. The IKEv2 summary must hold two
`nat: verified` lines, for the oracle and the proto user; the WireGuard summary
must hold `before:`, `after:`, `same-socket: PASS` and `PASS WireGuard NAT
rebinding`. Keys and passwords stay in the run directory and are deleted on
exit. Logs record addresses and ports only.

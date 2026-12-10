# Traffic-leak audit for 0.1.0

Date: 2026-12-09. Tooling: [`scripts/leak/audit.sh`](../../scripts/leak/audit.sh) and [`scripts/leak/check-trace.py`](../../scripts/leak/check-trace.py).

## Method

Each scenario runs one test in its own process with `--exact --test-threads=1` under:

```
strace -f -e trace=socket,connect,bind,getsockname,sendto,sendmsg,sendmmsg,openat,ioctl -e signal=none -s 0 -yy
```

`-s 0` records no buffer contents, so no key bytes reach the trace. Traces stay in the ignored `target/leak/<run>/` directory and are never uploaded.

The test opens marker paths that strace records: `/vpnrs-audit/endpoint/<ip:port>`, `/vpnrs-audit/session-begin` and `/vpnrs-audit/session-end`. Between the two session markers, the checker fails on:

- any connect or send destination that is neither the printed endpoint nor a loopback port this process bound (taken from `bind`, `getsockname` and socket decorations);
- any destination on port 53, on any address;
- an `AF_UNIX` connect to a resolver socket (systemd-resolved, nscd, varlink);
- an `AF_NETLINK` or `AF_PACKET` socket;
- an open of `/dev/net/tun`, `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/gai.conf` or `/etc/host.conf`, or a `TUNSETIFF` ioctl.

It also fails if no traffic reached the printed endpoint, so an empty trace cannot pass.

## Offline results

CI run [48315765182](https://github.com/hao159/vpn-client-rs/actions/runs/48315765182), job `leak-audit` (ubuntu-latest, strace 6.19), commit `f5bef9f`. The same results were seen locally on Debian 13 (kernel 6.12, strace 6.13).

| Engine | Scenario | Result |
| --- | --- | --- |
| WireGuard (engine, session, netstack) | `vpn-wireguard` `loopback_peer::disconnect_is_clean` | clean; only the peer endpoint reached |
| OpenVPN (engine level) | `vpn-openvpn` `engine::tests::ip_packet_is_echoed_through_the_engine` | clean; only the server endpoint reached |
| IKEv2/IPsec (engine level) | `vpn-ipsec` `engine::tests::one_packet_echoes_through_connect_and_the_packet_channel` | clean; only the gateway endpoint reached |
| Fortinet SSL VPN (`VpnClient`, `Session`, netstack) | `vpn-client-rs` `fortissl_offline::token_login_tcp_echo_and_clean_disconnect` | clean; only the gateway endpoint reached |

Negative controls (`audit.sh --self-check`): each `#[ignore]` test in `crates/vpn-wireguard/tests/loopback_peer.rs` makes the checker fail, as it must:

| Control | Caught by |
| --- | --- |
| `leak_control_direct_udp_to_an_inner_address` | destination `10.99.0.1:7` is neither the endpoint nor own |
| `leak_control_host_dns_lookup` | resolver socket (`/var/run/nscd/socket`), before any port-53 send |
| `leak_control_tun_device_open` | open of `/dev/net/tun` |
| `leak_control_routing_socket` | `AF_NETLINK` / `NETLINK_ROUTE` socket |

The checker's synthetic self-test also catches 12 violations, covering every rule, including the resolver-socket, packet-socket, `TUNSETIFF` and connected-socket port-53 cases that the controls do not reach.

## Live results

`run-m1.sh` (WireGuard, `live_tunnel_dns`) now applies the same checker. `run-m2.sh --leak-audit echo` (OpenVPN, `live_openvpn_echo`) and `run-m3.sh --leak-audit echo` (IPsec, `live_ipsec_echo`) run the echo case under it. Each run compares host snapshots before and after.

**Not run yet:** the lab VM (`VPNRS_VM` and its SSH identity) was not configured in the session that built the audit, so the live runs are open. Run ids and results go here when they are done. Fortinet is out of scope until a FortiGate licence is available.

## Limits

- The evidence is Linux only.
- Offline, OpenVPN and IPsec are audited at the engine level. The session layer (netstack TCP and UDP, tunnel DNS) is covered by the WireGuard and Fortinet SSL VPN scenarios.
- A profile that names its endpoint by hostname is resolved by the OS before the session starts. The audit scenarios use numeric endpoints.

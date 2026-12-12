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

Run on 2026-12-10 against the lab VM (Ubuntu 22.04, kernel 5.15) from an unprivileged client on Debian 13. The WireGuard, OpenVPN and IPsec runs are on commit `13ef770`. Their runners fail when the host network snapshot changes, and each left it unchanged. The daemon run predates that merge; it ran on the branch before main was merged in; the merge changed no Linux daemon or checker code.

| Engine / entry point | Run | Checker verdict |
| --- | --- | --- |
| WireGuard, `run-m1.sh all` (`live_tunnel_dns` under strace) | `m1-20261211005915-1305812-d84c24c0` | clean; only the two peer endpoints reached (`10.222.1.115:32908`, `:32909`). Every other M1 case passed in the same run. |
| OpenVPN, `run-m2.sh --leak-audit echo` | `m2-20261211011557-1312589-9f74695e` | clean; only the server endpoint reached (`10.222.1.115:32913`) |
| IKEv2/IPsec, `run-m3.sh --leak-audit echo` | `m3-20261211011514-1311085-651e671a` | clean; only the gateway endpoint reached (`10.222.1.115:32912`); ESP ran in userspace and the VM's loaded kernel modules were unchanged |
| CLI daemon, `audit.sh --daemon` (`vpn-client connect` through the per-user daemon, traced with `strace -f` from daemon start) | `20261210T163252Z-1195461` | clean; only the peer endpoint reached (`10.222.1.115:51900`) |

The daemon's negative control, a profile whose endpoint is a hostname (`audit.sh --daemon ... --expect-leak`, run `20261210T163253Z-1195543`), failed the checker as it must: the host resolver socket `/var/run/nscd/socket` was contacted. The daemon audit's scope is narrower than the library's. It runs on Linux only, and it covers one session per trace, because the checker expects one begin and one end marker. A session that ends on its own emits no end marker, so a self-ended or multi-session daemon trace cannot be judged yet. Traffic before the first marker and after the last is not checked, though the daemon opens no network socket outside a session. The daemon run brought two checker changes, each with a self-test case: replies on loopback connections that the process accepted on its own listener are allowed (the daemon answers its CLI clients), and an endpoint marker that is not `ip:port` is ignored, so a hostname endpoint fails as "no endpoint marker" unless the DNS rules catch it first.

Earlier attempts in the same session are not counted. One M1 run failed its key-shape scan on test constants, fixed by excluding the fuzz seeds, test PEM fixtures and `go.sum`. Another failed `live_session_rebind` on a lost DNS reply, fixed by the resolver's UDP resend. Neither failure involved a checker verdict, which passed in both. Fortinet is out of scope until a FortiGate licence is available.

## M7 runs

Run on 2026-12-11 against the lab VM (Ubuntu 22.04, kernel 5.15, OpenVPN 2.6.23 and strongSwan 6.0.1) from an unprivileged client on Debian 13 (strace 6.13). Details: [M7 interop](interop-openvpn-ipsec-m7-2026-12.md).

What changed for M7:
- **Library audits span renegotiation and rekey.** `run-m2.sh --leak-audit reneg` audits `live_reneg_soak`, and `run-m3.sh --leak-audit ike-rekey` audits `live_ike_rekey`. Each opens `session-begin` before its connect and `session-end` after the tunnel's driver stops. So every renegotiation or rekey of the 105 s soak happens inside one window and one tunnel, which matches the checker's one begin/end pair. The endpoint marker is the server that the engine reports in `SessionEvent::RemoteSelected`, not a value from the configuration.
- **The daemon audit names its scope.** The daemon marks the server each engine reports, once per server tried on each connect attempt. `audit.sh --daemon` runs the checker with `--one-endpoint`, so a second endpoint marker fails the trace as out of scope. A second marker means a second remote, or a second tunnel generation from a failover, reconnect or reauthentication. The daemon audit therefore covers one remote and one tunnel generation per trace, with no failover, reconnect or reauthentication inside the window. It also requires `status --json` to show the session `connected` with the profile's `protocol`.
- **The daemon audit runs for OpenVPN and IPsec.** It runs inside `run-m2.sh cli` and `run-m3.sh cli` ([`cli-live.sh`](../../scripts/interop/cli-live.sh)), on a copy of the CLI's profile with a `password_file`.

| Engine / entry point | Run | Checker verdict |
| --- | --- | --- |
| OpenVPN, `run-m2.sh --leak-audit reneg` | `m2rn-20261211234626-2246480-352075f1` | clean; only the server endpoint was reached (`10.222.1.115:32952`). Inside the window: 10 server-started renegotiations, all completed, and 1050 of 1050 echoes. |
| IKEv2/IPsec, `run-m3.sh --leak-audit ike-rekey` | `m3-20261211234911-2248179-798d02d0` | clean; only the gateway endpoint was reached (`10.222.1.115:32953`). Inside the window: 1 IKE SA rekey and 3 CHILD SA rekeys, and 210 of 210 echoes. ESP ran in userspace, and the VM's kernel modules were unchanged. |
| OpenVPN, `audit.sh --daemon` (imported profile with a `password_file`) | `m2cli-20261211234215-2243952-3946b2ce` | clean; `status` showed `connected openvpn`; only `10.222.1.115:32950` was reached |
| IKEv2/IPsec, `audit.sh --daemon` (TOML profile with a `password_file`) | `m3cli-20261211234257-2244842-b300b08d` | clean; `status` showed `connected ipsec`; only `10.222.1.115:32951` was reached |
| Negative control, `audit.sh --daemon --expect-leak` with the same profiles naming their server by host name | both `cli` runs | failed the checker as it must, twice: the host resolver socket `/var/run/nscd/socket` was contacted |
| Negative controls, `audit.sh --self-check` | local, same day | the synthetic self-test passed, including the new one-endpoint case, and all four `leak_control_*` tests failed the checker |

The OpenVPN tunnel-DNS case (`run-m2.sh dns`, run `m2dns-20261211222140-2162396-52145abb`) always runs under the audit. Its trace was clean, with only `10.222.1.115:32928` reached. Every run above compared the runner's host network snapshot before and after, and none changed.

## Limits

- The evidence is Linux only.
- Offline, OpenVPN and IPsec are audited at the engine level. The session layer (netstack TCP and UDP, tunnel DNS) is covered by the WireGuard and Fortinet SSL VPN scenarios.
- A profile that names its endpoint by hostname is resolved by the OS before the session starts. The audit scenarios use numeric endpoints.
- The daemon audit judges one remote and one tunnel generation per trace. OpenVPN failover, a reconnect and an IPsec reauthentication are outside its window; the library's live runs cover their behaviour, but not under strace.

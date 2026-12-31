# Debian VPN server lab

Seven stock VPN servers, each native on its own Debian 13 host, and live tests of the
library against them. Results: [Debian interop report](../reports/interop-debian-lab-2026-12.md).
The RouterOS 6 and 7 servers of the same lab are in [scripts/interop/routeros](../../scripts/interop/routeros/README.md).

The lab is operator-provided and private. These scripts hold no passwords, keys or user
names. `lab.sh` creates them in `$VPNRS_LAB_DIR` (default `~/vpnrs-lab`, mode 0700).

## Topology

```text
                       management LAN                       private LAN 172.30.54.0/24
client host ── router ───────────────────┬─ vpn-strongswan ───── .110 ─┐
                                         ├─ vpn-openvpn    ───── .111 ─┤
                                         ├─ vpn-wireguard  ───── .112 ─┤
                                         ├─ vpn-softether  ───── .113 ─┼── target .10
                                         ├─ vpn-ocserv     ───── .114 ─┤   echo 7, HTTP 80,
                                         ├─ vpn-libreswan  ───── .115 ─┤   DNS 53, iperf3 5201
                                         └─ vpn-l2tp       ───── .116 ─┘
```

- The client reaches only the management addresses, which the OpenSSH config
  names. The path carries 1420 bytes, less than Ethernet, which the MTU tests depend on.
- A server forwards between its tunnels and the private LAN, nothing else, and translates
  nothing. The target sees the tunnel address and routes back by itself.
- The target has one interface per lab LAN and accepts a packet only on the interface that
  owns its destination, so a test cannot pass around the tunnel.

| Server | Software | Services | Client pool | IPv6 pool |
| --- | --- | --- | --- | --- |
| strongswan | strongSwan 6.0.1 | IKEv2 EAP-MSCHAPv2, EAP-TLS, PSK | 10.240.10.0/24 | fd54:240:10::/64, login `dual` only |
| openvpn | OpenVPN 2.6.14 | eleven, see below | 10.240.11.0/24, 10.240.18.0/24 | fd54:240:11::/64, three services |
| wireguard | kernel 6.12 | UDP 51820, one peer with a PSK, one without | 10.240.12.0/24 | fd54:240:12::/64 |
| softether | SoftEther 5.2.5192 | TCP 443 SSTP and OpenVPN, UDP 1194 OpenVPN, L2TP/IPsec | 10.240.13.0/24 | |
| ocserv | ocserv 1.3.0 | TCP 443 CSTP, no DTLS | 10.240.14.0/24 | fd54:240:14::/64 |
| libreswan | Libreswan 5.2 | IKEv2 PSK; ECDSA certificates, stock client only | 10.240.15.0/24 | |
| l2tp | strongSwan, xl2tpd 1.3.18, pppd 2.5.2 | L2TP over IKEv1 and IKEv2, PSK, MS-CHAPv2 | 10.240.16.0/24 | |

OpenVPN services, each with a /27 of a pool. All use TLS 1.3 and AES-256-GCM except
where noted:

| Port | Login | Profile |
| --- | --- | --- |
| UDP 1194 | certificate | `ovpn-cert` |
| UDP 1195 | password, tls-crypt | `ovpn-password` |
| UDP 1196 | certificate and password, tls-auth, TLS 1.2 | `ovpn-tls12` |
| UDP 1197 | certificate, new keys every 60 s | `ovpn-rekey` |
| UDP 1198 | certificate, full tunnel (`redirect-gateway`) | `ovpn-full` |
| TCP 1194, IPv4 and IPv6 | certificate | `ovpn-tcp`, `ovpn-tcp6` |
| TCP 1195 | password, tls-crypt | `ovpn-tcp-password` |
| TCP 1196 | certificate, new keys every 60 s | `ovpn-tcp-rekey` |
| UDP 1199 | certificate, IPv6 beside IPv4, new keys every 60 s | `ovpn-dual` |
| TCP 1197 | the same | `ovpn-tcp-dual` |
| UDP 1200 | certificate, IPv6 with `redirect-gateway ipv6` | `ovpn-full6` |

The services without IPv6 stay that way: they show that such a server works as before.

`softether-ovpn-tcp` is SoftEther's OpenVPN on TCP 443. `ovpn-tcp6` names the server's
IPv6 management address, so it needs a client with an IPv6 route to the lab.

The library cannot use Libreswan's certificate login. It proves itself with EAP beside a
gateway certificate, and Libreswan 5.2 aborts every EAP login
([issue 2036](https://github.com/libreswan/libreswan/issues/2036)).

## Reproduce

Each server needs Debian 13, SSH with a key, sudo without a password, and a second NIC on
the private LAN. An OpenSSH config file (default `~/.ssh/config.vpnrs-debian`) defines the
hosts `vpn-SERVER` and `lab-target`. The host that runs `lab.sh` needs Docker to compile
SoftEther and to run the stock clients; no server uses it.

```sh
cd scripts/interop/debian-lab            # the commands on this page start here
./lab.sh check                             # changes nothing
./lab.sh keys                              # passwords, keys, lab CA
ssh -F ~/.ssh/config.vpnrs-debian lab-target sh -s < target-networks.sh
./lab.sh provision strongswan openvpn wireguard softether ocserv libreswan l2tp
./lab.sh profiles                          # client profiles
./lab.sh health
```

`provision` can run again at any time. It copies the present configuration to
`$VPNRS_LAB_DIR/backups` first. It leaves the management interface, its address and the
default route alone. On the L2TP server the first run ends with status 75: Debian's cloud
kernel has no PPP, so it installs the standard kernel and asks for a reboot.

`lab.sh reset SERVER` drops all sessions. `lab.sh teardown SERVER` removes what
`provision` created and fails if anything is left; packages and the L2TP server's kernel
stay. WireGuard then gets a new server key, so run `lab.sh profiles` again. For the target, `target-networks.sh cleanup` does the same.

SoftEther registers with a public dynamic DNS and relay service by default. Its unit
allows traffic with private addresses only. Do not open any of these servers to the Internet.

## Stock clients first

A server counts as working only when its stock client carries traffic. The image is that
of the RouterOS lab.

```sh
docker build -t vpnrs-routeros-ref ../routeros/reference
docker run --rm --cap-add NET_ADMIN --device /dev/net/tun --device /dev/ppp \
    -v ~/vpnrs-lab/profiles-debian:/p:ro -v $PWD:/ref:ro vpnrs-routeros-ref \
    /ref/reference.sh wg      # or another profile, see reference.sh
```

- `libreswan-cert` and `ocserv` have no profile. `ocserv` needs `-e VPNRS_OCSERV=ADDRESS`.
- The profiles with IPv6 (`ovpn-dual`, `ovpn-tcp-dual`, `ovpn-full6`, `ike-dual`) need
  `--sysctl net.ipv6.conf.all.disable_ipv6=0`.
- `-e VPNRS_HOLD=140` keeps the session open first, to see rekeys.
- The L2TP profiles use the kernel's ESP in the container's own network namespace, which
  loads the `esp4` module on the Docker host. They also work with the RouterOS profiles:
  mount that directory and set `VPNRS_LAB_TARGET` to 172.30.53.10 (RouterOS 6) or
  172.30.50.10 (RouterOS 7).

## Library tests

```sh
export VPNRS_DEBIAN_PROFILES=~/vpnrs-lab/profiles-debian
export VPNRS_DEBIAN_SSH_CONFIG=~/.ssh/config.vpnrs-debian
cargo test -p vpn-client-rs --features testing,openvpn,ipsec,sstp,l2tp,anyconnect \
    --test debian_lab -- --ignored --test-threads=1 ocserv::
```

The modules `wireguard::`, `openvpn::`, `strongswan::`, `libreswan::`, `l2tp::`,
`softether::` and `ocserv::` use one server each and can run at the same time, each in a
process of its own. `ipv6::` and `revocation::` share servers with them, so run them afterwards. `together::` uses all of them, so
run it alone; `VPNRS_SOAK_SECS` and `VPNRS_CYCLES` make it longer.

[path.sh](../../scripts/interop/debian-lab/path.sh) runs `together::one_session_over_the_given_path` behind `netem` and two
address translations, inside a container, and needs the compiled test binary; its header shows the
command. With `VPNRS_RATE=1`, `reference.sh` also measures a download of 64 MiB, which
`together::download_rate` does for the library.

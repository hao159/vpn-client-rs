# MikroTik RouterOS interop lab

Live tests of the library against two MikroTik RouterOS 7.24.8 CHR routers, a
FreeRADIUS server and a Debian target. The results and the classification of
every failure are in the [RouterOS interop report](../../../docs/reports/interop-routeros-2026-12.md).

The lab is operator-provided and private. These scripts hold no passwords, keys,
user names or PSKs: `lab.sh` generates them into `$VPNRS_LAB_DIR` (default
`~/vpnrs-lab`, mode 0700) and renders them into the router scripts only in
transit. The rendered file is deleted on the router after `/import`.

## Topology

```text
client host ── 10.222.1.240 IPS-LAB ── PPPoE 100.64.50.0/24 ── VPN-LAB ── 172.30.50.0/24 LAN
                (dst-nat + masquerade)                    │                  └ target 172.30.50.10
                                                          └ RADIUS (FreeRADIUS, own LXC)
```

- **IPS-LAB** stands in for the ISP. It forwards the VPN ports arriving at
  10.222.1.240 to VPN-LAB's PPPoE address 100.64.50.10 and masquerades the
  client, so VPN-LAB sees the client as 100.64.50.1 behind NAT
  ([ips-lab.rsc](ips-lab.rsc)).
- **VPN-LAB** terminates the tunnels ([vpn-lab-base.rsc](vpn-lab-base.rsc) and one
  file per protocol). Tunnel pools: WireGuard 10.77.10.0/24, OpenVPN
  10.77.20.0/24, IKEv2 10.77.30.0/24, SSTP 10.77.40.0/24, L2TP 10.77.50.0/24.
- **Target** runs TCP/UDP echo on 7, HTTP on 80 and dnsmasq on 53 with
  `target.vpnrs.test` and query logging ([target-setup.sh](target-setup.sh)).
- **RADIUS** authenticates IKEv2 EAP-MSCHAPv2 and EAP-TLS for VPN-LAB
  ([radius-setup.sh](radius-setup.sh)).

| Service | Port at 10.222.1.240 | Authentication |
| --- | --- | --- |
| WireGuard | UDP 51820 | peer keys, optional PSK |
| OpenVPN | UDP 1194 (split), UDP 1195 (redirect-gateway), TCP 1194 | ECDSA server certificate + user/password |
| IKEv2 | UDP 500/4500 | ECDSA gateway certificate + EAP via RADIUS (MSCHAPv2 or TLS), or a pre-shared key |
| SSTP | TCP 4443 | RSA server certificate + MS-CHAPv2 (443 belongs to RouterOS's reverse-proxy service) |
| L2TP/IPsec | UDP 4500 | IKEv2 as above or IKEv1 with a pre-shared key, both in transport mode; PPP MS-CHAPv2 |

## SSH access

`lab.sh` and the live tests use one OpenSSH config file (default
`~/.ssh/config.vpnrs-lab`, outside the repository) that defines four host
aliases: `ips-lab`, `vpn-lab`, `lab-target` and `lab-radius`. Each needs key
authentication. `lab-target` can use `ProxyJump vpn-lab`.

## Provision

From the repository root:

```sh
scripts/interop/routeros/lab.sh backup                 # export both routers first
scripts/interop/routeros/lab.sh keys                   # keys, passwords, lab PKI
ssh -F ~/.ssh/config.vpnrs-lab lab-target sh -s < scripts/interop/routeros/target-setup.sh
scripts/interop/routeros/lab.sh provision base certs wireguard openvpn radius ipsec sstp l2tp
scripts/interop/routeros/lab.sh profiles               # client profiles for the tests
```

`provision radius` backs up the FreeRADIUS configuration once to
`/root/freeradius-before-vpnrs.tgz`, replaces its EAP module with one that
trusts only the lab CA, and adds marked blocks to `clients.conf` and
`authorize`. `VPNRS_LAB_NAS` and `VPNRS_LAB_NAS_V6` set the RADIUS client addresses of the
two routers, and `VPNRS_LAB_TEST_HOST` that of a host running `radius-eap.sh`.

The lab PKI is ECDSA P-256 except `server-rsa`, which only SSTP uses, because
RouterOS's SSTP server offers RSA cipher suites only.

## Run

Library tests (all `#[ignore]`d, one protocol per feature):

```sh
export VPNRS_ROUTEROS_PROFILES=~/vpnrs-lab/profiles VPNRS_ROUTEROS_SSH_CONFIG=~/.ssh/config.vpnrs-lab
cargo test -p vpn-client-rs --features wireguard --test routeros_lab -- --ignored --test-threads=1 wireguard::
cargo test -p vpn-client-rs --features openvpn   --test routeros_lab -- --ignored --test-threads=1 openvpn::
cargo test -p vpn-client-rs --features ipsec     --test routeros_lab -- --ignored --test-threads=1 ipsec::
cargo test -p vpn-client-rs --features sstp      --test routeros_lab -- --ignored --test-threads=1 sstp::
cargo test -p vpn-client-rs --features l2tp      --test routeros_lab -- --ignored --test-threads=1 l2tp::
cargo test -p vpn-client-rs --features testing,openvpn,ipsec,sstp,l2tp --test routeros_lab -- --ignored --test-threads=1 together::
```

The `together::` tests hold all protocols open at once, for rekeys under traffic and
for one shared WAN outage. The rekey test shortens the lab's IPsec lifetimes and
puts them back, even when it fails.

The outage tests disable VPN-LAB's `pppoe-wan` for `VPNRS_ROUTEROS_CUT_SECS`
(default 20) and enable it again, even when the test fails.

Reference clients run in a Docker image built from [reference/Dockerfile](reference/Dockerfile):

```sh
docker build -t vpnrs-routeros-ref scripts/interop/routeros/reference
ref="docker run --rm --cap-add NET_ADMIN -v $HOME/vpnrs-lab:/lab:ro -v $PWD/scripts/interop/routeros/reference:/ref:ro"
$ref --device /dev/net/tun -v $HOME/vpnrs-lab/profiles:/profiles:ro vpnrs-routeros-ref /ref/wireguard.sh wg-split
$ref --device /dev/net/tun vpnrs-routeros-ref /ref/openvpn.sh udp      # or tcp, v6
$ref --device /dev/net/tun vpnrs-routeros-ref /ref/ikev2.sh mschapv2                         # tls, tls-rogue/tls-expired expect-fail
$ref --device /dev/ppp vpnrs-routeros-ref /ref/sstp.sh
$ref vpnrs-routeros-ref /ref/radius-eap.sh                             # needs a RADIUS client entry for this host
```

## RouterOS 6

A second router with RouterOS 6.49 sits beside VPN-LAB and is reached through the same
port forwards on IPS-LAB, on other ports: UDP 4501 for IPsec, TCP 4444 for SSTP and TCP
1195 for OpenVPN. IKEv2 takes EAP-MSCHAPv2 through the same RADIUS server
(`v6-ike-eap`), which needs `provision radius` once. OpenVPN on RouterOS 6 has no AES-GCM,
so the library must refuse `v6-ovpn-tcp`; `openvpn.sh v6` proves the server with the stock
client.

```sh
scripts/interop/routeros/lab.sh provision v6 && scripts/interop/routeros/lab.sh profiles-v6
export VPNRS_ROUTEROS6_PROFILES=~/vpnrs-lab/profiles-v6 VPNRS_ROUTEROS_SSH_CONFIG=~/.ssh/config.vpnrs-lab
cargo test -p vpn-client-rs --features testing,openvpn,ipsec,sstp,l2tp,anyconnect --test routeros6_lab -- --ignored --test-threads=1
scripts/interop/routeros/lab.sh cleanup-v6
```

Results: [Debian interop report](../../../docs/reports/interop-debian-lab-2026-12.md).

## Clean up

```sh
scripts/interop/routeros/lab.sh cleanup
```

[cleanup.rsc](cleanup.rsc) removes every object tagged `vpnrs:` or named
`vpnrs-` on both routers, restores the SSTP server defaults and removes the
`vpnrs:` logging rule. Two changes made while setting up the target's
internet access are not tagged and stay: a LAN masquerade rule and
`/ip ssh forwarding-enabled=local` on VPN-LAB. Restore the RADIUS server from
its backup archive.

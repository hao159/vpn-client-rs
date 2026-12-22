# VPN-LAB WireGuard server on UDP 51820, tunnel 10.77.10.0/24.
# Peer a: key only. Peer b: key and preshared key. Placeholders are filled by lab.sh
# from the local secrets directory; the rendered file never enters the repository.

/interface wireguard
:if ([:len [find name=wg-vpnrs]] = 0) do={ add name=wg-vpnrs listen-port=51820 mtu=1420 comment="vpnrs: wireguard" }
/interface list member
:if ([:len [find interface=wg-vpnrs]] = 0) do={ add list=vpnrs-tunnels interface=wg-vpnrs comment="vpnrs: wireguard" }
/ip address
:if ([:len [find comment="vpnrs: wireguard"]] = 0) do={ add address=10.77.10.1/24 interface=wg-vpnrs comment="vpnrs: wireguard" }

/interface wireguard peers
remove [find comment~"^vpnrs: wg peer"]
add interface=wg-vpnrs name=vpnrs-a public-key="@WG_A_PUB@" allowed-address=10.77.10.2/32 comment="vpnrs: wg peer a"
add interface=wg-vpnrs name=vpnrs-b public-key="@WG_B_PUB@" preshared-key="@WG_B_PSK@" allowed-address=10.77.10.3/32 comment="vpnrs: wg peer b"

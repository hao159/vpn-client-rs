# VPN-LAB (server under test): firewall, NAT and the interface list shared by every
# VPN service. Every object carries a "vpnrs:" comment; cleanup.rsc removes them.
# Tunnel pools: WireGuard 10.77.10.0/24, OpenVPN 10.77.20.0/24, IKEv2 10.77.30.0/24,
# SSTP 10.77.40.0/24. Re-importing changes nothing.

/interface list
:if ([:len [find name=vpnrs-tunnels]] = 0) do={ add name=vpnrs-tunnels comment="vpnrs: tunnels" }

/ip firewall filter
:local drop [find chain=input comment=INPUT-DROP]
:if ([:len [find comment="vpnrs: vpn udp in"]] = 0) do={
  add chain=input action=accept in-interface=pppoe-wan protocol=udp dst-port=500,1194,1195,4500,51820,51821 comment="vpnrs: vpn udp in" place-before=$drop
}
:if ([:len [find comment="vpnrs: vpn tcp in"]] = 0) do={
  add chain=input action=accept in-interface=pppoe-wan protocol=tcp dst-port=443,1194,4443 comment="vpnrs: vpn tcp in" place-before=$drop
}
:local fdrop [find chain=forward comment=FORWARD-DROP]
:if ([:len [find comment="vpnrs: tunnel forward"]] = 0) do={
  add chain=forward action=accept in-interface-list=vpnrs-tunnels comment="vpnrs: tunnel forward" place-before=$fdrop
}
:if ([:len [find comment="vpnrs: ipsec forward"]] = 0) do={
  add chain=forward action=accept ipsec-policy=in,ipsec src-address=10.77.30.0/24 comment="vpnrs: ipsec forward" place-before=$fdrop
}

/ip firewall nat
:if ([:len [find comment="vpnrs: tunnel masq"]] = 0) do={
  add chain=srcnat action=masquerade src-address=10.77.0.0/16 out-interface=pppoe-wan comment="vpnrs: tunnel masq"
}

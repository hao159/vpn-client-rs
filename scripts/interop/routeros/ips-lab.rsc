# IPS-LAB (simulated ISP): forward the VPN ports of its management address to
# VPN-LAB's PPPoE WAN address, and source-NAT them so replies return the same way.
# Every object carries a "vpnrs:" comment; cleanup.rsc removes them. Re-importing is a no-op.
:local wan 100.64.50.10
:local udpPorts "500,1194,1195,4500,51820,51821"
:local tcpPorts "443,1194,4443"

/ip firewall nat
:if ([:len [find comment="vpnrs: vpn udp dstnat"]] = 0) do={
  add chain=dstnat action=dst-nat in-interface=ether1 dst-address=10.222.1.240 protocol=udp dst-port=$udpPorts to-addresses=$wan comment="vpnrs: vpn udp dstnat"
}
:if ([:len [find comment="vpnrs: vpn tcp dstnat"]] = 0) do={
  add chain=dstnat action=dst-nat in-interface=ether1 dst-address=10.222.1.240 protocol=tcp dst-port=$tcpPorts to-addresses=$wan comment="vpnrs: vpn tcp dstnat"
}
:if ([:len [find comment="vpnrs: vpn srcnat"]] = 0) do={
  add chain=srcnat action=masquerade dst-address=$wan src-address=!100.64.50.0/24 comment="vpnrs: vpn srcnat"
}

/ip firewall filter
:if ([:len [find comment="vpnrs: forward dstnat"]] = 0) do={
  add chain=forward action=accept in-interface=ether1 dst-address=$wan connection-nat-state=dstnat comment="vpnrs: forward dstnat" place-before=[find chain=forward action=drop !connection-state !src-address]
}

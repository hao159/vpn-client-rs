# IPS-LAB: reach the RouterOS 6 server at 100.64.50.12 through ports of its own beside
# those of VPN-LAB (ips-lab.rsc): UDP 4501 for IPsec, TCP 4444 for SSTP, TCP 1195 for OpenVPN.
:local wan 100.64.50.12
/ip firewall nat
:if ([:len [find comment="vpnrs: v6 udp dstnat"]] = 0) do={
  add chain=dstnat action=dst-nat in-interface=ether1 dst-address=10.222.1.240 protocol=udp dst-port=4501 to-addresses=$wan to-ports=4500 comment="vpnrs: v6 udp dstnat"
}
:if ([:len [find comment="vpnrs: v6 tcp dstnat"]] = 0) do={
  add chain=dstnat action=dst-nat in-interface=ether1 dst-address=10.222.1.240 protocol=tcp dst-port=4444 to-addresses=$wan to-ports=443 comment="vpnrs: v6 tcp dstnat"
}
:if ([:len [find comment="vpnrs: v6 openvpn dstnat"]] = 0) do={
  add chain=dstnat action=dst-nat in-interface=ether1 dst-address=10.222.1.240 protocol=tcp dst-port=1195 to-addresses=$wan to-ports=1194 comment="vpnrs: v6 openvpn dstnat"
}
:if ([:len [find comment="vpnrs: v6 srcnat"]] = 0) do={
  add chain=srcnat action=masquerade dst-address=$wan src-address=!100.64.50.0/24 comment="vpnrs: v6 srcnat"
}
/ip firewall filter
:if ([:len [find comment="vpnrs: v6 forward dstnat"]] = 0) do={
  add chain=forward action=accept in-interface=ether1 dst-address=$wan connection-nat-state=dstnat comment="vpnrs: v6 forward dstnat" place-before=[find comment="vpnrs: forward dstnat"]
}

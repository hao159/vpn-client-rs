# VPN-LAB SSTP server on TCP 4443 (443 belongs to RouterOS's reverse-proxy service),
# tunnel 10.77.40.0/24, HTTPS certificate vpnrs-server-rsa (RouterOS SSTP has RSA suites only).
# RouterOS 7.24 authenticates SSTP users only with PAP, CHAP, MS-CHAPv1 or MS-CHAPv2:
# it has no EAP for PPP, so the EAP-TLS that vpn-client-rs requires is not available.
# The server allows MS-CHAPv2 only, for the reference client.
/ip pool
:if ([:len [find name=vpnrs-sstp]] = 0) do={ add name=vpnrs-sstp ranges=10.77.40.10-10.77.40.99 comment="vpnrs: sstp" }
/ppp profile
:if ([:len [find name=vpnrs-sstp]] = 0) do={
  add name=vpnrs-sstp local-address=10.77.40.1 remote-address=vpnrs-sstp dns-server=172.30.50.10 interface-list=vpnrs-tunnels use-encryption=yes comment="vpnrs: sstp"
}
/ppp secret
remove [find comment="vpnrs: sstp"]
add name=vpnrs-sstp password="@OVPN_PASSWORD@" service=sstp profile=vpnrs-sstp comment="vpnrs: sstp"
/interface sstp-server server
set enabled=yes port=4443 certificate=vpnrs-server-rsa authentication=mschap2 default-profile=vpnrs-sstp tls-version=only-1.2 verify-client-certificate=no pfs=yes

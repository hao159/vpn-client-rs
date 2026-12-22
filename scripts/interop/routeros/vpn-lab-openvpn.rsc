# VPN-LAB OpenVPN servers, tunnel 10.77.20.0/24, username/password through PPP secrets,
# AES-256-GCM, server certificate vpnrs-server (import it first: lab.sh provision certs).
#   UDP 1194  split tunnel: pushes 172.30.50.0/24 and DNS 172.30.50.10
#   UDP 1195  the same plus redirect-gateway, which vpn-client-rs refuses by design
#   TCP 1194  for the reference client only: vpn-client-rs speaks OpenVPN over UDP
:local pool "vpnrs-ovpn"
/ip pool
:if ([:len [find name=$pool]] = 0) do={ add name=$pool ranges=10.77.20.10-10.77.20.99 comment="vpnrs: openvpn" }
/ppp profile
:if ([:len [find name=vpnrs-ovpn]] = 0) do={
  add name=vpnrs-ovpn local-address=10.77.20.1 remote-address=$pool dns-server=172.30.50.10 interface-list=vpnrs-tunnels use-compression=no comment="vpnrs: openvpn"
}
/ppp secret
remove [find comment="vpnrs: openvpn"]
add name=vpnrs-ovpn password="@OVPN_PASSWORD@" service=ovpn profile=vpnrs-ovpn comment="vpnrs: openvpn"

/interface ovpn-server server
remove [find comment="vpnrs: openvpn"]
add name=vpnrs-ovpn-udp port=1194 protocol=udp mode=ip netmask=24 certificate=vpnrs-server require-client-certificate=no cipher=aes256-gcm auth=sha256 tls-version=any user-auth-method=pap default-profile=vpnrs-ovpn push-routes="172.30.50.0 255.255.255.0" redirect-gateway=disabled disabled=no comment="vpnrs: openvpn"
add name=vpnrs-ovpn-full port=1195 protocol=udp mode=ip netmask=24 certificate=vpnrs-server require-client-certificate=no cipher=aes256-gcm auth=sha256 tls-version=any user-auth-method=pap default-profile=vpnrs-ovpn redirect-gateway=def1 disabled=no comment="vpnrs: openvpn"
add name=vpnrs-ovpn-tcp port=1194 protocol=tcp mode=ip netmask=24 certificate=vpnrs-server require-client-certificate=no cipher=aes256-gcm auth=sha256 tls-version=any user-auth-method=pap default-profile=vpnrs-ovpn push-routes="172.30.50.0 255.255.255.0" redirect-gateway=disabled disabled=no comment="vpnrs: openvpn"

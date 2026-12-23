# RouterOS 6.49 as the VPN server: IKEv2, L2TP over IKEv2 and IKEv1, SSTP and OpenVPN, each with
# its own pool under 10.78.0.0/16 and the LAN 172.30.53.0/24. The target routes the pools
# back, so nothing is translated on the LAN. Every object carries a "vpnrs:" comment or a
# "vpnrs-" name. RouterOS 6 has no WireGuard. Its OpenVPN is TCP only and has
# no AES-GCM, so vpn-client-rs must refuse it; AES-256-CBC with SHA-1 is its strongest pair. Importing again changes nothing.
/interface list
:if ([:len [find name=vpnrs-tunnels]] = 0) do={ add name=vpnrs-tunnels comment="vpnrs: tunnels" }

/ip firewall filter
:local drop [find chain=input comment=INPUT-DROP]
:if ([:len [find comment="vpnrs: ike in"]] = 0) do={
  add chain=input action=accept in-interface=pppoe-wan protocol=udp dst-port=500,4500 comment="vpnrs: ike in" place-before=$drop
}
:if ([:len [find comment="vpnrs: sstp in"]] = 0) do={
  add chain=input action=accept in-interface=pppoe-wan protocol=tcp dst-port=443 comment="vpnrs: sstp in" place-before=$drop
}
:if ([:len [find comment="vpnrs: openvpn in"]] = 0) do={
  add chain=input action=accept in-interface=pppoe-wan protocol=tcp dst-port=1194 comment="vpnrs: openvpn in" place-before=$drop
}
:if ([:len [find comment="vpnrs: l2tp in ipsec"]] = 0) do={
  add chain=input action=accept in-interface=pppoe-wan protocol=udp dst-port=1701 ipsec-policy=in,ipsec comment="vpnrs: l2tp in ipsec" place-before=$drop
}
:local fdrop [find chain=forward comment=FORWARD-DROP]
:if ([:len [find comment="vpnrs: tunnel forward"]] = 0) do={
  add chain=forward action=accept in-interface-list=vpnrs-tunnels out-interface=ether2 comment="vpnrs: tunnel forward" place-before=$fdrop
}
:if ([:len [find comment="vpnrs: ipsec forward"]] = 0) do={
  add chain=forward action=accept ipsec-policy=in,ipsec src-address=10.78.30.0/24 out-interface=ether2 comment="vpnrs: ipsec forward" place-before=$fdrop
}

/ip pool
:if ([:len [find name=vpnrs-ike2]] = 0) do={ add name=vpnrs-ike2 ranges=10.78.30.10-10.78.30.99 }
:if ([:len [find name=vpnrs-sstp]] = 0) do={ add name=vpnrs-sstp ranges=10.78.40.10-10.78.40.99 }
:if ([:len [find name=vpnrs-ovpn]] = 0) do={ add name=vpnrs-ovpn ranges=10.78.20.10-10.78.20.99 }
:if ([:len [find name=vpnrs-l2tp]] = 0) do={ add name=vpnrs-l2tp ranges=10.78.50.10-10.78.50.99 }

/ip ipsec profile
:if ([:len [find name=vpnrs-ike2]] = 0) do={
  add name=vpnrs-ike2 hash-algorithm=sha256 enc-algorithm=aes-256 dh-group=ecp256,ecp384 lifetime=1h dpd-interval=30s dpd-maximum-failures=3
}
:if ([:len [find name=vpnrs-ike1]] = 0) do={
  add name=vpnrs-ike1 hash-algorithm=sha256 enc-algorithm=aes-256 dh-group=ecp256,modp2048 lifetime=1h dpd-interval=30s dpd-maximum-failures=3
}
/ip ipsec proposal
:if ([:len [find name=vpnrs-ike2]] = 0) do={
  add name=vpnrs-ike2 auth-algorithms="" enc-algorithms=aes-256-gcm,aes-128-gcm pfs-group=none lifetime=30m
}
:if ([:len [find name=vpnrs-l2tp]] = 0) do={
  add name=vpnrs-l2tp auth-algorithms=sha256 enc-algorithms=aes-256-gcm,aes-256-cbc pfs-group=none lifetime=30m
}
/ip ipsec policy group
:if ([:len [find name=vpnrs-ike2]] = 0) do={ add name=vpnrs-ike2 }
:if ([:len [find name=vpnrs-l2tp]] = 0) do={ add name=vpnrs-l2tp }
/ip ipsec policy
:if ([:len [find comment="vpnrs: ipsec template"]] = 0) do={
  add group=vpnrs-ike2 template=yes src-address=172.30.53.0/24 dst-address=10.78.30.0/24 proposal=vpnrs-ike2 comment="vpnrs: ipsec template"
}
:if ([:len [find comment="vpnrs: l2tp template"]] = 0) do={
  add group=vpnrs-l2tp template=yes src-address=0.0.0.0/0 dst-address=0.0.0.0/0 protocol=udp proposal=vpnrs-l2tp comment="vpnrs: l2tp template"
}
/ip ipsec mode-config
:if ([:len [find name=vpnrs-ike2]] = 0) do={
  add name=vpnrs-ike2 address-pool=vpnrs-ike2 address-prefix-length=32 split-include=172.30.53.0/24 static-dns=172.30.53.10 system-dns=no
}
/ip ipsec peer
:if ([:len [find name=vpnrs-ike2]] = 0) do={
  add name=vpnrs-ike2 exchange-mode=ike2 passive=yes profile=vpnrs-ike2 send-initial-contact=no comment="vpnrs: ipsec"
}
:if ([:len [find name=vpnrs-ike1]] = 0) do={
  add name=vpnrs-ike1 exchange-mode=main passive=yes profile=vpnrs-ike1 send-initial-contact=no comment="vpnrs: l2tp"
}
/radius
:if ([:len [find comment="vpnrs: radius"]] = 0) do={
  add service=ipsec address=10.222.1.116 src-address=10.222.1.242 secret="@RADIUS_SECRET@" timeout=3s comment="vpnrs: radius"
}
/ip ipsec identity
:if ([:len [find comment="vpnrs: ipsec eap"]] = 0) do={
  add peer=vpnrs-ike2 auth-method=eap-radius certificate=vpnrs-server my-id=fqdn:vpn.vpnrs.test remote-id=ignore generate-policy=port-strict mode-config=vpnrs-ike2 policy-template-group=vpnrs-ike2 comment="vpnrs: ipsec eap"
}
:if ([:len [find comment="vpnrs: ipsec psk"]] = 0) do={
  add peer=vpnrs-ike2 auth-method=pre-shared-key secret="@IKE_PSK@" my-id=fqdn:vpn.vpnrs.test match-by=remote-id remote-id=user-fqdn:psk@vpnrs.test generate-policy=port-strict mode-config=vpnrs-ike2 policy-template-group=vpnrs-ike2 comment="vpnrs: ipsec psk"
}
:if ([:len [find comment="vpnrs: l2tp ike2"]] = 0) do={
  add peer=vpnrs-ike2 auth-method=pre-shared-key secret="@IKE_PSK@" my-id=fqdn:vpn.vpnrs.test match-by=remote-id remote-id=user-fqdn:l2tp@vpnrs.test generate-policy=port-strict policy-template-group=vpnrs-l2tp comment="vpnrs: l2tp ike2"
}
:if ([:len [find comment="vpnrs: l2tp ike1"]] = 0) do={
  add peer=vpnrs-ike1 auth-method=pre-shared-key secret="@IKE_PSK@" my-id=auto remote-id=ignore generate-policy=port-strict policy-template-group=vpnrs-l2tp comment="vpnrs: l2tp ike1"
}

/ppp profile
:if ([:len [find name=vpnrs-l2tp]] = 0) do={
  add name=vpnrs-l2tp local-address=10.78.50.1 remote-address=vpnrs-l2tp dns-server=172.30.53.10 interface-list=vpnrs-tunnels use-encryption=no use-compression=no comment="vpnrs: l2tp"
}
:if ([:len [find name=vpnrs-sstp]] = 0) do={
  add name=vpnrs-sstp local-address=10.78.40.1 remote-address=vpnrs-sstp dns-server=172.30.53.10 interface-list=vpnrs-tunnels use-encryption=yes comment="vpnrs: sstp"
}
:if ([:len [find name=vpnrs-ovpn]] = 0) do={
  add name=vpnrs-ovpn local-address=10.78.20.1 remote-address=vpnrs-ovpn dns-server=172.30.53.10 interface-list=vpnrs-tunnels use-compression=no comment="vpnrs: openvpn"
}
/ppp secret
remove [find comment~"^vpnrs:"]
add name=vpnrs-l2tp password="@OVPN_PASSWORD@" service=l2tp profile=vpnrs-l2tp comment="vpnrs: l2tp"
add name=vpnrs-sstp password="@OVPN_PASSWORD@" service=sstp profile=vpnrs-sstp comment="vpnrs: sstp"
add name=vpnrs-ovpn password="@OVPN_PASSWORD@" service=ovpn profile=vpnrs-ovpn comment="vpnrs: openvpn"
/interface l2tp-server server
set enabled=yes use-ipsec=no authentication=mschap2 default-profile=vpnrs-l2tp keepalive-timeout=30
/interface sstp-server server
set enabled=yes port=443 certificate=vpnrs-server-rsa authentication=mschap2 default-profile=vpnrs-sstp tls-version=only-1.2 verify-client-certificate=no pfs=yes force-aes=yes
/interface ovpn-server server
set enabled=yes port=1194 mode=ip netmask=24 certificate=vpnrs-server-rsa require-client-certificate=no auth=sha1 cipher=aes256 default-profile=vpnrs-ovpn
# After its certificate was replaced the SSTP server says it is enabled but does not listen.
:delay 2s
/interface sstp-server server set enabled=no
:delay 3s
/interface sstp-server server set enabled=yes

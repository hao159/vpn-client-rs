# VPN-LAB L2TP server, tunnel 10.77.50.0/24, reachable only inside IPsec: the firewall
# accepts UDP 1701 from the WAN only when it arrived protected. PPP uses MS-CHAPv2, the
# strongest method RouterOS 7.24 has for L2TP, without MPPE: ESP already encrypts.
# IPsec is configured by hand rather than with the server's use-ipsec, whose dynamic peer
# takes the default profile (SHA-1, 1024-bit MODP):
# - IKEv2, identity l2tp@vpnrs.test on the vpnrs-ike2 peer (vpn-lab-ipsec.rsc);
# - IKEv1 main mode with a pre-shared key, for any address: SHA-256, AES-256, ECP-256 or
#   MODP-2048.
/ip pool
:if ([:len [find name=vpnrs-l2tp]] = 0) do={ add name=vpnrs-l2tp ranges=10.77.50.10-10.77.50.99 comment="vpnrs: l2tp" }
/ppp profile
:if ([:len [find name=vpnrs-l2tp]] = 0) do={
  add name=vpnrs-l2tp local-address=10.77.50.1 remote-address=vpnrs-l2tp dns-server=172.30.50.10 interface-list=vpnrs-tunnels use-encryption=no use-compression=no comment="vpnrs: l2tp"
}
# A user keeps its address and logs in once at a time: RouterOS refuses a login while the
# user's old session is still up. It holds an L2TP session for up to keepalive-timeout after
# its IPsec SAs are gone, and with it an address from the pool; a client that reconnected
# meanwhile would get another address, which ends its session unless it accepts new ones.
set [find name=vpnrs-l2tp] only-one=yes
/ppp secret
remove [find comment="vpnrs: l2tp"]
add name=vpnrs-l2tp password="@OVPN_PASSWORD@" service=l2tp profile=vpnrs-l2tp remote-address=10.77.50.2 comment="vpnrs: l2tp"
add name=vpnrs-l2tp-ike1 password="@OVPN_PASSWORD@" service=l2tp profile=vpnrs-l2tp remote-address=10.77.50.3 comment="vpnrs: l2tp"
/interface l2tp-server server
set enabled=yes use-ipsec=no authentication=mschap2 default-profile=vpnrs-l2tp keepalive-timeout=30

/ip firewall filter
:local drop [find chain=input comment=INPUT-DROP]
:if ([:len [find comment="vpnrs: l2tp in ipsec"]] = 0) do={
  add chain=input action=accept in-interface=pppoe-wan protocol=udp dst-port=1701 ipsec-policy=in,ipsec comment="vpnrs: l2tp in ipsec" place-before=$drop
}

/ip ipsec policy group
:if ([:len [find name=vpnrs-l2tp]] = 0) do={ add name=vpnrs-l2tp }
/ip ipsec proposal
:if ([:len [find name=vpnrs-l2tp]] = 0) do={
  add name=vpnrs-l2tp auth-algorithms=sha256 enc-algorithms=aes-256-gcm,aes-256-cbc pfs-group=none lifetime=30m
}
/ip ipsec policy
:if ([:len [find comment="vpnrs: l2tp template"]] = 0) do={
  add group=vpnrs-l2tp template=yes src-address=0.0.0.0/0 dst-address=0.0.0.0/0 protocol=udp proposal=vpnrs-l2tp comment="vpnrs: l2tp template"
}
/ip ipsec profile
:if ([:len [find name=vpnrs-ike1]] = 0) do={
  add name=vpnrs-ike1 hash-algorithm=sha256 enc-algorithm=aes-256 dh-group=ecp256,modp2048 lifetime=1h nat-traversal=yes dpd-interval=30s dpd-maximum-failures=3
}
/ip ipsec peer
:if ([:len [find name=vpnrs-ike1]] = 0) do={
  add name=vpnrs-ike1 exchange-mode=main passive=yes profile=vpnrs-ike1 send-initial-contact=no comment="vpnrs: l2tp"
}
/ip ipsec identity
:if ([:len [find comment="vpnrs: l2tp ike2"]] = 0) do={
  add peer=vpnrs-ike2 auth-method=pre-shared-key secret="@IKE_PSK@" my-id=fqdn:vpn.vpnrs.test match-by=remote-id remote-id=user-fqdn:l2tp@vpnrs.test generate-policy=port-strict policy-template-group=vpnrs-l2tp comment="vpnrs: l2tp ike2"
}
:if ([:len [find comment="vpnrs: l2tp ike1"]] = 0) do={
  add peer=vpnrs-ike1 auth-method=pre-shared-key secret="@IKE_PSK@" my-id=auto remote-id=ignore generate-policy=port-strict policy-template-group=vpnrs-l2tp comment="vpnrs: l2tp ike1"
}

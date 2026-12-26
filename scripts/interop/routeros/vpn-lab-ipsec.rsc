# VPN-LAB IKEv2 responder, tunnel 10.77.30.0/24, split tunnel to 172.30.50.0/24.
# The gateway authenticates with the ECDSA certificate vpnrs-server (IDr FQDN
# vpn.vpnrs.test); clients authenticate with EAP passed through to the lab RADIUS server
# (EAP-MSCHAPv2 or EAP-TLS). RouterOS 7.24 offers no AES-GCM for the IKE SA, so the IKE
# SA uses AES-256-CBC with HMAC-SHA-256 and the CHILD SA AES-256-GCM.

/radius
:if ([:len [find comment="vpnrs: radius"]] = 0) do={
  add service=ipsec address=10.222.1.116 secret="@RADIUS_SECRET@" src-address=10.222.1.241 timeout=3s require-message-auth=yes-for-request-resp comment="vpnrs: radius"
}
# RouterOS asks the first matching server; keep the lab's ahead of any older entry.
:local first [:pick [find] 0]
:if ($first != [find comment="vpnrs: radius"]) do={ move [find comment="vpnrs: radius"] destination=$first }
:if (true) do={
  set [find comment="vpnrs: radius"] secret="@RADIUS_SECRET@"
}

/ip pool
:if ([:len [find name=vpnrs-ike2]] = 0) do={ add name=vpnrs-ike2 ranges=10.77.30.10-10.77.30.99 comment="vpnrs: ipsec" }

/ip ipsec profile
:if ([:len [find name=vpnrs-ike2]] = 0) do={
  add name=vpnrs-ike2 hash-algorithm=sha256 prf-algorithm=sha256 enc-algorithm=aes-256 dh-group=ecp256,ecp384 lifetime=1h dpd-interval=30s dpd-maximum-failures=3
}
/ip ipsec proposal
:if ([:len [find name=vpnrs-ike2]] = 0) do={
  add name=vpnrs-ike2 auth-algorithms="" enc-algorithms=aes-256-gcm,aes-128-gcm pfs-group=none lifetime=30m
}
/ip ipsec policy group
:if ([:len [find name=vpnrs-ike2]] = 0) do={ add name=vpnrs-ike2 }
/ip ipsec policy
:if ([:len [find comment="vpnrs: ipsec template"]] = 0) do={
  add group=vpnrs-ike2 template=yes src-address=172.30.50.0/24 dst-address=10.77.30.0/24 proposal=vpnrs-ike2 comment="vpnrs: ipsec template"
}
/ip ipsec mode-config
:if ([:len [find name=vpnrs-ike2]] = 0) do={
  add name=vpnrs-ike2 address-pool=vpnrs-ike2 address-prefix-length=32 split-include=172.30.50.0/24 static-dns=172.30.50.10 system-dns=no
}
/ip ipsec peer
:if ([:len [find name=vpnrs-ike2]] = 0) do={
  add name=vpnrs-ike2 exchange-mode=ike2 passive=yes profile=vpnrs-ike2 send-initial-contact=no comment="vpnrs: ipsec"
}
/ip ipsec identity
:if ([:len [find comment="vpnrs: ipsec"]] = 0) do={
  add peer=vpnrs-ike2 auth-method=eap-radius certificate=vpnrs-server my-id=fqdn:vpn.vpnrs.test remote-id=ignore generate-policy=port-strict mode-config=vpnrs-ike2 policy-template-group=vpnrs-ike2 comment="vpnrs: ipsec"
}
# A second identity for the client that names itself psk@vpnrs.test: a pre-shared key for
# both sides, which vpn-client-rs needs its ike-preshared-key opt-in for.
:if ([:len [find comment="vpnrs: ipsec psk"]] = 0) do={
  add peer=vpnrs-ike2 auth-method=pre-shared-key secret="@IKE_PSK@" my-id=fqdn:vpn.vpnrs.test match-by=remote-id remote-id=user-fqdn:psk@vpnrs.test generate-policy=port-strict mode-config=vpnrs-ike2 policy-template-group=vpnrs-ike2 comment="vpnrs: ipsec psk"
}

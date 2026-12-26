# Libreswan IKEv2 gateway, independent of the strongSwan one. The client's identity selects
# the login: psk a pre-shared key, alice an ECDSA certificate on both sides. The latter is
# for the stock client only: vpn-client-rs proves itself with EAP beside a gateway
# certificate, and Libreswan 5.2 aborts every EAP login (its issue 2036).
. "$(dirname "$0")/base.sh"
TUNNELS=
install_packages libreswan libnss3-tools
configure_private_nic
configure_forwarding

# The certificates live in the NSS database of the package; ours are replaced each time.
nss=sql:/var/lib/ipsec/nss
systemctl stop ipsec
certutil -F -d "$nss" -n vpnrs-server 2>/dev/null || true
certutil -D -d "$nss" -n vpnrs-ca 2>/dev/null || true
certutil -A -d "$nss" -n vpnrs-ca -t CT,, -i pki/ca.pem
(umask 077; openssl pkcs12 -export -name vpnrs-server -in pki/server.pem -inkey pki/server.key \
    -passout pass: -out server.p12)
pk12util -i server.p12 -d "$nss" -W '' >/dev/null
rm -f server.p12

mkdir -p /etc/ipsec.d
cat > /etc/ipsec.d/vpnrs.conf <<CONF
conn vpnrs-common
    left=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
    leftid=@vpn.vpnrs.test
    leftsubnet=172.30.54.0/24
    right=%any
    modecfgdns=172.30.54.10
    ikev2=insist
    narrowing=yes
    rekey=no
    # Without it, sessions whose client vanished stay for eight hours.
    dpddelay=20

conn vpnrs-psk
    also=vpnrs-common
    rightid=psk@vpnrs.test
    rightaddresspool=10.240.15.10-10.240.15.60
    authby=secret
    auto=add

conn vpnrs-cert
    also=vpnrs-common
    leftcert=vpnrs-server
    leftsendcert=always
    leftauth=ecdsa
    rightid=alice@vpnrs.test
    rightca=%same
    rightaddresspool=10.240.15.70-10.240.15.120
    rightauth=ecdsa
    auto=add
CONF
(umask 077; printf '@vpn.vpnrs.test psk@vpnrs.test : PSK "%s"\n' "$(cat secrets/IKE_PSK)" \
    > /etc/ipsec.d/vpnrs.secrets)
systemctl enable -q ipsec
systemctl restart ipsec
for _ in $(seq 20); do ipsec status 2>/dev/null | grep -q '"vpnrs-cert"' && break; sleep 0.5; done
for name in psk cert; do ipsec status | grep -q "\"vpnrs-$name\""; done
report_versions libreswan

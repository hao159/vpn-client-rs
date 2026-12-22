# Libreswan IKEv2 gateway with a pre-shared key, independent of the strongSwan one.
. "$(dirname "$0")/base.sh"
TUNNELS=
install_packages libreswan
configure_private_nic
configure_forwarding

mkdir -p /etc/ipsec.d
cat > /etc/ipsec.d/vpnrs.conf <<CONF
conn vpnrs-psk
    left=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
    leftid=@vpn.vpnrs.test
    leftsubnet=172.30.54.0/24
    right=%any
    rightid=psk@vpnrs.test
    rightaddresspool=10.240.15.10-10.240.15.60
    modecfgdns=172.30.54.10
    authby=secret
    ikev2=insist
    narrowing=yes
    rekey=no
    auto=add
CONF
(umask 077; printf '@vpn.vpnrs.test psk@vpnrs.test : PSK "%s"\n' "$(cat secrets/IKE_PSK)" \
    > /etc/ipsec.d/vpnrs.secrets)
systemctl enable -q ipsec
systemctl restart ipsec
for _ in $(seq 20); do ipsec status 2>/dev/null | grep -q '"vpnrs-psk"' && break; sleep 0.5; done
ipsec status | grep -q '"vpnrs-psk"'
report_versions libreswan

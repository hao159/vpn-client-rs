# Undoes the provisioning of one server: its services, configuration, keys, private
# address and forwarding. Packages stay installed, as does the kernel of the L2TP server.
# Runs as root through "lab.sh teardown SERVER".
set -uo pipefail
units=$(systemctl list-unit-files --no-legend 'vpnrs-*' 'wg-quick@wg-vpnrs.service' \
    'openvpn-server@vpnrs-*' | awk '{print $1}')
instances=$(systemctl list-units --all --no-legend --plain 'wg-quick@wg-vpnrs*' \
    'openvpn-server@vpnrs-*' | awk '{print $1}')
# shellcheck disable=SC2086
systemctl disable -q --now $units $instances 2>/dev/null
systemctl disable -q --now strongswan xl2tpd ipsec ocserv 2>/dev/null
nft delete table inet vpnrs_l2tp 2>/dev/null
nft delete table inet vpnrs_forward 2>/dev/null
rm -rf /etc/vpnrs /opt/vpnrs-softether /var/lib/vpnrs-softether /run/vpnrs-provision \
    /etc/wireguard/vpnrs.key /etc/wireguard/wg-vpnrs.conf /etc/openvpn/server/vpnrs* \
    /etc/swanctl/conf.d/vpnrs.conf /etc/swanctl/*/vpnrs* /etc/strongswan.d/vpnrs* \
    /etc/ipsec.d/vpnrs* /etc/ppp/options.vpnrs-l2tp /usr/local/sbin/vpnrs-ocserv-cookie \
    /etc/systemd/system/vpnrs-* /etc/systemd/system/*.d/vpnrs*.conf /etc/sysctl.d/90-vpnrs.conf
[ ! -f /etc/ppp/chap-secrets ] || sed -i '/^vpnrs-/d' /etc/ppp/chap-secrets
sysctl -q -w net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
if [ -f /etc/netplan/90-vpnrs-private.yaml ]; then
    mac=$(sed -n 's/.*macaddress: "\(.*\)".*/\1/p' /etc/netplan/90-vpnrs-private.yaml)
    rm -f /etc/netplan/90-vpnrs-private.yaml
    netplan generate && networkctl reload
    for dev in /sys/class/net/*; do
        [ "$(cat "$dev/address")" != "$mac" ] || ip address flush dev "$(basename "$dev")" scope global
    done
fi
systemctl daemon-reload
echo "$(hostname): torn down"

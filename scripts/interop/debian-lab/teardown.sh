# Undoes the provisioning of one server: its services, configuration, keys, private
# address and forwarding, then fails if any of it is left. Packages stay installed, as does the kernel of the L2TP server.
# Runs as root through "lab.sh teardown SERVER".
set -uo pipefail
units=$(systemctl list-unit-files --no-legend 'vpnrs-*' | awk '{print $1}')
# Running instances, and enabled ones that are stopped.
instances=$({
    systemctl list-units --all --no-legend --plain 'wg-quick@wg-vpnrs*' 'openvpn-server@vpnrs-*' | awk '{print $1}'
    find /etc/systemd/system -name 'openvpn-server@vpnrs-*' -printf '%f\n' -o -name 'wg-quick@wg-vpnrs*' -printf '%f\n'
} | sort -u)
# shellcheck disable=SC2086
systemctl disable -q --now $units $instances 2>/dev/null
for unit in strongswan xl2tpd ipsec ocserv; do
    # "disable --now" does not stop a service that has only an init script, as xl2tpd.
    systemctl stop "$unit" 2>/dev/null
    systemctl disable -q "$unit" 2>/dev/null
done
nft delete table inet vpnrs_l2tp 2>/dev/null
nft delete table inet vpnrs_forward 2>/dev/null
for item in "-F vpnrs-server" "-D vpnrs-ca"; do
    [ ! -d /var/lib/ipsec/nss ] || certutil "${item% *}" -d sql:/var/lib/ipsec/nss -n "${item#* }" 2>/dev/null
done
rm -rf /etc/vpnrs /opt/vpnrs-softether /var/lib/vpnrs-softether /run/vpnrs-provision \
    /etc/wireguard/vpnrs.key /etc/wireguard/wg-vpnrs.conf /etc/openvpn/server/vpnrs* \
    /etc/swanctl/conf.d/vpnrs.conf /etc/swanctl/*/vpnrs* /etc/strongswan.d/vpnrs* \
    /etc/ipsec.d/vpnrs* /etc/ppp/options.vpnrs-l2tp /usr/local/sbin/vpnrs-ocserv-cookie \
    /etc/systemd/system/vpnrs-* /etc/systemd/system/*.d/vpnrs*.conf /run/openvpn-server/*vpnrs-* /run/vpnrs-* /etc/sysctl.d/90-vpnrs.conf
rmdir /etc/systemd/system/xl2tpd.service.d 2>/dev/null
for file in /etc/ocserv/ocserv.conf /etc/xl2tpd/xl2tpd.conf; do
    [ ! -e "$file.vpnrs-orig" ] || mv "$file.vpnrs-orig" "$file"
done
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
systemctl reset-failed 2>/dev/null

left=0
nothing() { # nothing LABEL OUTPUT
    [ -z "$2" ] || { echo "$(hostname): left behind: $1: $2" >&2; left=1; }
}
nothing files "$(find /etc /opt /var/lib /usr/local /run -name '*vpnrs*' -not -path '/etc/default/grub.d/*' 2>/dev/null)"
nothing logins "$(grep -c '^vpnrs-' /etc/ppp/chap-secrets 2>/dev/null | grep -v '^0$')"
nothing certificates "$([ ! -d /var/lib/ipsec/nss ] || certutil -L -d sql:/var/lib/ipsec/nss 2>/dev/null | grep vpnrs)"
nothing processes "$(pgrep -l 'charon|pluto|openvpn|vpnserver|ocserv|xl2tpd|pppd|dnsmasq')"
nothing interfaces "$(ip -br link | grep -E '^(vo-|wg-vpnrs|tap_vpnrs|vpns|ppp)')"
nothing 'nftables tables' "$(nft list tables | grep vpnrs)"
nothing 'IPsec states' "$(ip xfrm state | grep '^src')"
nothing forwarding "$(cat /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding | grep -v '^0$')"
nothing 'a private address' "$(ip -o address show scope global | grep -v " $(ip -4 route show default | awk '{print $5; exit}') ")"
[ "$left" = 0 ] || exit 1
echo "$(hostname): torn down"

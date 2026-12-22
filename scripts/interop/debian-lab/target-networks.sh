#!/bin/sh
# Extend the shared test target, set up by ../routeros/target-setup.sh, to more private
# LANs: return routes to the VPN client pools, DNS and iperf3 on those LANs, and a
# firewall that accepts a packet only on the interface that owns its destination address.
# Safe to run again. Run as root:
#
#   ssh lab-target sh -s         < target-networks.sh
#   ssh lab-target sh -s cleanup < target-networks.sh
#
# VPNRS_TARGET_ROUTES   "POOL>GATEWAY ..."      routes back to the VPN servers
# VPNRS_TARGET_DNS_IFS  "INTERFACE ..."         extra interfaces that answer DNS
# VPNRS_TARGET_LAB_IF   INTERFACE               the only interface VPNRS_TARGET_POOLS may arrive on
# VPNRS_TARGET_POOLS    PREFIX                  the client pools of the Debian servers
#
# /etc/network/interfaces belongs to Proxmox and the default route to the RouterOS lab;
# neither is changed.
set -eu

routes="${VPNRS_TARGET_ROUTES:-10.240.10.0/24>172.30.54.110 10.240.11.0/24>172.30.54.111 10.240.12.0/24>172.30.54.112 10.240.13.0/24>172.30.54.113 10.240.14.0/24>172.30.54.114 10.240.15.0/24>172.30.54.115 10.240.16.0/24>172.30.54.116 10.78.0.0/16>172.30.53.1}"
dns_ifs="${VPNRS_TARGET_DNS_IFS:-eth1 eth2}"
lab_if="${VPNRS_TARGET_LAB_IF:-eth2}"
pools="${VPNRS_TARGET_POOLS:-10.240.0.0/16}"

unit=/etc/systemd/system/vpnrs-target-networks.service
dns=/etc/dnsmasq.d/vpnrs-lab-networks.conf
dir=/etc/vpnrs-target

if [ "${1:-}" = cleanup ]; then
    systemctl disable --now vpnrs-target-networks iperf3 2>/dev/null || true
    rm -rf "$unit" "$dns" "$dir"
    systemctl daemon-reload
    systemctl restart dnsmasq
    echo "target networks removed"
    exit 0
fi

for dev in $dns_ifs $lab_if; do
    ip link show "$dev" >/dev/null 2>&1 || { echo "no interface $dev" >&2; exit 1; }
done

if [ ! -e /root/target-before-vpnrs-networks.tgz ]; then
    ip route > /root/target-before-vpnrs-networks.routes
    tar -czf /root/target-before-vpnrs-networks.tgz -C / \
        etc/network etc/dnsmasq.d etc/nftables.conf root/target-before-vpnrs-networks.routes
fi

export DEBIAN_FRONTEND=noninteractive
if ! command -v iperf3 >/dev/null || ! command -v nft >/dev/null; then
    apt-get update -qq
    apt-get install -y -qq iperf3 nftables >/dev/null
fi

mkdir -p "$dir"
{
    echo '#!/bin/sh'
    echo 'set -e'
    for route in $routes; do
        echo "ip route replace ${route%%>*} via ${route##*>}"
    done
    echo "nft -f $dir/filter.nft"
} > "$dir/up"
{
    echo '#!/bin/sh'
    for route in $routes; do
        echo "ip route del ${route%%>*} via ${route##*>} 2>/dev/null"
    done
    echo 'nft delete table inet vpnrs_target 2>/dev/null'
    echo 'exit 0'
} > "$dir/down"
chmod 755 "$dir/up" "$dir/down"

# Linux answers for any of its addresses on any interface. Without these rules a packet
# from one lab LAN could reach the address of another, and a test could pass that way.
cat > "$dir/filter.nft" <<NFT
table inet vpnrs_target
delete table inet vpnrs_target
table inet vpnrs_target {
    chain input {
        type filter hook input priority -10; policy accept;
        iifname "lo" accept
        fib daddr . iif type != { local, broadcast, multicast } counter drop
        iifname != "$lab_if" ip saddr $pools counter drop
    }
}
NFT
nft -c -f "$dir/filter.nft"

cat > "$unit" <<UNIT
[Unit]
Description=Routes to the VPN client pools and ingress filter of the test target
After=network-online.target nftables.service
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$dir/up
ExecStop=$dir/down
[Install]
WantedBy=multi-user.target
UNIT

{
    for dev in $dns_ifs; do echo "interface=$dev"; done
    # Each LAN gets the target's own address on that LAN for its name.
    for dev in $dns_ifs; do
        addr=$(ip -4 -o addr show dev "$dev" | awk '{split($4, a, "/"); print a[1]; exit}')
        echo "address=/target-$dev.vpnrs.test/$addr"
    done
} > "$dns"
dnsmasq --test 2>/dev/null

systemctl daemon-reload
systemctl enable vpnrs-target-networks iperf3 >/dev/null 2>&1
systemctl restart vpnrs-target-networks dnsmasq iperf3

for service in vpnrs-target-networks dnsmasq iperf3 echo-tcp echo-udp nginx; do
    systemctl is-active --quiet "$service" || { echo "$service is not running" >&2; exit 1; }
done
echo "target networks ready"

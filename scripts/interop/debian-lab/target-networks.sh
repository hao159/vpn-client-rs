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
# VPNRS_TARGET_ADDR6    ADDRESS/PREFIX          IPv6 address on the Debian servers' LAN
# VPNRS_TARGET_ROUTES6  "POOL>GATEWAY ..."      IPv6 return routes
# VPNRS_TARGET_LAB_IF   INTERFACE               the only interface VPNRS_TARGET_POOLS may arrive on
# VPNRS_TARGET_POOLS    PREFIX                  the client pools of the Debian servers
#
# /etc/network/interfaces belongs to Proxmox and the default route to the RouterOS lab;
# neither is changed.
set -eu

routes="${VPNRS_TARGET_ROUTES:-10.240.10.0/24>172.30.54.110 10.240.11.0/24>172.30.54.111 10.240.12.0/24>172.30.54.112 10.240.13.0/24>172.30.54.113 10.240.14.0/24>172.30.54.114 10.240.15.0/24>172.30.54.115 10.240.16.0/24>172.30.54.116 10.240.17.0/24>172.30.54.117 10.240.18.0/24>172.30.54.111 10.78.0.0/16>172.30.53.1}"
addr6="${VPNRS_TARGET_ADDR6:-fd54:240:54::10/64}"
routes6="${VPNRS_TARGET_ROUTES6:-fd54:240:10::/64>fd54:240:54::110 fd54:240:11::/64>fd54:240:54::111 fd54:240:12::/64>fd54:240:54::112 fd54:240:14::/64>fd54:240:54::114}"
dns_ifs="${VPNRS_TARGET_DNS_IFS:-eth1 eth2}"
lab_if="${VPNRS_TARGET_LAB_IF:-eth2}"
pools="${VPNRS_TARGET_POOLS:-10.240.0.0/16}"

unit=/etc/systemd/system/vpnrs-target-networks.service
dns=/etc/dnsmasq.d/vpnrs-lab-networks.conf
dns_order=/etc/systemd/system/dnsmasq.service.d/vpnrs-target.conf
dir=/etc/vpnrs-target

if [ "${1:-}" = cleanup ]; then
    systemctl disable --now vpnrs-target-networks iperf3 vpnrs-echo6-tcp vpnrs-echo6-udp 2>/dev/null || true
    rm -rf "$unit" "$dns" "$dns_order" "$dir" /etc/systemd/system/vpnrs-echo6-*.service /var/www/html/vpnrs-64m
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
    # At boot this can run before the container has its addresses.
    echo "for dev in $dns_ifs $lab_if; do"
    echo '    n=0'
    echo '    until ip -4 -o addr show dev "$dev" 2>/dev/null | grep -q inet; do'
    echo '        n=$((n + 1)); [ "$n" -le 60 ] || exit 1; sleep 0.5'
    echo '    done'
    echo 'done'
    for route in $routes; do
        echo "ip route replace ${route%%>*} via ${route##*>}"
    done
    echo "ip -6 addr replace $addr6 dev $lab_if nodad"
    for route in $routes6; do
        echo "ip -6 route replace ${route%%>*} via ${route##*>}"
    done
    echo "nft -f $dir/filter.nft"
} > "$dir/up"
{
    echo '#!/bin/sh'
    for route in $routes; do
        echo "ip route del ${route%%>*} via ${route##*>} 2>/dev/null"
    done
    echo "ip -6 addr del $addr6 dev $lab_if 2>/dev/null"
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

# The echo services of target-setup.sh listen on IPv4.
for proto in tcp udp; do
    case "$proto" in
        tcp) listen="TCP6-LISTEN:7,bind=[${addr6%/*}],reuseaddr,fork" ;;
        udp) listen="UDP6-RECVFROM:7,bind=[${addr6%/*}],fork" ;;
    esac
    cat > "/etc/systemd/system/vpnrs-echo6-$proto.service" <<UNIT
[Unit]
Description=IPv6 $proto echo of the test target
After=vpnrs-target-networks.service
Requires=vpnrs-target-networks.service
[Service]
ExecStart=/usr/bin/socat $listen EXEC:/bin/cat
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
done
# Something large to download, for throughput.
[ -s /var/www/html/vpnrs-64m ] || head -c 67108864 /dev/urandom > /var/www/html/vpnrs-64m

{
    for dev in $dns_ifs; do echo "interface=$dev"; done
    # Each LAN gets the target's own address on that LAN for its name.
    for dev in $dns_ifs; do
        addr=$(ip -4 -o addr show dev "$dev" | awk '{split($4, a, "/"); print a[1]; exit}')
        echo "address=/target-$dev.vpnrs.test/$addr"
    done
} > "$dns"
dnsmasq --test 2>/dev/null
# It fails for good when an interface it names is not there yet.
mkdir -p "${dns_order%/*}"
printf '[Unit]\nWants=vpnrs-target-networks.service\nAfter=vpnrs-target-networks.service\n' > "$dns_order"

systemctl daemon-reload
systemctl enable vpnrs-target-networks iperf3 vpnrs-echo6-tcp vpnrs-echo6-udp >/dev/null 2>&1
systemctl restart vpnrs-target-networks dnsmasq iperf3 vpnrs-echo6-tcp vpnrs-echo6-udp

for service in vpnrs-target-networks dnsmasq iperf3 vpnrs-echo6-tcp vpnrs-echo6-udp echo-tcp echo-udp nginx; do
    systemctl is-active --quiet "$service" || { echo "$service is not running" >&2; exit 1; }
done
echo "target networks ready"

#!/usr/bin/env bash
# A real Linux address translator for interop runs on a disposable local Docker host;
# sourced, not executed. The sourcing script defines vm, fx_die, apt_install and IMAGE
# (lib-fixture.sh) and owns every resource through its run label.
#
# Topology: the peer and the router share the run's WAN bridge. The client sits alone
# on an --internal LAN bridge whose only route to the WAN goes through the router, which
# masquerades the LAN. The peer has no route back to the LAN, so a reply reaches the
# client only through the router's translation. UDP is translated to NAT_FIRST_PORTS,
# outside Linux's ephemeral range, so a translated port can never equal the client's own.

NAT_FIRST_PORTS="20000-20999"
NAT_REBOUND_PORTS="30000-30999"

# Prints a container's IPv4 address on one network: nat_ip <container> <network>.
nat_ip() {
    local ip
    ip="$(vm "docker inspect -f '{{with index .NetworkSettings.Networks \"$2\"}}{{.IPAddress}}{{end}}' '$1'")"
    is_numeric_ip "$ip" || fx_die "$1 has no IPv4 address on $2"
    printf '%s\n' "$ip"
}

# Prints a network's IPv4 subnet: nat_subnet <network>.
nat_subnet() {
    vm "docker network inspect -f '{{range .IPAM.Config}}{{if .Subnet}}{{println .Subnet}}{{end}}{{end}}' '$1'" \
        | { grep -E '^[0-9.]+/[0-9]+$' || true; } | head -n 1
}

# Starts the router on <wan> and joins it to a new internal <lan>, then masquerades the
# LAN: nat_router_up <wan> <lan> <router> <label-prefix> <run-label>. Sets NAT_LAN_SUBNET,
# NAT_WAN_SUBNET, NAT_ROUTER_LAN, NAT_ROUTER_WAN and NAT_WAN_IF.
nat_router_up() {
    local wan="$1" lan="$2" router="$3" prefix="$4" run_label="$5"
    vm "docker network create --driver bridge --internal --label '${prefix}=1' --label '${run_label}' --label '${prefix}.role=lan' '${lan}' >/dev/null" \
        || fx_die "cannot create the internal LAN bridge ${lan}"
    vm "docker run -d --name '${router}' --label '${prefix}=1' --label '${run_label}' --label '${prefix}.role=router' --network '${wan}' --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 '${IMAGE}' sleep infinity >/dev/null" \
        || fx_die "cannot start the router ${router}"
    apt_install "$router" "iptables conntrack iproute2"
    vm "docker network connect '${lan}' '${router}'" || fx_die "cannot join ${router} to ${lan}"
    NAT_LAN_SUBNET="$(nat_subnet "$lan")"
    NAT_WAN_SUBNET="$(nat_subnet "$wan")"
    [ -n "$NAT_LAN_SUBNET" ] && [ -n "$NAT_WAN_SUBNET" ] || fx_die "cannot read the LAN and WAN subnets"
    python3 -I -c '
import ipaddress, sys
if ipaddress.ip_network(sys.argv[1]).overlaps(ipaddress.ip_network(sys.argv[2])):
    sys.exit("LAN and WAN subnets overlap")
' "$NAT_LAN_SUBNET" "$NAT_WAN_SUBNET" || fx_die "LAN ${NAT_LAN_SUBNET} overlaps WAN ${NAT_WAN_SUBNET}"
    NAT_ROUTER_LAN="$(nat_ip "$router" "$lan")"
    NAT_ROUTER_WAN="$(nat_ip "$router" "$wan")"
    NAT_WAN_IF="$(vm "docker exec '${router}' ip -o -4 addr show" | awk -v ip="$NAT_ROUTER_WAN" '{ split($4, a, "/"); if (a[1] == ip) print $2 }')"
    [ -n "$NAT_WAN_IF" ] || fx_die "cannot find the router's WAN interface"
    # A chain of its own: Docker keeps its embedded-DNS rules in POSTROUTING.
    vm "docker exec '${router}' sh -c 'set -e
        iptables -t nat -N VPNRS_NAT
        iptables -t nat -A VPNRS_NAT -s ${NAT_LAN_SUBNET} -o ${NAT_WAN_IF} -p udp -j MASQUERADE --to-ports ${NAT_FIRST_PORTS}
        iptables -t nat -A VPNRS_NAT -s ${NAT_LAN_SUBNET} -o ${NAT_WAN_IF} -j MASQUERADE
        iptables -t nat -A POSTROUTING -j VPNRS_NAT'" \
        || fx_die "cannot install the router's masquerade rules"
}

# Moves a container that has iproute2 and NET_ADMIN from <wan> to <lan>, with a route to
# the WAN through the router only: nat_attach <container> <wan> <lan> <peer-ip>.
nat_attach() {
    local cname="$1" wan="$2" lan="$3" peer="$4" route
    vm "docker network disconnect '${wan}' '${cname}' && docker network connect '${lan}' '${cname}'" \
        || fx_die "cannot move ${cname} behind the router"
    vm "docker exec '${cname}' ip route add '${NAT_WAN_SUBNET}' via '${NAT_ROUTER_LAN}'" \
        || fx_die "cannot route ${cname} through the router"
    route="$(vm "docker exec '${cname}' ip -4 route get '${peer}'")" || fx_die "${cname} has no route to ${peer}"
    case "$route" in
        *" via ${NAT_ROUTER_LAN} "*) ;;
        *) fx_die "${cname} reaches ${peer} without the router: ${route}" ;;
    esac
}

# Prints the router's UDP translations as "inside-ip inside-port peer-ip peer-port
# outside-ip outside-port", one per line: nat_mappings <router>.
nat_mappings() {
    vm "docker exec '$1' conntrack -L -p udp 2>/dev/null" | python3 -I -c '
import re, sys
for line in sys.stdin:
    pairs = re.findall(r"(src|dst|sport|dport)=(\S+)", line)
    if len(pairs) < 8:
        continue
    orig, reply = dict(pairs[:4]), dict(pairs[4:8])
    print(orig["src"], orig["sport"], orig["dst"], orig["dport"], reply["dst"], reply["dport"])
'
}

# Changes the router's outside address and port range, then deletes every UDP
# translation, so the client's next datagram leaves from a new address and port:
# nat_rebind <router>. Sets NAT_ROUTER_WAN2.
nat_rebind() {
    local router="$1"
    NAT_ROUTER_WAN2="$(python3 -I -c '
import ipaddress, sys
print(ipaddress.ip_network(sys.argv[1]).broadcast_address - 1)
' "$NAT_WAN_SUBNET")"
    local prefix="${NAT_WAN_SUBNET#*/}"
    vm "docker exec '${router}' sh -c 'set -e
        ip addr add ${NAT_ROUTER_WAN2}/${prefix} dev ${NAT_WAN_IF}
        iptables -t nat -R VPNRS_NAT 1 -s ${NAT_LAN_SUBNET} -o ${NAT_WAN_IF} -p udp -j SNAT --to-source ${NAT_ROUTER_WAN2}:${NAT_REBOUND_PORTS}
        conntrack -D -p udp >/dev/null 2>&1 || true'" \
        || fx_die "cannot rebind the router's translation"
}

#!/usr/bin/env bash
# Creates the kernel WireGuard peer container on the test VM and writes the client
# profiles under target/interop/profiles. Key material is never printed.
set -euo pipefail
source "$(dirname "$0")/env.sh"

die() { echo "$1" >&2; exit 1; }

# Preflight, before creating anything.
mkdir -p "$VPNRS_OUT"
vm lsmod > "$VPNRS_OUT/lsmod-before.txt"
vm "lsmod | grep -q '^wireguard '" || die "wireguard module not loaded"
if ! vm 'docker network inspect vpnrs-net' >/dev/null 2>&1; then
    if vm "ip route | grep -q '172.31.250.'"; then
        die "172.31.250.0/24 already routed on the VM by something else"
    fi
    subnets=$(vm "docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' \$(docker network ls -q)") \
        || die "cannot list docker network subnets on the VM"
    case "$subnets" in
        *172.31.250.*) die "172.31.250.0/24 already used by another docker network on the VM" ;;
    esac
fi

vm 'docker rm -f vpnrs-wg-peer >/dev/null 2>&1 || true; docker network inspect vpnrs-net >/dev/null 2>&1 || docker network create --label vpnrs=1 --subnet 172.31.250.0/24 vpnrs-net' >/dev/null \
    || die "cannot create docker network vpnrs-net"

VM_IP="${VPNRS_VM#*@}"
vm "docker run -d --name vpnrs-wg-peer --label vpnrs=1 --network vpnrs-net --cap-add NET_ADMIN -p ${VM_IP}:${VPNRS_WG_PORT}:51820/udp alpine:3 sleep infinity" >/dev/null \
    || die "cannot start container vpnrs-wg-peer"

vm 'docker exec vpnrs-wg-peer apk add --no-cache wireguard-tools iproute2 iproute2-tc socat >/dev/null' \
    || die "apk add failed inside vpnrs-wg-peer"

if ! vm 'docker exec vpnrs-wg-peer tc qdisc add dev lo root netem delay 0ms && docker exec vpnrs-wg-peer tc qdisc del dev lo root'; then
    echo "netem unavailable: ask the owner to load sch_netem" >&2
    "$(dirname "$0")/down.sh" || true
    exit 1
fi

vm 'docker exec vpnrs-wg-peer sh -c "umask 077; mkdir -p /etc/wireguard; wg genkey > /etc/wireguard/peer.key; wg genkey > /etc/wireguard/client.key; wg pubkey < /etc/wireguard/peer.key > /etc/wireguard/peer.pub; wg pubkey < /etc/wireguard/client.key > /etc/wireguard/client.pub"' \
    || die "key generation failed inside vpnrs-wg-peer"

vm "docker exec vpnrs-wg-peer sh -c 'ip link add wg0 type wireguard && wg set wg0 listen-port 51820 private-key /etc/wireguard/peer.key peer \$(cat /etc/wireguard/client.pub) allowed-ips 10.99.0.2/32 && ip addr add 10.99.0.1/24 dev wg0 && ip link set wg0 mtu ${VPNRS_MTU} up'" \
    || die "cannot bring up wg0 inside vpnrs-wg-peer"

vm "docker exec -d vpnrs-wg-peer socat TCP-LISTEN:7,bind=10.99.0.1,fork,reuseaddr EXEC:cat" \
    || die "cannot start the echo service"

mkdir -p "$VPNRS_OUT/profiles"
chmod 700 "$VPNRS_OUT/profiles"
umask 077
vm 'docker exec vpnrs-wg-peer cat /etc/wireguard/client.key' > "$VPNRS_OUT/profiles/vm.key" \
    || die "cannot fetch the client key"
chmod 600 "$VPNRS_OUT/profiles/vm.key"
PEER_PUB=$(vm 'docker exec vpnrs-wg-peer cat /etc/wireguard/peer.pub') || die "cannot fetch the peer public key"

write_profile() {
    local file="$1" keepalive="$2"
    {
        echo 'protocol = "wireguard"'
        echo
        echo '[wireguard]'
        echo 'private_key_file = "vm.key"'
        echo 'addresses = ["10.99.0.2/32"]'
        echo "mtu = ${VPNRS_MTU}"
        echo
        echo '[wireguard.peer]'
        echo "public_key = \"${PEER_PUB}\""
        echo "endpoint = \"${VM_IP}:${VPNRS_WG_PORT}\""
        echo 'allowed_ips = ["10.99.0.0/24"]'
        if [ -n "$keepalive" ]; then
            echo "persistent_keepalive = ${keepalive}"
        fi
    } > "$file"
}
write_profile "$VPNRS_OUT/profiles/vm.toml" 25
# No keepalive: keepalives trigger rekeys and the idle session would never expire.
write_profile "$VPNRS_OUT/profiles/vm-idle.toml" ""
chmod 600 "$VPNRS_OUT/profiles/vm.toml" "$VPNRS_OUT/profiles/vm-idle.toml"

vm lsmod > "$VPNRS_OUT/lsmod-after-up.txt"
echo "peer up; profile: $VPNRS_OUT/profiles/vm.toml"

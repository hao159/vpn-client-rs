#!/usr/bin/env bash
# Creates the WireGuard peer container on the test VM and writes the client profiles
# under target/interop/profiles. Key material is never printed.
#
# VPNRS_WG_IMPL picks the peer: kernel (default, Linux kernel WireGuard), go
# (wireguard-go) or boringtun (boringtun-cli, the same core as the client). The
# userspace peers get /dev/net/tun inside the container on the VM only.
set -euo pipefail
source "$(dirname "$0")/env.sh"

die() { echo "$1" >&2; exit 1; }

# Pinned peer builds. Alpine 3.25 ships wireguard-go; boringtun-cli is built from
# crates.io at a fixed version, with its lockfile, in a builder image pinned by digest.
ALPINE_IMAGE="alpine:3.25"
WIREGUARD_GO_PKG="wireguard-go=0.0.20250522-r11"
BORINGTUN_VERSION="0.7.1"
BORINGTUN_BUILDER="rust:1-alpine3.22@sha256:419cec9d3164c20ff947f01dc63ac3f0c826d8dadb04946099353b05526ebfb5"
BORINGTUN_IMAGE="vpnrs-boringtun-cli:${BORINGTUN_VERSION}"

case "$VPNRS_WG_IMPL" in
    kernel|go|boringtun) ;;
    *) die "VPNRS_WG_IMPL must be kernel, go or boringtun (got '$VPNRS_WG_IMPL')" ;;
esac

# Preflight, before creating anything.
mkdir -p "$VPNRS_OUT"
vm lsmod > "$VPNRS_OUT/lsmod-before.txt"
if [ "$VPNRS_WG_IMPL" = kernel ]; then
    vm "lsmod | grep -q '^wireguard '" || die "wireguard module not loaded"
else
    vm 'test -c /dev/net/tun' || die "/dev/net/tun missing on the VM"
fi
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
tun_device=""
[ "$VPNRS_WG_IMPL" = kernel ] || tun_device="--device /dev/net/tun"
vm "docker run -d --name vpnrs-wg-peer --label vpnrs=1 --network vpnrs-net --cap-add NET_ADMIN ${tun_device} -p ${VM_IP}:${VPNRS_WG_PORT}:51820/udp ${ALPINE_IMAGE} sleep infinity" >/dev/null \
    || die "cannot start container vpnrs-wg-peer"

vm 'docker exec vpnrs-wg-peer apk add --no-cache wireguard-tools iproute2 iproute2-tc socat python3 >/dev/null' \
    || die "apk add failed inside vpnrs-wg-peer"

case "$VPNRS_WG_IMPL" in
    go)
        vm "docker exec vpnrs-wg-peer apk add --no-cache ${WIREGUARD_GO_PKG} >/dev/null" \
            || die "cannot install ${WIREGUARD_GO_PKG}"
        ;;
    boringtun)
        if ! vm "docker image inspect ${BORINGTUN_IMAGE}" >/dev/null 2>&1; then
            printf 'FROM %s\nRUN apk add --no-cache musl-dev && cargo install boringtun-cli --version %s --locked --root /out\n' \
                "$BORINGTUN_BUILDER" "$BORINGTUN_VERSION" \
                | vm "docker build -q --label vpnrs=1 -t ${BORINGTUN_IMAGE} -" >/dev/null \
                || die "cannot build boringtun-cli ${BORINGTUN_VERSION}"
        fi
        vm "docker run --rm ${BORINGTUN_IMAGE} cat /out/bin/boringtun-cli | docker exec -i vpnrs-wg-peer sh -c 'cat > /usr/local/bin/boringtun-cli && chmod 755 /usr/local/bin/boringtun-cli'" \
            || die "cannot copy boringtun-cli into vpnrs-wg-peer"
        ;;
esac

if ! vm 'docker exec vpnrs-wg-peer tc qdisc add dev lo root netem delay 0ms && docker exec vpnrs-wg-peer tc qdisc del dev lo root'; then
    echo "netem unavailable: ask the owner to load sch_netem" >&2
    "$(dirname "$0")/down.sh" || true
    exit 1
fi

vm 'docker exec vpnrs-wg-peer sh -c "umask 077; mkdir -p /etc/wireguard; wg genkey > /etc/wireguard/peer.key; wg genkey > /etc/wireguard/client.key; wg pubkey < /etc/wireguard/peer.key > /etc/wireguard/peer.pub; wg pubkey < /etc/wireguard/client.key > /etc/wireguard/client.pub"' \
    || die "key generation failed inside vpnrs-wg-peer"

case "$VPNRS_WG_IMPL" in
    kernel) create_wg0='ip link add wg0 type wireguard' ;;
    go) create_wg0='wireguard-go wg0' ;;
    boringtun) create_wg0='boringtun-cli wg0 --disable-drop-privileges' ;;
esac
vm "docker exec vpnrs-wg-peer sh -c '${create_wg0} && wg set wg0 listen-port 51820 private-key /etc/wireguard/peer.key peer \$(cat /etc/wireguard/client.pub) allowed-ips 10.99.0.2/32 && ip addr add 10.99.0.1/24 dev wg0 && ip link set wg0 mtu ${VPNRS_MTU} up'" \
    || die "cannot bring up wg0 inside vpnrs-wg-peer"

vm "docker exec -d vpnrs-wg-peer socat TCP-LISTEN:7,bind=10.99.0.1,fork,reuseaddr EXEC:cat" \
    || die "cannot start the echo service"
vm "docker exec -d vpnrs-wg-peer socat UDP4-RECVFROM:7,bind=10.99.0.1,fork EXEC:cat" \
    || die "cannot start the UDP echo service"
# One fixed record for the desktop live tests: desktop.test -> 10.99.0.7.
vm "docker exec -i vpnrs-wg-peer sh -c 'cat > /usr/local/bin/m1-dns-peer.py'" < "$(dirname "$0")/m1-dns-peer.py" \
    || die "cannot copy the DNS peer"
vm "docker exec -d vpnrs-wg-peer python3 /usr/local/bin/m1-dns-peer.py --bind 10.99.0.1 --port 53 --stats-file /tmp/dns-stats.json --service-name desktop.test --service-ipv4 10.99.0.7 --tcp-name tcp.desktop.test --tcp-ipv4 10.99.0.8 --noreply-name noreply.desktop.test" \
    || die "cannot start the DNS service"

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
        echo 'dns = ["10.99.0.1"]'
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
echo "peer up (${VPNRS_WG_IMPL}); profile: $VPNRS_OUT/profiles/vm.toml"

#!/usr/bin/env bash
# Run-owned dual-peer kernel WireGuard fixture on the shared Linux Docker test VM.
# Never modifies legacy single-peer resources (vpnrs-wg-peer / vpnrs-net) and never
# deletes resources outside the current VPNRS_M1_RUN_ID ownership label.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
source "$here/env.sh"

die() {
    echo "m1-fixture: $*" >&2
    exit 1
}

if [ "$(id -u)" -eq 0 ]; then
    die "refusing to run as root"
fi

CARGO_BIN="${CARGO:-$(command -v cargo 2>/dev/null || echo "$HOME/.cargo/bin/cargo")}"
REPO_ROOT="$(git rev-parse --show-toplevel)"

: "${VPNRS_M1_RUN_ID:?set VPNRS_M1_RUN_ID to a unique run identifier}"
case "$VPNRS_M1_RUN_ID" in
    *[!a-z0-9-]*|"")
        die "VPNRS_M1_RUN_ID must match [a-z0-9-]+ (got '$VPNRS_M1_RUN_ID')"
        ;;
esac

RUN_DIR="${VPNRS_M1_RUN_DIR:-$REPO_ROOT/target/interop-m1/$VPNRS_M1_RUN_ID}"
PROFILES_DIR="$RUN_DIR/profiles"
BASE_PROFILES_DIR="$RUN_DIR/profiles-base"
NET_NAME="vpnrs-m1-${VPNRS_M1_RUN_ID}-net"
PEER_A="vpnrs-m1-${VPNRS_M1_RUN_ID}-a"
PEER_B="vpnrs-m1-${VPNRS_M1_RUN_ID}-b"
PEER_BASE="vpnrs-m1-${VPNRS_M1_RUN_ID}-base"
MARKER_A="PEER-A:${VPNRS_M1_RUN_ID}"
MARKER_B="PEER-B:${VPNRS_M1_RUN_ID}"
RUN_LABEL="vpnrs.m1.run=${VPNRS_M1_RUN_ID}"

is_numeric_ip() {
    python3 -c '
import ipaddress, sys
try:
    ipaddress.ip_address(sys.argv[1])
except ValueError:
    sys.exit(1)
' "$1"
}

resolve_peer_ip() {
    if [ -n "${VPNRS_VM_PEER_IP:-}" ]; then
        if ! is_numeric_ip "$VPNRS_VM_PEER_IP"; then
            die "VPNRS_VM_PEER_IP must be a numeric IP address (got '$VPNRS_VM_PEER_IP')"
        fi
        printf '%s\n' "$VPNRS_VM_PEER_IP"
        return 0
    fi

    local host="${VPNRS_VM#*@}"
    if is_numeric_ip "$host"; then
        printf '%s\n' "$host"
        return 0
    fi

    # Resolve SSH hostname alias if configured, then resolve numerically.
    local ssh_host
    ssh_host="$(ssh -G "$VPNRS_VM" 2>/dev/null | awk '$1 == "hostname" { print $2; exit }')"
    if [ -n "$ssh_host" ]; then
        host="$ssh_host"
    fi
    if is_numeric_ip "$host"; then
        printf '%s\n' "$host"
        return 0
    fi

    local resolved
    resolved="$(python3 -c '
import socket, sys
host = sys.argv[1]
for fam in (socket.AF_INET, socket.AF_INET6):
    try:
        infos = socket.getaddrinfo(host, None, fam, socket.SOCK_DGRAM)
    except OSError:
        continue
    if infos:
        print(infos[0][4][0])
        sys.exit(0)
sys.exit(1)
' "$host" 2>/dev/null || true)"
    if [ -z "$resolved" ] || ! is_numeric_ip "$resolved"; then
        die "cannot resolve numeric peer IP from VPNRS_VM='$VPNRS_VM'; set VPNRS_VM_PEER_IP explicitly"
    fi
    printf '%s\n' "$resolved"
}

format_endpoint() {
    local ip="$1" port="$2"
    case "$ip" in
        *:*) printf '[%s]:%s' "$ip" "$port" ;;
        *)   printf '%s:%s' "$ip" "$port" ;;
    esac
}

docker_publish_spec() {
    local ip="$1" host_port="${2:-}"
    case "$ip" in
        *:*)
            if [ -n "$host_port" ]; then
                printf '[%s]:%s:51820/udp' "$ip" "$host_port"
            else
                printf '[%s]::51820/udp' "$ip"
            fi
            ;;
        *)
            if [ -n "$host_port" ]; then
                printf '%s:%s:51820/udp' "$ip" "$host_port"
            else
                printf '%s::51820/udp' "$ip"
            fi
            ;;
    esac
}

remove_owned_resources() {
    local rc=0

    # Always delete local client private keys for this run.
    rm -f "$PROFILES_DIR"/*.key "$BASE_PROFILES_DIR"/*.key 2>/dev/null || rc=1

    # Remove only containers and networks carrying this run's ownership label.
    if ! vm "
        set -eu
        cids=\$(docker ps -a -q --filter 'label=${RUN_LABEL}')
        if [ -n \"\$cids\" ]; then
            docker rm -f \$cids >/dev/null
        fi
        nids=\$(docker network ls -q --filter 'label=${RUN_LABEL}')
        if [ -n \"\$nids\" ]; then
            docker network rm \$nids >/dev/null
        fi
    "; then
        rc=1
    fi

    # Verify owned containers, networks and keys are completely absent.
    local rem_c="" rem_n="" rem_keys=""
    rem_c="$(vm "docker ps -a --format '{{.Names}}' --filter 'label=${RUN_LABEL}'" 2>/dev/null || echo "CHECK_FAILED")"
    rem_n="$(vm "docker network ls --format '{{.Name}}' --filter 'label=${RUN_LABEL}'" 2>/dev/null || echo "CHECK_FAILED")"
    if compgen -G "$PROFILES_DIR/*.key" >/dev/null 2>&1 || compgen -G "$BASE_PROFILES_DIR/*.key" >/dev/null 2>&1; then
        rem_keys="$(ls -1 "$PROFILES_DIR"/*.key "$BASE_PROFILES_DIR"/*.key 2>/dev/null || true)"
    fi

    mkdir -p "$RUN_DIR" 2>/dev/null || true
    {
        echo "run_id=${VPNRS_M1_RUN_ID}"
        echo "owned_network=${NET_NAME}"
        echo "owned_containers=${PEER_A},${PEER_B},${PEER_BASE}"
        echo "remaining_containers=${rem_c:-none}"
        echo "remaining_networks=${rem_n:-none}"
        echo "remaining_keys=${rem_keys:-none}"
    } > "$RUN_DIR/cleanup-report.txt" 2>/dev/null || true

    if [ -n "$rem_c" ] || [ -n "$rem_n" ] || [ -n "$rem_keys" ]; then
        echo "m1-fixture: owned resources still present after teardown (containers='${rem_c}', networks='${rem_n}', keys='${rem_keys}')" >&2
        rc=1
    else
        rm -f "$RUN_DIR/.owned-created" 2>/dev/null || true
    fi

    return "$rc"
}

check_no_conflicts() {
    vm "
        set -eu
        if docker network inspect '${NET_NAME}' >/dev/null 2>&1; then
            echo 'conflict: docker network ${NET_NAME} already exists' >&2
            exit 1
        fi
        for cname in '${PEER_A}' '${PEER_B}' '${PEER_BASE}'; do
            if docker container inspect \"\$cname\" >/dev/null 2>&1; then
                echo \"conflict: docker container \$cname already exists\" >&2
                exit 1
            fi
        done
        if [ -n \"\$(docker ps -a -q --filter 'label=${RUN_LABEL}')\" ]; then
            echo 'conflict: containers with label ${RUN_LABEL} already exist' >&2
            exit 1
        fi
        if [ -n \"\$(docker network ls -q --filter 'label=${RUN_LABEL}')\" ]; then
            echo 'conflict: networks with label ${RUN_LABEL} already exist' >&2
            exit 1
        fi
    " || die "resource name/label conflict detected; refusing to delete unrelated resources"
}

setup_peer() {
    local cname="$1" role="$2" marker="$3" peer_ip="$4" host_port="$5" profile_name="$6"
    local pub_spec
    pub_spec="$(docker_publish_spec "$peer_ip" "$host_port")"

    vm "docker run -d --name '${cname}' --label vpnrs.m1=1 --label '${RUN_LABEL}' --label 'vpnrs.m1.role=${role}' --network '${NET_NAME}' --cap-add NET_ADMIN -p '${pub_spec}' alpine:3 sleep infinity >/dev/null" \
        || die "cannot start container ${cname}"

    local port_out assigned_port
    port_out="$(vm "docker port '${cname}' 51820/udp")" || die "cannot query published port for ${cname}"
    assigned_port="$(printf '%s\n' "$port_out" | head -n1 | awk -F: '{ print $NF }')"
    case "$assigned_port" in
        ''|*[!0-9]*) die "failed to parse published UDP port for ${cname} from '${port_out}'" ;;
    esac

    vm "docker exec '${cname}' apk add --no-cache wireguard-tools iproute2 socat python3 >/dev/null" \
        || die "apk add failed inside ${cname}"
    vm "docker exec '${cname}' python3 --version >/dev/null" \
        || die "python3 preflight failed inside ${cname}"

    vm "docker exec '${cname}' sh -c 'umask 077; mkdir -p /etc/wireguard; wg genkey > /etc/wireguard/peer.key; wg genkey > /etc/wireguard/client.key; wg pubkey < /etc/wireguard/peer.key > /etc/wireguard/peer.pub; wg pubkey < /etc/wireguard/client.key > /etc/wireguard/client.pub'" \
        || die "key generation failed inside ${cname}"

    vm "docker exec '${cname}' sh -c 'ip link add wg0 type wireguard && wg set wg0 listen-port 51820 private-key /etc/wireguard/peer.key peer \$(cat /etc/wireguard/client.pub) allowed-ips 10.99.0.2/32 && ip addr add 10.99.0.1/24 dev wg0 && ip link set wg0 mtu ${VPNRS_MTU} up'" \
        || die "cannot bring up wg0 inside ${cname}"

    vm "docker exec '${cname}' sh -c '
cat <<\"EOF\" > /usr/local/bin/m1-tcp-echo.sh
#!/bin/sh
set -eu
MARKER=\"${marker}\"
LOG=\"/var/log/m1-tcp-inbound.log\"
while IFS= read -r line; do
    printf \"%s\\n\" \"\$line\" >> \"\$LOG\"
    printf \"%s|%s\\n\" \"\$MARKER\" \"\$line\"
done
EOF
chmod 755 /usr/local/bin/m1-tcp-echo.sh
: > /var/log/m1-tcp-inbound.log
'" || die "cannot install TCP echo service inside ${cname}"

    vm "docker exec -d '${cname}' socat TCP-LISTEN:7,bind=10.99.0.1,fork,reuseaddr EXEC:/usr/local/bin/m1-tcp-echo.sh" \
        || die "cannot start TCP echo service inside ${cname}"

    vm "docker exec '${cname}' sh -c '
cat <<\"EOF\" > /usr/local/bin/m1-udp-echo.py
#!/usr/bin/env python3
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((\"10.99.0.1\", 7007))
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(data, addr)
EOF
chmod 755 /usr/local/bin/m1-udp-echo.py
'" || die "cannot install UDP echo service inside ${cname}"

    vm "docker exec -d '${cname}' python3 /usr/local/bin/m1-udp-echo.py" \
        || die "cannot start UDP echo service inside ${cname}"

    vm "docker exec -i '${cname}' sh -c 'cat > /usr/local/bin/m1-dns-peer.py && chmod 755 /usr/local/bin/m1-dns-peer.py'" \
        < "$here/m1-dns-peer.py" \
        || die "cannot install DNS peer script inside ${cname}"

    local svc_v4 svc_v6 tcp_v4 tcp_v6
    if [ "$role" = "peer-a" ]; then
        svc_v4="10.99.0.11"; svc_v6="fd99::11"
        tcp_v4="10.99.0.21"; tcp_v6="fd99::21"
    else
        svc_v4="10.99.0.12"; svc_v6="fd99::12"
        tcp_v4="10.99.0.22"; tcp_v6="fd99::22"
    fi
    vm "docker exec -d '${cname}' python3 /usr/local/bin/m1-dns-peer.py --bind 10.99.0.1 --port 53 --stats-file /var/log/m1-dns-stats.json --service-name service.m1.test --service-ipv4 '${svc_v4}' --service-ipv6 '${svc_v6}' --tcp-name tcp.m1.test --tcp-ipv4 '${tcp_v4}' --tcp-ipv6 '${tcp_v6}' --noreply-name noreply.m1.test" \
        || die "cannot start DNS peer service inside ${cname}"

    umask 077
    vm "docker exec '${cname}' cat /etc/wireguard/client.key" > "$PROFILES_DIR/${profile_name}.key" \
        || die "cannot fetch client key from ${cname}"
    chmod 600 "$PROFILES_DIR/${profile_name}.key"

    local peer_pub endpoint
    peer_pub="$(vm "docker exec '${cname}' cat /etc/wireguard/peer.pub")" || die "cannot fetch peer public key from ${cname}"
    endpoint="$(format_endpoint "$peer_ip" "$assigned_port")"

    {
        echo 'protocol = "wireguard"'
        echo
        echo '[wireguard]'
        echo "private_key_file = \"${profile_name}.key\""
        echo 'addresses = ["10.99.0.2/32"]'
        echo 'dns = ["10.99.0.1"]'
        echo "mtu = ${VPNRS_MTU}"
        echo
        echo '[wireguard.peer]'
        echo "public_key = \"${peer_pub}\""
        echo "endpoint = \"${endpoint}\""
        echo 'allowed_ips = ["10.99.0.0/24"]'
        echo 'persistent_keepalive = 25'
    } > "$PROFILES_DIR/${profile_name}.toml"
    chmod 600 "$PROFILES_DIR/${profile_name}.toml"

    printf '%s\n' "$assigned_port"
}

cmd_up() {
    created_any=0
    setup_ok=0
    on_exit() {
        local rc=$?
        if [ "${setup_ok:-0}" -eq 0 ] && [ "${created_any:-0}" -eq 1 ]; then
            echo "m1-fixture: setup failed (rc=${rc}); rolling back run ${VPNRS_M1_RUN_ID}" >&2
            remove_owned_resources || echo "m1-fixture: rollback encountered errors" >&2
        fi
        exit "$rc"
    }
    trap on_exit EXIT
    trap 'exit 130' INT TERM HUP

    # Preflight VM reachability, Docker access, and WireGuard kernel module.
    vm "lsmod | grep -q '^wireguard '" || die "wireguard kernel module not loaded on VM (or VM unreachable)"
    vm "docker info >/dev/null" || die "docker daemon unreachable on VM"

    local peer_ip
    peer_ip="$(resolve_peer_ip)"

    check_no_conflicts

    mkdir -p "$RUN_DIR" "$PROFILES_DIR"
    chmod 700 "$RUN_DIR" "$PROFILES_DIR"

    created_any=1
    : > "$RUN_DIR/.owned-created"
    vm "docker network create --driver bridge --label vpnrs.m1=1 --label '${RUN_LABEL}' --label vpnrs.m1.role=network '${NET_NAME}' >/dev/null" \
        || die "cannot create run-owned docker bridge ${NET_NAME}"

    if [ "${VPNRS_M1_FAIL_AFTER_STEP:-}" = "network" ]; then
        die "injected failure after network creation"
    fi

    local port_a port_b
    port_a="$(setup_peer "$PEER_A" "peer-a" "$MARKER_A" "$peer_ip" "${VPNRS_M1_PORT_A:-}" "peer-a")"
    if [ "${VPNRS_M1_FAIL_AFTER_STEP:-}" = "peer-a" ]; then
        die "injected failure after peer-a creation"
    fi

    port_b="$(setup_peer "$PEER_B" "peer-b" "$MARKER_B" "$peer_ip" "${VPNRS_M1_PORT_B:-}" "peer-b")"
    if [ "$port_a" = "$port_b" ]; then
        die "peer A and peer B received identical published UDP port ${port_a}"
    fi
    if [ "${VPNRS_M1_FAIL_AFTER_STEP:-}" = "peer-b" ]; then
        die "injected failure after peer-b creation"
    fi

    {
        echo "run_id=${VPNRS_M1_RUN_ID}"
        echo "peer_ip=${peer_ip}"
        echo "network=${NET_NAME}"
        echo "peer_a_container=${PEER_A}"
        echo "peer_a_port=${port_a}"
        echo "peer_a_marker=${MARKER_A}"
        echo "peer_b_container=${PEER_B}"
        echo "peer_b_port=${port_b}"
        echo "peer_b_marker=${MARKER_B}"
    } > "$RUN_DIR/fixture-state.env"
    chmod 600 "$RUN_DIR/fixture-state.env"

    setup_ok=1
    echo "m1-fixture up: run=${VPNRS_M1_RUN_ID} net=${NET_NAME} peer_a=${PEER_A}(${peer_ip}:${port_a}) peer_b=${PEER_B}(${peer_ip}:${port_b})"
}

cmd_preflight() {
    local example_bin="$REPO_ROOT/target/debug/examples/wireguard_tcp"
    if [ ! -x "$example_bin" ]; then
        "$CARGO_BIN" build -p vpn-client-rs --example wireguard_tcp >/dev/null
    fi

    local out_a out_b
    out_a="$("$example_bin" "$PROFILES_DIR" peer-a 10.99.0.1:7 2>"$RUN_DIR/preflight-a.err")" \
        || die "preflight handshake to peer-a failed (see $RUN_DIR/preflight-a.err)"
    printf '%s\n' "$out_a" > "$RUN_DIR/preflight-a.out"
    printf '%s\n' "$out_a" | grep -Fq "${MARKER_A}|hello" \
        || die "preflight peer-a did not return expected marker '${MARKER_A}|hello'"

    out_b="$("$example_bin" "$PROFILES_DIR" peer-b 10.99.0.1:7 2>"$RUN_DIR/preflight-b.err")" \
        || die "preflight handshake to peer-b failed (see $RUN_DIR/preflight-b.err)"
    printf '%s\n' "$out_b" > "$RUN_DIR/preflight-b.out"
    printf '%s\n' "$out_b" | grep -Fq "${MARKER_B}|hello" \
        || die "preflight peer-b did not return expected marker '${MARKER_B}|hello'"

    # Reset inbound logs after preflight so case tests start from an empty log.
    vm "docker exec '${PEER_A}' sh -c ': > /var/log/m1-tcp-inbound.log' && docker exec '${PEER_B}' sh -c ': > /var/log/m1-tcp-inbound.log'" \
        || die "failed to reset peer inbound logs after preflight"

    echo "m1-fixture preflight: peer-a and peer-b authenticated handshakes verified"
}

cmd_verify_overlap_logs() {
    local exp_a="$RUN_DIR/expected-a.txt"
    local exp_b="$RUN_DIR/expected-b.txt"
    local got_a="$RUN_DIR/peer-a-inbound.log"
    local got_b="$RUN_DIR/peer-b-inbound.log"

    [ -s "$exp_a" ] || die "missing or empty expected-a payload list ($exp_a)"
    [ -s "$exp_b" ] || die "missing or empty expected-b payload list ($exp_b)"

    vm "docker exec '${PEER_A}' cat /var/log/m1-tcp-inbound.log" > "$got_a" \
        || die "failed to read inbound log from ${PEER_A}"
    vm "docker exec '${PEER_B}' cat /var/log/m1-tcp-inbound.log" > "$got_b" \
        || die "failed to read inbound log from ${PEER_B}"

    python3 -c '
import sys
from collections import Counter

def read_lines(path):
    with open(path, "r", encoding="utf-8") as f:
        return [line.rstrip("\r\n") for line in f if line.rstrip("\r\n")]

exp_a = read_lines(sys.argv[1])
exp_b = read_lines(sys.argv[2])
got_a = read_lines(sys.argv[3])
got_b = read_lines(sys.argv[4])

if not exp_a or not exp_b:
    sys.exit("expected payload lists must be non-empty")

if set(exp_a) & set(exp_b):
    sys.exit("test bug: expected A and B payload sets overlap")

cross_in_a = [p for p in got_a if p in set(exp_b)]
cross_in_b = [p for p in got_b if p in set(exp_a)]
if cross_in_a or cross_in_b:
    sys.exit(f"cross-delivery detected: peer-a got B payloads {cross_in_a!r}; peer-b got A payloads {cross_in_b!r}")

if Counter(got_a) != Counter(exp_a):
    sys.exit(f"peer-a inbound mismatch: expected {Counter(exp_a)}, got {Counter(got_a)}")
if Counter(got_b) != Counter(exp_b):
    sys.exit(f"peer-b inbound mismatch: expected {Counter(exp_b)}, got {Counter(got_b)}")

print(f"peer-a verified {len(got_a)} inbound payloads (0 cross-delivery); peer-b verified {len(got_b)} inbound payloads (0 cross-delivery)")
' "$exp_a" "$exp_b" "$got_a" "$got_b"
}

cmd_verify_dns_stats() {
    local stats_a="$RUN_DIR/peer-a-dns-stats.json"
    local stats_b="$RUN_DIR/peer-b-dns-stats.json"

    vm "docker exec '${PEER_A}' cat /var/log/m1-dns-stats.json" > "$stats_a" \
        || die "failed to read DNS stats from ${PEER_A}"
    vm "docker exec '${PEER_B}' cat /var/log/m1-dns-stats.json" > "$stats_b" \
        || die "failed to read DNS stats from ${PEER_B}"

    python3 -c '
import json, sys

for label, path in [("peer-a", sys.argv[1]), ("peer-b", sys.argv[2])]:
    with open(path, "r", encoding="utf-8") as f:
        s = json.load(f)
    udp_queries = s.get("udp_queries", 0)
    tcp_queries = s.get("tcp_queries", 0)
    if udp_queries < 4:
        sys.exit(f"{label}: expected >= 4 UDP DNS queries, got {s}")
    if tcp_queries < 2:
        sys.exit(f"{label}: expected >= 2 TCP DNS fallback queries, got {s}")
    names = s.get("names", {})
    if not any(k.startswith("tcp:tcp.m1.test.:") for k in names):
        sys.exit(f"{label}: missing tcp.m1.test. TCP fallback count in {names}")
    print(f"{label} dns stats: udp={udp_queries} tcp={tcp_queries}")
' "$stats_a" "$stats_b"
}

cmd_peer_a_wg_down() {
    vm "docker exec '${PEER_A}' ip link del wg0" \
        || die "failed to delete wg0 inside ${PEER_A}"
    echo "m1-fixture peer-a-wg-down: deleted wg0 on ${PEER_A}"
}

cmd_peer_a_wg_up() {
    vm "docker exec '${PEER_A}' sh -c 'ip link add wg0 type wireguard && wg set wg0 listen-port 51820 private-key /etc/wireguard/peer.key peer \$(cat /etc/wireguard/client.pub) allowed-ips 10.99.0.2/32 && ip addr add 10.99.0.1/24 dev wg0 && ip link set wg0 mtu ${VPNRS_MTU} up'" \
        || die "failed to recreate wg0 inside ${PEER_A}"
    echo "m1-fixture peer-a-wg-up: recreated wg0 on ${PEER_A} with original keys and endpoint"
}

cmd_peer_a_handshake() {
    vm "docker exec '${PEER_A}' wg show wg0 latest-handshakes"
}

cmd_up_baseline() {
    created_any=0
    setup_ok=0
    on_exit() {
        local rc=$?
        if [ "${setup_ok:-0}" -eq 0 ] && [ "${created_any:-0}" -eq 1 ]; then
            echo "m1-fixture: baseline setup failed (rc=${rc}); rolling back run ${VPNRS_M1_RUN_ID}" >&2
            remove_owned_resources || echo "m1-fixture: rollback encountered errors" >&2
        fi
        exit "$rc"
    }
    trap on_exit EXIT
    trap 'exit 130' INT TERM HUP

    vm "lsmod | grep -q '^wireguard '" || die "wireguard kernel module not loaded on VM"
    vm "docker info >/dev/null" || die "docker daemon unreachable on VM"

    local peer_ip
    peer_ip="$(resolve_peer_ip)"

    # Refuse to overwrite an existing baseline container.
    vm "if docker container inspect '${PEER_BASE}' >/dev/null 2>&1; then exit 1; fi" \
        || die "baseline container ${PEER_BASE} already exists"

    mkdir -p "$RUN_DIR" "$BASE_PROFILES_DIR"
    chmod 700 "$RUN_DIR" "$BASE_PROFILES_DIR"

    created_any=1
    : > "$RUN_DIR/.owned-created"
    if ! vm "docker network inspect '${NET_NAME}' >/dev/null 2>&1"; then
        vm "docker network create --driver bridge --label vpnrs.m1=1 --label '${RUN_LABEL}' --label vpnrs.m1.role=network '${NET_NAME}' >/dev/null" \
            || die "cannot create run-owned bridge ${NET_NAME}"
    fi

    local pub_spec
    pub_spec="$(docker_publish_spec "$peer_ip" "${VPNRS_M1_PORT_BASE:-}")"
    vm "docker run -d --name '${PEER_BASE}' --label vpnrs.m1=1 --label '${RUN_LABEL}' --label vpnrs.m1.role=baseline --network '${NET_NAME}' --cap-add NET_ADMIN -p '${pub_spec}' alpine:3 sleep infinity >/dev/null" \
        || die "cannot start baseline container ${PEER_BASE}"

    local port_out assigned_port
    port_out="$(vm "docker port '${PEER_BASE}' 51820/udp")" || die "cannot query baseline port"
    assigned_port="$(printf '%s\n' "$port_out" | head -n1 | awk -F: '{ print $NF }')"
    case "$assigned_port" in
        ''|*[!0-9]*) die "failed to parse baseline UDP port from '${port_out}'" ;;
    esac

    vm "docker exec '${PEER_BASE}' apk add --no-cache wireguard-tools iproute2 socat >/dev/null" \
        || die "apk add failed inside ${PEER_BASE}"
    vm "docker exec '${PEER_BASE}' sh -c 'umask 077; mkdir -p /etc/wireguard; wg genkey > /etc/wireguard/peer.key; wg genkey > /etc/wireguard/client.key; wg pubkey < /etc/wireguard/peer.key > /etc/wireguard/peer.pub; wg pubkey < /etc/wireguard/client.key > /etc/wireguard/client.pub'" \
        || die "key generation failed inside ${PEER_BASE}"
    vm "docker exec '${PEER_BASE}' sh -c 'ip link add wg0 type wireguard && wg set wg0 listen-port 51820 private-key /etc/wireguard/peer.key peer \$(cat /etc/wireguard/client.pub) allowed-ips 10.99.0.2/32 && ip addr add 10.99.0.1/24 dev wg0 && ip link set wg0 mtu ${VPNRS_MTU} up'" \
        || die "cannot bring up wg0 inside ${PEER_BASE}"
    vm "docker exec -d '${PEER_BASE}' socat TCP-LISTEN:7,bind=10.99.0.1,fork,reuseaddr EXEC:cat" \
        || die "cannot start plain echo inside ${PEER_BASE}"

    umask 077
    vm "docker exec '${PEER_BASE}' cat /etc/wireguard/client.key" > "$BASE_PROFILES_DIR/vm.key" \
        || die "cannot fetch baseline client key"
    chmod 600 "$BASE_PROFILES_DIR/vm.key"
    local peer_pub endpoint
    peer_pub="$(vm "docker exec '${PEER_BASE}' cat /etc/wireguard/peer.pub")" || die "cannot fetch baseline peer pubkey"
    endpoint="$(format_endpoint "$peer_ip" "$assigned_port")"

    write_base_profile() {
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
            echo "public_key = \"${peer_pub}\""
            echo "endpoint = \"${endpoint}\""
            echo 'allowed_ips = ["10.99.0.0/24"]'
            if [ -n "$keepalive" ]; then
                echo "persistent_keepalive = ${keepalive}"
            fi
        } > "$file"
        chmod 600 "$file"
    }
    write_base_profile "$BASE_PROFILES_DIR/vm.toml" 25
    write_base_profile "$BASE_PROFILES_DIR/vm-idle.toml" ""

    setup_ok=1
    echo "m1-fixture up-baseline: container=${PEER_BASE}(${peer_ip}:${assigned_port})"
}

cmd_down_baseline() {
    local match cid owner role
    match="$(vm "docker ps -a --no-trunc --filter 'name=^/${PEER_BASE}$' --format '{{.ID}} {{.Label \"vpnrs.m1.run\"}} {{.Label \"vpnrs.m1.role\"}}'")" \
        || die "cannot look up baseline container ${PEER_BASE}"
    if [ -n "$match" ]; then
        read -r cid owner role <<< "$match"
        [ "$owner" = "$VPNRS_M1_RUN_ID" ] && [ "$role" = "baseline" ] \
            || die "baseline container ${PEER_BASE} is not owned by this run"
        vm "docker rm -f '${cid}' >/dev/null" || die "cannot remove baseline container ${PEER_BASE}"
    fi
    rm -f "$BASE_PROFILES_DIR"/*.key
}

cmd_baseline_handshake() {
    vm "docker exec '${PEER_BASE}' wg show wg0 latest-handshakes"
}

cmd_vm_epoch() {
    vm "date +%s"
}

cmd_down() {
    remove_owned_resources
}

case "${1:-}" in
    up) cmd_up ;;
    preflight) cmd_preflight ;;
    verify-overlap-logs) cmd_verify_overlap_logs ;;
    verify-dns-stats) cmd_verify_dns_stats ;;
    peer-a-wg-down) cmd_peer_a_wg_down ;;
    peer-a-wg-up) cmd_peer_a_wg_up ;;
    peer-a-handshake) cmd_peer_a_handshake ;;
    up-baseline) cmd_up_baseline ;;
    down-baseline) cmd_down_baseline ;;
    baseline-handshake) cmd_baseline_handshake ;;
    vm-epoch) cmd_vm_epoch ;;
    down) cmd_down ;;
    *)
        echo "usage: m1-fixture.sh <up|preflight|verify-overlap-logs|verify-dns-stats|peer-a-wg-down|peer-a-wg-up|peer-a-handshake|up-baseline|down-baseline|baseline-handshake|vm-epoch|down>" >&2
        exit 2
        ;;
esac

#!/usr/bin/env bash
# Run-owned stock OpenVPN 2.6 server fixture on the shared Linux Docker test VM.
# Creates and deletes only containers and networks labelled with this run's
# vpnrs.m2.run label; refuses to start on any name or label conflict instead of
# deleting resources it does not own. Never changes the runner's network state.
#
# usage: m2-fixture.sh <up|oracle|probe|server-log|env|down> [run-id]
#   up [run-id]        throwaway PKI + server; prints the run id and VPNRS_OVPN_* exports
#   oracle [mode]      stock openvpn client via the published VM port, then a TCP echo;
#                      mode "strict" (default) or "capture" (PUSH_REPLY only); VPNRS_M2_RUN_ID required
#   probe              runner-side HARD_RESET_CLIENT_V2 -> HARD_RESET_SERVER_V2 check
#   server-log         writes the sanitized server log to $RUN_DIR/server.log
#   env                prints the VPNRS_OVPN_* exports for a running fixture
#   down [run-id]      removes everything labelled with the run and deletes local keys
#
# Environment: VPNRS_VM (required), VPNRS_M2_RUN_ID, VPNRS_M2_RUN_DIR,
# VPNRS_M2_VARIANT=lab|compress-stub-v2|kat|tls12 (default lab), VPNRS_M2_IMAGE
# (default alpine:3.23, falls back to debian:trixie-slim when the pull fails),
# VPNRS_M2_FAIL_AFTER_STEP=pki|network|server|keys (failure injection for rollback tests).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
source "$here/env.sh"

die() {
    echo "m2-fixture: $*" >&2
    exit 1
}

if [ "$(id -u)" -eq 0 ]; then
    die "refusing to run as root"
fi

REPO_ROOT="$(git rev-parse --show-toplevel)"
cmd="${1:-}"

case "$cmd" in
    up|down)
        if [ -n "${2:-}" ]; then
            VPNRS_M2_RUN_ID="$2"
        fi
        ;;
esac
if [ -z "${VPNRS_M2_RUN_ID:-}" ]; then
    [ "$cmd" = "up" ] || die "set VPNRS_M2_RUN_ID (or pass the run id to up/down)"
    VPNRS_M2_RUN_ID="m2-$(date -u +%Y%m%d%H%M%S)-$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
fi
case "$VPNRS_M2_RUN_ID" in
    *[!a-z0-9-]*|"") die "run id must match [a-z0-9-]+ (got '$VPNRS_M2_RUN_ID')" ;;
esac
[ "${#VPNRS_M2_RUN_ID}" -le 48 ] || die "run id longer than 48 characters"

RUN_ID="$VPNRS_M2_RUN_ID"
RUN_DIR="${VPNRS_M2_RUN_DIR:-$REPO_ROOT/target/interop-m2/$RUN_ID}"
PKI_DIR="$RUN_DIR/pki"
STATE_FILE="$RUN_DIR/fixture-state.sh"
OVPN_ENV_FILE="$RUN_DIR/ovpn-exports.sh"
NET_NAME="vpnrs-m2-${RUN_ID}-net"
SERVER="vpnrs-m2-${RUN_ID}-server"
ORACLE="vpnrs-m2-${RUN_ID}-oracle"
RUN_LABEL="vpnrs.m2.run=${RUN_ID}"
TUN_NET="10.208.0.0/24"
SERVER_TUN_IP="10.208.0.1"
PROTO_ADDR="10.208.0.2/24"
DEFAULT_IMAGE="alpine:3.23"
FALLBACK_IMAGE="debian:trixie-slim"

# Replace auth-token values and long hex runs (key or session material) in logs.
sanitize() {
    sed -E \
        -e 's/(auth-token[ =]+)[^ ,'"'"']+/\1[REDACTED]/g' \
        -e 's/[0-9A-Fa-f]{32,}/[HEX-REDACTED]/g' \
        -e 's/([0-9a-f]{2} ){16,}[0-9a-f]{2}/[HEX-REDACTED]/g'
}

is_numeric_ip() {
    python3 -I -c '
import ipaddress, sys
try:
    ipaddress.ip_address(sys.argv[1])
except ValueError:
    sys.exit(1)
' "$1"
}

resolve_vm_ip() {
    if [ -n "${VPNRS_VM_PEER_IP:-}" ]; then
        is_numeric_ip "$VPNRS_VM_PEER_IP" || die "VPNRS_VM_PEER_IP must be a numeric IP (got '$VPNRS_VM_PEER_IP')"
        printf '%s\n' "$VPNRS_VM_PEER_IP"
        return 0
    fi
    local host="${VPNRS_VM#*@}" ssh_host resolved
    if ! is_numeric_ip "$host"; then
        ssh_host="$(ssh -G "$VPNRS_VM" 2>/dev/null | awk '$1 == "hostname" { print $2; exit }')"
        [ -n "$ssh_host" ] && host="$ssh_host"
    fi
    if is_numeric_ip "$host"; then
        printf '%s\n' "$host"
        return 0
    fi
    resolved="$(python3 -I -c '
import socket, sys
for fam in (socket.AF_INET, socket.AF_INET6):
    try:
        infos = socket.getaddrinfo(sys.argv[1], None, fam, socket.SOCK_DGRAM)
    except OSError:
        continue
    if infos:
        print(infos[0][4][0])
        sys.exit(0)
sys.exit(1)
' "$host" 2>/dev/null || true)"
    [ -n "$resolved" ] && is_numeric_ip "$resolved" \
        || die "cannot resolve a numeric VM IP from VPNRS_VM='$VPNRS_VM'; set VPNRS_VM_PEER_IP"
    printf '%s\n' "$resolved"
}

format_endpoint() {
    case "$1" in
        *:*) printf '[%s]:%s' "$1" "$2" ;;
        *)   printf '%s:%s' "$1" "$2" ;;
    esac
}

publish_spec() {
    case "$1" in
        *:*) printf '[%s]::1194/udp' "$1" ;;
        *)   printf '%s::1194/udp' "$1" ;;
    esac
}

load_state() {
    [ -f "$STATE_FILE" ] || die "no fixture state at $STATE_FILE; run 'm2-fixture.sh up' first"
    # shellcheck disable=SC1090
    source "$STATE_FILE"
}

# Copies a local file into a container without a bind mount; the file is created
# under umask 077 so key material is never world- or group-readable.
feed_file() {
    local cname="$1" src="$2" dst="$3"
    vm "docker exec -i '${cname}' sh -c 'umask 077; mkdir -p \"\$(dirname ${dst})\"; cat > ${dst}'" < "$src" \
        || die "cannot copy $(basename "$src") into ${cname}"
}

install_packages() {
    local cname="$1"
    shift
    vm "docker exec '${cname}' sh -c 'if command -v apk >/dev/null 2>&1; then apk add --no-cache -q $* >/dev/null; else apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $* iproute2 >/dev/null; fi'" \
        || die "package install ($*) failed inside ${cname}"
}

# Fails if a run key's PEM body appears in tracked or untracked (non-ignored) files.
# Checks the given key files, or every key in the run PKI when none are given.
check_tree_for_keys() {
    local keyfile rc status=0
    local files=("$@")
    [ "${#files[@]}" -gt 0 ] || files=("$PKI_DIR"/*.key)
    for keyfile in "${files[@]}"; do
        [ -f "$keyfile" ] || continue
        rc=0
        git -C "$REPO_ROOT" grep --untracked -q -F -f <(grep -v -- '-----' "$keyfile") || rc=$?
        if [ "$rc" -ne 1 ]; then
            echo "m2-fixture: key material from $(basename "$keyfile") found in tree (git grep exit $rc)" >&2
            status=1
        fi
    done
    return "$status"
}

fetch_server_log() {
    mkdir -p "$RUN_DIR"
    local tmp="$RUN_DIR/server.log.tmp"
    (umask 077; vm "docker exec '${SERVER}' cat /var/log/openvpn.log" > "$tmp") || {
        rm -f "$tmp"
        return 1
    }
    (umask 077; sanitize < "$tmp" > "$RUN_DIR/server.log")
    if [ "${variant:-lab}" = "kat" ]; then
        # Raw verb-7 log stays in the restricted run directory only, for offline vectors.
        mv -f "$tmp" "$RUN_DIR/kat-server-verb7.log"
    else
        rm -f "$tmp"
    fi
}

remove_owned_resources() {
    local rc=0

    if [ -f "$STATE_FILE" ]; then
        # shellcheck disable=SC1090
        source "$STATE_FILE" || true
        if vm "docker ps -q --filter 'label=${RUN_LABEL}' --filter 'name=^/${SERVER}\$'" 2>/dev/null | grep -q .; then
            fetch_server_log || echo "m2-fixture: could not fetch server log before teardown" >&2
        fi
    fi

    if check_tree_for_keys; then
        echo "m2-fixture: leak-check PASS (no run key material in the tree)"
    else
        rc=1
    fi
    rm -f "$PKI_DIR"/*.key 2>/dev/null || rc=1

    if ! vm "
        set -eu
        cids=\$(docker ps -a -q --filter 'label=${RUN_LABEL}')
        if [ -n \"\$cids\" ]; then docker rm -f \$cids >/dev/null; fi
        nids=\$(docker network ls -q --filter 'label=${RUN_LABEL}')
        if [ -n \"\$nids\" ]; then docker network rm \$nids >/dev/null; fi
    "; then
        rc=1
    fi

    # Keys only ever lived inside run-labelled containers on the VM, so an empty
    # label query proves no key-bearing VM path remains.
    local rem_c rem_n rem_keys=""
    rem_c="$(vm "docker ps -a --format '{{.Names}}' --filter 'label=${RUN_LABEL}'" 2>/dev/null || echo CHECK_FAILED)"
    rem_n="$(vm "docker network ls --format '{{.Name}}' --filter 'label=${RUN_LABEL}'" 2>/dev/null || echo CHECK_FAILED)"
    if [ -d "$RUN_DIR" ]; then
        rem_keys="$(find "$RUN_DIR" -name '*.key' -print 2>/dev/null || true)"
    fi

    mkdir -p "$RUN_DIR" 2>/dev/null || true
    {
        echo "run_id=${RUN_ID}"
        echo "owned_network=${NET_NAME}"
        echo "owned_containers=${SERVER},${ORACLE}"
        echo "remaining_containers=${rem_c:-none}"
        echo "remaining_networks=${rem_n:-none}"
        echo "remaining_local_keys=${rem_keys:-none}"
    } > "$RUN_DIR/cleanup-report.txt" 2>/dev/null || true

    if [ -n "$rem_c" ] || [ -n "$rem_n" ] || [ -n "$rem_keys" ]; then
        echo "m2-fixture: owned resources remain after teardown (containers='${rem_c}', networks='${rem_n}', keys='${rem_keys}')" >&2
        rc=1
    else
        rm -f "$RUN_DIR/.owned-created" "$STATE_FILE" "$OVPN_ENV_FILE" 2>/dev/null || true
    fi
    return "$rc"
}

check_no_conflicts() {
    vm "
        set -eu
        if docker network inspect '${NET_NAME}' >/dev/null 2>&1; then
            echo 'conflict: docker network ${NET_NAME} already exists' >&2; exit 1
        fi
        for cname in '${SERVER}' '${ORACLE}'; do
            if docker container inspect \"\$cname\" >/dev/null 2>&1; then
                echo \"conflict: docker container \$cname already exists\" >&2; exit 1
            fi
        done
        if [ -n \"\$(docker ps -a -q --filter 'label=${RUN_LABEL}')\" ] || [ -n \"\$(docker network ls -q --filter 'label=${RUN_LABEL}')\" ]; then
            echo 'conflict: resources with label ${RUN_LABEL} already exist' >&2; exit 1
        fi
    " || die "resource name/label conflict detected; refusing to touch resources this run does not own"
}

generate_pki() {
    [ ! -e "$PKI_DIR" ] || die "PKI directory $PKI_DIR already exists; refusing to reuse keys"
    command -v openssl >/dev/null 2>&1 || die "openssl is required on the runner"
    (
        set -euo pipefail
        umask 077
        mkdir -p "$PKI_DIR"
        chmod 700 "$PKI_DIR"
        cd "$PKI_DIR"
        cat > req.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = placeholder
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
        openssl req -x509 -config req.cnf -extensions v3_ca -newkey ec \
            -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
            -subj "/CN=vpnrs-m2-ca-${RUN_ID}" -keyout ca.key -out ca.crt 2>/dev/null
        local name cn eku serial
        for name in server proto oracle; do
            case "$name" in
                server) cn="vpnrs-m2-server"; eku="serverAuth" ;;
                proto)  cn="vpnrs-proto";     eku="clientAuth" ;;
                oracle) cn="vpnrs-oracle";    eku="clientAuth" ;;
            esac
            printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyAgreement\nextendedKeyUsage=%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
                "$eku" > "$name.ext"
            openssl req -config req.cnf -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
                -subj "/CN=${cn}" -keyout "$name.key" -out "$name.csr" 2>/dev/null
            serial="0x$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' | sed 's/^./1/')"
            openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -set_serial "$serial" \
                -days 2 -extfile "$name.ext" -out "$name.crt" 2>/dev/null
            openssl verify -CAfile ca.crt "$name.crt" >/dev/null
        done
        # The CA key is only needed for signing; remove it before anything leaves the runner.
        rm -f ca.key ./*.csr ./*.ext req.cnf
        chmod 600 ./*.key
        chmod 644 ./*.crt
    ) || die "PKI generation failed"
    [ ! -e "$PKI_DIR/ca.key" ] || die "ca.key still present after signing"
}

select_image() {
    local image="${VPNRS_M2_IMAGE:-$DEFAULT_IMAGE}"
    if vm "docker pull -q '${image}' >/dev/null"; then
        printf '%s\n' "$image"
        return 0
    fi
    [ -z "${VPNRS_M2_IMAGE:-}" ] || die "cannot pull ${image}"
    echo "m2-fixture: cannot pull ${DEFAULT_IMAGE}; falling back to ${FALLBACK_IMAGE}" >&2
    vm "docker pull -q '${FALLBACK_IMAGE}' >/dev/null" || die "cannot pull ${FALLBACK_IMAGE}"
    printf '%s\n' "$FALLBACK_IMAGE"
}

inject_failure() {
    if [ "${VPNRS_M2_FAIL_AFTER_STEP:-}" = "$1" ]; then
        die "injected failure after step '$1'"
    fi
}

write_server_conf() {
    local out="$1" variant="$2"
    cat "$here/m2-server.conf" > "$out"
    case "$variant" in
        lab) ;;
        compress-stub-v2)
            printf '# variant: compress-stub-v2 (one-time PUSH_REPLY capture)\npush "compress stub-v2"\nverb 4\n' >> "$out"
            ;;
        kat)
            printf '# variant: kat (known-answer capture)\ntls-version-max 1.2\nverb 7\n' >> "$out"
            ;;
        tls12)
            printf '# variant: tls12 (TLS 1.2 only; EKM over TLS 1.2 with EMS)\ntls-version-max 1.2\n' >> "$out"
            ;;
        *) die "unknown VPNRS_M2_VARIANT '$variant' (lab, compress-stub-v2, kat, tls12)" ;;
    esac
}

wait_for_log() {
    local cname="$1" pattern="$2" tries="$3"
    vm "i=0; while [ \$i -lt ${tries} ]; do
            if docker exec '${cname}' grep -q '${pattern}' /var/log/openvpn.log 2>/dev/null; then exit 0; fi
            if docker exec '${cname}' sh -c 'test -f /run/openvpn.pid && ! kill -0 \$(cat /run/openvpn.pid) 2>/dev/null'; then exit 2; fi
            i=\$((i + 1)); sleep 0.2
        done; exit 1"
}

write_ovpn_env() {
    {
        printf 'export VPNRS_OVPN_RUN_ID=%q\n' "$RUN_ID"
        printf 'export VPNRS_OVPN_REMOTE=%q\n' "$(format_endpoint "$vm_ip" "$server_port")"
        printf 'export VPNRS_OVPN_CA=%q\n' "$PKI_DIR/ca.crt"
        printf 'export VPNRS_OVPN_CERT=%q\n' "$PKI_DIR/proto.crt"
        printf 'export VPNRS_OVPN_KEY=%q\n' "$PKI_DIR/proto.key"
        printf 'export VPNRS_OVPN_EXPECTED_ADDR=%q\n' "$PROTO_ADDR"
        printf 'export VPNRS_OVPN_SERVER_LOG=%q\n' "$RUN_DIR/server.log"
    } > "$OVPN_ENV_FILE"
    chmod 600 "$OVPN_ENV_FILE"
}

cmd_up() {
    local variant="${VPNRS_M2_VARIANT:-lab}"
    created_any=0
    setup_ok=0
    on_exit() {
        local rc=$?
        if [ "${setup_ok:-0}" -eq 0 ] && [ "${created_any:-0}" -eq 1 ]; then
            echo "m2-fixture: setup failed (rc=${rc}); rolling back run ${RUN_ID}" >&2
            remove_owned_resources || echo "m2-fixture: rollback encountered errors" >&2
        fi
        exit "$rc"
    }
    trap on_exit EXIT
    trap 'exit 130' INT TERM HUP

    vm "docker info >/dev/null 2>&1" || die "docker daemon unreachable on VM (or VM unreachable)"
    vm "test -c /dev/net/tun" || die "/dev/net/tun missing on VM"

    local vm_ip
    vm_ip="$(resolve_vm_ip)"
    python3 -I -c '
import ipaddress, sys
if ipaddress.ip_address(sys.argv[1]) in ipaddress.ip_network(sys.argv[2]):
    sys.exit(1)
' "$vm_ip" "$TUN_NET" || die "VM address ${vm_ip} lies inside the tunnel subnet ${TUN_NET}"

    check_no_conflicts

    mkdir -p "$RUN_DIR"
    chmod 700 "$RUN_DIR"
    [ ! -e "$RUN_DIR/.owned-created" ] || die "run directory already holds a live fixture; run 'down' first"

    created_any=1
    : > "$RUN_DIR/.owned-created"
    generate_pki
    inject_failure pki

    local image
    image="$(select_image)"

    vm "docker network create --driver bridge --label vpnrs.m2=1 --label '${RUN_LABEL}' --label vpnrs.m2.role=network '${NET_NAME}' >/dev/null" \
        || die "cannot create run-owned docker bridge ${NET_NAME}"
    local subnets
    subnets="$(vm "docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' '${NET_NAME}'")" \
        || die "cannot inspect ${NET_NAME}"
    python3 -I -c '
import ipaddress, sys
tun = ipaddress.ip_network(sys.argv[1])
for s in sys.argv[2].split():
    n = ipaddress.ip_network(s, strict=False)
    if n.version == tun.version and n.overlaps(tun):
        sys.exit(f"docker bridge subnet {n} overlaps tunnel subnet {tun}")
' "$TUN_NET" "$subnets" || die "run bridge subnet collides with the tunnel subnet"
    inject_failure network

    vm "docker run -d --name '${SERVER}' --label vpnrs.m2=1 --label '${RUN_LABEL}' --label vpnrs.m2.role=server --label 'vpnrs.m2.variant=${variant}' --network '${NET_NAME}' --cap-add NET_ADMIN --device /dev/net/tun -p '$(publish_spec "$vm_ip")' '${image}' sleep infinity >/dev/null" \
        || die "cannot start server container ${SERVER}"
    local port_out server_port
    port_out="$(vm "docker port '${SERVER}' 1194/udp")" || die "cannot query published port for ${SERVER}"
    server_port="$(printf '%s\n' "$port_out" | head -n1 | awk -F: '{ print $NF }')"
    case "$server_port" in
        ''|*[!0-9]*) die "cannot parse published UDP port from '${port_out}'" ;;
    esac
    inject_failure server

    local pkgs="openvpn socat"
    [ "$variant" = "kat" ] && pkgs="$pkgs tcpdump"
    install_packages "$SERVER" $pkgs
    local ovpn_version
    ovpn_version="$(vm "docker exec '${SERVER}' openvpn --version" | head -n1 || true)"
    case "$ovpn_version" in
        "OpenVPN 2.6."*) ;;
        *) die "server image does not provide OpenVPN 2.6 (got '${ovpn_version}')" ;;
    esac

    local conf="$RUN_DIR/server.conf"
    write_server_conf "$conf" "$variant"
    printf 'ifconfig-push 10.208.0.2 255.255.255.0\n' > "$RUN_DIR/ccd-proto"
    printf 'ifconfig-push 10.208.0.3 255.255.255.0\n' > "$RUN_DIR/ccd-oracle"
    feed_file "$SERVER" "$PKI_DIR/ca.crt" /etc/openvpn/pki/ca.crt
    feed_file "$SERVER" "$PKI_DIR/server.crt" /etc/openvpn/pki/server.crt
    feed_file "$SERVER" "$PKI_DIR/server.key" /etc/openvpn/pki/server.key
    feed_file "$SERVER" "$conf" /etc/openvpn/server.conf
    feed_file "$SERVER" "$RUN_DIR/ccd-proto" /etc/openvpn/ccd/vpnrs-proto
    feed_file "$SERVER" "$RUN_DIR/ccd-oracle" /etc/openvpn/ccd/vpnrs-oracle
    # The server key now lives only inside the run-labelled container.
    check_tree_for_keys "$PKI_DIR/server.key" || die "server key material found in tree"
    rm -f "$PKI_DIR/server.key"
    inject_failure keys

    if [ "$variant" = "kat" ]; then
        vm "docker exec -d '${SERVER}' tcpdump -i eth0 -U -n -s 0 -w /tmp/kat.pcap udp port 1194" \
            || die "cannot start packet capture inside ${SERVER}"
    fi

    vm "docker exec -d '${SERVER}' openvpn --config /etc/openvpn/server.conf --writepid /run/openvpn.pid --log /var/log/openvpn.log" \
        || die "cannot start openvpn inside ${SERVER}"
    local wrc=0
    wait_for_log "$SERVER" 'Initialization Sequence Completed' 150 || wrc=$?
    if [ "$wrc" -ne 0 ]; then
        vm "docker exec '${SERVER}' tail -n 20 /var/log/openvpn.log" 2>/dev/null | sanitize >&2 || true
        die "openvpn server did not initialise (wait exit ${wrc})"
    fi

    vm "docker exec -d '${SERVER}' socat TCP-LISTEN:7,bind=${SERVER_TUN_IP},reuseaddr,fork EXEC:cat" \
        || die "cannot start TCP echo inside ${SERVER}"
    vm "i=0; until [ \"\$(docker exec '${SERVER}' sh -c 'echo self-check | socat -T2 - TCP:${SERVER_TUN_IP}:7' 2>/dev/null)\" = self-check ]; do
            i=\$((i + 1)); [ \$i -lt 25 ] || exit 1; sleep 0.2
        done" || die "TCP echo self-check on ${SERVER_TUN_IP}:7 failed inside ${SERVER}"

    {
        printf 'run_id=%q\n' "$RUN_ID"
        printf 'variant=%q\n' "$variant"
        printf 'vm_ip=%q\n' "$vm_ip"
        printf 'server_port=%q\n' "$server_port"
        printf 'image=%q\n' "$image"
        printf 'openvpn_version=%q\n' "$ovpn_version"
        printf 'network=%q\n' "$NET_NAME"
        printf 'network_subnets=%q\n' "$subnets"
        printf 'server_container=%q\n' "$SERVER"
    } > "$STATE_FILE"
    chmod 600 "$STATE_FILE"
    write_ovpn_env

    setup_ok=1
    echo "m2-fixture up: run=${RUN_ID} variant=${variant} image=${image} (${ovpn_version% x86_64*}) server=${SERVER} remote=$(format_endpoint "$vm_ip" "$server_port") bridge=${subnets% }"
    echo "m2-fixture: exports for Cargo tests (source ${OVPN_ENV_FILE}):"
    cat "$OVPN_ENV_FILE"
}

oracle_steps() {
    local mode="$1"
    local verb=3
    case "$variant" in
        compress-stub-v2) verb=4 ;;
        kat) verb=7 ;;
    esac
    vm "if docker container inspect '${ORACLE}' >/dev/null 2>&1; then exit 1; fi" \
        || die "oracle container ${ORACLE} already exists"
    vm "docker run -d --name '${ORACLE}' --label vpnrs.m2=1 --label '${RUN_LABEL}' --label vpnrs.m2.role=oracle --network '${network}' --cap-add NET_ADMIN --device /dev/net/tun '${image}' sleep infinity >/dev/null" \
        || die "cannot start oracle container ${ORACLE}"
    install_packages "$ORACLE" openvpn socat

    local conf="$RUN_DIR/oracle-client.conf"
    {
        echo "client"
        echo "dev tun"
        echo "proto udp"
        echo "remote ${vm_ip} ${server_port}"
        echo "nobind"
        echo "ca /etc/openvpn/pki/ca.crt"
        echo "cert /etc/openvpn/pki/oracle.crt"
        echo "key /etc/openvpn/pki/oracle.key"
        echo "remote-cert-tls server"
        echo "data-ciphers AES-256-GCM"
        echo "explicit-exit-notify 1"
        echo "verb ${verb}"
    } > "$conf"
    feed_file "$ORACLE" "$PKI_DIR/ca.crt" /etc/openvpn/pki/ca.crt
    feed_file "$ORACLE" "$PKI_DIR/oracle.crt" /etc/openvpn/pki/oracle.crt
    feed_file "$ORACLE" "$PKI_DIR/oracle.key" /etc/openvpn/pki/oracle.key
    feed_file "$ORACLE" "$conf" /etc/openvpn/client.conf

    vm "docker exec -d '${ORACLE}' openvpn --config /etc/openvpn/client.conf --writepid /run/openvpn.pid --log /var/log/openvpn.log" \
        || die "cannot start the oracle openvpn client"

    local wrc=0 pattern='Initialization Sequence Completed'
    [ "$mode" = "capture" ] && pattern='PUSH_REPLY'
    wait_for_log "$ORACLE" "$pattern" 150 || wrc=$?
    if [ "$mode" = "capture" ] && [ "$wrc" -eq 0 ]; then
        # Give the client a moment to apply (or refuse) the pushed options.
        sleep 2
    fi

    local raw="$RUN_DIR/oracle.log.tmp"
    (umask 077; vm "docker exec '${ORACLE}' cat /var/log/openvpn.log" > "$raw") \
        || die "cannot read the oracle log"
    (umask 077; sanitize < "$raw" > "$RUN_DIR/oracle.log")
    if [ "$variant" = "kat" ]; then
        mv -f "$raw" "$RUN_DIR/kat-oracle-verb7.log"
    else
        rm -f "$raw"
    fi
    if [ "$wrc" -ne 0 ]; then
        tail -n 20 "$RUN_DIR/oracle.log" >&2
        die "oracle client did not reach '${pattern}' (wait exit ${wrc})"
    fi

    # Received PUSH_REPLY, verbatim except for auth-token values.
    python3 -I -c '
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
m = re.findall(r"PUSH: Received control message: \x27(PUSH_REPLY,[^\x27]*)\x27", text)
if not m:
    sys.exit("no PUSH_REPLY found in the oracle log")
print(re.sub(r"(auth-token[ =]?)[^,]*", r"\1[REDACTED]", m[0]))
' "$RUN_DIR/oracle.log" > "$RUN_DIR/push-reply.txt" || die "cannot extract PUSH_REPLY"
    echo "oracle: PUSH_REPLY captured ($(wc -c < "$RUN_DIR/push-reply.txt") bytes)"

    if [ "$mode" = "strict" ]; then
        local marker reply
        marker="VPNRS-M2-ORACLE:${RUN_ID}:$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        reply="$(vm "docker exec '${ORACLE}' sh -c 'echo ${marker} | socat -T5 - TCP:${SERVER_TUN_IP}:7'")" \
            || die "oracle TCP echo to ${SERVER_TUN_IP}:7 failed"
        [ "$reply" = "$marker" ] || die "oracle echo mismatch (expected '${marker}', got '${reply}')"
        echo "oracle: tunnel echo via ${vm_ip}:${server_port} returned marker ${marker}"
        grep -E 'Data Channel: cipher|OPTIONS IMPORT|Initialization Sequence Completed' "$RUN_DIR/oracle.log" \
            | sed -E 's/^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} (us=[0-9]+ )?//' | sort -u | head -n 8 \
            | sed 's/^/oracle-log: /' || true
    fi

    if [ "$variant" = "kat" ]; then
        (umask 077; vm "docker exec '${SERVER}' cat /tmp/kat.pcap" > "$RUN_DIR/kat-server.pcap") \
            || die "cannot copy the known-answer packet capture"
        fetch_server_log || die "cannot fetch the verb-7 server log"
    fi
}

cmd_oracle() {
    local mode="${2:-strict}"
    case "$mode" in strict|capture) ;; *) die "oracle mode must be strict or capture" ;; esac
    load_state
    local rc=0
    ( oracle_steps "$mode" ) || rc=$?

    # The oracle never outlives its check: remove it and its key before anything else runs.
    vm "cid=\$(docker ps -a -q --filter 'label=${RUN_LABEL}' --filter 'label=vpnrs.m2.role=oracle'); if [ -n \"\$cid\" ]; then docker rm -f \$cid >/dev/null; fi; [ -z \"\$(docker ps -a -q --filter 'label=${RUN_LABEL}' --filter 'label=vpnrs.m2.role=oracle')\" ]" \
        || { echo "m2-fixture: oracle container ${ORACLE} could not be removed" >&2; rc=1; }
    check_tree_for_keys "$PKI_DIR/oracle.key" || rc=1
    rm -f "$PKI_DIR/oracle.key"
    [ "$rc" -eq 0 ] && echo "oracle: container removed; oracle key deleted"
    return "$rc"
}

cmd_probe() {
    load_state
    local rc=0
    python3 -I -c '
import os, socket, struct, sys

host, port = sys.argv[1], int(sys.argv[2])
P_CONTROL_HARD_RESET_CLIENT_V2, P_CONTROL_HARD_RESET_SERVER_V2 = 7, 8
session_id = os.urandom(8)
# opcode/key_id, session id, empty ack array, message id 0, no payload
packet = bytes([(P_CONTROL_HARD_RESET_CLIENT_V2 << 3) | 0]) + session_id + b"\x00" + struct.pack(">I", 0)
family = socket.AF_INET6 if ":" in host else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as s:
    s.settimeout(5.0)
    s.connect((host, port))
    s.send(packet)
    try:
        reply = s.recv(2048)
    except socket.timeout:
        sys.exit(f"no reply from {host}:{port} within 5 s")
if len(reply) < 14:
    sys.exit(f"reply too short ({len(reply)} bytes)")
opcode, key_id = reply[0] >> 3, reply[0] & 7
if opcode != P_CONTROL_HARD_RESET_SERVER_V2:
    sys.exit(f"unexpected opcode {opcode} (key_id {key_id}) in {len(reply)}-byte reply")
ack_len = reply[9]
echoed = ""
if ack_len >= 1 and len(reply) >= 10 + 4 * ack_len + 8:
    remote = reply[10 + 4 * ack_len:10 + 4 * ack_len + 8]
    if remote != session_id:
        sys.exit("HARD_RESET_SERVER_V2 does not acknowledge our session id")
    echoed = ", acknowledges our session id"
print(f"probe: HARD_RESET_SERVER_V2 (opcode 8, key_id {key_id}, {len(reply)} bytes, ack_len {ack_len}{echoed}) from {host}:{port}")
' "$vm_ip" "$server_port" || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "m2-fixture: LAB BLOCKER: runner->VM UDP path to ${vm_ip}:${server_port} did not answer a HARD_RESET_CLIENT_V2 (not a prototype failure)" >&2
        return 3
    fi
}

cmd_server_log() {
    load_state
    fetch_server_log || die "cannot fetch the server log from ${SERVER}"
    echo "m2-fixture: sanitized server log written to $RUN_DIR/server.log"
}

cmd_env() {
    [ -f "$OVPN_ENV_FILE" ] || die "no exports at $OVPN_ENV_FILE; run 'm2-fixture.sh up' first"
    cat "$OVPN_ENV_FILE"
}

cmd_down() {
    remove_owned_resources
    echo "m2-fixture down: run=${RUN_ID} removed; no owned containers, networks or local keys remain"
}

case "$cmd" in
    up) cmd_up ;;
    oracle) cmd_oracle "$@" ;;
    probe) cmd_probe ;;
    server-log) cmd_server_log ;;
    env) cmd_env ;;
    down) cmd_down ;;
    *)
        echo "usage: m2-fixture.sh <up [run-id]|oracle [strict|capture]|probe|server-log|env|down [run-id]>" >&2
        exit 2
        ;;
esac

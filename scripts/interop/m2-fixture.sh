#!/usr/bin/env bash
# Run-owned stock OpenVPN 2.6 server fixture on the shared Linux Docker test VM.
# Creates and deletes only containers and networks labelled with this run's
# vpnrs.m2.run label; refuses to start on any name or label conflict instead of
# deleting resources it does not own. Never changes the runner's network state.
#
# usage: m2-fixture.sh <up|oracle|probe|server-log|evidence|drop-soft-reset|env|down> [run-id]
#   up [run-id]        throwaway PKI + server; prints the run id and VPNRS_OVPN_* exports
#   oracle [mode]      stock openvpn client via the published VM port, then a TCP echo and
#                      the variant's own check; mode "strict" (default) or "capture"
#                      (PUSH_REPLY only); VPNRS_M2_RUN_ID required
#   probe              runner-side HARD_RESET_CLIENT_V2 -> HARD_RESET_SERVER_V2 check
#   server-log         writes the sanitized server log to $RUN_DIR/server.log
#   evidence <kind>    prints fixture-side counters: auth-count (verify-script runs),
#                      dns-stats (DNS responder JSON), blackhole-drops (dropped packets)
#   drop-soft-reset <on|off>
#                      (reneg, tran-window) drops the server's SOFT_RESET_V1 packets inside the server
#                      container, so the client never answers a server renegotiation
#   env                prints the VPNRS_OVPN_* exports for a running fixture
#   down [run-id]      removes everything labelled with the run and deletes local keys
#
# Variants (VPNRS_M2_VARIANT, default lab):
#   lab                the shared m2-server.conf
#   compress-stub-v2, kat, tls12
#                      PUSH_REPLY capture, verb-7 known-answer capture, TLS 1.2 cap
#   reneg              server reneg-sec 10, hand-window 5
#   tran-window        reneg with tran-window 30: a replaced key expires 30 s after the
#                      renegotiation that replaces it starts
#   reneg-client       server reneg-sec 0: only the client renegotiates
#   auth               auth-user-pass-verify via-file script (password from a run file)
#   auth-only          password only; neither client has a certificate or private key
#   auth-only-token    auth-only with auth-gen-token, reneg-sec 15, hand-window 6 (local only)
#   auth-token         auth plus auth-gen-token, reneg-sec 60, hand-window 25
#   tls-crypt, tls-auth
#                      a static key from `openvpn --genkey` (tls-auth key direction 0)
#   failover           a second published port with no listener (ICMP port unreachable)
#   failover-blackhole a second published port whose packets are dropped, no reply
#   dns                a DNS responder (m1-dns-peer.py) and a UDP echo on 10.208.0.1
#
# Environment: VPNRS_VM (except local auth-only or dns), VPNRS_DISPOSABLE_DOCKER=1
# (auth-only or dns on disposable native Linux Docker, no SSH or published ports), VPNRS_M2_RUN_ID, VPNRS_M2_RUN_DIR,
# VPNRS_M2_VARIANT (above), VPNRS_M2_IMAGE
# (default alpine:3.23, falls back to debian:trixie-slim when the pull fails),
# VPNRS_M2_FAIL_AFTER_STEP=pki|network|server|keys (failure injection for rollback tests).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
source "$here/m2-host.sh"

die() {
    echo "m2-fixture: $*" >&2
    exit 1
}

if [ "$(id -u)" -eq 0 ]; then
    die "refusing to run as root"
fi

m2_host "${VPNRS_M2_VARIANT:-lab}"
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
# Container ports behind the extra published port of the failover variants: nothing
# listens on the first; the second is dropped by an iptables rule in the server.
CLOSED_PORT=1195
BLACKHOLE_PORT=1196
AUTH_USER="vpnrs"
PROTO_ADDR="10.208.0.2/24"
DEFAULT_IMAGE="alpine:3.23"
FALLBACK_IMAGE="debian:trixie-slim"

is_certless() {
    [ "$1" = auth-only ] || [ "$1" = auth-only-token ]
}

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
        *:*) printf '[%s]::%s/udp' "$1" "$2" ;;
        *)   printf '%s::%s/udp' "$1" "$2" ;;
    esac
}

# Container port of the dead first remote of a failover variant; empty otherwise.
dead_container_port() {
    case "$1" in
        failover) echo "$CLOSED_PORT" ;;
        failover-blackhole) echo "$BLACKHOLE_PORT" ;;
    esac
}

# Published VM port of a container UDP port of the server.
published_port() {
    local out port
    out="$(vm "docker port '${SERVER}' $1/udp")" || die "cannot query published port $1/udp of ${SERVER}"
    port="$(printf '%s\n' "$out" | head -n1 | awk -F: '{ print $NF }')"
    case "$port" in
        ''|*[!0-9]*) die "cannot parse published UDP port from '${out}'" ;;
    esac
    printf '%s\n' "$port"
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
        # Static keys from `openvpn --genkey` carry '#' comment lines; PEM files armour lines.
        git -C "$REPO_ROOT" grep --untracked -q -F -f <(grep -v -e '-----' -e '^#' -e '^[[:space:]]*$' "$keyfile") || rc=$?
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
    if [ -f "$RUN_DIR/auth.txt" ]; then
        if check_tree_for_password; then
            echo "m2-fixture: leak-check PASS (no run password in the tree)"
        else
            rc=1
        fi
        rm -f "$RUN_DIR/auth.txt" || rc=1
    fi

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
        rem_keys="$(find "$RUN_DIR" \( -name '*.key' -o -name 'auth.txt' \) -print 2>/dev/null || true)"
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

# Fails if the run's user password appears in tracked or untracked (non-ignored) files.
check_tree_for_password() {
    local rc=0
    git -C "$REPO_ROOT" grep --untracked -q -F -f <(sed -n 2p "$RUN_DIR/auth.txt") || rc=$?
    if [ "$rc" -ne 1 ]; then
        echo "m2-fixture: the run password was found in the tree (git grep exit $rc)" >&2
        return 1
    fi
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
            # No client certificate can be used accidentally in the auth-only run.
            if is_certless "$variant" && [ "$name" != server ]; then
                continue
            fi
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
    if [ "$m2_local" = 1 ]; then image="$m2_local_image"; fi
    if vm "docker pull -q '${image}' >/dev/null"; then
        printf '%s\n' "$image"
        return 0
    fi
    [ "$m2_local" = 0 ] && [ -z "${VPNRS_M2_IMAGE:-}" ] || die "cannot pull ${image}"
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
    if is_certless "$variant"; then
        # Only this disposable variant authenticates clients by password alone.
        sed '/^remote-cert-tls client$/d' "$here/m2-server.conf" > "$out"
        printf 'verify-client-cert none\nusername-as-common-name\n' >> "$out"
    else
        cat "$here/m2-server.conf" > "$out"
    fi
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
        reneg)
            # reneg-sec must be at least twice hand-window (options.c).
            printf '# variant: reneg (server-started renegotiation every ~10 s)\nreneg-sec 10\nhand-window 5\n' >> "$out"
            ;;
        tran-window)
            # A replaced key lives 30 s after the renegotiation that replaces it starts.
            printf '# variant: tran-window (reneg with a 30 s lame-duck lifetime)\nreneg-sec 10\nhand-window 5\ntran-window 30\n' >> "$out"
            ;;
        reneg-client)
            printf '# variant: reneg-client (the server never starts a renegotiation)\nreneg-sec 0\n' >> "$out"
            ;;
        auth|auth-only|auth-only-token|auth-token)
            {
                printf '# variant: %s (username and password checked by a via-file script)\n' "$variant"
                printf 'script-security 2\nauth-user-pass-verify /etc/openvpn/auth.sh via-file\n'
                if [ "$variant" = auth-only-token ]; then
                    printf 'auth-gen-token\nreneg-sec 15\nhand-window 6\n'
                elif [ "$variant" = auth-token ]; then
                    # The token renewal period defaults to reneg-sec and must be at least
                    # twice hand-window, or the server refuses to start.
                    printf 'auth-gen-token\nreneg-sec 60\nhand-window 25\n'
                fi
            } >> "$out"
            ;;
        tls-crypt)
            # Renegotiations too, so wrapped control packets cross new key slots.
            printf '# variant: tls-crypt (v1, key from openvpn --genkey)\ntls-crypt /etc/openvpn/pki/static.key\nreneg-sec 10\nhand-window 5\n' >> "$out"
            ;;
        tls-auth)
            printf '# variant: tls-auth (key from openvpn --genkey; clients use direction 1)\ntls-auth /etc/openvpn/pki/static.key 0\nreneg-sec 10\nhand-window 5\n' >> "$out"
            ;;
        failover|failover-blackhole)
            printf '# variant: %s (a dead first remote on another published port)\n' "$variant" >> "$out"
            ;;
        dns)
            printf '# variant: dns (DNS responder and UDP echo on the pushed DNS address)\n' >> "$out"
            ;;
        *) die "unknown VPNRS_M2_VARIANT '$variant' (lab, compress-stub-v2, kat, tls12, reneg, tran-window, reneg-client, auth, auth-only, auth-only-token, auth-token, tls-crypt, tls-auth, failover, failover-blackhole, dns)" ;;
    esac
}

# The via-file verify script: logs each run's username, accepts the username and
# password of /etc/openvpn/auth-user, and gives the client a reason on refusal.
write_auth_script() {
    cat > "$1" <<'SCRIPT'
#!/bin/sh
u=$(sed -n 1p "$1")
p=$(sed -n 2p "$1")
echo "$u" >> /var/log/auth-verify.log
if [ "$u" = "$(sed -n 1p /etc/openvpn/auth-user)" ] && [ "$p" = "$(sed -n 2p /etc/openvpn/auth-user)" ]; then
    exit 0
fi
if [ -n "${auth_failed_reason_file:-}" ]; then
    echo "bad credentials" > "$auth_failed_reason_file"
fi
exit 1
SCRIPT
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
        if is_certless "$variant"; then
            echo 'unset VPNRS_OVPN_CERT VPNRS_OVPN_KEY'
        else
            printf 'export VPNRS_OVPN_CERT=%q\n' "$PKI_DIR/proto.crt"
            printf 'export VPNRS_OVPN_KEY=%q\n' "$PKI_DIR/proto.key"
        fi
        printf 'export VPNRS_OVPN_EXPECTED_ADDR=%q\n' "$PROTO_ADDR"
        printf 'export VPNRS_OVPN_SERVER_LOG=%q\n' "$RUN_DIR/server.log"
        printf 'export VPNRS_OVPN_SERVER_NAME=%q\n' "vpnrs-m2-server"
        printf 'export VPNRS_OVPN_VARIANT=%q\n' "$variant"
        if [ -f "$RUN_DIR/auth.txt" ]; then
            printf 'export VPNRS_OVPN_AUTH_FILE=%q\n' "$RUN_DIR/auth.txt"
        fi
        if [ -f "$PKI_DIR/static.key" ]; then
            printf 'export VPNRS_OVPN_STATIC_KEY=%q\n' "$PKI_DIR/static.key"
        fi
        if [ -n "${dead_port:-}" ]; then
            printf 'export VPNRS_OVPN_DEAD_REMOTE=%q\n' "$(format_endpoint "$vm_ip" "$dead_port")"
        fi
    } > "$OVPN_ENV_FILE"
    chmod 600 "$OVPN_ENV_FILE"
}

# Per-variant server state that must exist before openvpn starts.
setup_variant() {
    case "$1" in
        auth|auth-only|auth-only-token|auth-token)
            # In auth-only the username supplies the CCD name. The stock oracle
            # and Rust client use the same account sequentially, never concurrently.
            local user="$AUTH_USER"
            if is_certless "$1"; then user=vpnrs-proto; fi
            (
                umask 077
                printf '%s\n%s\n' "$user" "$(head -c 18 /dev/urandom | base64 | tr '+/' '-_')" \
                    > "$RUN_DIR/auth.txt"
            ) || die "cannot write the run password file"
            feed_file "$SERVER" "$RUN_DIR/auth.txt" /etc/openvpn/auth-user
            write_auth_script "$RUN_DIR/auth.sh"
            feed_file "$SERVER" "$RUN_DIR/auth.sh" /etc/openvpn/auth.sh
            rm -f "$RUN_DIR/auth.sh"
            vm "docker exec '${SERVER}' sh -c 'chmod 700 /etc/openvpn/auth.sh && : > /var/log/auth-verify.log'" \
                || die "cannot install the verify script inside ${SERVER}"
            ;;
        tls-crypt|tls-auth)
            vm "docker exec '${SERVER}' sh -c 'umask 077; openvpn --genkey secret /etc/openvpn/pki/static.key'" \
                || die "openvpn --genkey failed inside ${SERVER}"
            (umask 077; vm "docker exec '${SERVER}' cat /etc/openvpn/pki/static.key" > "$PKI_DIR/static.key") \
                || die "cannot copy the static key out of ${SERVER}"
            grep -q 'BEGIN OpenVPN Static key V1' "$PKI_DIR/static.key" || die "the generated static key is malformed"
            ;;
        failover-blackhole)
            vm "docker exec '${SERVER}' iptables -I INPUT -p udp --dport ${BLACKHOLE_PORT} -j DROP" \
                || die "cannot install the blackhole rule inside ${SERVER}"
            ;;
    esac
}

# DNS responder and UDP echo on the server's tunnel address, the pushed DNS server.
start_dns_services() {
    vm "docker exec -i '${SERVER}' sh -c 'cat > /usr/local/bin/m1-dns-peer.py && chmod 755 /usr/local/bin/m1-dns-peer.py'" \
        < "$here/m1-dns-peer.py" || die "cannot install the DNS responder inside ${SERVER}"
    vm "docker exec -d '${SERVER}' python3 /usr/local/bin/m1-dns-peer.py --bind ${SERVER_TUN_IP} --port 53 --stats-file /var/log/m2-dns-stats.json --service-name service.m2.test --service-ipv4 10.208.0.11 --service-ipv6 fd08::11 --tcp-name tcp.m2.test --tcp-ipv4 10.208.0.12 --noreply-name noreply.m2.test" \
        || die "cannot start the DNS responder inside ${SERVER}"
    # A forked socat UDP4-RECVFROM child keeps its peer and drops later datagrams, so
    # the UDP echo is a plain recvfrom/sendto loop.
    vm "docker exec -d '${SERVER}' python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"${SERVER_TUN_IP}\", 7)); [s.sendto(*s.recvfrom(65535)) for _ in iter(int, 1)]'" \
        || die "cannot start the UDP echo inside ${SERVER}"
    vm "i=0; until docker exec '${SERVER}' test -s /var/log/m2-dns-stats.json; do
            i=\$((i + 1)); [ \$i -lt 25 ] || exit 1; sleep 0.2
        done" || die "the DNS responder did not start inside ${SERVER}"
    vm "i=0; until [ \"\$(docker exec '${SERVER}' sh -c 'echo udp-self-check | socat -T2 - UDP4:${SERVER_TUN_IP}:7' 2>/dev/null)\" = udp-self-check ]; do
            i=\$((i + 1)); [ \$i -lt 25 ] || exit 1; sleep 0.2
        done" || die "UDP echo self-check on ${SERVER_TUN_IP}:7 failed inside ${SERVER}"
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
    if [ "$m2_local" = 0 ]; then
        vm_ip="$(resolve_vm_ip)"
        python3 -I -c '
import ipaddress, sys
if ipaddress.ip_address(sys.argv[1]) in ipaddress.ip_network(sys.argv[2]):
    sys.exit(1)
' "$vm_ip" "$TUN_NET" || die "VM address ${vm_ip} lies inside the tunnel subnet ${TUN_NET}"
    fi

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

    local dead_cport="" publish=""
    if [ "$m2_local" = 0 ]; then
        dead_cport="$(dead_container_port "$variant")"
        publish="-p '$(publish_spec "$vm_ip" 1194)'"
        [ -n "$dead_cport" ] && publish="$publish -p '$(publish_spec "$vm_ip" "$dead_cport")'"
    fi
    vm "docker run -d --name '${SERVER}' --label vpnrs.m2=1 --label '${RUN_LABEL}' --label vpnrs.m2.role=server --label 'vpnrs.m2.variant=${variant}' --network '${NET_NAME}' --cap-add NET_ADMIN --device /dev/net/tun ${publish} '${image}' sleep infinity >/dev/null" \
        || die "cannot start server container ${SERVER}"
    local server_port dead_port=""
    if [ "$m2_local" = 1 ]; then
        vm_ip="$(m2_direct_ip "$SERVER" "$NET_NAME")"
        server_port=1194
    else
        server_port="$(published_port 1194)"
        [ -n "$dead_cport" ] && dead_port="$(published_port "$dead_cport")"
    fi
    inject_failure server

    local pkgs="openvpn socat"
    case "$variant" in
        kat) pkgs="$pkgs tcpdump" ;;
        reneg|tran-window|failover-blackhole) pkgs="$pkgs iptables" ;;
        dns) pkgs="$pkgs python3" ;;
    esac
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
    setup_variant "$variant"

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
    [ "$variant" = dns ] && start_dns_services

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
        printf 'dead_port=%q\n' "$dead_port"
    } > "$STATE_FILE"
    chmod 600 "$STATE_FILE"
    write_ovpn_env

    setup_ok=1
    echo "m2-fixture up: run=${RUN_ID} variant=${variant} image=${image} (${ovpn_version% x86_64*}) server=${SERVER} remote=$(format_endpoint "$vm_ip" "$server_port")${dead_port:+ dead-remote=$(format_endpoint "$vm_ip" "$dead_port")} bridge=${subnets% }"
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
    # BusyBox includes nslookup; the digest-pinned Debian slim image does not.
    if [ "$variant" = dns ] && [ "$m2_local" = 1 ]; then
        install_packages "$ORACLE" openvpn socat bind9-dnsutils
    else
        install_packages "$ORACLE" openvpn socat
    fi

    local conf="$RUN_DIR/oracle-client.conf"
    {
        echo "client"
        echo "dev tun"
        echo "proto udp"
        if [ -n "${dead_port:-}" ]; then
            echo "remote ${vm_ip} ${dead_port}"
            echo "server-poll-timeout 5"
        fi
        echo "remote ${vm_ip} ${server_port}"
        echo "nobind"
        echo "ca /etc/openvpn/pki/ca.crt"
        if is_certless "$variant"; then
            echo "verify-x509-name vpnrs-m2-server name"
        else
            echo "cert /etc/openvpn/pki/oracle.crt"
            echo "key /etc/openvpn/pki/oracle.key"
        fi
        echo "remote-cert-tls server"
        echo "data-ciphers AES-256-GCM"
        echo "explicit-exit-notify 1"
        echo "verb ${verb}"
        case "$variant" in
            auth|auth-only|auth-only-token|auth-token) echo "auth-user-pass /etc/openvpn/auth.txt" ;;
            tls-crypt) echo "tls-crypt /etc/openvpn/pki/static.key" ;;
            tls-auth) echo "tls-auth /etc/openvpn/pki/static.key 1" ;;
            reneg-client) echo "reneg-sec 15" ;;
        esac
    } > "$conf"
    feed_file "$ORACLE" "$PKI_DIR/ca.crt" /etc/openvpn/pki/ca.crt
    if ! is_certless "$variant"; then
        feed_file "$ORACLE" "$PKI_DIR/oracle.crt" /etc/openvpn/pki/oracle.crt
        feed_file "$ORACLE" "$PKI_DIR/oracle.key" /etc/openvpn/pki/oracle.key
    fi
    feed_file "$ORACLE" "$conf" /etc/openvpn/client.conf
    if [ -f "$RUN_DIR/auth.txt" ]; then
        feed_file "$ORACLE" "$RUN_DIR/auth.txt" /etc/openvpn/auth.txt
    fi
    if [ -f "$PKI_DIR/static.key" ]; then
        feed_file "$ORACLE" "$PKI_DIR/static.key" /etc/openvpn/pki/static.key
    fi

    vm "docker exec -d '${ORACLE}' openvpn --config /etc/openvpn/client.conf --writepid /run/openvpn.pid --log /var/log/openvpn.log" \
        || die "cannot start the oracle openvpn client"

    local wrc=0 pattern='Initialization Sequence Completed'
    [ "$mode" = "capture" ] && pattern='PUSH_REPLY'
    wait_for_log "$ORACLE" "$pattern" 150 || wrc=$?
    if [ "$mode" = "capture" ] && [ "$wrc" -eq 0 ]; then
        # Give the client a moment to apply (or refuse) the pushed options.
        sleep 2
    fi

    fetch_oracle_log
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
        oracle_variant_check
    fi

    if [ "$variant" = "kat" ]; then
        (umask 077; vm "docker exec '${SERVER}' cat /tmp/kat.pcap" > "$RUN_DIR/kat-server.pcap") \
            || die "cannot copy the known-answer packet capture"
        fetch_server_log || die "cannot fetch the verb-7 server log"
    fi
}

# Copies the oracle's log to $RUN_DIR/oracle.log, sanitized; kat keeps the raw log too.
fetch_oracle_log() {
    local raw="$RUN_DIR/oracle.log.tmp"
    (umask 077; vm "docker exec '${ORACLE}' cat /var/log/openvpn.log" > "$raw") \
        || die "cannot read the oracle log"
    (umask 077; sanitize < "$raw" > "$RUN_DIR/oracle.log")
    if [ "$variant" = "kat" ]; then
        mv -f "$raw" "$RUN_DIR/kat-oracle-verb7.log"
    else
        rm -f "$raw"
    fi
}

oracle_log_count() {
    grep -cE "$1" "$RUN_DIR/oracle.log" || true
}

# One more TCP echo through the oracle's tunnel.
oracle_echo() {
    local marker reply
    marker="VPNRS-M2-ORACLE-$1:${RUN_ID}"
    reply="$(vm "docker exec '${ORACLE}' sh -c 'echo ${marker} | socat -T5 - TCP:${SERVER_TUN_IP}:7'")" \
        || die "oracle TCP echo ($1) failed"
    [ "$reply" = "$marker" ] || die "oracle echo ($1) mismatch"
}

# The stock client's view of what makes each variant different.
oracle_variant_check() {
    local n
    case "$variant" in
        reneg|tran-window)
            sleep 13
            oracle_echo after-reneg
            fetch_oracle_log
            n="$(oracle_log_count 'Control Channel: TLSv')"
            [ "$n" -ge 2 ] || die "oracle saw no server-started renegotiation within 13 s (${n} TLS handshakes)"
            echo "oracle-variant: ${variant} PASS (${n} TLS handshakes in 13 s, echo after renegotiation)"
            ;;
        reneg-client)
            sleep 18
            oracle_echo after-reneg
            fetch_oracle_log
            n="$(oracle_log_count 'Control Channel: TLSv')"
            [ "$n" -ge 2 ] || die "the oracle's own renegotiation did not complete (${n} TLS handshakes)"
            echo "oracle-variant: reneg-client PASS (${n} TLS handshakes with oracle reneg-sec 15, echo after renegotiation)"
            ;;
        auth|auth-only)
            n="$(evidence_value auth-count)"
            [ "$n" -ge 1 ] || die "the verify script did not run for the oracle"
            echo "oracle-variant: ${variant} PASS (verify script ran ${n} time(s))"
            ;;
        auth-token|auth-only-token)
            if [ "$variant" = auth-only-token ]; then
                [ "$(evidence_value auth-count)" -eq 1 ] || die "expected one oracle authentication"
            fi
            grep -q 'auth-token' "$RUN_DIR/push-reply.txt" || die "the server pushed no auth-token"
            echo "oracle-variant: ${variant} PASS (PUSH_REPLY carries auth-token)"
            ;;
        tls-crypt|tls-auth)
            echo "oracle-variant: ${variant} PASS (stock client connected with the generated static key)"
            ;;
        failover|failover-blackhole)
            python3 -I -c '
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
ports = re.findall(r"link remote: \[AF_INET\][0-9.]+:(\d+)", text)
dead, live = sys.argv[2], sys.argv[3]
if dead not in ports or live not in ports or ports.index(dead) > ports.index(live):
    sys.exit(f"expected the dead port {dead} before the live port {live}, saw {ports}")
' "$RUN_DIR/oracle.log" "$dead_port" "$server_port" || die "the oracle did not fail over"
            echo "oracle-variant: ${variant} PASS (dead remote tried first, then ${server_port})"
            ;;
        dns)
            local reply
            reply="$(vm "docker exec '${ORACLE}' sh -c 'echo oracle-udp | socat -T5 - UDP4:${SERVER_TUN_IP}:7'")" \
                || die "oracle UDP echo failed"
            [ "$reply" = oracle-udp ] || die "oracle UDP echo mismatch"
            reply="$(vm "docker exec '${ORACLE}' nslookup service.m2.test ${SERVER_TUN_IP}")" \
                || die "oracle DNS lookup through the tunnel failed"
            case "$reply" in
                *10.208.0.11*fd08::11*|*fd08::11*10.208.0.11*) ;;
                *) die "oracle DNS answer lacks the A or AAAA record" ;;
            esac
            echo "oracle-variant: dns PASS (UDP echo and A/AAAA answers through the tunnel)"
            ;;
    esac
}

# Fixture-side counters, read inside the server container.
evidence_value() {
    case "$1" in
        auth-count)
            vm "docker exec '${SERVER}' sh -c 'wc -l < /var/log/auth-verify.log'" | tr -d ' '
            ;;
        dns-stats)
            vm "docker exec '${SERVER}' cat /var/log/m2-dns-stats.json"
            ;;
        blackhole-drops)
            vm "docker exec '${SERVER}' iptables -L INPUT -v -n -x" \
                | awk -v p="dpt:${BLACKHOLE_PORT}" '$3 == "DROP" && index($0, p) { print $1; exit }'
            ;;
        *) die "evidence kind must be auth-count, dns-stats or blackhole-drops" ;;
    esac
}

cmd_evidence() {
    load_state
    local out
    out="$(evidence_value "${1:-}")" || die "cannot read evidence '${1:-}' from ${SERVER}"
    [ -n "$out" ] || die "no evidence '${1:-}' in ${SERVER}"
    printf '%s\n' "$out"
}

# Drops (on) or passes again (off) the server's P_CONTROL_SOFT_RESET_V1 packets (opcode
# 3 in the top five bits of the first UDP payload byte) on their way out of the server,
# so the client never sees, and never answers, a server-started renegotiation.
cmd_drop_soft_reset() {
    load_state
    case "$variant" in
        reneg|tran-window) ;;
        *) die "drop-soft-reset needs the reneg or tran-window variant" ;;
    esac
    local action
    case "${1:-}" in
        on) action="-I" ;;
        off) action="-D" ;;
        *) die "drop-soft-reset takes on or off" ;;
    esac
    vm "docker exec '${SERVER}' iptables ${action} OUTPUT -p udp --sport 1194 -m u32 --u32 '0>>22&0x3C@8>>24&0xF8=0x18' -j DROP" \
        || die "cannot change the soft-reset drop rule in ${SERVER}"
    echo "m2-fixture: server SOFT_RESET_V1 drop ${1}"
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
    evidence) cmd_evidence "${2:-}" ;;
    drop-soft-reset) cmd_drop_soft_reset "${2:-}" ;;
    env) cmd_env ;;
    down) cmd_down ;;
    *)
        echo "usage: m2-fixture.sh <up [run-id]|oracle [strict|capture]|probe|server-log|evidence <kind>|drop-soft-reset <on|off>|env|down [run-id]>" >&2
        exit 2
        ;;
esac

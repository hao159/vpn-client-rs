#!/usr/bin/env bash
# Run-owned stock strongSwan 6.0.1 IKEv2 gateway fixture on the shared Linux Docker test VM.
# ESP runs in userspace (kernel-libipsec over the container's TUN device), and every
# container runs under m3-seccomp.json, which blocks XFRM netlink and PF_KEY sockets so
# no IPsec kernel module can be autoloaded on the VM. Creates and deletes only
# containers and networks labelled with this run's vpnrs.m3.run label; refuses to start
# on any name or label conflict. Never changes the runner's network state.
#
# usage: m3-fixture.sh <up|oracle|probe|server-log|sas <eap-id>|ipsec0|env|down> [run-id]
#   up [run-id]     throwaway PKI, EAP passwords and gateway; prints VPNRS_IPSEC_* exports
#   oracle          stock strongSwan client through the published VM port, TCP echo,
#                   userspace-ESP proof; in the kat variant also writes kat.txt
#   probe           runner-side IKE_SA_INIT reachability probe
#   server-log      writes the sanitized gateway log to $RUN_DIR/server.log
#   sas <eap-id>    prints the number of gateway IKE SAs for that remote identity
#   ipsec0          prints the gateway's ipsec0 rx+tx packet count (userspace ESP)
#   env             prints the VPNRS_IPSEC_* exports for a running fixture
#   down [run-id]   leak check, then removes everything labelled with the run and deletes
#                   local keys, passwords and raw logs
#
# Environment: VPNRS_VM (required), VPNRS_M3_RUN_ID, VPNRS_M3_RUN_DIR,
# VPNRS_M3_VARIANT=lab|kat|retry (default lab),
# VPNRS_M3_FAIL_AFTER_STEP=pki|network|gateway|secrets (failure injection for rollback tests).
#
# m3-seccomp.json is Docker's default profile (moby/profiles a0fa70805f74,
# seccomp/default.json) without the AF_KEY socket rule and with AF_NETLINK
# allowed only when the protocol is not NETLINK_XFRM.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
source "$here/env.sh"
FX_TAG="m3-fixture"
REPO_ROOT="$(git rev-parse --show-toplevel)"
source "$here/lib-fixture.sh"

fx_refuse_root
cmd="${1:-}"

case "$cmd" in
    up|down)
        if [ -n "${2:-}" ]; then
            VPNRS_M3_RUN_ID="$2"
        fi
        ;;
esac
if [ -z "${VPNRS_M3_RUN_ID:-}" ]; then
    [ "$cmd" = "up" ] || fx_die "set VPNRS_M3_RUN_ID (or pass the run id to up/down)"
    VPNRS_M3_RUN_ID="m3-$(date -u +%Y%m%d%H%M%S)-$(fx_rand_hex 4)"
fi
fx_check_run_id "$VPNRS_M3_RUN_ID"

RUN_ID="$VPNRS_M3_RUN_ID"
RUN_DIR="${VPNRS_M3_RUN_DIR:-$REPO_ROOT/target/interop-m3/$RUN_ID}"
PKI_DIR="$RUN_DIR/pki"
STATE_FILE="$RUN_DIR/fixture-state.sh"
EXPORTS_FILE="$RUN_DIR/ipsec-exports.sh"
SECRETS_LIST="$RUN_DIR/secret-values.txt"
KAT_FILE="$RUN_DIR/kat.txt"
KAT_FIXTURE_PATH="crates/vpn-ipsec/tests/fixtures/kat-strongswan-6.0.1.txt"
NET_NAME="vpnrs-m3-${RUN_ID}-net"
GATEWAY="vpnrs-m3-${RUN_ID}-gw"
ORACLE="vpnrs-m3-${RUN_ID}-oracle"
RUN_LABEL="vpnrs.m3.run=${RUN_ID}"
TUN_NET="10.209.0.0/24"
GW_INNER_IP="10.209.0.1"
GW_ID="vpnrs-m3-gw.test"
USERS=(proto oracle retry)
IMAGE="debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
PACKAGES="strongswan-charon strongswan-swanctl libcharon-extra-plugins libcharon-extauth-plugins socat iproute2"
REQUIRED_PLUGINS="eap-mschapv2 eap-identity kernel-libipsec kernel-netlink openssl"
RETRY_IKE_PROPOSALS="aes256gcm16-prfsha256-prfsha384-ecp384-x25519"
MODULE_RE='^(xfrm[a-z_0-9]*|esp4|esp6|ah4|ah6|af_key|ipcomp|ipcomp6|xfrm4_tunnel|xfrm6_tunnel|ip_vti|ip6_vti) '

eap_id() { printf 'vpnrs-%s@vpnrs-m3.test' "$1"; }
pass_file() { printf '%s/eap-%s.pass' "$RUN_DIR" "$1"; }
user_addr() {
    case "$1" in
        proto) echo 10.209.0.2 ;;
        oracle) echo 10.209.0.3 ;;
        retry) echo 10.209.0.4 ;;
    esac
}

load_state() {
    [ -f "$STATE_FILE" ] || fx_die "no fixture state at $STATE_FILE; run 'm3-fixture.sh up' first"
    # shellcheck disable=SC1090
    source "$STATE_FILE"
}

inject_failure() {
    if [ "${VPNRS_M3_FAIL_AFTER_STEP:-}" = "$1" ]; then
        fx_die "injected failure after step '$1'"
    fi
}

sanitize() {
    [ -f "$SECRETS_LIST" ] || : > "$SECRETS_LIST"
    python3 -I "$here/m3-kat-check.py" sanitize "$SECRETS_LIST"
}

# Records the IPsec-related kernel modules loaded on the VM: module_checkpoint <name>.
module_checkpoint() {
    local mods
    mods="$(vm "cat /proc/modules")" && [ -n "$mods" ] || fx_die "cannot read /proc/modules on the VM"
    # grep exits 1 when no IPsec module is loaded, which is a valid result.
    (umask 077; printf '%s\n' "$mods" | { grep -E "$MODULE_RE" || true; } | cut -d' ' -f1 | sort > "$RUN_DIR/modules-$1.txt")
}

# Fails if the IPsec module set changed between two checkpoints.
compare_modules() {
    if ! diff -u "$RUN_DIR/modules-$1.txt" "$RUN_DIR/modules-$2.txt" > "$RUN_DIR/modules-$1-$2.diff"; then
        echo "${FX_TAG}: IPsec kernel modules changed on the VM between '$1' and '$2' (see modules-$1-$2.diff)" >&2
        return 1
    fi
}

render_strongswan_conf() {
    local out="$1" levels="$2" charon_extra="$3"
    python3 -I -c '
import sys
tpl = open(sys.argv[1]).read()
sys.stdout.write(tpl.replace("@LOG_LEVELS@", sys.argv[2]).replace("@CHARON_EXTRA@", sys.argv[3]))
' "$here/m3-strongswan.conf" "$levels" "$charon_extra" > "$out"
}

# Starts charon in a container, waits for vici and loads the swanctl configuration.
start_charon() {
    local cname="$1"
    vm "docker exec -d '${cname}' /usr/lib/ipsec/charon" || fx_die "cannot start charon in ${cname}"
    vm "i=0; until docker exec '${cname}' test -S /var/run/charon.vici; do
            i=\$((i + 1)); [ \$i -lt 50 ] || exit 1; sleep 0.2
        done" || fx_die "charon in ${cname} did not open its vici socket"
    vm "docker exec '${cname}' swanctl --load-all --noprompt" > "$RUN_DIR/${cname##*-}-load.txt" 2>&1 \
        || { sanitize < "$RUN_DIR/${cname##*-}-load.txt" >&2; fx_die "swanctl --load-all failed in ${cname}"; }
}

# Checks plugin packaging and the userspace data plane inside a container.
check_plugins() {
    local cname="$1" p
    for p in $REQUIRED_PLUGINS; do
        vm "docker exec '${cname}' test -f /usr/lib/ipsec/plugins/libstrongswan-${p}.so" \
            || fx_die "plugin ${p} is not installed in ${cname}"
    done
}

check_charon_backend() {
    local cname="$1" loaded xfrm
    wait_for_log "$cname" /var/log/charon.log 'loaded plugins: ' 50 || fx_die "charon in ${cname} logged no plugin list"
    loaded="$(vm "docker exec '${cname}' grep -m1 'loaded plugins: ' /var/log/charon.log")"
    case "$loaded" in
        *" kernel-libipsec "*"kernel-netlink "*) ;;
        *) fx_die "charon in ${cname} did not load kernel-libipsec ahead of kernel-netlink: ${loaded}" ;;
    esac
    case "$loaded" in
        *" eap-mschapv2"*) ;;
        *) fx_die "charon in ${cname} did not load eap-mschapv2" ;;
    esac
    vm "docker exec '${cname}' grep -q 'created TUN device: ipsec0' /var/log/charon.log" \
        || fx_die "charon in ${cname} created no libipsec TUN device"
    vm "docker exec '${cname}' grep -q 'providers loaded by OpenSSL: legacy' /var/log/charon.log" \
        || fx_die "OpenSSL legacy provider (MD4, DES for EAP-MSCHAPv2) not loaded in ${cname}"
    xfrm="$(vm "docker exec '${cname}' ip xfrm state 2>&1" || true)"
    case "$xfrm" in
        *"Operation not permitted"*) ;;
        *) fx_die "XFRM netlink is reachable in ${cname} (seccomp profile not effective): ${xfrm}" ;;
    esac
    printf '%s\n' "${loaded#*\] }" > "$RUN_DIR/${cname##*-}-plugins.txt"
}

ipsec0_packets() {
    vm "docker exec '$1' sh -c 'echo \$(( \$(cat /sys/class/net/ipsec0/statistics/rx_packets) + \$(cat /sys/class/net/ipsec0/statistics/tx_packets) ))'"
}

generate_pki() {
    [ ! -e "$PKI_DIR" ] || fx_die "PKI directory $PKI_DIR already exists; refusing to reuse keys"
    command -v openssl >/dev/null 2>&1 || fx_die "openssl is required on the runner"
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
            -subj "/CN=vpnrs-m3-ca-${RUN_ID}" -keyout ca.key -out ca.crt 2>/dev/null
        printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,1.3.6.1.5.5.7.3.17\nsubjectAltName=DNS:%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
            "$GW_ID" > gw.ext
        openssl req -config req.cnf -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
            -subj "/CN=${GW_ID}" -keyout gw.key -out gw.csr 2>/dev/null
        serial="0x$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' | sed 's/^./1/')"
        openssl x509 -req -in gw.csr -CA ca.crt -CAkey ca.key -set_serial "$serial" \
            -days 2 -extfile gw.ext -out gw.crt 2>/dev/null
        openssl verify -CAfile ca.crt gw.crt >/dev/null
        rm -f ca.key gw.csr gw.ext req.cnf
        chmod 600 gw.key
        chmod 644 ./*.crt
    ) || fx_die "PKI generation failed"
    [ ! -e "$PKI_DIR/ca.key" ] || fx_die "ca.key still present after signing"
    grep -v -- '-----' "$PKI_DIR/gw.key" >> "$SECRETS_LIST"
}

generate_passwords() {
    local u pw
    for u in "${USERS[@]}"; do
        pw="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)"
        [ "${#pw}" -eq 24 ] || fx_die "password generation failed"
        (umask 077; printf '%s' "$pw" > "$(pass_file "$u")")
        printf '%s\n' "$pw" >> "$SECRETS_LIST"
    done
}

# Writes the swanctl secrets section for the given users to a 0600 file.
write_secrets_conf() {
    local out="$1" u
    shift
    (
        umask 077
        echo "secrets {"
        for u in "$@"; do
            printf '    eap-%s {\n        id = %s\n        secret = "%s"\n    }\n' "$u" "$(eap_id "$u")" "$(cat "$(pass_file "$u")")"
        done
        echo "}"
    ) > "$out"
}

fetch_server_log() {
    mkdir -p "$RUN_DIR"
    local tmp="$RUN_DIR/server-raw.log"
    (umask 077; vm "docker exec '${GATEWAY}' cat /var/log/charon.log" > "$tmp") || {
        rm -f "$tmp"
        return 1
    }
    (umask 077; sanitize < "$tmp" > "$RUN_DIR/server.log")
    python3 -I "$here/m3-kat-check.py" assert-clean "$RUN_DIR/server.log" || {
        rm -f "$tmp" "$RUN_DIR/server.log"
        return 1
    }
    if [ "${variant:-lab}" != "kat" ]; then
        rm -f "$tmp"
    fi
}

write_exports() {
    local user=proto
    [ "$variant" = "retry" ] && user=retry
    {
        printf 'export VPNRS_IPSEC_RUN_ID=%q\n' "$RUN_ID"
        printf 'export VPNRS_IPSEC_GATEWAY=%q\n' "$(format_endpoint "$vm_ip" "$gw_port")"
        printf 'export VPNRS_IPSEC_CA=%q\n' "$PKI_DIR/ca.crt"
        printf 'export VPNRS_IPSEC_GATEWAY_ID=%q\n' "$GW_ID"
        printf 'export VPNRS_IPSEC_EAP_ID=%q\n' "$(eap_id "$user")"
        printf 'export VPNRS_IPSEC_PASSWORD_FILE=%q\n' "$(pass_file "$user")"
        printf 'export VPNRS_IPSEC_EXPECTED_ADDR=%q\n' "$(user_addr "$user")/32"
        printf 'export VPNRS_IPSEC_MARKER=%q\n' "VPNRS-M3:${RUN_ID}:$(fx_rand_hex 6)"
        printf 'export VPNRS_IPSEC_SERVER_LOG=%q\n' "$RUN_DIR/server.log"
    } > "$EXPORTS_FILE"
    chmod 600 "$EXPORTS_FILE"
}

remove_owned_resources() {
    local rc=0

    if [ -f "$STATE_FILE" ]; then
        # shellcheck disable=SC1090
        source "$STATE_FILE" || true
        local running
        running="$(vm "docker ps -q --filter 'label=${RUN_LABEL}' --filter 'name=^/${GATEWAY}\$'" 2>/dev/null || true)"
        if [ -n "$running" ]; then
            fetch_server_log || echo "${FX_TAG}: could not fetch the gateway log before teardown" >&2
        fi
    fi

    # Passwords and key bodies are allowed nowhere; KAT values only in the schema-checked fixture.
    if check_tree_for_values "$SECRETS_LIST"; then
        echo "${FX_TAG}: leak-check PASS (no run password or key material in the tree)"
    else
        rc=1
    fi
    if [ -f "$KAT_FILE" ]; then
        local kat_values="$RUN_DIR/kat-values.txt"
        python3 -I "$here/m3-kat-check.py" values "$KAT_FILE" > "$kat_values" || rc=1
        if [ -f "$REPO_ROOT/$KAT_FIXTURE_PATH" ]; then
            python3 -I "$here/m3-kat-check.py" check "$REPO_ROOT/$KAT_FIXTURE_PATH" >/dev/null || rc=1
        fi
        check_tree_for_values "$kat_values" "$KAT_FIXTURE_PATH" || rc=1
        if [ -f "$RUN_DIR/server.log" ] && grep -q -F -f "$kat_values" "$RUN_DIR/server.log"; then
            echo "${FX_TAG}: KAT values present in the sanitized gateway log" >&2
            rc=1
        fi
        rm -f "$kat_values"
    fi

    rm -f "$PKI_DIR"/*.key "$RUN_DIR"/eap-*.pass "$RUN_DIR"/*secrets*.conf "$RUN_DIR/server-raw.log" "$SECRETS_LIST" 2>/dev/null || rc=1
    remove_labelled_resources || rc=1
    if [ -f "$RUN_DIR/modules-before.txt" ]; then
        module_checkpoint after-down
        compare_modules before after-down || rc=1
    fi

    local rem_local=""
    if [ -d "$RUN_DIR" ]; then
        rem_local="$(find "$RUN_DIR" \( -name '*.key' -o -name '*.pass' -o -name 'server-raw.log' -o -name '*secrets*.conf' -o -name 'secret-values.txt' \) -print 2>/dev/null || true)"
    fi
    mkdir -p "$RUN_DIR" 2>/dev/null || true
    {
        echo "run_id=${RUN_ID}"
        echo "owned_network=${NET_NAME}"
        echo "owned_containers=${GATEWAY},${ORACLE}"
        echo "remaining_containers=${REMAINING_CONTAINERS:-unknown}"
        echo "remaining_networks=${REMAINING_NETWORKS:-unknown}"
        echo "remaining_local_secrets=${rem_local:-none}"
    } > "$RUN_DIR/cleanup-report.txt" 2>/dev/null || true
    if [ -n "$rem_local" ]; then
        echo "${FX_TAG}: local secrets remain after teardown: ${rem_local}" >&2
        rc=1
    fi
    if [ "$rc" -eq 0 ]; then
        rm -f "$RUN_DIR/.owned-created" "$STATE_FILE" "$EXPORTS_FILE" 2>/dev/null || true
    fi
    return "$rc"
}

cmd_up() {
    variant="${VPNRS_M3_VARIANT:-lab}"
    case "$variant" in lab|kat|retry) ;; *) fx_die "unknown VPNRS_M3_VARIANT '$variant' (lab, kat, retry)" ;; esac
    created_any=0
    setup_ok=0
    on_exit() {
        local rc=$?
        if [ "${setup_ok:-0}" -eq 0 ] && [ "${created_any:-0}" -eq 1 ]; then
            echo "${FX_TAG}: setup failed (rc=${rc}); rolling back run ${RUN_ID}" >&2
            remove_owned_resources || echo "${FX_TAG}: rollback encountered errors" >&2
        fi
        exit "$rc"
    }
    trap on_exit EXIT
    trap 'exit 130' INT TERM HUP

    vm "docker info >/dev/null 2>&1" || fx_die "docker daemon unreachable on VM (or VM unreachable)"
    vm "test -c /dev/net/tun" || fx_die "/dev/net/tun missing on VM"
    local docker_security
    docker_security="$(vm "docker info --format '{{.SecurityOptions}}'")" || fx_die "cannot read docker security options"
    case "$docker_security" in
        *rootless*) fx_die "the VM's Docker daemon is rootless; the M3 lab expects a rootful daemon (${docker_security})" ;;
    esac

    vm_ip="$(resolve_vm_ip)"
    python3 -I -c '
import ipaddress, sys
if ipaddress.ip_address(sys.argv[1]) in ipaddress.ip_network(sys.argv[2]):
    sys.exit(1)
' "$vm_ip" "$TUN_NET" || fx_die "VM address ${vm_ip} lies inside the tunnel subnet ${TUN_NET}"

    check_no_conflicts "$NET_NAME" "$GATEWAY" "$ORACLE"

    mkdir -p "$RUN_DIR"
    chmod 700 "$RUN_DIR"
    [ ! -e "$RUN_DIR/.owned-created" ] || fx_die "run directory already holds a live fixture; run 'down' first"
    module_checkpoint before

    created_any=1
    : > "$RUN_DIR/.owned-created"
    (umask 077; : > "$SECRETS_LIST")
    generate_pki
    generate_passwords
    inject_failure pki

    vm "docker network create --driver bridge --label vpnrs.m3=1 --label '${RUN_LABEL}' --label vpnrs.m3.role=network '${NET_NAME}' >/dev/null" \
        || fx_die "cannot create run-owned docker bridge ${NET_NAME}"
    local subnets
    subnets="$(vm "docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' '${NET_NAME}'")" \
        || fx_die "cannot inspect ${NET_NAME}"
    python3 -I -c '
import ipaddress, sys
tun = ipaddress.ip_network(sys.argv[1])
for s in sys.argv[2].split():
    n = ipaddress.ip_network(s, strict=False)
    if n.version == tun.version and n.overlaps(tun):
        sys.exit(f"docker bridge subnet {n} overlaps tunnel subnet {tun}")
' "$TUN_NET" "$subnets" || fx_die "run bridge subnet collides with the tunnel subnet"
    inject_failure network

    vm "docker run -d --name '${GATEWAY}' --label vpnrs.m3=1 --label '${RUN_LABEL}' --label vpnrs.m3.role=gateway --label 'vpnrs.m3.variant=${variant}' --network '${NET_NAME}' --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.conf.all.rp_filter=2 --security-opt seccomp=/dev/stdin -p '$(publish_spec "$vm_ip" 4500/udp)' '${IMAGE}' sleep infinity >/dev/null" \
        < "$here/m3-seccomp.json" || fx_die "cannot start gateway container ${GATEWAY}"
    gw_port="$(published_port "$GATEWAY" 4500/udp)"
    inject_failure gateway

    apt_install "$GATEWAY" "$PACKAGES"
    check_plugins "$GATEWAY"
    local sw_version
    sw_version="$(vm "docker exec '${GATEWAY}' dpkg-query -W -f '\${Version}' strongswan-charon")" || fx_die "cannot read the strongSwan version"
    case "$sw_version" in
        6.0.1-*) ;;
        *) fx_die "gateway image does not provide strongSwan 6.0.1 (got '${sw_version}')" ;;
    esac

    local levels="            ike = 2\n            cfg = 2\n            chd = 2\n            net = 1\n            knl = 1"
    local charon_extra="" ike_proposals="default"
    case "$variant" in
        kat) levels="            ike = 4\n            cfg = 2\n            chd = 4\n            enc = 3\n            net = 3\n            knl = 1" ;;
        # cookie_threshold counts half-open IKE SAs (receiver.c), so the first request on
        # an idle gateway never draws a COOKIE. up leaves one half-open SA from a probe,
        # kept for half_open_timeout, so the client's first IKE_SA_INIT does.
        retry)
            charon_extra="    cookie_threshold = 1\n    half_open_timeout = 600"
            ike_proposals="$RETRY_IKE_PROPOSALS"
            ;;
    esac
    render_strongswan_conf "$RUN_DIR/gw-strongswan.conf" "$(printf '%b' "$levels")" "$(printf '%b' "$charon_extra")"
    write_secrets_conf "$RUN_DIR/gw-secrets.conf" "${USERS[@]}"
    feed_file "$GATEWAY" "$RUN_DIR/gw-strongswan.conf" /etc/strongswan.conf
    sed "s/@IKE_PROPOSALS@/${ike_proposals}/" "$here/m3-swanctl.conf" > "$RUN_DIR/gw-swanctl.conf"
    feed_file "$GATEWAY" "$RUN_DIR/gw-swanctl.conf" /etc/swanctl/swanctl.conf
    feed_file "$GATEWAY" "$PKI_DIR/ca.crt" /etc/swanctl/x509ca/ca.crt
    feed_file "$GATEWAY" "$PKI_DIR/gw.crt" /etc/swanctl/x509/gw.crt
    feed_file "$GATEWAY" "$PKI_DIR/gw.key" /etc/swanctl/private/gw.key
    feed_file "$GATEWAY" "$RUN_DIR/gw-secrets.conf" /etc/swanctl/conf.d/secrets.conf
    rm -f "$RUN_DIR/gw-secrets.conf"
    check_tree_for_values "$SECRETS_LIST" || fx_die "run secret material found in tree"
    rm -f "$PKI_DIR/gw.key"
    inject_failure secrets

    vm "docker exec '${GATEWAY}' ip addr add ${GW_INNER_IP}/32 dev lo" || fx_die "cannot add ${GW_INNER_IP} inside ${GATEWAY}"
    start_charon "$GATEWAY"
    check_charon_backend "$GATEWAY"
    module_checkpoint after-start
    compare_modules before after-start || fx_die "starting charon changed the VM's IPsec modules"

    vm "docker exec -d '${GATEWAY}' socat TCP-LISTEN:7,bind=${GW_INNER_IP},reuseaddr,fork EXEC:cat" \
        || fx_die "cannot start TCP echo inside ${GATEWAY}"
    vm "i=0; until [ \"\$(docker exec '${GATEWAY}' sh -c 'echo self-check | socat -T2 - TCP:${GW_INNER_IP}:7' 2>/dev/null)\" = self-check ]; do
            i=\$((i + 1)); [ \$i -lt 25 ] || exit 1; sleep 0.2
        done" || fx_die "TCP echo self-check on ${GW_INNER_IP}:7 failed inside ${GATEWAY}"

    {
        printf 'run_id=%q\n' "$RUN_ID"
        printf 'variant=%q\n' "$variant"
        printf 'vm_ip=%q\n' "$vm_ip"
        printf 'gw_port=%q\n' "$gw_port"
        printf 'image=%q\n' "$IMAGE"
        printf 'strongswan_version=%q\n' "$sw_version"
        printf 'docker_security=%q\n' "$docker_security"
        printf 'network=%q\n' "$NET_NAME"
        printf 'network_subnets=%q\n' "$subnets"
        printf 'gateway_plugins=%q\n' "$(cat "$RUN_DIR/gw-plugins.txt")"
    } > "$STATE_FILE"
    chmod 600 "$STATE_FILE"
    write_exports

    if [ "$variant" = "retry" ]; then
        local first second
        first="$(ike_probe)" || fx_die "retry variant: priming probe got no answer"
        second="$(ike_probe)" || fx_die "retry variant: cookie check probe got no answer"
        case "$second" in
            *"(COOKIE,"*) echo "m3-fixture: retry variant: cookie mode on (priming probe: ${first#probe: }; next request drew a COOKIE)" ;;
            *) fx_die "retry variant: gateway did not demand a COOKIE after priming (${second})" ;;
        esac
    fi

    setup_ok=1
    echo "m3-fixture up: run=${RUN_ID} variant=${variant} strongSwan=${sw_version} gateway=${GATEWAY} remote=$(format_endpoint "$vm_ip" "$gw_port") bridge=${subnets% }"
    echo "m3-fixture: IPsec modules on the VM: $(tr '\n' ' ' < "$RUN_DIR/modules-before.txt")(unchanged by charon start)"
    echo "m3-fixture: exports for Cargo tests (source ${EXPORTS_FILE}):"
    cat "$EXPORTS_FILE"
}

oracle_steps() {
    vm "if docker container inspect '${ORACLE}' >/dev/null 2>&1; then exit 1; fi" \
        || fx_die "oracle container ${ORACLE} already exists"
    # shellcheck disable=SC2154 # network comes from the state file
    vm "docker run -d --name '${ORACLE}' --label vpnrs.m3=1 --label '${RUN_LABEL}' --label vpnrs.m3.role=oracle --network '${network}' --cap-add NET_ADMIN --device /dev/net/tun --security-opt seccomp=/dev/stdin '${IMAGE}' sleep infinity >/dev/null" \
        < "$here/m3-seccomp.json" || fx_die "cannot start oracle container ${ORACLE}"
    apt_install "$ORACLE" "$PACKAGES"
    check_plugins "$ORACLE"

    local proposals="default" esp="default"
    if [ "$variant" = "kat" ]; then
        proposals="aes256gcm16-prfsha256-ecp256"
        esp="aes256gcm16"
    fi
    local conf="$RUN_DIR/oracle-swanctl.conf" oid
    oid="$(eap_id oracle)"
    cat > "$conf" <<EOF
connections {
    oracle {
        version = 2
        remote_addrs = ${vm_ip}
        remote_port = ${gw_port}
        local_port = 4500
        encap = yes
        vips = 0.0.0.0
        proposals = ${proposals}
        local {
            auth = eap-mschapv2
            id = ${oid}
            eap_id = ${oid}
        }
        remote {
            auth = pubkey
            id = ${GW_ID}
        }
        children {
            net {
                remote_ts = ${GW_INNER_IP}/32
                esp_proposals = ${esp}
            }
        }
    }
}
include conf.d/*.conf
EOF
    render_strongswan_conf "$RUN_DIR/oracle-strongswan.conf" "$(printf '            ike = 2\n            cfg = 2\n            chd = 2')" "" \
        || fx_die "cannot render the oracle's strongswan.conf"
    write_secrets_conf "$RUN_DIR/oracle-secrets.conf" oracle
    feed_file "$ORACLE" "$RUN_DIR/oracle-strongswan.conf" /etc/strongswan.conf
    feed_file "$ORACLE" "$conf" /etc/swanctl/swanctl.conf
    feed_file "$ORACLE" "$PKI_DIR/ca.crt" /etc/swanctl/x509ca/ca.crt
    feed_file "$ORACLE" "$RUN_DIR/oracle-secrets.conf" /etc/swanctl/conf.d/secrets.conf
    rm -f "$RUN_DIR/oracle-secrets.conf"
    start_charon "$ORACLE"
    check_charon_backend "$ORACLE"

    local rc=0
    vm "docker exec '${ORACLE}' swanctl --initiate --ike oracle --child net --timeout 20" > "$RUN_DIR/oracle-initiate.txt" 2>&1 || rc=$?
    (umask 077; vm "docker exec '${ORACLE}' cat /var/log/charon.log" | sanitize > "$RUN_DIR/oracle.log") || true
    if [ "$rc" -ne 0 ]; then
        sanitize < "$RUN_DIR/oracle-initiate.txt" | tail -n 25 >&2
        fx_die "oracle swanctl --initiate failed (exit ${rc})"
    fi
    vm "docker exec '${ORACLE}' swanctl --list-sas" > "$RUN_DIR/oracle-sas.txt" || fx_die "cannot list the oracle's SAs"
    wait_for_log "$GATEWAY" /var/log/charon.log "CHILD_SA net\\{[0-9]+\\} established" 50 \
        || fx_die "gateway log shows no established CHILD_SA"
    vm "docker exec '${GATEWAY}' grep -qE \"IKE_SA rw-oracle\\[[0-9]+\\] established\" /var/log/charon.log" \
        || fx_die "the oracle was not served by connection rw-oracle"
    local oracle_addr
    oracle_addr="$(user_addr oracle)"
    local oracle_ips
    oracle_ips="$(vm "docker exec '${ORACLE}' ip -4 addr")" || fx_die "cannot read the oracle's addresses"
    case "$oracle_ips" in
        *"inet ${oracle_addr}/"*) ;;
        *) fx_die "the oracle did not receive its pool address ${oracle_addr}" ;;
    esac
    echo "oracle: IKE and CHILD SA established via $(format_endpoint "$vm_ip" "$gw_port"); virtual IP ${oracle_addr} from pool-oracle"

    local before after marker reply
    before="$(ipsec0_packets "$GATEWAY")"
    marker="VPNRS-M3-ORACLE:${RUN_ID}:$(fx_rand_hex 6)"
    reply="$(vm "docker exec '${ORACLE}' sh -c 'echo ${marker} | socat -T5 - TCP:${GW_INNER_IP}:7'")" \
        || fx_die "oracle TCP echo to ${GW_INNER_IP}:7 failed"
    [ "$reply" = "$marker" ] || fx_die "oracle echo mismatch (expected '${marker}', got '${reply}')"
    after="$(ipsec0_packets "$GATEWAY")"
    [ "$after" -gt "$before" ] || fx_die "gateway ipsec0 counters did not grow across the echo (${before} -> ${after})"
    echo "oracle: tunnel echo returned marker ${marker}"
    echo "userspace-esp: gateway ipsec0 packets ${before} -> ${after}; kernel-libipsec loaded ahead of kernel-netlink; XFRM netlink blocked by seccomp"
    grep -E 'selected proposal|established' "$RUN_DIR/oracle.log" | sed -E 's/^[0-9]{2}\[[A-Z]{3}\] //' | sort -u | head -n 6 \
        | sed 's/^/oracle-log: /' || true

    vm "docker exec '${ORACLE}' swanctl --terminate --ike oracle --timeout 10" >/dev/null 2>&1 \
        || echo "${FX_TAG}: oracle terminate reported an error" >&2

    if [ "$variant" = "kat" ]; then
        fetch_server_log || fx_die "cannot fetch the level-4 gateway log"
        python3 -I "$here/m3-kat-check.py" extract "$RUN_DIR/server-raw.log" "$RUN_DIR/oracle-sas.txt" "$KAT_FILE" \
            || fx_die "KAT extraction failed"
        chmod 600 "$KAT_FILE" || fx_die "cannot restrict ${KAT_FILE}"
        local kat_values="$RUN_DIR/kat-values.txt"
        python3 -I "$here/m3-kat-check.py" values "$KAT_FILE" > "$kat_values" && [ -s "$kat_values" ] \
            || fx_die "cannot list the KAT values"
        python3 -I "$here/m3-kat-check.py" assert-clean "$RUN_DIR/server.log" "$RUN_DIR/oracle.log" \
            || fx_die "a hex dump row survived sanitizing"
        if grep -q -F -f "$kat_values" "$RUN_DIR/server.log" "$RUN_DIR/oracle.log"; then
            rm -f "$kat_values"
            fx_die "KAT values survived sanitizing"
        fi
        if grep -q -F -f <(grep -v '^[[:space:]]*$' "$SECRETS_LIST") "$RUN_DIR/server.log" "$RUN_DIR/oracle.log"; then
            rm -f "$kat_values"
            fx_die "a run secret survived sanitizing"
        fi
        rm -f "$kat_values" "$RUN_DIR/server-raw.log"
        echo "kat: ${KAT_FILE} written; sanitized logs hold no KAT value and no run secret"
    fi
}

cmd_oracle() {
    load_state
    [ -f "$(pass_file oracle)" ] || fx_die "the oracle already ran on this fixture (its password is gone); run down and up"
    local rc left
    # Not in an || list: bash ignores errexit in the whole subshell otherwise.
    set +e
    ( set -e; oracle_steps )
    rc=$?
    set -e

    vm "cid=\$(docker ps -a -q --filter 'label=${RUN_LABEL}' --filter 'label=vpnrs.m3.role=oracle'); if [ -n \"\$cid\" ]; then docker rm -f \$cid >/dev/null; fi; [ -z \"\$(docker ps -a -q --filter 'label=${RUN_LABEL}' --filter 'label=vpnrs.m3.role=oracle')\" ]" \
        || { echo "${FX_TAG}: oracle container ${ORACLE} could not be removed" >&2; rc=1; }
    rm -f "$(pass_file oracle)"
    left="$(sas_count "$(eap_id oracle)" 25)" || left="?"
    if [ "$left" != "0" ]; then
        echo "${FX_TAG}: gateway still holds ${left} IKE SA(s) for the oracle after terminate" >&2
        rc=1
    fi
    [ "$rc" -eq 0 ] && echo "oracle: container removed; its password deleted; no gateway SA left for it"
    return "$rc"
}

# Prints the gateway's IKE SA count for an identity, waiting up to <tries>*0.2 s for it to reach 0.
sas_count() {
    local id="$1" tries="${2:-1}"
    vm "i=0; while :; do
            out=\$(docker exec '${GATEWAY}' swanctl --list-sas 2>/dev/null) || { echo '?'; exit 1; }
            n=\$(printf '%s\\n' \"\$out\" | grep -c \"remote '${id}'\" || true)
            if [ \"\$n\" = 0 ] || [ \$i -ge $tries ]; then echo \$n; exit 0; fi
            i=\$((i + 1)); sleep 0.2
        done"
}

cmd_ipsec0() {
    load_state
    ipsec0_packets "$GATEWAY" || fx_die "cannot read the gateway's ipsec0 counters"
}

cmd_sas() {
    load_state
    [ -n "${2:-}" ] || fx_die "usage: m3-fixture.sh sas <eap-id>"
    sas_count "$2" 1
}

# Sends one crafted IKE_SA_INIT from the runner and prints what the gateway answered.
ike_probe() {
    python3 -I -c '
import os, socket, struct, sys

host, port = sys.argv[1], int(sys.argv[2])
spi_i = os.urandom(8)

def payload(next_payload, body):
    return struct.pack(">BBH", next_payload, 0, 4 + len(body)) + body

def transform(last, ttype, tid, attrs=b""):
    body = struct.pack(">BxH", ttype, tid) + attrs
    return struct.pack(">BxH", 0 if last else 3, 4 + len(body)) + body

transforms = (transform(False, 1, 20, struct.pack(">HH", 0x800E, 256))  # ENCR_AES_GCM_16, 256-bit
              + transform(False, 2, 5)                                   # PRF_HMAC_SHA2_256
              + transform(True, 4, 31))                                  # Curve25519
proposal_body = struct.pack(">BBBB", 1, 1, 0, 3) + transforms
proposal = struct.pack(">BxH", 0, 4 + len(proposal_body)) + proposal_body
sa = payload(34, proposal)
ke = payload(40, struct.pack(">Hxx", 31) + os.urandom(32))
nonce = payload(0, os.urandom(32))
body = sa + ke + nonce
header = spi_i + bytes(8) + struct.pack(">BBBBII", 33, 0x20, 34, 0x08, 0, 28 + len(body))
datagram = bytes(4) + header + body

family = socket.AF_INET6 if ":" in host else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as s:
    s.settimeout(5.0)
    s.connect((host, port))
    s.send(datagram)
    try:
        reply = s.recv(4096)
    except socket.timeout:
        sys.exit(f"no reply from {host}:{port} within 5 s")
if len(reply) < 32 or reply[:4] != bytes(4):
    sys.exit(f"reply of {len(reply)} bytes is not an IKE message with the non-ESP marker")
ike = reply[4:]
if ike[:8] != spi_i:
    sys.exit("reply does not carry our SPIi")
exchange, flags = ike[18], ike[19]
if exchange != 34 or not flags & 0x20:
    sys.exit(f"unexpected exchange {exchange} / flags {flags:#x}")
first = ike[16]
names = {33: "SA (full IKE_SA_INIT response)", 41: "Notify"}
detail = names.get(first, f"payload {first}")
if first == 41 and len(ike) >= 36:
    ntype = struct.unpack(">H", ike[34:36])[0]
    detail = {17: "INVALID_KE_PAYLOAD", 14: "NO_PROPOSAL_CHOSEN", 16390: "COOKIE"}.get(ntype, f"notify {ntype}")
print(f"probe: IKE_SA_INIT response ({detail}, {len(reply)} bytes) from {host}:{port}")
' "$vm_ip" "$gw_port"
}

cmd_probe() {
    load_state
    local rc=0
    ike_probe || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "${FX_TAG}: LAB BLOCKER: runner->VM UDP path to ${vm_ip}:${gw_port} did not answer an IKE_SA_INIT (not a prototype failure)" >&2
        return 3
    fi
}

cmd_server_log() {
    load_state
    fetch_server_log || fx_die "cannot fetch the gateway log from ${GATEWAY}"
    echo "${FX_TAG}: sanitized gateway log written to $RUN_DIR/server.log"
}

cmd_env() {
    [ -f "$EXPORTS_FILE" ] || fx_die "no exports at $EXPORTS_FILE; run 'm3-fixture.sh up' first"
    cat "$EXPORTS_FILE"
}

cmd_down() {
    remove_owned_resources
    echo "m3-fixture down: run=${RUN_ID} removed; no owned containers, networks or local secrets remain"
}

case "$cmd" in
    up) cmd_up ;;
    oracle) cmd_oracle ;;
    probe) cmd_probe ;;
    server-log) cmd_server_log ;;
    sas) cmd_sas "$@" ;;
    ipsec0) cmd_ipsec0 ;;
    env) cmd_env ;;
    down) cmd_down ;;
    *)
        echo "usage: m3-fixture.sh <up [run-id]|oracle|probe|server-log|sas <eap-id>|env|down [run-id]>" >&2
        exit 2
        ;;
esac

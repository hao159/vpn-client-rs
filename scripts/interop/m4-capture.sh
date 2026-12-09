#!/usr/bin/env bash
# FortiGate IKEv2 gateway-authentication capture through a stock strongSwan 6.0.1 oracle.
#
# For a FortiGate-VM whose licence allows only low-encryption proposals (the permanent
# trial): our client never offers DES, so the oracle negotiates DES-CBC/HMAC-SHA2-256 and
# records what does not depend on the cipher, which is how the gateway identifies and
# authenticates itself (IDr, CERT order, AUTH method and data, the signed octets), the
# configuration reply, the IKE_AUTH sizes and how it treats retransmits while a RADIUS
# verdict is pending.
#
# usage: m4-capture.sh all [run-id] | down <run-id>
#   all   up, every case below, extraction into target/interop-m4/<run>/, down
#   down  remove what a run created on the FortiGate and the VM, then check both
#
# Cases (one phase 1, changed between cases):
#   ecdsa-method9     ECDSA P-256 leaf and its root, FQDN IDr, classic signature AUTH
#   ecdsa-method14    the same with digital-signature-auth (RFC 7427), the gateway's hash
#                     list in its default order without SHA-512, which the client omits
#   ecdsa-method14-sha512  the same with the gateway's default hash list
#   rsa-method1       RSA-2048 leaf, FQDN IDr, classic signature AUTH
#   rsa-method14      the same with digital-signature-auth
#   ecdsa-dn-idr      ECDSA leaf with FortiGate's default local ID
#   push-delay        ECDSA, the RADIUS Access-Accept held for 20 s
#   rsa4096-nofrag    RSA-4096 leaf (an IKE_AUTH reply over 1280 bytes), classic AUTH,
#                     the oracle not offering IKE fragmentation, as the client does not
#   rsa4096-frag      the same with the oracle offering RFC 7383 fragmentation; recorded
#                     in the summary only (the reply arrives in fragments)
#
# Environment:
#   VPNRS_VM            user@host of the Docker lab VM (scripts/interop/env.sh)
#   VPNRS_FGT           admin@host of the FortiGate (SSH, password login)
#   VPNRS_FGT_SECRET    file holding that admin password, mode 0600, outside the tree
#                       (default ~/.local/state/vpn-client-rs/fortigate-lab/admin.secret)
#   VPNRS_FGT_WAN       the FortiGate interface the VM reaches (default port1)
#   VPNRS_M4_PROMOTE=1  copy the extracted known answers over
#                       crates/vpn-ipsec/tests/fixtures/fortigate-<fortios>/
#
# Ownership: every FortiGate object is named vpnrs-*, and `all` refuses to start if one
# exists; containers carry vpnrs.m4.run=<run>. ESP runs in userspace (kernel-libipsec
# over the container's TUN device, XFRM blocked by seccomp), and the VM's IPsec kernel
# modules are compared before and after. The admin password is read by SSH_ASKPASS from
# VPNRS_FGT_SECRET and never written elsewhere.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=env.sh
. "$here/env.sh"
REPO_ROOT="$(git -C "$here" rev-parse --show-toplevel)"
FX_TAG="m4-capture"
# shellcheck source=lib-fixture.sh
. "$here/lib-fixture.sh"

: "${VPNRS_FGT:?set VPNRS_FGT to admin@host of the FortiGate}"
FGT_SECRET="${VPNRS_FGT_SECRET:-$HOME/.local/state/vpn-client-rs/fortigate-lab/admin.secret}"
FGT_WAN="${VPNRS_FGT_WAN:-port1}"
FGT_HOST="${VPNRS_FGT#*@}"
GATEWAY_ID="fgt.lab.vpnrs.test"
POOL_START="10.77.0.10"
POOL_END="10.77.0.20"
DNS_INSIDE="172.30.100.53"
DNS_OUTSIDE="192.0.2.53"
IMAGE="debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
ORACLE_PACKAGES="strongswan-charon strongswan-swanctl libcharon-extra-plugins libcharon-extauth-plugins"
MODULE_RE='^(xfrm[a-z_0-9]*|esp4|esp6|ah4|ah6|af_key|ipcomp|ipcomp6|xfrm4_tunnel|xfrm6_tunnel|ip_vti|ip6_vti|des_generic|authenc|echainiv) '
CASES="ecdsa-method9 ecdsa-method14 ecdsa-method14-sha512 rsa-method1 rsa-method14 ecdsa-dn-idr push-delay rsa4096-nofrag rsa4096-frag"
# Cases recorded in the summary only, without a known answer.
SUMMARY_ONLY="push-delay rsa4096-frag"

fx_refuse_root
cmd="${1:-}"
case "$cmd" in
    all) RUN_ID="${2:-m4cap-$(date +%Y%m%d-%H%M%S)}" ;;
    down) RUN_ID="${2:?down needs the run id}" ;;
    *) fx_die "usage: m4-capture.sh all [run-id] | down <run-id>" ;;
esac
fx_check_run_id "$RUN_ID"
RUN_DIR="${VPNRS_M4_RUN_ROOT:-$REPO_ROOT/target/interop-m4}/$RUN_ID"
RUN_LABEL="vpnrs.m4.run=${RUN_ID}"
ORACLE="vpnrs-m4-${RUN_ID}-oracle"
RADIUS="vpnrs-m4-${RUN_ID}-radius"
NET_NAME="vpnrs-m4-${RUN_ID}"

# Runs FortiOS CLI read from stdin; prints the session output.
fgt() {
    SSH_ASKPASS="$RUN_DIR/askpass.sh" SSH_ASKPASS_REQUIRE=force DISPLAY=none \
        timeout "${FGT_TIMEOUT:-90}" ssh -T -o PubkeyAuthentication=no \
        -o PreferredAuthentications=password,keyboard-interactive -o LogLevel=ERROR "$VPNRS_FGT"
}

# Applies FortiOS CLI from stdin and fails on any command error.
fgt_apply() {
    local out
    out="$(fgt 2>&1)" || fx_die "FortiGate session failed"
    if printf '%s\n' "$out" | grep -E 'Command fail|parse error|not found in datasource' >&2; then
        fx_die "FortiGate rejected a command (see above)"
    fi
}

# Saves the full configuration as fgt-<name>.conf; returns non-zero, keeping no file,
# unless the read completed (it must hold the global settings block).
fgt_snapshot() {
    local out="$RUN_DIR/fgt-$1.conf"
    (umask 077; printf 'show full-configuration\n' | FGT_TIMEOUT=180 fgt > "$out.part" 2>&1) \
        && grep -q '^config system global' "$out.part" && mv "$out.part" "$out" && return 0
    rm -f "$out.part"
    echo "${FX_TAG}: cannot read the FortiGate configuration" >&2
    return 1
}

module_checkpoint() {
    (umask 077; vm "cat /proc/modules" | { grep -E "$MODULE_RE" || true; } | cut -d' ' -f1 | sort > "$RUN_DIR/modules-$1.txt") \
        || fx_die "cannot read /proc/modules on the VM"
}

prepare_run_dir() {
    [ -s "$FGT_SECRET" ] || fx_die "no FortiGate admin password at $FGT_SECRET"
    case "$(stat -c %a "$FGT_SECRET")" in
        600|400) ;;
        *) fx_die "$FGT_SECRET must be mode 0600" ;;
    esac
    mkdir -p "$RUN_DIR" && chmod 700 "$RUN_DIR"
    (umask 077; printf '#!/bin/sh\nexec cat %q\n' "$FGT_SECRET" > "$RUN_DIR/askpass.sh"; chmod 700 "$RUN_DIR/askpass.sh")
}

generate_pki() {
    local p="$RUN_DIR/pki"
    [ ! -e "$p" ] || fx_die "$p exists; refusing to reuse keys"
    (
        umask 077
        mkdir -p "$p" && cd "$p"
        printf 'subjectAltName=DNS:%s\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' "$GATEWAY_ID" > leaf.ext
        openssl ecparam -name prime256v1 -genkey -noout -out ca-ecdsa.key
        openssl req -x509 -new -key ca-ecdsa.key -sha256 -days 3 -subj "/CN=vpnrs lab CA" \
            -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out ca-ecdsa.pem
        openssl genrsa -out ca-rsa.key 2048 2>/dev/null
        openssl req -x509 -new -key ca-rsa.key -sha256 -days 3 -subj "/CN=vpnrs lab RSA CA" \
            -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out ca-rsa.pem
        openssl ecparam -name prime256v1 -genkey -noout -out gw-ecdsa.key
        openssl req -new -key gw-ecdsa.key -subj "/CN=$GATEWAY_ID" -out gw-ecdsa.csr
        openssl x509 -req -in gw-ecdsa.csr -CA ca-ecdsa.pem -CAkey ca-ecdsa.key -CAcreateserial -days 3 -sha256 -extfile leaf.ext -out gw-ecdsa.pem 2>/dev/null
        openssl genrsa -traditional -out gw-rsa.key 2048 2>/dev/null
        openssl req -new -key gw-rsa.key -subj "/CN=$GATEWAY_ID" -out gw-rsa.csr
        openssl x509 -req -in gw-rsa.csr -CA ca-rsa.pem -CAkey ca-rsa.key -CAcreateserial -days 3 -sha256 -extfile leaf.ext -out gw-rsa.pem 2>/dev/null
        openssl genrsa -traditional -out gw-rsa4k.key 4096 2>/dev/null
        openssl req -new -key gw-rsa4k.key -subj "/CN=$GATEWAY_ID" -out gw-rsa4k.csr
        openssl x509 -req -in gw-rsa4k.csr -CA ca-rsa.pem -CAkey ca-rsa.key -CAcreateserial -days 3 -sha256 -extfile leaf.ext -out gw-rsa4k.pem 2>/dev/null
        rm -f ./*.csr ./*.srl ca-ecdsa.key ca-rsa.key
        fx_rand_hex 12 > eap.secret
        fx_rand_hex 16 > radius.secret
    ) || fx_die "PKI generation failed"
    # Exact values the leak check looks for: the run secrets and the private key bodies.
    (umask 077; { cat "$p/eap.secret" "$p/radius.secret"; grep -hv -- '-----' "$p"/*.key; } > "$RUN_DIR/secret-values.txt")
}

start_containers() {
    local vm_ip
    vm_ip="$(resolve_vm_ip)"
    printf '%s\n' "$vm_ip" > "$RUN_DIR/vm-ip.txt"
    check_no_conflicts "$NET_NAME" "$ORACLE" "$RADIUS"
    vm "docker network create --driver bridge --label vpnrs.m4=1 --label '${RUN_LABEL}' '${NET_NAME}' >/dev/null" \
        || fx_die "cannot create ${NET_NAME}"
    vm "docker run -d --name '${ORACLE}' --label vpnrs.m4=1 --label '${RUN_LABEL}' --network '${NET_NAME}' --cap-add NET_ADMIN --device /dev/net/tun --security-opt seccomp=/dev/stdin '${IMAGE}' sleep infinity >/dev/null" \
        < "$here/m3-seccomp.json" || fx_die "cannot start ${ORACLE}"
    vm "docker run -d --name '${RADIUS}' --label vpnrs.m4=1 --label '${RUN_LABEL}' --network '${NET_NAME}' -p '${vm_ip}:1812:1812/udp' '${IMAGE}' sleep infinity >/dev/null" \
        || fx_die "cannot start ${RADIUS} (is UDP 1812 free on the VM?)"
    apt_install "$ORACLE" "$ORACLE_PACKAGES"
    apt_install "$RADIUS" freeradius
}

configure_radius() {
    local p="$RUN_DIR/pki" gw_net
    gw_net="$(vm "docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' '${NET_NAME}'")"
    cat > "$RUN_DIR/radius-eap" <<'EOF'
eap {
	default_eap_type = mschapv2
	timer_expire = 60
	ignore_unknown_eap_types = no
	max_sessions = ${max_requests}
	mschapv2 {
		send_error = no
	}
}
EOF
    # Holds the Access-Accept for 20 s while /tmp/hold exists, like a pending push.
    printf '#!/bin/sh\n[ -e /tmp/hold ] && sleep 20\nexit 0\n' > "$RUN_DIR/radius-hold"
    cat > "$RUN_DIR/radius-delay" <<'EOF'
exec delay {
	wait = yes
	program = "/usr/local/bin/vpnrs-hold"
	input_pairs = request
	timeout = 25
}
EOF
    # The FortiGate's address, and the bridge gateway in case Docker proxies the port.
    (umask 077
     printf 'client fgt {\n\tipaddr = %s\n\tsecret = %s\n}\nclient bridge {\n\tipaddr = %s\n\tsecret = %s\n}\n' \
         "$FGT_HOST" "$(cat "$p/radius.secret")" "$gw_net" "$(cat "$p/radius.secret")" > "$RUN_DIR/radius-clients"
     printf 'vpnrs-eap Cleartext-Password := "%s"\n' "$(cat "$p/eap.secret")" > "$RUN_DIR/radius-users")
    feed_file "$RADIUS" "$RUN_DIR/radius-eap" /etc/freeradius/3.0/mods-available/eap
    feed_file "$RADIUS" "$RUN_DIR/radius-delay" /etc/freeradius/3.0/mods-enabled/delay
    feed_file "$RADIUS" "$RUN_DIR/radius-hold" /usr/local/bin/vpnrs-hold
    feed_file "$RADIUS" "$RUN_DIR/radius-clients" /etc/freeradius/3.0/clients.conf
    feed_file "$RADIUS" "$RUN_DIR/radius-users" /etc/freeradius/3.0/mods-config/files/authorize
    rm -f "$RUN_DIR/radius-clients" "$RUN_DIR/radius-users"
    vm "docker exec '${RADIUS}' sh -c 'cd /etc/freeradius/3.0 && chown freerad:freerad clients.conf mods-config/files/authorize mods-available/eap mods-enabled/delay && chmod 755 /usr/local/bin/vpnrs-hold && rm -f sites-enabled/inner-tunnel && sed -i \"0,/^post-auth {/s//post-auth {\n\tdelay/\" sites-enabled/default'" \
        || fx_die "cannot finish the FreeRADIUS configuration"
    vm "docker exec -d '${RADIUS}' sh -c 'freeradius -X > /var/log/radius.log 2>&1'" || fx_die "cannot start FreeRADIUS"
    wait_for_log "$RADIUS" /var/log/radius.log 'Ready to process requests' 50 || fx_die "FreeRADIUS did not start"
}

configure_oracle() {
    local p="$RUN_DIR/pki"
    sed -e "s/@CHARON_EXTRA@//" \
        -e "s/@LOG_LEVELS@/            ike = 4\n            enc = 4\n            net = 2\n            cfg = 2/" \
        -e "0,/ eap-mschapv2\$/s// eap-mschapv2 resolve/" \
        "$here/m3-strongswan.conf" > "$RUN_DIR/oracle-strongswan.conf"
    (umask 077
     cat > "$RUN_DIR/oracle-swanctl.conf" <<EOF
connections {
    fgt {
        version = 2
        remote_addrs = ${FGT_HOST}
        vips = 0.0.0.0
        proposals = des-sha256-ecp384
        fragmentation = no
        local {
            auth = eap-mschapv2
            eap_id = vpnrs-eap
        }
        remote {
            auth = pubkey
            id = %any
            cacerts = ca-ecdsa.pem, ca-rsa.pem
        }
        children {
            c {
                remote_ts = 0.0.0.0/0
                esp_proposals = des-sha256
            }
        }
    }
    fgt-frag {
        version = 2
        remote_addrs = ${FGT_HOST}
        vips = 0.0.0.0
        proposals = des-sha256-ecp384
        fragmentation = yes
        local {
            auth = eap-mschapv2
            eap_id = vpnrs-eap
        }
        remote {
            auth = pubkey
            id = %any
            cacerts = ca-ecdsa.pem, ca-rsa.pem
        }
        children {
            c {
                remote_ts = 0.0.0.0/0
                esp_proposals = des-sha256
            }
        }
    }
}
secrets {
    eap-1 {
        id = vpnrs-eap
        secret = $(cat "$p/eap.secret")
    }
}
EOF
    )
    feed_file "$ORACLE" "$RUN_DIR/oracle-strongswan.conf" /etc/strongswan.conf
    feed_file "$ORACLE" "$RUN_DIR/oracle-swanctl.conf" /etc/swanctl/swanctl.conf
    feed_file "$ORACLE" "$p/ca-ecdsa.pem" /etc/swanctl/x509ca/ca-ecdsa.pem
    feed_file "$ORACLE" "$p/ca-rsa.pem" /etc/swanctl/x509ca/ca-rsa.pem
    rm -f "$RUN_DIR/oracle-swanctl.conf"
    vm "docker exec -d '${ORACLE}' /usr/lib/ipsec/charon" || fx_die "cannot start charon"
    vm "i=0; until docker exec '${ORACLE}' test -S /var/run/charon.vici; do i=\$((i + 1)); [ \$i -lt 50 ] || exit 1; sleep 0.2; done" \
        || fx_die "charon opened no vici socket"
    vm "docker exec '${ORACLE}' swanctl --load-all --noprompt >/dev/null" || fx_die "swanctl --load-all failed"
    local loaded
    loaded="$(vm "docker exec '${ORACLE}' grep -m1 'loaded plugins: ' /var/log/charon.log")"
    case "$loaded" in
        *" kernel-libipsec "*"kernel-netlink "*) ;;
        *) fx_die "charon did not load kernel-libipsec ahead of kernel-netlink" ;;
    esac
    case "$(vm "docker exec '${ORACLE}' ip xfrm state 2>&1" || true)" in
        *"Operation not permitted"*) ;;
        *) fx_die "XFRM netlink is reachable in ${ORACLE} (seccomp profile not effective)" ;;
    esac
}

configure_fortigate() {
    local p="$RUN_DIR/pki" vm_ip
    vm_ip="$(cat "$RUN_DIR/vm-ip.txt")"
    {
        printf 'config vpn certificate ca\nedit "vpnrs-lab-ca"\nset ca "%s"\nnext\nend\n' "$(cat "$p/ca-ecdsa.pem")"
        printf 'config vpn certificate local\nedit "vpnrs-gw-ecdsa"\nset private-key "%s"\nset certificate "%s"\nnext\n' "$(cat "$p/gw-ecdsa.key")" "$(cat "$p/gw-ecdsa.pem")"
        printf 'edit "vpnrs-gw-rsa"\nset private-key "%s"\nset certificate "%s"\nnext\n' "$(cat "$p/gw-rsa.key")" "$(cat "$p/gw-rsa.pem")"
        printf 'edit "vpnrs-gw-rsa4k"\nset private-key "%s"\nset certificate "%s"\nnext\nend\n' "$(cat "$p/gw-rsa4k.key")" "$(cat "$p/gw-rsa4k.pem")"
        printf 'config user radius\nedit "vpnrs-radius"\nset server "%s"\nset secret %s\nset timeout 40\nnext\nend\n' "$vm_ip" "$(cat "$p/radius.secret")"
        cat <<EOF
config user group
edit "vpnrs-eap-grp"
set member "vpnrs-radius"
next
end
config firewall address
edit "vpnrs-echo"
set subnet ${vm_ip} 255.255.255.255
next
edit "vpnrs-inner"
set subnet 172.30.100.0 255.255.255.0
next
edit "vpnrs-pool"
set type iprange
set start-ip ${POOL_START}
set end-ip ${POOL_END}
next
end
config firewall addrgrp
edit "vpnrs-split"
set member "vpnrs-echo" "vpnrs-inner"
next
end
config vpn ipsec phase1-interface
edit "vpnrs-cap"
set type dynamic
set interface "${FGT_WAN}"
set ike-version 2
set authmethod signature
set peertype any
set net-device disable
set mode-cfg enable
set proposal des-sha256
set dhgrp 20 19
set certificate "vpnrs-gw-ecdsa"
set eap enable
set eap-identity send-request
set authusrgrp "vpnrs-eap-grp"
set ipv4-start-ip ${POOL_START}
set ipv4-end-ip ${POOL_END}
set ipv4-netmask 255.255.255.255
set dns-mode manual
set ipv4-dns-server1 ${DNS_INSIDE}
set ipv4-dns-server2 ${DNS_OUTSIDE}
set ipv4-split-include "vpnrs-split"
next
end
config vpn ipsec phase2-interface
edit "vpnrs-cap-p2"
set phase1name "vpnrs-cap"
set proposal des-sha256
set pfs disable
next
end
config firewall policy
edit 0
set name "vpnrs-cap"
set srcintf "vpnrs-cap"
set dstintf "${FGT_WAN}"
set srcaddr "vpnrs-pool"
set dstaddr "vpnrs-echo"
set action accept
set schedule "always"
set service "ALL"
set nat enable
next
end
EOF
    } | fgt_apply
}

# Sets the phase 1 for a case:
#   set_case <cert> <dsa: enable|disable> <localid: fqdn|default> [signature-hash-alg list]
set_case() {
    {
        printf 'config vpn ipsec phase1-interface\nedit "vpnrs-cap"\nset certificate "%s"\nset digital-signature-auth %s\n' "$1" "$2"
        if [ -n "${4:-}" ]; then
            printf 'set signature-hash-alg %s\n' "$4"
        elif [ "$2" = enable ]; then
            printf 'unset signature-hash-alg\n'
        fi
        if [ "$3" = fqdn ]; then
            printf 'set localid "%s"\nset localid-type fqdn\n' "$GATEWAY_ID"
        else
            printf 'unset localid\nunset localid-type\n'
        fi
        printf 'next\nend\n'
    } | fgt_apply
    # The IKE daemon picks a phase 1 change up a few seconds later; clearing the gateway
    # before that keeps the old certificate and identity.
    sleep 10
    printf 'diagnose vpn ike gateway clear name vpnrs-cap\n' | fgt_apply
    sleep 2
}

# One oracle connection, `fgt` unless named; the raw log (with the session's keys) stays
# in the run dir: run_case <name> [connection].
run_case() {
    local name="$1" conn="${2:-fgt}"
    vm "docker exec '${ORACLE}' sh -c 'swanctl --terminate --ike ${conn} --force >/dev/null 2>&1; sleep 1; : > /var/log/charon.log; timeout 45 swanctl --initiate --ike ${conn} --child c >/dev/null 2>&1; rc=\$?; swanctl --terminate --ike ${conn} >/dev/null 2>&1; exit \$rc'" \
        || echo "${FX_TAG}: ${name}: the oracle did not establish (see ${name}.log)" >&2
    (umask 077; vm "docker exec '${ORACLE}' cat /var/log/charon.log" > "$RUN_DIR/${name}.log")
    grep -E 'parsed IKE_AUTH response|received fragment|reassembled|retransmit|IKE_SA .* established|received packet: from' "$RUN_DIR/${name}.log" \
        | sed -E 's/^[0-9]+ [0-9]+\[[A-Z]+\] //' > "$RUN_DIR/${name}.summary"
    vm "docker exec '${RADIUS}' sh -c 'grep -a -E \"(Received|Sent) Access|delay\" /var/log/radius.log | tail -n 6; : > /var/log/radius.log'" \
        >> "$RUN_DIR/${name}.summary" 2>&1 || true
}

# Fails unless a known answer shows the expected AUTH method and IDr type:
# expect_case <name> <auth-method> <idr-type>.
expect_case() {
    local got
    got="$(grep -E '^(auth_method|idr_type)=' "$RUN_DIR/$1.txt" | sort | tr '\n' ' ')"
    [ "$got" = "auth_method=$2 idr_type=$3 " ] || {
        echo "${FX_TAG}: $1: expected auth_method=$2 idr_type=$3, got ${got}" >&2
        return 1
    }
}

# Puts the global remote-auth timeout back to its value before the run (FortiOS default 5).
# Without a complete snapshot nothing is restored: the run changes the setting only
# after taking one.
restore_remoteauthtimeout() {
    local before
    [ -f "$RUN_DIR/fgt-before.conf" ] || return 0
    before="$(awk '/^config system global/ { g = 1 } g && /set remoteauthtimeout/ { print $3; exit } g && /^end/ { exit }' "$RUN_DIR/fgt-before.conf")"
    before="${before:-5}"
    printf 'config system global\nset remoteauthtimeout %s\nend\n' "$before" | fgt >/dev/null 2>&1
}

cmd_all() {
    prepare_run_dir
    if printf 'show | grep vpnrs-\n' | fgt 2>/dev/null | grep -q 'edit "vpnrs-'; then
        fx_die "the FortiGate already holds vpnrs-* objects; run 'down' for their run first"
    fi
    fgt_snapshot before || fx_die "no configuration snapshot; nothing changed"
    module_checkpoint before
    trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "${FX_TAG}: failed; cleaning up" >&2; cmd_down || true; fi' EXIT
    generate_pki
    start_containers
    configure_radius
    configure_oracle
    configure_fortigate
    local fortios
    fortios="$(printf 'get system status\n' | fgt 2>/dev/null | sed -nE 's/.*Version: .* v([0-9.]+),build.*/\1/p')"
    [ -n "$fortios" ] || fx_die "cannot read the FortiOS version"
    set_case vpnrs-gw-ecdsa disable fqdn; run_case ecdsa-method9
    # FortiGate signs with the first hash of its own list that the client also lists. Its
    # default list starts with SHA-512; without it, as the client's offer leaves it, the
    # next is SHA-384, whatever the curve.
    set_case vpnrs-gw-ecdsa enable fqdn "sha2-384 sha2-256"; run_case ecdsa-method14
    set_case vpnrs-gw-ecdsa enable fqdn; run_case ecdsa-method14-sha512
    set_case vpnrs-gw-rsa disable fqdn; run_case rsa-method1
    set_case vpnrs-gw-rsa enable fqdn; run_case rsa-method14
    set_case vpnrs-gw-ecdsa disable default; run_case ecdsa-dn-idr
    set_case vpnrs-gw-ecdsa disable fqdn
    # A held verdict needs both the server's and the global remote-auth timeout raised.
    printf 'config system global\nset remoteauthtimeout 45\nend\n' | fgt_apply
    vm "docker exec '${RADIUS}' touch /tmp/hold"
    run_case push-delay
    vm "docker exec '${RADIUS}' rm -f /tmp/hold"
    restore_remoteauthtimeout
    set_case vpnrs-gw-rsa4k disable fqdn
    run_case rsa4096-nofrag
    run_case rsa4096-frag fgt-frag
    local c rc=0
    for c in $CASES; do
        case " $SUMMARY_ONLY " in *" $c "*) continue ;; esac
        python3 -I "$here/m4-capture-extract.py" extract "$RUN_DIR/$c.log" "$GATEWAY_ID" "$fortios" \
            "$(stat -c %Y "$RUN_DIR/$c.log")" "$RUN_DIR/$c.txt" || rc=1
    done
    if [ "$rc" -eq 0 ]; then
        expect_case ecdsa-method9 9 2 || rc=1
        expect_case ecdsa-method14 14 2 || rc=1
        expect_case ecdsa-method14-sha512 14 2 || rc=1
        expect_case rsa-method1 1 2 || rc=1
        expect_case rsa-method14 14 2 || rc=1
        expect_case ecdsa-dn-idr 9 9 || rc=1
        expect_case rsa4096-nofrag 1 2 || rc=1
    fi
    if [ "${VPNRS_M4_PROMOTE:-0}" = 1 ] && [ "$rc" -eq 0 ]; then
        local dest="$REPO_ROOT/crates/vpn-ipsec/tests/fixtures/fortigate-${fortios%.*}"
        mkdir -p "$dest"
        for c in $CASES; do
            case " $SUMMARY_ONLY " in *" $c "*) continue ;; esac
            install -m 644 "$RUN_DIR/$c.txt" "$dest/$c.txt"
        done
        install -m 644 "$RUN_DIR/pki/ca-ecdsa.pem" "$dest/ca-ecdsa.pem"
        install -m 644 "$RUN_DIR/pki/ca-rsa.pem" "$dest/ca-rsa.pem"
    fi
    for c in $CASES; do
        printf '== %s\n' "$c"
        cat "$RUN_DIR/$c.summary"
    done
    trap - EXIT
    cmd_down || rc=1
    return "$rc"
}

cmd_down() {
    local rc=0
    [ -d "$RUN_DIR" ] || fx_die "no run directory $RUN_DIR"
    [ -x "$RUN_DIR/askpass.sh" ] || prepare_run_dir
    # Deleting an absent entry only prints an error; every vpnrs-* object is removed.
    local policy
    policy="$(printf 'show firewall policy\n' | fgt 2>/dev/null | awk '/^ *edit [0-9]+/ { id = $2 } /set name "vpnrs-cap"/ { print id }')"
    {
        [ -z "$policy" ] || printf 'config firewall policy\ndelete %s\nend\n' "$policy"
        cat <<'EOF'
diagnose vpn ike gateway clear name vpnrs-cap
config vpn ipsec phase2-interface
delete "vpnrs-cap-p2"
end
config vpn ipsec phase1-interface
delete "vpnrs-cap"
end
config firewall addrgrp
delete "vpnrs-split"
end
config firewall address
delete "vpnrs-echo"
delete "vpnrs-inner"
delete "vpnrs-pool"
end
config user group
delete "vpnrs-eap-grp"
end
config user radius
delete "vpnrs-radius"
end
config vpn certificate local
delete "vpnrs-gw-ecdsa"
delete "vpnrs-gw-rsa"
delete "vpnrs-gw-rsa4k"
end
config vpn certificate ca
delete "vpnrs-lab-ca"
end
EOF
    } | fgt >/dev/null 2>&1 || rc=1
    restore_remoteauthtimeout || rc=1
    remove_labelled_resources || rc=1
    rm -rf "$RUN_DIR/pki"
    if [ -f "$RUN_DIR/fgt-before.conf" ]; then
        if ! fgt_snapshot after; then
            rc=1
        # FortiOS re-encrypts its built-in keys on every dump; compare everything else.
        elif ! diff <(grep -v -E '^#conf_file_ver|uuid|ENC |^[A-Za-z0-9+/=]{4,}$|^FortiGate' "$RUN_DIR/fgt-before.conf") \
                  <(grep -v -E '^#conf_file_ver|uuid|ENC |^[A-Za-z0-9+/=]{4,}$|^FortiGate' "$RUN_DIR/fgt-after.conf") \
                  > "$RUN_DIR/fgt-before-after.diff"; then
            echo "${FX_TAG}: the FortiGate configuration differs from before the run (see fgt-before-after.diff)" >&2
            rc=1
        else
            echo "fortigate: restored"
        fi
    fi
    if [ -f "$RUN_DIR/modules-before.txt" ]; then
        module_checkpoint after
        if ! diff -u "$RUN_DIR/modules-before.txt" "$RUN_DIR/modules-after.txt" > "$RUN_DIR/modules-before-after.diff"; then
            echo "${FX_TAG}: IPsec kernel modules changed on the VM (see modules-before-after.diff)" >&2
            rc=1
        else
            echo "vm-modules: unchanged"
        fi
    fi
    if [ -f "$RUN_DIR/secret-values.txt" ]; then
        check_tree_for_values "$RUN_DIR/secret-values.txt" || rc=1
        rm -f "$RUN_DIR/secret-values.txt"
    fi
    return "$rc"
}

case "$cmd" in
    all) cmd_all ;;
    down) cmd_down ;;
esac

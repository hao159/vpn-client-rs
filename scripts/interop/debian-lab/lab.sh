#!/usr/bin/env bash
# Drives the Debian VPN servers of the interop lab.
#
#   lab.sh check [SERVER...]        login, sudo, NICs, kernel, disk and clock; changes nothing
#   lab.sh health [SERVER...]       services, forwarding, and the way to the target
#   lab.sh keys                     create missing keys and passwords; run it first
#   lab.sh provision SERVER...      install and configure; safe to run again
#   lab.sh reset SERVER...          drop every client session
#   lab.sh backup SERVER...         copy the configuration to $VPNRS_LAB_DIR/backups
#   lab.sh teardown SERVER...       remove what provision created; packages stay
#   lab.sh profiles                 write the client profiles the live tests load
#
# SERVER is strongswan, openvpn, wireguard, softether, ocserv, libreswan or l2tp; the
# OpenSSH config names its host vpn-SERVER. SoftEther is compiled in a container here and
# runs on its host without one. Keys, passwords and the lab CA come from
# ../routeros/lab.sh keys and stay
# in $VPNRS_LAB_DIR. They reach a server over SSH into a root-only directory in memory,
# which is removed afterwards. provision makes a backup first.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="${VPNRS_LAB_DIR:-$HOME/vpnrs-lab}"
SSH_CONFIG="${VPNRS_DEBIAN_SSH_CONFIG:-$HOME/.ssh/config.vpnrs-debian}"
PRIVATE_NET="${VPNRS_DEBIAN_PRIVATE_NET:-172.30.54}"
PRIVATE_NET6="${VPNRS_DEBIAN_PRIVATE_NET6:-fd54:240:54:}"
SECRETS="$LAB_DIR/secrets"
PROFILES="${VPNRS_DEBIAN_PROFILES:-$LAB_DIR/profiles-debian}"
ALL=(strongswan openvpn wireguard softether ocserv libreswan l2tp)

# server: last octet of its private address, client pool, and the files it needs.
describe() {
    case "$1" in
        strongswan) octet=110 pool=10.240.10.0/24 pool6=fd54:240:10::/64
            files=(pki/ca.pem pki/server.pem pki/server.key secrets/EAP_PASSWORD secrets/IKE_PSK) ;;
        openvpn) octet=111 pool='{ 10.240.11.0/24, 10.240.18.0/24 }' pool6=fd54:240:11::/64
            files=(pki/ca.pem pki/server.pem pki/server.key secrets/OVPN_PASSWORD
                secrets/OVPN_TLS_CRYPT secrets/OVPN_TLS_AUTH) ;;
        wireguard) octet=112 pool=10.240.12.0/24 pool6=fd54:240:12::/64
            files=(secrets/WG_{A,B,SOAK_{01..10}}_PUB secrets/WG_B_PSK) ;;
        softether) octet=113 pool=10.240.13.0/24
            files=(pki/server-rsa.pem pki/server-rsa.key pki/alice-rsa.pem secrets/OVPN_PASSWORD
                secrets/IKE_PSK softether) ;;
        ocserv) octet=114 pool=10.240.14.0/24 pool6=fd54:240:14::/64
            files=(pki/ca.pem pki/server.pem pki/server.key secrets/OVPN_PASSWORD) ;;
        libreswan) octet=115 pool=10.240.15.0/24
            files=(pki/ca.pem pki/server.pem pki/server.key secrets/IKE_PSK) ;;
        l2tp) octet=116 pool=10.240.16.0/24 files=(secrets/IKE_PSK secrets/OVPN_PASSWORD) ;;
        *) echo "unknown server $1" >&2; exit 2 ;;
    esac
}

on() { local host="vpn-$1"; shift; ssh -F "$SSH_CONFIG" -o BatchMode=yes -o ConnectTimeout=8 "$host" "$@"; }

static_key() {
    echo '-----BEGIN OpenVPN Static key V1-----'
    openssl rand -hex 256 | fold -w 32
    echo '-----END OpenVPN Static key V1-----'
}

units() { # the services that make a server work
    case "$1" in
        strongswan) echo strongswan ;;
        openvpn) echo openvpn-server@vpnrs-{cert,password,tls12,rekey,full,tcp,tcp-password,tcp-rekey,dual,tcp-dual,full6} ;;
        wireguard) echo wg-quick@wg-vpnrs ;;
        softether) echo vpnrs-softether vpnrs-softether-dhcp ;;
        ocserv) echo ocserv ;;
        libreswan) echo ipsec ;;
        l2tp) echo strongswan xl2tpd ;;
    esac
}

health() {
    local octet pool pool6="" files; describe "$1"
    on "$1" "rc=0; fail() { echo \"$1: \$*\"; rc=1; }
        for unit in $(units "$1") vpnrs-forward; do systemctl is-active -q \$unit || fail \"\$unit is not active\"; done
        [ \"\$(cat /proc/sys/net/ipv4/ip_forward)\" = 1 ] || fail 'no forwarding'
        ip -4 -o address | grep -qF ' $PRIVATE_NET.$octet/24 ' || fail 'no private address'
        curl -s -m 5 -o /dev/null http://$PRIVATE_NET.10/ || fail 'the target does not answer'
        [ -z '$pool6' ] || curl -s -g -m 5 -o /dev/null 'http://[$PRIVATE_NET6:10]/' || fail 'the target does not answer over IPv6'
        [ \"\$(df --output=pcent / | tr -dc 0-9)\" -lt 90 ] || fail 'disk nearly full'
        [ \$rc = 0 ] && echo '$1: healthy'; exit \$rc"
}

backup() {
    local file; mkdir -p "$LAB_DIR/backups" && chmod 700 "$LAB_DIR/backups"
    file="$LAB_DIR/backups/debian-$1-$(date +%y%m%d-%H%M%S).tgz"
    # tar reports the directories a server does not have; the archive is still complete.
    (umask 077; on "$1" 'cd / && sudo tar -czf - etc/vpnrs etc/swanctl etc/strongswan.d etc/ipsec.d \
        etc/ipsec.conf etc/ipsec.secrets etc/openvpn etc/wireguard etc/ocserv etc/xl2tpd etc/ppp \
        etc/netplan etc/sysctl.d etc/systemd/system 2>/dev/null || true' > "$file")
    tar -tzf "$file" >/dev/null && echo "$file"
}

teardown() {
    on "$1" 'sudo bash -s' < "$here/teardown.sh"
}

compile_softether() {
    [ -x "$LAB_DIR/softether/vpnserver" ] && return 0
    local image=vpnrs-softether-stock
    sed '/^COPY fixture/d' "$here/../softether/Dockerfile" | docker build -q --target builder -t "$image" - >/dev/null
    mkdir -p "$LAB_DIR/softether"
    docker run --rm --network none "$image" tar -C /stock -cf - . | tar -xf - -C "$LAB_DIR/softether"
}

provision() {
    local name="$1" octet pool pool6="" files dir=/run/vpnrs-provision rc=0
    [ "$name" != softether ] || compile_softether
    describe "$name"
    backup "$name" >/dev/null
    tar -cf - -C "$LAB_DIR" "${files[@]}" -C "$here" base.sh "$name.sh" \
        | on "$name" "sudo sh -c 'rm -rf $dir && install -d -m 700 $dir && tar -xf - --no-same-owner -C $dir'"
    on "$name" "cd / && sudo env PRIVATE_ADDR=$PRIVATE_NET.$octet/24 POOL='$pool' ${pool6:+PRIVATE_ADDR6=$PRIVATE_NET6:$octet/64 POOL6=$pool6} sh -c 'cd $dir && bash $dir/$name.sh'" || rc=$?
    on "$name" "sudo rm -rf $dir"
    [ "$rc" = 0 ] || { echo "$name: provisioning failed" >&2; return "$rc"; }
    echo "$name: ready"
}

check() {
    echo "== $1"
    on "$1" 'hostname; echo "sudo: $(sudo -n whoami 2>&1)"; cloud-init status; uname -r
        echo "machine-id: $(cat /etc/machine-id)"; ip -br addr; ip route; free -m | sed -n 2p
        df -h / | tail -1; timedatectl show -p NTPSynchronized'
}

keys() {
    "$here/../routeros/lab.sh" keys
    local key
    for key in OVPN_TLS_CRYPT OVPN_TLS_AUTH; do
        [ -s "$SECRETS/$key" ] || (umask 077; static_key > "$SECRETS/$key")
    done
}

profile() { # profile NAME < TOML
    (umask 077; cat > "$PROFILES/$1.toml")
}

revocation_list() { # revocation_list BUNDLE CRL_OPTIONS CERT...: the lab CA and a list that revokes CERT...
    local bundle="$1" options="$2" pki="$LAB_DIR/pki" dir cert; shift 2
    dir="$(mktemp -d)"
    : > "$dir/index"; echo 01 > "$dir/number"
    printf '[ca]\ndefault_ca=lab\n[lab]\ndatabase=%s\ncrlnumber=%s\ndefault_md=sha256\ncrl_extensions=crl\n[crl]\nauthorityKeyIdentifier=keyid\n' \
        "$dir/index" "$dir/number" > "$dir/conf"
    for cert in "$@"; do
        printf 'R\t491231235959Z\t250101000000Z,keyCompromise\t%s\tunknown\t/CN=%s\n' \
            "$(openssl x509 -in "$pki/$cert.pem" -noout -serial | cut -d= -f2)" "$cert" >> "$dir/index"
    done
    # The options are words of their own.
    # shellcheck disable=SC2086
    openssl ca -gencrl -config "$dir/conf" -cert "$pki/ca.pem" -keyfile "$pki/ca.key" $options -out "$dir/crl" 2>/dev/null
    cat "$pki/ca.pem" "$dir/crl" > "$PROFILES/$bundle.pem"
    rm -rf "$dir"
}

wireguard_profile() { # wireguard_profile NAME KEY ADDRESS PSK|- [ADDRESS6]
    # Quotes inside an expansion do not survive a here-document, so they are added here.
    local psk_line="" address6="" allowed6=""
    [ -z "${5:-}" ] || { address6=", \"$5/128\""; allowed6=", \"$PRIVATE_NET6:/64\""; }
    cp "$SECRETS/$2" "$PROFILES/$1.key"
    if [ "$4" != - ]; then
        cp "$SECRETS/$4" "$PROFILES/$1.psk"
        psk_line="preshared_key_file = \"$1.psk\""
    fi
    profile "$1" <<TOML
protocol = "wireguard"

[wireguard]
private_key_file = "$1.key"
addresses = ["$3/32"$address6]
dns = ["$PRIVATE_NET.10"]

[wireguard.peer]
public_key = "$wg_pub"
$psk_line
endpoint = "$(endpoint wireguard):51820"
allowed_ips = ["10.240.12.0/24", "$PRIVATE_NET.0/24"$allowed6]
persistent_keepalive = 15
TOML
}

sstp_profile() { # sstp_profile NAME CA SERVER_NAME LINE...
    local name="$1" ca="$2" server="$3"; shift 3
    {
        printf 'protocol = "sstp"\n\n[sstp]\nendpoint = "%s:443"\n' "$(endpoint softether)"
        printf 'gateway_name = "%s"\ngateway_ca_file = "%s.pem"\nroutes = ["%s.0/24"]\n' "$server" "$ca" "$PRIVATE_NET"
        printf '%s\n' "$@"
    } | profile "$name"
}

openvpn_profile() { # openvpn_profile NAME PORT CA SERVER_NAME CERT|- PASSWORD|- [LINE...]; the gateway is $gateway
    # PORT is a UDP port, tcp:PORT, or tcp6:PORT for TCP to the gateway's IPv6 address.
    local name="$1" port="$2" ca="$3" server="$4" cert="$5" password="$6" remote; shift 6
    case "$port" in
        tcp6:*) remote="tcp://[$(endpoint6 "$gateway")]:${port#*:}" ;;
        tcp:*) remote="tcp://$(endpoint "$gateway"):${port#*:}" ;;
        *) remote="$(endpoint "$gateway"):$port" ;;
    esac
    {
        printf 'protocol = "openvpn"\n\n[openvpn]\nremotes = ["%s"]\n' "$remote"
        printf 'ca_file = "%s.pem"\nverify_x509_name = "%s"\n' "$ca" "$server"
        [ "$cert" = - ] || printf 'cert_file = "%s.pem"\nkey_file = "%s.key"\n' "$cert" "$cert"
        [ $# = 0 ] || printf '%s\n' "$@"
        [ "$password" = - ] || printf '\n[openvpn.user_auth]\nusername = "%s"\npassword_file = "%s"\n' "${ovpn_user:-vpnrs-ovpn}" "$password"
    } | profile "$name"
}

ipsec_profile() { # ipsec_profile NAME GATEWAY_ID LINE...; the gateway is $gateway
    local name="$1" id="$2"; shift 2
    {
        printf 'protocol = "ipsec"\n\n[ipsec]\ngateway = "%s:4500"\ngateway_id = "%s"\n' \
            "$(endpoint "$gateway")" "$id"
        printf '%s\n' "$@"
    } | profile "$name"
}

l2tp_profile() { # l2tp_profile NAME GATEWAY_ID PSK PASSWORD OPT_INS LINE...; the gateway is $gateway
    local name="$1" id="$2" psk="$3" password="$4" opt_ins="$5"; shift 5
    {
        printf 'protocol = "l2tp"\n\n[l2tp]\ngateway = "%s:4500"\ngateway_id = "%s"\n' "$(endpoint "$gateway")" "$id"
        printf 'psk_file = "%s"\nppp_username = "vpnrs-l2tp"\nppp_password_file = "%s"\n' "$psk" "$password"
        printf 'allow_legacy = [%s]\nroutes = ["%s.0/24"]\n' "$opt_ins" "$PRIVATE_NET"
        printf '%s\n' "$@"
    } | profile "$name"
}

endpoint() { ssh -T -G -F "$SSH_CONFIG" "vpn-$1" | awk '$1 == "hostname" { print $2 }'; }

endpoint6() { # the address its management NIC learned from the router
    on "$1" 'ip -6 -o address show scope global -temporary dev "$(ip -4 route show default | awk "{print \$5; exit}")"' \
        | awk '{ sub("/.*", "", $4); print $4; exit }'
}

profiles() {
    local name wg_pub id=vpn.vpnrs.test ca='ca_file = "ca.pem"'
    mkdir -p "$PROFILES" && chmod 700 "$PROFILES"
    cp "$LAB_DIR"/pki/{ca,rogue-ca,alice,alice-rsa,mallory,expired}.pem \
        "$LAB_DIR"/pki/{alice,alice-rsa,mallory,expired}.key "$PROFILES/"
    for name in EAP_PASSWORD IKE_PSK OVPN_PASSWORD WRONG_PASSWORD OVPN_TLS_CRYPT OVPN_TLS_AUTH; do
        cp "$SECRETS/$name" "$PROFILES/$name"
    done

    wg_pub="$(on wireguard cat /etc/vpnrs/wireguard.pub)"
    wireguard_profile wg WG_A_KEY 10.240.12.2 -
    # For comparisons: the MTU reference.sh gives the stock client, which needs no fragments.
    sed '/^\[wireguard\]/a mtu = 1360' "$PROFILES/wg.toml" | profile wg-mtu1360
    wireguard_profile wg6 WG_A_KEY 10.240.12.2 - fd54:240:12::2
    wireguard_profile wg-psk WG_B_KEY 10.240.12.3 WG_B_PSK
    wireguard_profile wg-wrong-psk WG_B_KEY 10.240.12.3 WG_WRONG_PSK
    wireguard_profile wg-unknown-key WG_ROGUE_KEY 10.240.12.4 -

    local gateway=openvpn
    local crypt='tls_crypt_key_file = "OVPN_TLS_CRYPT"'
    local auth='tls_auth_key_file = "OVPN_TLS_AUTH"' digest='tls_auth_digest = "SHA256"'
    openvpn_profile ovpn-cert 1194 ca $id alice -
    openvpn_profile ovpn-password 1195 ca $id - OVPN_PASSWORD "$crypt"
    openvpn_profile ovpn-tls12 1196 ca $id alice OVPN_PASSWORD "$auth" "$digest"
    openvpn_profile ovpn-rekey 1197 ca $id alice -
    openvpn_profile ovpn-full 1198 ca $id alice -
    # These servers assign IPv6 too.
    openvpn_profile ovpn-dual 1199 ca $id alice -
    openvpn_profile ovpn-tcp-dual tcp:1197 ca $id alice -
    openvpn_profile ovpn-full6 1200 ca $id alice -
    openvpn_profile ovpn-tcp tcp:1194 ca $id alice -
    openvpn_profile ovpn-tcp6 tcp6:1194 ca $id alice -
    openvpn_profile ovpn-tcp-password tcp:1195 ca $id - OVPN_PASSWORD "$crypt"
    openvpn_profile ovpn-tcp-rekey tcp:1196 ca $id alice -
    openvpn_profile ovpn-rogue-client 1194 ca $id mallory -
    openvpn_profile ovpn-expired-client 1194 ca $id expired -
    openvpn_profile ovpn-rogue-ca 1194 rogue-ca $id alice -
    openvpn_profile ovpn-wrong-name 1194 ca other.vpnrs.test alice -
    openvpn_profile ovpn-wrong-password 1195 ca $id - WRONG_PASSWORD "$crypt"
    openvpn_profile ovpn-no-tls-crypt 1195 ca $id - OVPN_PASSWORD

    gateway=strongswan
    local bob='eap_identity = "bob@vpnrs.test"' psk='eap_identity = "psk@vpnrs.test"'
    local eap_ca='eap_ca_file = "ca.pem"' opt_in='allow_legacy = ["ike-preshared-key"]'
    ipsec_profile ike-mschapv2 $id "$ca" "$bob" 'password_file = "EAP_PASSWORD"'
    # The one login with an IPv6 pool.
    ipsec_profile ike-dual $id "$ca" 'eap_identity = "dual@vpnrs.test"' 'password_file = "EAP_PASSWORD"' 'ipv6 = true'
    ipsec_profile ike-wrong-password $id "$ca" "$bob" 'password_file = "WRONG_PASSWORD"'
    ipsec_profile ike-rogue-ca $id 'ca_file = "rogue-ca.pem"' "$bob" 'password_file = "EAP_PASSWORD"'
    ipsec_profile ike-wrong-id other.vpnrs.test "$ca" "$bob" 'password_file = "EAP_PASSWORD"'
    local who
    for who in alice mallory expired; do
        ipsec_profile "ike-tls-$who" $id "$ca" "$eap_ca" 'eap_identity = "alice@vpnrs.test"' \
            "eap_server_name = \"$id\"" "cert_file = \"$who.pem\"" "key_file = \"$who.key\""
    done
    ipsec_profile ike-psk $id "$psk" 'psk_file = "IKE_PSK"' "$opt_in"
    ipsec_profile ike-psk-wrong $id "$psk" 'psk_file = "WRONG_PASSWORD"' "$opt_in"

    gateway=libreswan
    ipsec_profile libreswan-psk $id "$psk" 'psk_file = "IKE_PSK"' "$opt_in"
    ipsec_profile libreswan-psk-wrong $id "$psk" 'psk_file = "WRONG_PASSWORD"' "$opt_in"

    gateway=l2tp
    local v2='"ike-preshared-key", "ppp-mschapv2"' who2='eap_identity = "l2tp@vpnrs.test"'
    l2tp_profile l2tp-ike2 $id IKE_PSK OVPN_PASSWORD "$v2" "$who2"
    l2tp_profile l2tp-ike2-wrong-password $id IKE_PSK WRONG_PASSWORD "$v2" "$who2"
    l2tp_profile l2tp-ike1 $id IKE_PSK OVPN_PASSWORD "\"ikev1\", $v2" 'ike_version = 1'
    l2tp_profile l2tp-ike1-wrong-psk $id WRONG_PASSWORD OVPN_PASSWORD "\"ikev1\", $v2" 'ike_version = 1'

    gateway=softether
    local user='username = "vpnrs-sstp"' chap='allow_legacy = ["ppp-mschapv2"]'
    sstp_profile softether-sstp ca $id "$user" 'password_file = "OVPN_PASSWORD"' "$chap"
    sstp_profile softether-sstp-wrong-password ca $id "$user" 'password_file = "WRONG_PASSWORD"' "$chap"
    sstp_profile softether-sstp-rogue-ca rogue-ca $id "$user" 'password_file = "OVPN_PASSWORD"' "$chap"
    sstp_profile softether-sstp-wrong-name ca other.vpnrs.test "$user" 'password_file = "OVPN_PASSWORD"' "$chap"
    sstp_profile softether-sstp-tls ca $id 'eap_identity = "alice@vpnrs.test"' "eap_server_name = \"$id\"" \
        'eap_ca_file = "ca.pem"' 'cert_file = "alice-rsa.pem"' 'key_file = "alice-rsa.key"'
    openvpn_profile softether-ovpn 1194 ca $id - OVPN_PASSWORD 'allow_legacy = ["openvpn-tls1-prf-data-keys"]'
    openvpn_profile softether-ovpn-tcp tcp:443 ca $id - OVPN_PASSWORD 'allow_legacy = ["openvpn-tls1-prf-data-keys"]'
    openvpn_profile softether-ovpn-no-opt-in 1194 ca $id - OVPN_PASSWORD
    openvpn_profile softether-ovpn-wrong-password 1194 ca $id - WRONG_PASSWORD 'allow_legacy = ["openvpn-tls1-prf-data-keys"]'
    l2tp_profile softether-l2tp "$(endpoint softether)" IKE_PSK OVPN_PASSWORD "\"ikev1\", $v2" 'ike_version = 1'
    l2tp_profile softether-l2tp-wrong-psk "$(endpoint softether)" WRONG_PASSWORD OVPN_PASSWORD "\"ikev1\", $v2" 'ike_version = 1'
    # The same servers with revocation lists of three kinds beside the CA.
    revocation_list ca-crl "-crldays 365"
    revocation_list ca-revoked "-crldays 365" server server-rsa
    revocation_list ca-stale "-crl_lastupdate 20250101000000Z -crl_nextupdate 20250201000000Z"
    local kind
    for kind in crl revoked stale; do
        gateway=openvpn; openvpn_profile "ovpn-$kind" 1194 "ca-$kind" $id alice -
        openvpn_profile "ovpn-tcp-$kind" tcp:1194 "ca-$kind" $id alice -
        gateway=strongswan
        ipsec_profile "ike-$kind" $id "ca_file = \"ca-$kind.pem\"" "$bob" 'password_file = "EAP_PASSWORD"'
        sstp_profile "softether-sstp-$kind" "ca-$kind" $id "$user" 'password_file = "OVPN_PASSWORD"' "$chap"
    done

    # One login for each client of the long run.
    local n ovpn_user
    for n in {01..10}; do
        wireguard_profile "soak-wg-$n" "WG_SOAK_${n}_KEY" "10.240.12.1$n" -
        ovpn_user="soak-$n" gateway=openvpn
        openvpn_profile "soak-ovpn-$n" 1195 ca $id - OVPN_PASSWORD "$crypt"
        openvpn_profile "soak-ovpn-tcp-$n" tcp:1195 ca $id - OVPN_PASSWORD "$crypt"
        gateway=strongswan
        ipsec_profile "soak-ike-$n" $id "$ca" "eap_identity = \"$n@soak.vpnrs.test\"" 'password_file = "EAP_PASSWORD"'
    done
    chmod 600 "$PROFILES"/*
    echo "profiles in $PROFILES"
}

cmd="${1:-}"; [ $# -gt 0 ] && shift
case "$cmd" in
    check)
        [ $# -gt 0 ] || set -- "${ALL[@]}"
        for server in "$@"; do check "$server"; done ;;
    health)
        [ $# -gt 0 ] || set -- "${ALL[@]}"
        failed=0
        for server in "$@"; do health "$server" || failed=1; done
        exit "$failed" ;;
    keys) keys ;;
    profiles) profiles ;;
    reset)
        [ $# -gt 0 ] || { echo "name at least one server" >&2; exit 2; }
        for server in "$@"; do
            on "$server" "sudo systemctl restart $(units "$server")" && health "$server"
        done ;;
    backup | teardown)
        [ $# -gt 0 ] || { echo "name at least one server" >&2; exit 2; }
        for server in "$@"; do describe "$server"; "$cmd" "$server"; done ;;
    provision)
        [ $# -gt 0 ] || { echo "name at least one server" >&2; exit 2; }
        for server in "$@"; do provision "$server"; done ;;
    *) sed -n '2,20p' "$0" >&2; exit 2 ;;
esac

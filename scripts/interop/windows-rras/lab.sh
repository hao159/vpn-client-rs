#!/usr/bin/env bash
# RRAS on Windows Server as a lab peer for SSTP, IKEv2 and L2TP/IPsec.
#
#   ./lab.sh keys        # login, pre-shared key and server certificate of this server only
#   ./lab.sh provision   # configures RRAS for SSTP and IKEv2; safe to run again
#   ./lab.sh provision PreSharedKey   # for SSTP and L2TP instead: RRAS does not do both
#   ./lab.sh profiles    # client profiles
#   ./lab.sh run FILE    # runs a PowerShell file on the server
#
# The server needs the RemoteAccess role installed, OpenSSH with a key, and a second NIC on
# the private LAN. An OpenSSH config names it vpn-windows. The lab CA comes from
# ../routeros/lab.sh keys. Secrets stay in $VPNRS_LAB_DIR and reach the server over SSH, in
# a directory that only administrators can read and that is removed afterwards.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="${VPNRS_LAB_DIR:-$HOME/vpnrs-lab}"
SSH_CONFIG="${VPNRS_WINDOWS_SSH_CONFIG:-$HOME/.ssh/config.vpnrs-windows}"
PUBLIC_NIC="${VPNRS_WINDOWS_PUBLIC_NIC:-LAN}"
PRIVATE_NIC="${VPNRS_WINDOWS_PRIVATE_NIC:-LAB}"
PRIVATE_NET="${VPNRS_WINDOWS_PRIVATE_NET:-172.30.54.0}"
POOL_NET="${VPNRS_WINDOWS_POOL_NET:-10.240.17.0}"
NAME=windows.vpnrs.test
DIR='C:\vpnrs-setup'
PKI="$LAB_DIR/pki" SECRETS="$LAB_DIR/secrets" PROFILES="$LAB_DIR/profiles-windows"

remote() { ssh -F "$SSH_CONFIG" -o BatchMode=yes -o ConnectTimeout=8 vpn-windows "$@"; }
powershell() { remote "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass $*"; }

keys() {
    umask 077
    [ -s "$PKI/ca.key" ] || { echo "no lab CA; run ../routeros/lab.sh keys" >&2; exit 1; }
    mkdir -p "$SECRETS"
    # The prefix satisfies the password policy of Windows whatever the random part holds.
    [ -s "$SECRETS/WIN_PASSWORD" ] || echo "Aa1-$(head -c 18 /dev/urandom | base64 | tr '+/' '-_')" > "$SECRETS/WIN_PASSWORD"
    [ -s "$SECRETS/WIN_PSK" ] || head -c 24 /dev/urandom | base64 | tr '+/' '-_' > "$SECRETS/WIN_PSK"
    if [ ! -s "$PKI/windows.pem" ]; then
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$PKI/windows.key"
        openssl req -new -key "$PKI/windows.key" -subj "/CN=$NAME" | openssl x509 -req \
            -CA "$PKI/ca.pem" -CAkey "$PKI/ca.key" -CAcreateserial -days 825 -out "$PKI/windows.pem" -extfile <(
                printf 'basicConstraints=CA:false\nkeyUsage=critical,digitalSignature\n'
                printf 'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$NAME") 2>/dev/null
    fi
    echo "keys in $LAB_DIR"
}

provision() {
    local clients="${VPNRS_WINDOWS_CLIENT_NETS:?set it to the networks that may connect, such as 192.0.2.0/24}"
    umask 077; tmp="$(mktemp -d)"
    head -c 24 /dev/urandom | base64 > "$tmp/pfx.pass"
    openssl pkcs12 -export -inkey "$PKI/windows.key" -in "$PKI/windows.pem" -passout "file:$tmp/pfx.pass" -out "$tmp/server.pfx"
    cp "$PKI/ca.pem" "$tmp/ca.crt"; cp "$SECRETS/WIN_PASSWORD" "$tmp/user.pass"; cp "$SECRETS/WIN_PSK" "$tmp/ipsec.psk"
    cp "$here/setup.ps1" "$tmp/"
    trap 'rm -rf "$tmp"; powershell "-Command \"Remove-Item -Recurse -Force $DIR -ErrorAction SilentlyContinue\"" || true' EXIT
    powershell "-Command \"New-Item -ItemType Directory -Force $DIR | Out-Null; icacls $DIR /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null\""
    scp -q -F "$SSH_CONFIG" "$tmp"/* vpn-windows:/C:/vpnrs-setup/
    powershell "-File $DIR\\setup.ps1 -PublicNic $PUBLIC_NIC -PrivateNic $PRIVATE_NIC -PrivateNet $PRIVATE_NET -PoolNet $POOL_NET -ClientNetworks '$clients' -Dns ${VPNRS_WINDOWS_DNS:-172.30.54.10} -TunnelAuth ${1:-Certificates}"
}

write_profile() { (umask 077; cat > "$PROFILES/$1.toml"); }

sstp_profile() { # sstp_profile NAME CA SERVER_NAME PASSWORD
    write_profile "$1" <<T
protocol = "sstp"

[sstp]
endpoint = "$address:443"
gateway_name = "$3"
gateway_ca_file = "$2.pem"
username = "vpnrs-win"
password_file = "$4"
allow_legacy = ["ppp-mschapv2"]
routes = ["${PRIVATE_NET}/24"]
T
}

ike_profile() { # ike_profile NAME CA GATEWAY_ID PASSWORD
    write_profile "$1" <<T
protocol = "ipsec"

[ipsec]
gateway = "$address:4500"
gateway_id = "$3"
ca_file = "$2.pem"
eap_identity = "${HOST_PREFIX:-}vpnrs-win"
password_file = "$4"
T
}

l2tp_profile() { # l2tp_profile NAME PSK PASSWORD
    write_profile "$1" <<T
protocol = "l2tp"

[l2tp]
gateway = "$address:4500"
gateway_id = "$address"
ike_version = 1
psk_file = "$2"
ppp_username = "vpnrs-win"
ppp_password_file = "$3"
allow_legacy = ["ikev1", "ike-preshared-key", "ppp-mschapv2"]
routes = ["${PRIVATE_NET}/24"]
T
}

profiles() {
    local address; address="$(ssh -T -G -F "$SSH_CONFIG" vpn-windows | awk '$1 == "hostname" { print $2 }')"
    umask 077; mkdir -p "$PROFILES"
    cp "$PKI"/{ca,rogue-ca}.pem "$SECRETS"/{WIN_PASSWORD,WIN_PSK,WRONG_PASSWORD} "$PROFILES/"
    sstp_profile sstp ca $NAME WIN_PASSWORD
    sstp_profile sstp-wrong-password ca $NAME WRONG_PASSWORD
    sstp_profile sstp-rogue-ca rogue-ca $NAME WIN_PASSWORD
    sstp_profile sstp-wrong-name ca other.vpnrs.test WIN_PASSWORD
    ike_profile ike ca $NAME WIN_PASSWORD
    HOST_PREFIX="$(remote hostname | tr -d '\r')\\\\" ike_profile ike-host-name ca $NAME WIN_PASSWORD
    ike_profile ike-wrong-password ca $NAME WRONG_PASSWORD
    ike_profile ike-rogue-ca rogue-ca $NAME WIN_PASSWORD
    ike_profile ike-wrong-id ca other.vpnrs.test WIN_PASSWORD
    l2tp_profile l2tp WIN_PSK WIN_PASSWORD
    l2tp_profile l2tp-wrong-password WIN_PSK WRONG_PASSWORD
    l2tp_profile l2tp-wrong-psk WRONG_PASSWORD WIN_PASSWORD
    echo "profiles in $PROFILES"
}

run() {
    scp -q -F "$SSH_CONFIG" "$1" vpn-windows:vpnrs-run.ps1
    powershell '-File vpnrs-run.ps1; Remove-Item vpnrs-run.ps1'
}

case "${1:-}" in
    keys) keys ;;
    provision) provision "${2:-}" ;;
    profiles) profiles ;;
    run) run "$2" ;;
    *) sed -n '2,14p' "$0" >&2; exit 2 ;;
esac

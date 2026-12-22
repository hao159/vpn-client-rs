#!/usr/bin/env bash
# Drives the MikroTik RouterOS interop lab (README.md beside this file).
#
#   lab.sh keys                  create missing client keys and passwords
#   lab.sh provision <part>...   import base, wireguard, openvpn, ipsec into the routers
#   lab.sh profiles              write the client profiles the live tests load
#   lab.sh backup                export both routers into $LAB_DIR/backups
#   lab.sh cleanup               remove every "vpnrs:" object from both routers
#
# Secrets, rendered scripts and profiles live in $VPNRS_LAB_DIR (default ~/vpnrs-lab),
# never in the repository.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="${VPNRS_LAB_DIR:-$HOME/vpnrs-lab}"
SSH_CONFIG="${VPNRS_LAB_SSH_CONFIG:-$HOME/.ssh/config.vpnrs-lab}"
ENDPOINT="${VPNRS_LAB_ENDPOINT:-10.222.1.240}"
SECRETS="$LAB_DIR/secrets"
PROFILES="$LAB_DIR/profiles"

ros() { ssh -F "$SSH_CONFIG" -o BatchMode=yes "$@"; }

secret() { cat "$SECRETS/$1"; }

new_secret() {
    # new_secret NAME COMMAND...: write COMMAND's output to a 0600 file unless it exists.
    local name="$1"; shift
    [ -s "$SECRETS/$name" ] && return 0
    (umask 077; "$@" > "$SECRETS/$name")
}

wg_private() { openssl genpkey -algorithm X25519 -outform DER | tail -c 32 | base64; }
wg_public() {
    # The public key of a base64 X25519 private key, via a PKCS#8 wrapper.
    { printf '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x6e\x04\x22\x04\x20'
      base64 -d < "$SECRETS/$1"; } \
        | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | base64
}
random_b64() { head -c 32 /dev/urandom | base64; }
random_word() { head -c 18 /dev/urandom | base64 | tr '+/' '-_'; }

cmd_keys() {
    mkdir -p "$SECRETS" && chmod 700 "$LAB_DIR" "$SECRETS"
    local who
    for who in A B ROGUE; do
        new_secret "WG_${who}_KEY" wg_private
        new_secret "WG_${who}_PUB" wg_public "WG_${who}_KEY"
    done
    new_secret WG_B_PSK random_b64
    new_secret WG_WRONG_PSK random_b64
    new_secret OVPN_PASSWORD random_word
    new_secret EAP_PASSWORD random_word
    new_secret RADIUS_SECRET random_word
    echo "secrets in $SECRETS"
}

render() {
    # Replace every @NAME@ with the secret NAME; refuse a placeholder with no secret.
    local src="$1" out="$2" name
    cp "$src" "$out"
    for name in $(grep -o '@[A-Z0-9_]*@' "$src" | tr -d @ | sort -u); do
        [ -s "$SECRETS/$name" ] || { echo "missing secret $name; run lab.sh keys" >&2; exit 1; }
        local value; value="$(secret "$name")"
        python3 -I -c 'import sys; p=sys.argv[1]; t=open(p).read().replace("@"+sys.argv[2]+"@", sys.argv[3]); open(p,"w").write(t)' \
            "$out" "$name" "$value"
    done
}

push() {
    # push HOST FILE.rsc: render, upload, import, then delete the copy on the router.
    local host="$1" rsc="$2" tmp name
    name="vpnrs-$(basename "$rsc")"
    tmp="$(mktemp -d)"; chmod 700 "$tmp"
    render "$rsc" "$tmp/$name"
    scp -q -F "$SSH_CONFIG" "$tmp/$name" "$host:$name"
    rm -rf "$tmp"
    if ! ros "$host" "/import file-name=$name verbose=no" | tee /dev/stderr | grep -q 'executed successfully'; then
        ros "$host" "/file remove [find name=$name]" || true
        echo "import of $rsc on $host failed" >&2; exit 1
    fi
    ros "$host" "/file remove [find name=$name]"
}

cmd_provision() {
    local part
    for part in "$@"; do
        case "$part" in
            base) push ips-lab "$here/ips-lab.rsc"; push vpn-lab "$here/vpn-lab-base.rsc" ;;
            wireguard|openvpn|ipsec) push vpn-lab "$here/vpn-lab-$part.rsc" ;;
            *) echo "unknown part $part" >&2; exit 2 ;;
        esac
    done
}

write_file() { # write_file MODE PATH < content
    (umask 077; cat > "$2"); chmod "$1" "$2"
}

wg_profile() {
    # wg_profile NAME KEY ADDRESS ALLOWED [PSK]
    local name="$1" key="$2" addr="$3" allowed="$4" psk="${5:-}"
    cp "$SECRETS/$key" "$PROFILES/$name.key"; chmod 600 "$PROFILES/$name.key"
    {
        echo 'protocol = "wireguard"'
        echo
        echo '[wireguard]'
        echo "private_key_file = \"$name.key\""
        echo "addresses = [\"$addr/32\"]"
        echo 'dns = ["172.30.50.10"]'
        echo 'mtu = 1420'
        echo
        echo '[wireguard.peer]'
        echo "public_key = \"$(ros vpn-lab ':put [/interface wireguard get wg-vpnrs public-key]' | tr -d '\r')\""
        if [ -n "$psk" ]; then
            cp "$SECRETS/$psk" "$PROFILES/$name.psk"; chmod 600 "$PROFILES/$name.psk"
            echo "preshared_key_file = \"$name.psk\""
        fi
        echo "endpoint = \"$ENDPOINT:51820\""
        echo "allowed_ips = [$allowed]"
        echo 'persistent_keepalive = 15'
    } | write_file 644 "$PROFILES/$name.toml"
}

cmd_profiles() {
    mkdir -p "$PROFILES" && chmod 700 "$PROFILES"
    local split='"10.77.10.0/24", "172.30.50.0/24"'
    wg_profile wg-split WG_A_KEY 10.77.10.2 "$split"
    wg_profile wg-full WG_A_KEY 10.77.10.2 '"0.0.0.0/0"'
    wg_profile wg-psk WG_B_KEY 10.77.10.3 "$split" WG_B_PSK
    wg_profile wg-wrong-psk WG_B_KEY 10.77.10.3 "$split" WG_WRONG_PSK
    wg_profile wg-unknown-key WG_ROGUE_KEY 10.77.10.4 "$split"
    echo "profiles in $PROFILES"
}

cmd_backup() {
    local ts host; ts="$(date +%y%m%d-%H%M%S)"
    mkdir -p "$LAB_DIR/backups" && chmod 700 "$LAB_DIR/backups"
    for host in ips-lab vpn-lab; do
        (umask 077; ros "$host" '/export show-sensitive' > "$LAB_DIR/backups/$host-$ts.rsc")
        echo "$LAB_DIR/backups/$host-$ts.rsc"
    done
}

cmd_cleanup() {
    push vpn-lab "$here/cleanup.rsc"
    push ips-lab "$here/cleanup.rsc"
}

case "${1:-}" in
    keys) cmd_keys ;;
    provision) shift; cmd_provision "$@" ;;
    profiles) cmd_profiles ;;
    backup) cmd_backup ;;
    cleanup) cmd_cleanup ;;
    *) sed -n '2,10p' "$0" >&2; exit 2 ;;
esac

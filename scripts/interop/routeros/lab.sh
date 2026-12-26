#!/usr/bin/env bash
# Drives the MikroTik RouterOS interop lab (README.md beside this file).
#
#   lab.sh keys                  create missing client keys and passwords
#   lab.sh provision <part>...   base, certs, wireguard, openvpn, radius, ipsec, sstp, l2tp, in that order
#   lab.sh profiles              write the client profiles the live tests load
#   lab.sh backup                export both routers into $LAB_DIR/backups
#   lab.sh provision v6; lab.sh profiles-v6; lab.sh cleanup-v6
#                                the same for the RouterOS 6 server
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
PROFILES="${VPNRS_LAB_PROFILES:-$LAB_DIR/profiles}"
PROFILES_V6="${VPNRS_LAB_PROFILES_V6:-$LAB_DIR/profiles-v6}"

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
    for who in A B ROGUE SOAK_{01..10}; do
        new_secret "WG_${who}_KEY" wg_private
        new_secret "WG_${who}_PUB" wg_public "WG_${who}_KEY"
    done
    new_secret WG_B_PSK random_b64
    new_secret WG_WRONG_PSK random_b64
    new_secret OVPN_PASSWORD random_word
    new_secret EAP_PASSWORD random_word
    new_secret RADIUS_SECRET random_word
    new_secret IKE_PSK random_word
    new_secret WRONG_PASSWORD random_word
    cmd_pki
    echo "secrets in $SECRETS"
}

PKI="$LAB_DIR/pki"

issue() {
    # issue NAME CA EXT CN [openssl x509 validity options...]: an ECDSA P-256 leaf (RSA
    # with KEY_ALG=rsa, 3072 bits unless KEY_BITS says so) signed by CA (a name under $PKI), or self-signed for "self".
    local name="$1" ca="$2" ext="$3" cn="$4"; shift 4
    [ -s "$PKI/$name.pem" ] && return 0
    if [ "${KEY_ALG:-ec}" = rsa ]; then
        (umask 077; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:${KEY_BITS:-3072} -out "$PKI/$name.key")
    else
        (umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$PKI/$name.key")
    fi
    printf '%b\n' "$ext" > "$PKI/$name.ext"
    if [ "$ca" = self ]; then
        openssl req -x509 -new -key "$PKI/$name.key" -subj "/CN=$cn" -days 825 \
            -extensions v3 -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n[v3]\n'; cat "$PKI/$name.ext") \
            -out "$PKI/$name.pem" 2>/dev/null
    else
        [ $# -gt 0 ] || set -- -days 825
        openssl req -new -key "$PKI/$name.key" -subj "/CN=$cn" -out "$PKI/$name.csr"
        openssl x509 -req -in "$PKI/$name.csr" -CA "$PKI/$ca.pem" -CAkey "$PKI/$ca.key" \
            -CAcreateserial -extfile "$PKI/$name.ext" "$@" -out "$PKI/$name.pem"
        rm -f "$PKI/$name.csr"
    fi
    rm -f "$PKI/$name.ext"
}

cmd_pki() {
    mkdir -p "$PKI" && chmod 700 "$PKI"
    local ca='basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash'
    local server='basicConstraints=CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName='
    local client='basicConstraints=CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName='
    issue ca self "$ca" "vpnrs lab CA"
    issue rogue-ca self "$ca" "vpnrs rogue CA"
    issue server ca "${server}DNS:vpn.vpnrs.test" vpn.vpnrs.test
    # RouterOS SSTP offers only RSA cipher suites, so its HTTPS certificate is RSA.
    KEY_ALG=rsa issue server-rsa ca \
        "${server/digitalSignature/digitalSignature,keyEncipherment}DNS:vpn.vpnrs.test" vpn.vpnrs.test
    issue radius ca "${server}DNS:radius.vpnrs.test" radius.vpnrs.test
    issue alice ca "${client}email:alice@vpnrs.test" alice@vpnrs.test
    # SoftEther takes no other client key than RSA with at most 2048 bits.
    KEY_ALG=rsa KEY_BITS=2048 issue alice-rsa ca "${client}email:alice@vpnrs.test" alice@vpnrs.test 2>/dev/null
    issue mallory rogue-ca "${client}email:mallory@vpnrs.test" mallory@vpnrs.test
    issue expired ca "${client}email:expired@vpnrs.test" expired@vpnrs.test \
        -not_before 20250101000000Z -not_after 20250201000000Z
}

render() {
    # Replace every @NAME@ with the secret NAME; refuse a placeholder with no secret.
    local src="$1" out="$2" name
    cp "$src" "$out"
    for name in $(grep -o '@[A-Z0-9_]*@' "$src" | tr -d @ | sort -u); do
        [ -s "$SECRETS/$name" ] || { echo "missing secret $name; run lab.sh keys" >&2; exit 1; }
        # The value goes through stdin: the process list shows arguments to every user.
        secret "$name" | python3 -I -c 'import sys; p=sys.argv[1]; v=sys.stdin.read().rstrip("\n"); t=open(p).read().replace("@"+sys.argv[2]+"@", v); open(p,"w").write(t)' \
            "$out" "$name"
    done
}

push() {
    # push HOST FILE.rsc: render, upload, import, then delete the copy on the router.
    local host="$1" rsc="$2" tmp name result
    name="vpnrs-$(basename "$rsc")"
    tmp="$(mktemp -d)"; chmod 700 "$tmp"
    render "$rsc" "$tmp/$name"
    scp -q -F "$SSH_CONFIG" "$tmp/$name" "$host:$name"
    rm -rf "$tmp"
    result="$(ros "$host" "/import file-name=$name verbose=no" 2>&1)" || true
    printf '%s\n' "$result" >&2
    if [[ "$result" != *'executed successfully'* ]]; then
        ros "$host" "/file remove [find name=$name]" || true
        echo "import of $rsc on $host failed" >&2; exit 1
    fi
    ros "$host" "/file remove [find name=$name]"
}

upload_certs() {
    # upload_certs HOST CERT...: the lab CA, and each server certificate with its key, as
    # vpnrs-ca and vpnrs-CERT.
    local host="$1" cert key_name; shift
    [ "$(ros "$host" ':put [:len [/certificate find name~"^vpnrs-"]]' | tr -d '\r')" = $(($# + 1)) ] && return 0
    scp -q -F "$SSH_CONFIG" "$PKI/ca.pem" "$host:vpnrs-ca.pem"
    ros "$host" ':if ([:len [/certificate find name=vpnrs-ca]] = 0) do={
        /certificate import file-name=vpnrs-ca.pem name=vpnrs-ca passphrase="" }' >/dev/null
    for cert in "$@"; do
        scp -q -F "$SSH_CONFIG" "$PKI/$cert.pem" "$host:vpnrs-$cert.pem"
        scp -q -F "$SSH_CONFIG" "$PKI/$cert.key" "$host:vpnrs-$cert.key"
        # RouterOS 6 refuses a name for the key of a certificate that already has one.
        key_name="name=vpnrs-$cert"; [ "$host" = v6-lab ] && key_name=
        # RouterOS 6 lists an uploaded file only after a moment.
        ros "$host" ":local n 0; :while ([:len [/file find name=vpnrs-$cert.key]] = 0 && \$n < 20) do={ :delay 500ms; :set n (\$n + 1) }
            :if ([:len [/certificate find name=vpnrs-$cert]] = 0) do={
            /certificate import file-name=vpnrs-$cert.pem name=vpnrs-$cert passphrase=\"\";
            /certificate import file-name=vpnrs-$cert.key $key_name passphrase=\"\" }" >/dev/null
    done
    ros "$host" '/file remove [find name~"^vpnrs-.*(pem|key)"]' >/dev/null
    ros "$host" '/certificate print terse where name~"^vpnrs-"' | cut -c1-90
}

provision_radius() {
    # Certificates by scp, secrets inside the script on stdin: never on a command line.
    ssh -F "$SSH_CONFIG" -o BatchMode=yes lab-radius 'install -d -m 700 /root/vpnrs-certs'
    scp -q -F "$SSH_CONFIG" "$PKI/ca.pem" "$PKI/radius.pem" "$PKI/radius.key" lab-radius:/root/vpnrs-certs/
    {
        printf "RADIUS_SECRET='%s'\nEAP_PASSWORD='%s'\nNAS_ADDRESS='%s'\nNAS_ADDRESS_V6='%s'\nTEST_CLIENT='%s'\n" \
            "$(secret RADIUS_SECRET)" "$(secret EAP_PASSWORD)" "${VPNRS_LAB_NAS:-10.222.1.241}" \
            "${VPNRS_LAB_NAS_V6-10.222.1.242}" "${VPNRS_LAB_TEST_HOST:-}"
        cat "$here/radius-setup.sh"
    } | ssh -F "$SSH_CONFIG" -o BatchMode=yes lab-radius 'sh -s'
}

cmd_provision() {
    local part
    for part in "$@"; do
        case "$part" in
            base) push ips-lab "$here/ips-lab.rsc"; push vpn-lab "$here/vpn-lab-base.rsc" ;;
            certs) upload_certs vpn-lab server server-rsa ;;
            v6) push ips-lab "$here/ips-lab-v6.rsc"; upload_certs v6-lab server server-rsa
                push v6-lab "$here/v6-lab.rsc" ;;
            wireguard|openvpn|ipsec|sstp|l2tp) push vpn-lab "$here/vpn-lab-$part.rsc" ;;
            radius) provision_radius ;;
            *) echo "unknown part $part" >&2; exit 2 ;;
        esac
    done
}

cmd_profiles_v6() {
    # Same formats as cmd_profiles, for the RouterOS 6 server behind its own ports.
    local file
    mkdir -p "$PROFILES_V6" && chmod 700 "$PROFILES_V6"
    cp "$PKI/ca.pem" "$PROFILES_V6/lab-ca.pem"; cp "$PKI/rogue-ca.pem" "$PROFILES_V6/rogue-ca.pem"
    cp "$SECRETS/IKE_PSK" "$PROFILES_V6/ike.psk"
    cp "$SECRETS/EAP_PASSWORD" "$PROFILES_V6/eap.pass"
    cp "$SECRETS/OVPN_PASSWORD" "$PROFILES_V6/ovpn.pass"
    cp "$SECRETS/WRONG_PASSWORD" "$PROFILES_V6/wrong.pass"
    PROFILES="$PROFILES_V6"
    ipsec_psk_profile ipsec-psk ike.psk
    ipsec_psk_profile ipsec-psk-wrong wrong.pass
    sstp_profile sstp lab-ca.pem vpn.vpnrs.test ovpn.pass '"ppp-mschapv2"'
    sstp_profile sstp-wrong-password lab-ca.pem vpn.vpnrs.test wrong.pass '"ppp-mschapv2"'
    sstp_profile sstp-rogue-ca rogue-ca.pem vpn.vpnrs.test ovpn.pass '"ppp-mschapv2"'
    ipsec_profile v6-ike-eap lab-ca.pem vpn.vpnrs.test eap.pass
    ovpn_profile v6-ovpn-tcp tcp:1195 lab-ca.pem vpn.vpnrs.test ovpn.pass
    l2tp_profile l2tp-ike2 ike.psk ovpn.pass
    l2tp_profile l2tp-ike2-wrong-password ike.psk wrong.pass
    l2tp_profile l2tp-ike1 ike.psk ovpn.pass ike1
    l2tp_profile l2tp-ike1-wrong-psk wrong.pass ovpn.pass ike1
    for file in "$PROFILES_V6"/*.toml; do
        sed -i -e 's/:4500"/:4501"/; s/:4443"/:4444"/; s/100\.64\.50\.10/100.64.50.12/' \
            -e 's/172\.30\.50\./172.30.53./; s/vpnrs-l2tp-ike1/vpnrs-l2tp/' "$file"
    done
    chmod 600 "$PROFILES_V6"/*
    echo "profiles in $PROFILES_V6"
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

ovpn_profile() {
    # ovpn_profile NAME [tcp:]PORT CA_FILE SERVER_NAME PASSWORD_FILE [LEGACY_MECHANISM...]
    # RouterOS 7 needs both OpenVPN mechanisms; they are the default here, `none` allows none.
    local legacy='"openvpn-tls12-without-ems", "openvpn-tls1-prf-data-keys"'
    local remote="$ENDPOINT:$2"
    case "$2" in tcp:*) remote="tcp://$ENDPOINT:${2#tcp:}" ;; esac
    case "${6:-}" in none) legacy= ;; ?*) legacy="\"$6\"" ;; esac
    {
        echo 'protocol = "openvpn"'
        echo
        echo '[openvpn]'
        echo "remotes = [\"$remote\"]"
        echo "ca_file = \"$3\""
        echo "verify_x509_name = \"$4\""
        echo "allow_legacy = [$legacy]"
        # Fits the lab's 1420-byte path with the 52 bytes OpenVPN adds. RouterOS ends an
        # OpenVPN session when a packet of its own meets a smaller path MTU.
        echo 'mtu = 1360'
        echo
        echo '[openvpn.user_auth]'
        echo 'username = "vpnrs-ovpn"'
        echo "password_file = \"$5\""
    } | write_file 644 "$PROFILES/$1.toml"
}

ipsec_profile() {
    # ipsec_profile NAME CA_FILE GATEWAY_ID PASSWORD_FILE
    {
        echo 'protocol = "ipsec"'
        echo
        echo '[ipsec]'
        echo "gateway = \"$ENDPOINT:4500\""
        echo "gateway_id = \"$3\""
        echo "ca_file = \"$2\""
        echo 'eap_identity = "alice@vpnrs.test"'
        echo "password_file = \"$4\""
        echo 'dpd_interval_secs = 15'
    } | write_file 644 "$PROFILES/$1.toml"
}

ipsec_tls_profile() {
    # ipsec_tls_profile NAME CLIENT [RADIUS_NAME] [RADIUS_CA_FILE]: EAP-TLS as CLIENT (under $PKI)
    cp "$PKI/$2.pem" "$PROFILES/$2.pem"; chmod 644 "$PROFILES/$2.pem"
    cp "$PKI/$2.key" "$PROFILES/$2.key"; chmod 600 "$PROFILES/$2.key"
    {
        echo 'protocol = "ipsec"'
        echo
        echo '[ipsec]'
        echo "gateway = \"$ENDPOINT:4500\""
        echo 'gateway_id = "vpn.vpnrs.test"'
        echo 'ca_file = "lab-ca.pem"'
        echo "eap_identity = \"$2@vpnrs.test\""
        echo "eap_server_name = \"${3:-radius.vpnrs.test}\""
        echo "eap_ca_file = \"${4:-lab-ca.pem}\""
        echo "cert_file = \"$2.pem\""
        echo "key_file = \"$2.key\""
    } | write_file 644 "$PROFILES/$1.toml"
}

ipsec_psk_profile() {
    # ipsec_psk_profile NAME PSK_FILE [GATEWAY_ID] [ALLOW_LEGACY]
    {
        echo 'protocol = "ipsec"'
        echo
        echo '[ipsec]'
        echo "gateway = \"$ENDPOINT:4500\""
        echo "gateway_id = \"${3:-vpn.vpnrs.test}\""
        echo 'eap_identity = "psk@vpnrs.test"'
        echo "psk_file = \"$2\""
        echo "allow_legacy = [${4-\"ike-preshared-key\"}]"
    } | write_file 644 "$PROFILES/$1.toml"
}

sstp_profile() {
    # sstp_profile NAME CA_FILE GATEWAY_NAME PASSWORD_FILE [ALLOW_LEGACY]: PPP MS-CHAPv2
    {
        echo 'protocol = "sstp"'
        echo
        echo '[sstp]'
        echo "endpoint = \"$ENDPOINT:4443\""
        echo "gateway_name = \"$3\""
        echo "gateway_ca_file = \"$2\""
        echo 'username = "vpnrs-sstp"'
        echo "password_file = \"$4\""
        echo "allow_legacy = [${5:-}]"
        echo 'routes = ["172.30.50.0/24"]'
    } | write_file 644 "$PROFILES/$1.toml"
}

l2tp_profile() {
    # l2tp_profile NAME PSK_FILE PASSWORD_FILE [ike1]: both secrets are legacy mechanisms
    local id='gateway_id = "vpn.vpnrs.test"' legacy='"ike-preshared-key", "ppp-mschapv2"' user=vpnrs-l2tp
    # The IKEv1 peer names itself by its WAN address and takes any client identity. Its
    # clients use another L2TP port, so that they can share the translated address with
    # an IKEv2 one.
    if [ "${4-}" = ike1 ]; then
        id=$'gateway_id = "100.64.50.10"\nike_version = 1\nlocal_port = 1702'
        legacy="\"ikev1\", $legacy" user=vpnrs-l2tp-ike1
    fi
    {
        echo 'protocol = "l2tp"'
        echo
        echo '[l2tp]'
        echo "gateway = \"$ENDPOINT:4500\""
        echo "$id"
        [ "${4-}" = ike1 ] || echo 'eap_identity = "l2tp@vpnrs.test"'
        echo "psk_file = \"$2\""
        echo "ppp_username = \"$user\""
        echo "ppp_password_file = \"$3\""
        echo "allow_legacy = [$legacy]"
        echo 'routes = ["172.30.50.0/24"]'
    } | write_file 644 "$PROFILES/$1.toml"
}

cmd_profiles() {
    mkdir -p "$PROFILES" && chmod 700 "$PROFILES"
    local split='"10.77.10.0/24", "172.30.50.0/24"'
    wg_profile wg-split WG_A_KEY 10.77.10.2 "$split"
    wg_profile wg-full WG_A_KEY 10.77.10.2 '"0.0.0.0/0"'
    wg_profile wg-psk WG_B_KEY 10.77.10.3 "$split" WG_B_PSK
    wg_profile wg-wrong-psk WG_B_KEY 10.77.10.3 "$split" WG_WRONG_PSK
    wg_profile wg-unknown-key WG_ROGUE_KEY 10.77.10.4 "$split"
    if ros vpn-lab ':put [:len [/interface ovpn-server server find comment="vpnrs: openvpn"]]' | grep -qv '^0'; then
        cp "$PKI/ca.pem" "$PROFILES/lab-ca.pem"; cp "$PKI/rogue-ca.pem" "$PROFILES/rogue-ca.pem"
        chmod 644 "$PROFILES/lab-ca.pem" "$PROFILES/rogue-ca.pem"
        cp "$SECRETS/OVPN_PASSWORD" "$PROFILES/ovpn.pass"; cp "$SECRETS/WRONG_PASSWORD" "$PROFILES/wrong.pass"
        chmod 600 "$PROFILES/ovpn.pass" "$PROFILES/wrong.pass"
        ovpn_profile ovpn-split 1194 lab-ca.pem vpn.vpnrs.test ovpn.pass
        ovpn_profile ovpn-tcp tcp:1194 lab-ca.pem vpn.vpnrs.test ovpn.pass
        ovpn_profile ovpn-strict 1194 lab-ca.pem vpn.vpnrs.test ovpn.pass none
        ovpn_profile ovpn-ems-only 1194 lab-ca.pem vpn.vpnrs.test ovpn.pass openvpn-tls12-without-ems
        ovpn_profile ovpn-full 1195 lab-ca.pem vpn.vpnrs.test ovpn.pass
        ovpn_profile ovpn-wrong-password 1194 lab-ca.pem vpn.vpnrs.test wrong.pass
        ovpn_profile ovpn-rogue-ca 1194 rogue-ca.pem vpn.vpnrs.test ovpn.pass
        ovpn_profile ovpn-wrong-name 1194 lab-ca.pem other.vpnrs.test ovpn.pass
    fi
    if ros vpn-lab ':put [:len [/ip ipsec identity find comment="vpnrs: ipsec"]]' | grep -qv '^0'; then
        cp "$PKI/ca.pem" "$PROFILES/lab-ca.pem"; cp "$PKI/rogue-ca.pem" "$PROFILES/rogue-ca.pem"
        chmod 644 "$PROFILES/lab-ca.pem" "$PROFILES/rogue-ca.pem"
        cp "$SECRETS/EAP_PASSWORD" "$PROFILES/eap.pass"; cp "$SECRETS/WRONG_PASSWORD" "$PROFILES/wrong.pass"
        chmod 600 "$PROFILES/eap.pass" "$PROFILES/wrong.pass"
        ipsec_profile ipsec-split lab-ca.pem vpn.vpnrs.test eap.pass
        ipsec_profile ipsec-wrong-password lab-ca.pem vpn.vpnrs.test wrong.pass
        ipsec_profile ipsec-rogue-ca rogue-ca.pem vpn.vpnrs.test eap.pass
        ipsec_profile ipsec-wrong-id lab-ca.pem other.vpnrs.test eap.pass
        ipsec_tls_profile ipsec-eap-tls alice
        ipsec_tls_profile ipsec-eap-tls-rogue-client mallory
        ipsec_tls_profile ipsec-eap-tls-expired-client expired
        ipsec_tls_profile ipsec-eap-tls-wrong-server alice other.vpnrs.test
        ipsec_tls_profile ipsec-eap-tls-rogue-server alice radius.vpnrs.test rogue-ca.pem
        cp "$SECRETS/IKE_PSK" "$PROFILES/ike.psk"; chmod 600 "$PROFILES/ike.psk"
        ipsec_psk_profile ipsec-psk ike.psk
        ipsec_psk_profile ipsec-psk-wrong wrong.pass
        ipsec_psk_profile ipsec-psk-wrong-id ike.psk other.vpnrs.test
        ipsec_psk_profile ipsec-psk-strict ike.psk vpn.vpnrs.test ''
    fi
    if ros vpn-lab ':put [/interface sstp-server server get enabled]' | grep -q true; then
        cp "$PKI/ca.pem" "$PROFILES/lab-ca.pem"; chmod 644 "$PROFILES/lab-ca.pem"
        cp "$PKI/alice.pem" "$PROFILES/alice.pem"; chmod 644 "$PROFILES/alice.pem"
        cp "$PKI/alice.key" "$PROFILES/alice.key"; chmod 600 "$PROFILES/alice.key"
        {
            echo 'protocol = "sstp"'
            echo
            echo '[sstp]'
            echo "endpoint = \"$ENDPOINT:4443\""
            echo 'gateway_name = "vpn.vpnrs.test"'
            echo 'gateway_ca_file = "lab-ca.pem"'
            echo 'eap_identity = "alice@vpnrs.test"'
            echo 'eap_server_name = "radius.vpnrs.test"'
            echo 'eap_ca_file = "lab-ca.pem"'
            echo 'cert_file = "alice.pem"'
            echo 'key_file = "alice.key"'
            echo 'routes = ["172.30.50.0/24"]'
        } | write_file 644 "$PROFILES/sstp-eap-tls.toml"
        cp "$PKI/rogue-ca.pem" "$PROFILES/rogue-ca.pem"; chmod 644 "$PROFILES/rogue-ca.pem"
        cp "$SECRETS/OVPN_PASSWORD" "$PROFILES/ovpn.pass"; cp "$SECRETS/WRONG_PASSWORD" "$PROFILES/wrong.pass"
        chmod 600 "$PROFILES/ovpn.pass" "$PROFILES/wrong.pass"
        sstp_profile sstp-split lab-ca.pem vpn.vpnrs.test ovpn.pass '"ppp-mschapv2"'
        sstp_profile sstp-strict lab-ca.pem vpn.vpnrs.test ovpn.pass
        sstp_profile sstp-wrong-password lab-ca.pem vpn.vpnrs.test wrong.pass '"ppp-mschapv2"'
        sstp_profile sstp-rogue-ca rogue-ca.pem vpn.vpnrs.test ovpn.pass '"ppp-mschapv2"'
        sstp_profile sstp-wrong-name lab-ca.pem other.vpnrs.test ovpn.pass '"ppp-mschapv2"'
    fi
    if ros vpn-lab ':put [/interface l2tp-server server get enabled]' | grep -q true; then
        cp "$SECRETS/IKE_PSK" "$PROFILES/ike.psk"
        cp "$SECRETS/OVPN_PASSWORD" "$PROFILES/ovpn.pass"; cp "$SECRETS/WRONG_PASSWORD" "$PROFILES/wrong.pass"
        chmod 600 "$PROFILES/ike.psk" "$PROFILES/ovpn.pass" "$PROFILES/wrong.pass"
        l2tp_profile l2tp-ike2 ike.psk ovpn.pass
        l2tp_profile l2tp-ike2-wrong-password ike.psk wrong.pass
        l2tp_profile l2tp-ike2-wrong-psk wrong.pass ovpn.pass
        l2tp_profile l2tp-ike1 ike.psk ovpn.pass ike1
        l2tp_profile l2tp-ike1-wrong-password ike.psk wrong.pass ike1
        l2tp_profile l2tp-ike1-wrong-psk wrong.pass ovpn.pass ike1
    fi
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
    profiles-v6) cmd_profiles_v6 ;;
    cleanup-v6) push v6-lab "$here/cleanup-v6.rsc" ;;
    backup) cmd_backup ;;
    cleanup) cmd_cleanup ;;
    *) sed -n '2,12p' "$0" >&2; exit 2 ;;
esac

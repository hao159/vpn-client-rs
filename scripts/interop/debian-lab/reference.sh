#!/bin/sh
# Stock clients against the Debian lab: proves a server with its reference client before
# the library is tested. Runs in the image of ../routeros/reference/Dockerfile:
#
#   docker run --rm --cap-add NET_ADMIN --device /dev/net/tun --device /dev/ppp -v ~/vpnrs-lab/profiles-debian:/p:ro \
#       -v $PWD/scripts/interop/debian-lab:/ref:ro vpnrs-routeros-ref /ref/reference.sh wg
#
# The argument is a profile: wg, wg-psk, ovpn-*, ike-mschapv2, ike-tls-alice, ike-psk,
# libreswan-psk, softether-ovpn or softether-sstp. Endpoints and secrets come from the profile the library uses.
set -eu
name="$1" p="/p/$1.toml" target="${VPNRS_LAB_TARGET:-172.30.54.10}"
field() { sed -n "s/^$1 = \"\([^\"]*\)\"$/\1/p" "$p" | head -1; }
wait_for() { for _ in $(seq 40); do grep -q "$1" "$2" && return 0; sleep 0.5; done; tail -30 "$2"; exit 1; }

case "$(field protocol)" in
wireguard)
    WG_I_PREFER_BUGGY_USERSPACE_TO_POLISHED_KMOD=1 wireguard-go wg0 2>/dev/null
    psk="$(field preshared_key_file)"
    nets="$(sed -n 's/^allowed_ips = \[\(.*\)\]$/\1/p' "$p" | tr -d '" ')"
    wg set wg0 private-key "/p/$(field private_key_file)" peer "$(field public_key)" \
        endpoint "$(field endpoint)" allowed-ips "$nets" ${psk:+preshared-key "/p/$psk"}
    ip address add "$(sed -n 's/^addresses = \["\(.*\)"\]$/\1/p' "$p")" dev wg0
    ip link set wg0 mtu 1360 up
    for net in $(echo "$nets" | tr , ' '); do ip route replace "$net" dev wg0; done ;;
openvpn)
    remote="$(sed -n 's/^remotes = \["\(.*\)"\]$/\1/p' "$p")"
    {
        printf 'client\ndev tun\nproto udp\nnobind\nremote %s %s\n' "${remote%:*}" "${remote#*:}"
        printf 'remote-cert-tls server\nverb 3\nca /p/%s\n' "$(field ca_file)"
        printf 'verify-x509-name %s name\n' "$(field verify_x509_name)"
        cert="$(field cert_file)"; [ -z "$cert" ] || printf 'cert /p/%s\nkey /p/%s\n' "$cert" "$(field key_file)"
        key="$(field tls_crypt_key_file)"; [ -z "$key" ] || printf 'tls-crypt /p/%s\n' "$key"
        key="$(field tls_auth_key_file)"
        [ -z "$key" ] || printf 'tls-auth /p/%s 1\nauth %s\n' "$key" "$(field tls_auth_digest)"
        [ -z "$(field password_file)" ] || printf 'auth-user-pass /tmp/auth\n'
        # SoftEther pushes no cipher; it takes the one the client names.
        case "$name" in softether-*) printf 'cipher AES-256-GCM\n' ;; esac
    } > /tmp/client.conf
    [ -z "$(field password_file)" ] || (umask 077; { field username; cat "/p/$(field password_file)"; echo; } > /tmp/auth)
    openvpn --config /tmp/client.conf --daemon --log /tmp/log
    wait_for 'Initialization Sequence Completed' /tmp/log
    grep -E 'Control Channel: TLS|Data Channel: cipher' /tmp/log ;;
sstp)
    # The certificate names the server; reach it by that name.
    host="$(field gateway_name)" remote="$(field endpoint)"
    echo "${remote%:*} $host" >> /etc/hosts
    sstpc --log-stderr --log-level 2 --ca-cert "/p/$(field gateway_ca_file)" --user "$(field username)" \
        --password "$(cat "/p/$(field password_file)")" "$host:${remote#*:}" require-mschap-v2 \
        refuse-eap refuse-pap refuse-chap noauth noipdefault nodefaultroute > /tmp/log 2>&1 &
    for _ in $(seq 40); do ip -4 addr show ppp0 2>/dev/null | grep -q inet && break; sleep 0.5; done
    ip -4 addr show ppp0 2>/dev/null | grep inet || { tail -20 /tmp/log; exit 1; }
    ip route add "${target%.*}.0/24" dev ppp0 ;;
*)
    d=/etc/swanctl id="$(field gateway_id)" me="$(field eap_identity)" gw="$(field gateway)"
    printf 'charon {\n load_modular = yes\n plugins {\n kernel-libipsec { load = yes }\n }\n filelog { stderr { default = 1 } }\n}\n' \
        > /etc/strongswan.d/vpnrs.conf
    server='auth = pubkey' secrets=
    [ -z "$(field ca_file)" ] || cp "/p/$(field ca_file)" $d/x509ca/ca.pem
    if [ -n "$(field psk_file)" ]; then
        server='auth = psk' client="auth = psk
            id = $me"
        secrets="ike-1 { secret = \"$(cat "/p/$(field psk_file)")\" }"
    elif [ -n "$(field cert_file)" ]; then
        cp "/p/$(field cert_file)" $d/x509/client.pem; cp "/p/$(field key_file)" $d/private/client.key
        client="auth = eap-tls
            certs = client.pem
            id = $me
            eap_id = $me
            aaa_id = $(field eap_server_name)"
    else
        client="auth = eap-mschapv2
            id = $me
            eap_id = $me"
        secrets="eap-1 { id = $me
            secret = \"$(cat "/p/$(field password_file)")\" }"
    fi
    cat > $d/conf.d/vpnrs.conf <<CONF
connections { vpnrs {
    version = 2
    remote_addrs = ${gw%:*}
    vips = 0.0.0.0
    local {
        $client
    }
    remote {
        $server
        id = $id
    }
    children { vpnrs { remote_ts = ${target%.*}.0/24 } }
} }
secrets {
    $secrets
}
CONF
    /usr/lib/ipsec/charon > /tmp/log 2>&1 &
    for _ in $(seq 40); do swanctl --stats >/dev/null 2>&1 && break; sleep 0.25; done
    swanctl --load-all >/dev/null 2>&1
    swanctl --initiate --child vpnrs --timeout 20 >/dev/null 2>&1 || { tail -30 /tmp/log; exit 1; }
    grep -E 'selected proposal|installing new virtual IP' /tmp/log ;;
esac

fail=0
check() { if [ "$3" = "$2" ]; then echo "$1: ok"; else echo "$1: FAIL got '$3'"; fail=1; fi; }
check tcp ref-tcp "$(echo ref-tcp | timeout 5 socat - "TCP:$target:7" || true)"
check udp ref-udp "$(echo ref-udp | timeout 5 socat -T3 - "UDP:$target:7" || true)"
check http "vpnrs-lab-target 172.30.50.10" "$(curl -s -m 5 "http://$target/" || true)"
# A 64 MiB download, for comparison with the library's download_rate test.
if [ -n "${VPNRS_RATE:-}" ]; then
    curl -s -m 60 -o /dev/null -w '%{speed_download}\n' "http://$target/vpnrs-64m" |
        awk '{printf "rate: %.0f Mbit/s\n", $1 * 8 / 1e6}'
fi
check dns "$target" "$(dig +short +time=2 +tries=2 "@$target" target-eth2.vpnrs.test || true)"
exit $fail

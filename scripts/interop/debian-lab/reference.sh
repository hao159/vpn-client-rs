#!/bin/sh
# Stock clients against the Debian lab: proves a server with its reference client before
# the library is tested. Runs in the image of ../routeros/reference/Dockerfile:
#
#   docker run --rm --cap-add NET_ADMIN --device /dev/net/tun --device /dev/ppp -v ~/vpnrs-lab/profiles-debian:/p:ro \
#       -v $PWD/scripts/interop/debian-lab:/ref:ro vpnrs-routeros-ref /ref/reference.sh wg
#
# The argument is a profile: wg, wg-psk, ovpn-*, ike-mschapv2, ike-tls-alice, ike-psk,
# libreswan-psk, libreswan-cert, softether-ovpn* or softether-sstp. Endpoints and secrets
# come from the profile the library uses. libreswan-cert has none, because the library has
# no certificate login without EAP: it takes the gateway from libreswan-psk. ocserv has none
# either, because its tests take a cookie: name its address in VPNRS_OCSERV.
set -eu
name="$1" p="/p/$1.toml" target6="" target="${VPNRS_LAB_TARGET:-172.30.54.10}"
[ "$name" != libreswan-cert ] || p=/p/libreswan-psk.toml
# These carry IPv6 too, which needs --sysctl net.ipv6.conf.all.disable_ipv6=0.
case "$name" in *-dual | ovpn-full6) target6=fd54:240:54::10 ;; esac
field() { sed -n "s/^$1 = \"\([^\"]*\)\"$/\1/p" "$p" | head -1; }
case "$target" in # the target's name on the LAN of the server
    172.30.50.*) target_name="target.vpnrs.test" ;;
    172.30.53.*) target_name="target-eth1.vpnrs.test" ;;
    *) target_name="target-eth2.vpnrs.test" ;;
esac
wait_for() { for _ in $(seq 40); do grep -q "$1" "$2" && return 0; sleep 0.5; done; tail -30 "$2"; exit 1; }

if [ "$name" = ocserv ]; then protocol=anyconnect; else protocol="$(field protocol)"; fi
case "$protocol" in
anyconnect)
    cat > /tmp/up <<'SH'
#!/bin/sh
[ "$reason" = connect ] || exit 0
ip link set "$TUNDEV" mtu "$INTERNAL_IP4_MTU" up
ip address add "$INTERNAL_IP4_ADDRESS/32" dev "$TUNDEV"
ip route add 172.30.54.0/24 dev "$TUNDEV"
SH
    chmod 755 /tmp/up
    openconnect --protocol=anyconnect --non-inter --no-external-auth --no-dtls --passwd-on-stdin --user vpnrs \
        --no-system-trust --cafile /p/ca.pem --resolve "vpn.vpnrs.test:$VPNRS_OCSERV" --script /tmp/up \
        --background https://vpn.vpnrs.test < /p/OVPN_PASSWORD > /tmp/log 2>&1 || { tail -20 /tmp/log; exit 1; }
    for _ in $(seq 20); do ip route | grep -q '^172.30.54.0/24' && break; sleep 0.5; done
    grep -E 'SSL connected|SSL negotiation|Connected as|TLS' /tmp/log ;;
wireguard)
    WG_I_PREFER_BUGGY_USERSPACE_TO_POLISHED_KMOD=1 wireguard-go wg0 2>/dev/null
    psk="$(field preshared_key_file)"
    nets="$(sed -n 's/^allowed_ips = \[\(.*\)\]$/\1/p' "$p" | tr -d '" ')"
    wg set wg0 private-key "/p/$(field private_key_file)" peer "$(field public_key)" \
        endpoint "$(field endpoint)" allowed-ips "$nets" ${psk:+preshared-key "/p/$psk"}
    ip address add "$(sed -n 's/^addresses = \["\(.*\)"\]$/\1/p' "$p")" dev wg0
    ip link set wg0 mtu "$(sed -n "s/^mtu = //p" "$p" | grep . || echo 1360)" up
    for net in $(echo "$nets" | tr , ' '); do ip route replace "$net" dev wg0; done ;;
openvpn)
    remote="$(sed -n 's/^remotes = \["\(.*\)"\]$/\1/p' "$p")"
    # HOST:PORT is UDP, tcp://HOST:PORT is TCP; an IPv6 address is in brackets.
    proto=udp host="${remote%:*}"
    case "$remote" in tcp://*) proto=tcp-client host="${host#tcp://}" ;; esac
    host="${host#[}"; host="${host%]}"
    {
        printf 'client\ndev tun\nproto %s\nnobind\nremote %s %s\n' "$proto" "$host" "${remote##*:}"
        printf 'remote-cert-tls server\nverb 3\nca /p/%s\n' "$(field ca_file)"
        printf 'verify-x509-name %s name\n' "$(field verify_x509_name)"
        cert="$(field cert_file)"; [ -z "$cert" ] || printf 'cert /p/%s\nkey /p/%s\n' "$cert" "$(field key_file)"
        key="$(field tls_crypt_key_file)"; [ -z "$key" ] || printf 'tls-crypt /p/%s\n' "$key"
        key="$(field tls_auth_key_file)"
        [ -z "$key" ] || printf 'tls-auth /p/%s 1\nauth %s\n' "$key" "$(field tls_auth_digest)"
        [ -z "$(field password_file)" ] || printf 'auth-user-pass /tmp/auth\n'
        # The library's default, for a fair comparison.
        [ -z "${VPNRS_REFERENCE_ONLY_CONNECT:-}" ] || printf 'tun-mtu 1400\n'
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
l2tp)
    # IPsec transport mode of the kernel, in this container's own network namespace.
    gw="$(field gateway)" id="$(field gateway_id)" me="$(field eap_identity)" version=2
    ! grep -qx 'ike_version = 1' "$p" || version=1
    port="${gw##*:}" ports=
    [ "$port" = 4500 ] || ports="local_port = 4500
    remote_port = $port"
    printf 'charon {\n filelog { stderr { default = 1 } }\n}\n' > /etc/strongswan.d/vpnrs.conf
    (umask 077; cat > /etc/swanctl/conf.d/vpnrs.conf <<CONF
connections { vpnrs {
    version = $version
    proposals = aes256-sha256-ecp256
    remote_addrs = ${gw%:*}
    $ports
    local {
        auth = psk
        ${me:+id = $me}
    }
    remote {
        auth = psk
        id = $id
    }
    children { vpnrs {
        mode = transport
        local_ts = dynamic[17/1701]
        remote_ts = dynamic[17/1701]
        esp_proposals = aes256gcm16,aes128gcm16,aes256-sha256
    } }
} }
secrets { ike-1 { secret = "$(cat "/p/$(field psk_file)")" } }
CONF
    )
    /usr/lib/ipsec/charon > /tmp/log 2>&1 &
    for _ in $(seq 40); do swanctl --stats >/dev/null 2>&1 && break; sleep 0.25; done
    swanctl --load-all >/tmp/load 2>&1 || { grep -v '^plugin' /tmp/load; exit 1; }
    swanctl --initiate --child vpnrs --timeout 20 >/dev/null 2>&1 || { tail -30 /tmp/log; exit 1; }
    grep -E "selected proposal|authentication of '$id' with" /tmp/log
    ip xfrm state | grep -E 'mode|aead|auth|enc ' | sed 's/0x[0-9a-f]*/KEY/' | sort | uniq -c
    printf '[global]\nforce userspace = yes\n[lac vpnrs]\nlns = %s\npppoptfile = /tmp/ppp.conf\nautodial = yes\n' \
        "${gw%:*}" > /tmp/xl2tpd.conf
    (umask 077; {
        printf 'user %s\npassword %s\n' "$(field ppp_username)" "$(cat "/p/$(field ppp_password_file)")"
        printf 'refuse-eap\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nnoauth\nnoccp\nnoipdefault\nnodefaultroute\nmtu 1300\nmru 1300\n'
    } > /tmp/ppp.conf)
    mkdir -p /var/run/xl2tpd
    xl2tpd -D -c /tmp/xl2tpd.conf > /tmp/xl2tpd.log 2>&1 &
    for _ in $(seq 40); do ip -4 addr show ppp0 2>/dev/null | grep -q inet && break; sleep 0.5; done
    ip -4 addr show ppp0 2>/dev/null | grep inet || { tail -20 /tmp/xl2tpd.log; exit 1; }
    ip route add "${target%.*}.0/24" dev ppp0 ;;
*)
    d=/etc/swanctl id="$(field gateway_id)" me="$(field eap_identity)" gw="$(field gateway)"
    printf 'charon {\n load_modular = yes\n plugins {\n kernel-libipsec { load = yes }\n }\n filelog { stderr { default = 1 } }\n}\n' \
        > /etc/strongswan.d/vpnrs.conf
    server='auth = pubkey' secrets=
    [ -z "$(field ca_file)" ] || cp "/p/$(field ca_file)" $d/x509ca/ca.pem
    if [ "$name" = libreswan-cert ]; then
        cp /p/ca.pem $d/x509ca/ca.pem; cp /p/alice.pem $d/x509/client.pem; cp /p/alice.key $d/private/client.key
        client="auth = pubkey
            certs = client.pem
            id = alice@vpnrs.test"
    elif [ -n "$(field psk_file)" ]; then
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
    # A gateway behind a port forward of its own is spoken to in UDP from the start.
    port="${gw##*:}" ports=
    [ "$port" = 4500 ] || ports="local_port = 4500
    remote_port = $port"
    cat > $d/conf.d/vpnrs.conf <<CONF
connections { vpnrs {
    version = 2
    remote_addrs = ${gw%:*}
    $ports
    vips = 0.0.0.0${target6:+, ::}
    local {
        $client
    }
    remote {
        $server
        id = $id
    }
    dpd_delay = 10s
    children { vpnrs {
        remote_ts = ${target%.*}.0/24${target6:+, ${target6%10}/64}
        close_action = start
        dpd_action = restart
    } }
} }
secrets {
    $secrets
}
CONF
    /usr/lib/ipsec/charon > /tmp/log 2>&1 &
    for _ in $(seq 40); do swanctl --stats >/dev/null 2>&1 && break; sleep 0.25; done
    swanctl --load-all >/tmp/load 2>&1 || { grep -v '^plugin' /tmp/load; exit 1; }
    swanctl --initiate --child vpnrs --timeout 20 >/dev/null 2>&1 || { tail -30 /tmp/log; exit 1; }
    grep -E "selected proposal|installing new virtual IP|authentication of '$id' with" /tmp/log ;;
esac

# bench.sh makes its own traffic.
[ -z "${VPNRS_REFERENCE_ONLY_CONNECT:-}" ] || exec sleep infinity

# Keeps the session for that many seconds first, with a datagram a second, for rekeys.
if [ -n "${VPNRS_HOLD:-}" ]; then
    lost=0
    for _ in $(seq "$VPNRS_HOLD"); do
        [ "$(echo hold | timeout 2 socat -T1 - "UDP:$target:7")" = hold ] || lost=$((lost + 1))
        sleep 1
    done
    echo "held: $lost of $VPNRS_HOLD datagrams lost, TLS sessions: $(grep -c 'Control Channel: TLS' /tmp/log || true)"
fi

fail=0
check() { if [ "$3" = "$2" ]; then echo "$1: ok"; else echo "$1: FAIL got '$3'"; fail=1; fi; }
check tcp ref-tcp "$(echo ref-tcp | timeout 5 socat - "TCP:$target:7" || true)"
check udp ref-udp "$(echo ref-udp | timeout 5 socat -T3 - "UDP:$target:7" || true)"
check http "vpnrs-lab-target 172.30.50.10" "$(curl -s -m 5 "http://$target/" || true)"
if [ -n "$target6" ]; then
    check tcp6 ref-tcp "$(echo ref-tcp | timeout 5 socat - "TCP6:[$target6]:7" || true)"
    check udp6 ref-udp "$(echo ref-udp | timeout 5 socat -T3 - "UDP6:[$target6]:7" || true)"
    check http6 "vpnrs-lab-target 172.30.50.10" "$(curl -s -g -m 5 "http://[$target6]/" || true)"
    check dns6 "$target" "$(dig +short +time=2 +tries=2 "@$target6" "$target_name" || true)"
fi
# A 64 MiB download, for comparison with the library's download_rate test.
if [ -n "${VPNRS_RATE:-}" ]; then
    curl -s -m 60 -o /dev/null -w '%{speed_download}\n' "http://$target/vpnrs-64m" |
        awk '{printf "rate: %.0f Mbit/s\n", $1 * 8 / 1e6}'
fi
check dns "$target" "$(dig +short +time=2 +tries=2 "@$target" "$target_name" || true)"
# RouterOS keeps the login of a client that just vanishes, and refuses the next one.
if [ "$protocol" = l2tp ]; then
    echo 'd vpnrs' > /var/run/xl2tpd/l2tp-control
    sleep 1
    swanctl --terminate --ike vpnrs >/dev/null 2>&1 || true
fi
exit $fail

#!/bin/sh
# Reference WireGuard client (wireguard-go + wg) for one lab profile, then the same
# traffic checks the library tests make: TCP, UDP, HTTP and DNS to the LAN target.
# Runs inside the vpnrs-routeros-ref image with the profiles directory at /profiles.
set -eu
name="${1:?profile name}"
p="/profiles/$name.toml"
field() { sed -n "s/^$1 = \"\{0,1\}\([^\"]*\)\"\{0,1\}$/\1/p" "$p" | head -1; }

WG_I_PREFER_BUGGY_USERSPACE_TO_POLISHED_KMOD=1 wireguard-go wg0
wg set wg0 private-key "/profiles/$(field private_key_file)"
psk="$(field preshared_key_file)"
allowed="$(sed -n 's/^allowed_ips = \[\(.*\)\]$/\1/p' "$p" | tr -d '" ')"
wg set wg0 peer "$(field public_key)" endpoint "$(field endpoint)" allowed-ips "$allowed" \
    persistent-keepalive 15 ${psk:+preshared-key "/profiles/$psk"}
addr="$(sed -n 's/^addresses = \["\(.*\)"\]$/\1/p' "$p")"
ip address add "$addr" dev wg0
ip link set wg0 mtu 1420 up
for net in $(echo "$allowed" | tr , ' '); do
    [ "$net" = 0.0.0.0/0 ] && continue
    ip route add "$net" dev wg0
done

target=172.30.50.10
fail=0
check() { # check LABEL EXPECTED ACTUAL
    if [ "$3" = "$2" ]; then echo "$1: ok"; else echo "$1: FAIL got '$3'"; fail=1; fi
}
check tcp ref-tcp "$(echo ref-tcp | timeout 5 socat - TCP:$target:7 || true)"
check udp ref-udp "$(echo ref-udp | timeout 5 socat -T3 - UDP:$target:7 || true)"
check http "vpnrs-lab-target 172.30.50.10" "$(curl -s -m 5 http://$target/ || true)"
check dns 172.30.50.10 "$(dig +short +time=2 +tries=2 @$target target.vpnrs.test || true)"
wg show wg0 | sed -n 's/^ *\(latest handshake\|transfer\):/\1:/p'
exit $fail

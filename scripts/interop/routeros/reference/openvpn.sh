#!/bin/sh
# Reference OpenVPN client against VPN-LAB, then TCP, UDP, HTTP and DNS to the target.
# Usage: openvpn.sh udp|tcp|v6. RouterOS 6 needs v6: TCP, AES-256-CBC with SHA-1.
# Runs in the vpnrs-routeros-ref image with the lab directory (secrets, pki) mounted
# read-only at /lab.
set -eu
name=target.vpnrs.test
proto="${1:?udp, tcp or v6}" port=1194 cipher=AES-256-GCM auth=SHA256 target=172.30.50.10
[ "$proto" != v6 ] || { proto=tcp port=1195 cipher=AES-256-CBC auth=SHA1 target=172.30.53.10 name=target-eth1.vpnrs.test; }
endpoint="${VPNRS_LAB_ENDPOINT:-10.222.1.240}"
work="$(mktemp -d)"
printf 'vpnrs-ovpn\n%s\n' "$(cat /lab/secrets/OVPN_PASSWORD)" > "$work/auth"
chmod 600 "$work/auth"
cat > "$work/client.conf" <<EOF
client
dev tun
proto $proto
remote $endpoint $port
nobind
ca /lab/pki/ca.pem
verify-x509-name vpn.vpnrs.test name
remote-cert-tls server
data-ciphers $cipher
# RouterOS reads the legacy OCC options string instead of negotiating (NCP).
cipher $cipher
auth $auth
auth-user-pass $work/auth
verb 3
EOF
# RouterOS 6 pushes no route.
[ "$cipher" = AES-256-GCM ] || echo "route ${target%.*}.0 255.255.255.0" >> "$work/client.conf"
openvpn --config "$work/client.conf" --daemon --log "$work/log" --writepid "$work/pid"
for _ in $(seq 30); do grep -q 'Initialization Sequence Completed' "$work/log" && break; sleep 1; done
grep -q 'Initialization Sequence Completed' "$work/log" || { tail -40 "$work/log"; exit 1; }

grep -E 'Control Channel: TLS|Data Channel: cipher' "$work/log"
fail=0
check() { # check LABEL EXPECTED ACTUAL
    if [ "$3" = "$2" ]; then echo "$1: ok"; else echo "$1: FAIL got '$3'"; fail=1; fi
}
check tcp ref-tcp "$(echo ref-tcp | timeout 5 socat - TCP:$target:7 || true)"
check udp ref-udp "$(echo ref-udp | timeout 5 socat -T3 - UDP:$target:7 || true)"
check http "vpnrs-lab-target 172.30.50.10" "$(curl -s -m 5 http://$target/ || true)"
check dns "$target" "$(dig +short +time=2 +tries=2 @$target "$name" || true)"
kill "$(cat "$work/pid")"
exit $fail

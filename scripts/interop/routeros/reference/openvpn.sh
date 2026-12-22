#!/bin/sh
# Reference OpenVPN client against VPN-LAB, then TCP, UDP, HTTP and DNS to the target.
# Usage: openvpn.sh udp|tcp. Runs in the vpnrs-routeros-ref image with the lab
# directory (secrets, pki) mounted read-only at /lab.
set -eu
proto="${1:?udp or tcp}"
endpoint="${VPNRS_LAB_ENDPOINT:-10.222.1.240}"
work="$(mktemp -d)"
printf 'vpnrs-ovpn\n%s\n' "$(cat /lab/secrets/OVPN_PASSWORD)" > "$work/auth"
chmod 600 "$work/auth"
cat > "$work/client.conf" <<EOF
client
dev tun
proto $proto
remote $endpoint 1194
nobind
ca /lab/pki/ca.pem
verify-x509-name vpn.vpnrs.test name
remote-cert-tls server
data-ciphers AES-256-GCM
# RouterOS reads the legacy OCC options string instead of negotiating (NCP).
cipher AES-256-GCM
auth SHA256
auth-user-pass $work/auth
verb 3
EOF
openvpn --config "$work/client.conf" --daemon --log "$work/log" --writepid "$work/pid"
for _ in $(seq 30); do grep -q 'Initialization Sequence Completed' "$work/log" && break; sleep 1; done
grep -q 'Initialization Sequence Completed' "$work/log" || { tail -40 "$work/log"; exit 1; }

target=172.30.50.10
fail=0
check() { # check LABEL EXPECTED ACTUAL
    if [ "$3" = "$2" ]; then echo "$1: ok"; else echo "$1: FAIL got '$3'"; fail=1; fi
}
check tcp ref-tcp "$(echo ref-tcp | timeout 5 socat - TCP:$target:7 || true)"
check udp ref-udp "$(echo ref-udp | timeout 5 socat -T3 - UDP:$target:7 || true)"
check http "vpnrs-lab-target 172.30.50.10" "$(curl -s -m 5 http://$target/ || true)"
check dns 172.30.50.10 "$(dig +short +time=2 +tries=2 @$target target.vpnrs.test || true)"
kill "$(cat "$work/pid")"
exit $fail

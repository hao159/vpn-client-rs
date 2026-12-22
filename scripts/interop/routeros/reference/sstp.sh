#!/bin/sh
# Reference SSTP client (sstpc + pppd, MS-CHAPv2) against VPN-LAB, then TCP, UDP, HTTP
# and DNS to the target. Runs in the vpnrs-routeros-ref image with /dev/ppp and the
# lab directory mounted read-only at /lab.
set -eu
endpoint="${VPNRS_LAB_ENDPOINT:-10.222.1.240}"
# The certificate names vpn.vpnrs.test; reach it by that name.
echo "$endpoint vpn.vpnrs.test" >> /etc/hosts
work="$(mktemp -d)"
sstpc --log-stderr --log-level 2 --ca-cert /lab/pki/ca.pem --user vpnrs-sstp \
    --password "$(cat /lab/secrets/OVPN_PASSWORD)" vpn.vpnrs.test:4443 \
    require-mschap-v2 refuse-eap refuse-pap refuse-chap noauth nodefaultroute \
    > "$work/log" 2>&1 &
for _ in $(seq 30); do ip -4 addr show ppp0 2>/dev/null | grep -q inet && break; sleep 1; done
ip -4 addr show ppp0 | grep inet || { tail -30 "$work/log"; exit 1; }
ip route add 172.30.50.0/24 dev ppp0

target=172.30.50.10
fail=0
check() { if [ "$3" = "$2" ]; then echo "$1: ok"; else echo "$1: FAIL got '$3'"; fail=1; fi; }
check tcp ref-tcp "$(echo ref-tcp | timeout 5 socat - TCP:$target:7 || true)"
check udp ref-udp "$(echo ref-udp | timeout 5 socat -T3 - UDP:$target:7 || true)"
check http "vpnrs-lab-target 172.30.50.10" "$(curl -s -m 5 http://$target/ || true)"
check dns 172.30.50.10 "$(dig +short +time=2 +tries=2 @$target target.vpnrs.test || true)"
exit $fail

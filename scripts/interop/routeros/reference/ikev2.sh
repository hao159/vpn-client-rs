#!/bin/sh
# Reference strongSwan IKEv2 client against VPN-LAB, then TCP, UDP, HTTP and DNS to the
# target. Usage: ikev2.sh mschapv2|tls [expect-fail]. ESP runs in userspace
# (kernel-libipsec), so no host kernel module is needed. Runs in the vpnrs-routeros-ref
# image with the lab directory mounted read-only at /lab.
set -eu
method="${1:?mschapv2 or tls}"
expect="${2:-pass}"
endpoint="${VPNRS_LAB_ENDPOINT:-10.222.1.240}"
d=/etc/swanctl

cat > /etc/strongswan.d/vpnrs.conf <<'EOF'
charon {
    load_modular = yes
    plugins {
        kernel-libipsec { load = yes }
        kernel-netlink { load = yes }
        socket-default { load = yes }
    }
    filelog { stderr { default = 1 ike = 2 cfg = 1 } }
}
EOF
cp /lab/pki/ca.pem $d/x509ca/lab-ca.pem
case "$method" in
    mschapv2)
        auth="auth = eap-mschapv2
            eap_id = alice@vpnrs.test"
        secrets="eap-alice { id = alice@vpnrs.test
            secret = \"$(cat /lab/secrets/EAP_PASSWORD)\" }"
        ;;
    tls|tls-rogue|tls-expired)
        who=alice; [ "$method" = tls-rogue ] && who=mallory; [ "$method" = tls-expired ] && who=expired
        cp "/lab/pki/$who.pem" $d/x509/client.pem
        cp "/lab/pki/$who.key" $d/private/client.key
        auth="auth = eap-tls
            certs = client.pem
            eap_id = $who@vpnrs.test
            # The EAP-TLS server is the RADIUS server, not the IKE gateway.
            aaa_id = radius.vpnrs.test"
        secrets=""
        ;;
esac
cat > $d/conf.d/vpnrs.conf <<EOF
connections {
    vpnrs {
        version = 2
        remote_addrs = $endpoint
        vips = 0.0.0.0
        proposals = aes256-sha256-ecp256
        local { $auth }
        remote {
            auth = pubkey
            id = vpn.vpnrs.test
            cacerts = lab-ca.pem
        }
        children {
            vpnrs {
                remote_ts = 172.30.50.0/24
                esp_proposals = aes256gcm16
            }
        }
    }
}
secrets { $secrets }
EOF

/usr/lib/ipsec/charon > /tmp/charon.log 2>&1 &
for _ in $(seq 20); do swanctl --stats >/dev/null 2>&1 && break; sleep 0.5; done
swanctl --load-all >/dev/null
if ! swanctl --initiate --child vpnrs --timeout 25 > /tmp/initiate.log 2>&1; then
    if [ "$expect" = expect-fail ]; then echo "initiate: refused as expected"; exit 0; fi
    grep -E "received|sending|EAP|AUTH|failed|NO_PROPOSAL|selected|IKE_SA" /tmp/charon.log | tail -25
    exit 1
fi
[ "$expect" = expect-fail ] && { echo "initiate: FAIL connected although a failure was expected"; exit 1; }
grep -E "selected proposal|installed virtual IP|CHILD_SA .* established" /tmp/charon.log | head -4

target=172.30.50.10
fail=0
check() { if [ "$3" = "$2" ]; then echo "$1: ok"; else echo "$1: FAIL got '$3'"; fail=1; fi; }
check tcp ref-tcp "$(echo ref-tcp | timeout 5 socat - TCP:$target:7 || true)"
check udp ref-udp "$(echo ref-udp | timeout 5 socat -T3 - UDP:$target:7 || true)"
check http "vpnrs-lab-target 172.30.50.10" "$(curl -s -m 5 http://$target/ || true)"
check dns 172.30.50.10 "$(dig +short +time=2 +tries=2 @$target target.vpnrs.test || true)"
swanctl --terminate --ike vpnrs >/dev/null 2>&1 || true
exit $fail

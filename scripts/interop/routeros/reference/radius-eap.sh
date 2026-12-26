#!/bin/sh
# Direct EAP checks of the lab RADIUS server with eapol_test: each case must end with
# the expected result. Runs in the vpnrs-routeros-ref image with the lab directory at /lab.
set -eu
server="${VPNRS_LAB_RADIUS:-10.222.1.116}"
secret="$(cat /lab/secrets/RADIUS_SECRET)"
work="$(mktemp -d)"
fail=0

# run NAME EXPECT(SUCCESS|FAILURE) NETWORK-BLOCK-BODY
run() {
    printf 'network={\n%s\n}\n' "$3" > "$work/$1.conf"
    if eapol_test -c "$work/$1.conf" -a "$server" -s "$secret" -t 10 > "$work/$1.log" 2>&1; then
        got=SUCCESS
    else
        got=FAILURE
    fi
    if [ "$got" = "$2" ]; then echo "$1: ok ($got)"; else echo "$1: FAIL expected $2, got $got"; fail=1; fi
}

pass="$(cat /lab/secrets/EAP_PASSWORD)"
wrong="$(cat /lab/secrets/WRONG_PASSWORD)"
mschap() {
    printf '  key_mgmt=IEEE8021X\n  eap=MSCHAPV2\n  identity="alice@vpnrs.test"\n  password="%s"\n' "$1"
}
tls() {
    printf '  key_mgmt=IEEE8021X\n  eap=TLS\n  identity="%s"\n  ca_cert="/lab/pki/ca.pem"\n  client_cert="/lab/pki/%s.pem"\n  private_key="/lab/pki/%s.key"\n  domain_suffix_match="radius.vpnrs.test"\n' "$1" "$2" "$2"
}
run mschapv2-good SUCCESS "$(mschap "$pass")"
run mschapv2-wrong-password FAILURE "$(mschap "$wrong")"
run eap-tls-good SUCCESS "$(tls alice@vpnrs.test alice)"
run eap-tls-rogue-ca FAILURE "$(tls mallory@vpnrs.test mallory)"
run eap-tls-expired FAILURE "$(tls expired@vpnrs.test expired)"
[ $fail -eq 0 ] || { for f in "$work"/*.log; do echo "== $f"; grep -E 'EAP|TLS|reject|Reject|verify' "$f" | tail -5; done; }
exit $fail

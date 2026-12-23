#!/bin/sh
# Configures the lab FreeRADIUS 3.2 server for VPN-LAB's IKEv2 EAP: EAP-MSCHAPv2 for
# alice@vpnrs.test and EAP-TLS with client certificates of the lab CA only.
#
# Run by `lab.sh provision radius`, which uploads ca.pem, radius.pem and radius.key to
# /root/vpnrs-certs and prepends RADIUS_SECRET, EAP_PASSWORD, NAS_ADDRESS, NAS_ADDRESS_V6 and
# TEST_CLIENT to this script on stdin, so no secret appears on a command line. Entries this script owns sit
# between "vpnrs-begin" and "vpnrs-end" markers; everything else is left as it was.
set -eu
: "${RADIUS_SECRET:?}" "${EAP_PASSWORD:?}" "${NAS_ADDRESS:?}"
conf=/etc/freeradius/3.0

# One backup, taken before the first change.
[ -e /root/freeradius-before-vpnrs.tgz ] || tar czf /root/freeradius-before-vpnrs.tgz -C /etc freeradius

install -d -o freerad -g freerad -m 0750 "$conf/certs/vpnrs"
install -o freerad -g freerad -m 0640 /root/vpnrs-certs/ca.pem /root/vpnrs-certs/radius.pem "$conf/certs/vpnrs/"
install -o freerad -g freerad -m 0600 /root/vpnrs-certs/radius.key "$conf/certs/vpnrs/"
rm -rf /root/vpnrs-certs

# replace_block FILE TEXT: put TEXT between the markers at the top of FILE.
replace_block() {
    tmp="$(mktemp)"
    { echo "# vpnrs-begin"; printf '%s\n' "$2"; echo "# vpnrs-end"
      sed '/^# vpnrs-begin$/,/^# vpnrs-end$/d' "$1"; } > "$tmp"
    cat "$tmp" > "$1"; rm -f "$tmp"
}

# VPN-LAB, the RouterOS 6 router, and optionally the test host that runs eapol_test directly (TEST_CLIENT).
clients="client vpnrs-vpn-lab {
	ipaddr = $NAS_ADDRESS
	secret = \"$RADIUS_SECRET\"
	require_message_authenticator = yes
	nas_type = other
}"
if [ -n "${NAS_ADDRESS_V6:-}" ]; then
    clients="$clients
client vpnrs-v6-lab {
	ipaddr = $NAS_ADDRESS_V6
	secret = \"$RADIUS_SECRET\"
	require_message_authenticator = yes
	nas_type = other
}"
fi
if [ -n "${TEST_CLIENT:-}" ]; then
    clients="$clients
client vpnrs-test-host {
	ipaddr = $TEST_CLIENT
	secret = \"$RADIUS_SECRET\"
	nas_type = other
}"
fi
replace_block "$conf/clients.conf" "$clients"

replace_block "$conf/mods-config/files/authorize" "alice@vpnrs.test	Cleartext-Password := \"$EAP_PASSWORD\""

# EAP: MSCHAPv2 by default, TLS 1.2/1.3 for EAP-TLS. Client certificates must chain to
# the lab CA alone (no system trust store) and be within their validity period.
cat > "$conf/mods-available/eap" <<'EOF'
# vpnrs-managed: written by scripts/interop/routeros/radius-setup.sh
eap {
	default_eap_type = mschapv2
	timer_expire = 60
	ignore_unknown_eap_types = no
	max_sessions = ${max_requests}

	tls-config tls-common {
		private_key_file = ${certdir}/vpnrs/radius.key
		certificate_file = ${certdir}/vpnrs/radius.pem
		ca_file = ${certdir}/vpnrs/ca.pem
		ca_path = ${certdir}/vpnrs
		cipher_list = "HIGH"
		cipher_server_preference = yes
		tls_min_version = "1.2"
		tls_max_version = "1.3"
		ecdh_curve = "prime256v1"
		cache {
			enable = no
		}
		verify {
		}
	}

	tls {
		tls = tls-common
	}

	mschapv2 {
	}
}
EOF
chown freerad:freerad "$conf/mods-available/eap"

freeradius -XC >/tmp/vpnrs-radius-check.log 2>&1 || { tail -20 /tmp/vpnrs-radius-check.log; exit 1; }
systemctl restart freeradius
systemctl is-active freeradius

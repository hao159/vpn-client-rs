# OpenVPN Community servers, one per login method, each with its own part of the pool:
#   cert          UDP 1194  client certificate, TLS 1.3
#   password      UDP 1195  user name and password, tls-crypt
#   tls12         UDP 1196  client certificate and password, tls-auth with SHA256, TLS 1.2
#   rekey         UDP 1197  as cert, with new keys every minute
#   tcp           TCP 1194  as cert, on IPv4 and IPv6
#   tcp-password  TCP 1195  as password
#   tcp-rekey     TCP 1196  as rekey
#   dual          UDP 1199  as rekey, with IPv6 beside IPv4
#   tcp-dual      TCP 1197  as dual
#   full6         UDP 1200  as cert, with IPv6 and the IPv6 default route
. "$(dirname "$0")/base.sh"
TUNNELS='"vo-*"'
install_packages openvpn
configure_private_nic
configure_forwarding

etc=/etc/openvpn/server
install -d -m 750 "$etc/vpnrs"
install -m 644 pki/ca.pem pki/server.pem "$etc/vpnrs/"
install -m 600 pki/server.key secrets/OVPN_TLS_CRYPT secrets/OVPN_TLS_AUTH "$etc/vpnrs/"
# The verifier runs without privileges, so it gets a digest of the random password.
digest="$(tr -d '\n' < secrets/OVPN_PASSWORD | sha256sum | cut -d' ' -f1)"
for user in vpnrs-ovpn soak-{01..10}; do echo "$user $digest"; done > /etc/vpnrs/openvpn-users
chmod 644 /etc/vpnrs/openvpn-users
cat > /etc/vpnrs/openvpn-verify <<'SH'
#!/bin/sh
# OpenVPN auth-user-pass-verify via-file: line 1 is the user, line 2 the password.
user=$(sed -n 1p "$1")
digest=$(sed -n 2p "$1" | tr -d '\n' | sha256sum | cut -d' ' -f1)
grep -qxF "$user $digest" /etc/vpnrs/openvpn-users
SH
chmod 755 /etc/vpnrs /etc/vpnrs/openvpn-verify

server() { # server NAME PROTO PORT NETWORK [EXTRA LINES on stdin]
    {
        cat <<CONF
port $3
proto $2
dev vo-$1
dev-type tun
topology subnet
server $4 255.255.255.224
ca vpnrs/ca.pem
cert vpnrs/server.pem
key vpnrs/server.key
dh none
tls-version-min 1.2
data-ciphers AES-256-GCM
keepalive 10 60
push "${push_route:-route 172.30.54.0 255.255.255.0}"
push "dhcp-option ${push_dns:-DNS 172.30.54.10}"
verb 3
CONF
        # Over TCP the closed connection says the same.
        case "$2" in udp*) echo 'explicit-exit-notify 1' ;; esac
        cat
    } > "$etc/vpnrs-$1.conf"
    systemctl enable -q "openvpn-server@vpnrs-$1"
    systemctl restart "openvpn-server@vpnrs-$1"
}
server cert udp4 1194 10.240.11.0 <<'CONF'
remote-cert-tls client
tls-version-min 1.3
CONF
server password udp4 1195 10.240.11.32 <<'CONF'
verify-client-cert none
username-as-common-name
script-security 2
auth-user-pass-verify /etc/vpnrs/openvpn-verify via-file
tls-crypt vpnrs/OVPN_TLS_CRYPT
CONF
server tls12 udp4 1196 10.240.11.64 <<'CONF'
remote-cert-tls client
script-security 2
auth-user-pass-verify /etc/vpnrs/openvpn-verify via-file
tls-auth vpnrs/OVPN_TLS_AUTH 0
auth SHA256
tls-version-max 1.2
CONF
server rekey udp4 1197 10.240.11.192 <<'CONF'
remote-cert-tls client
tls-version-min 1.3
reneg-sec 60
CONF
# Names no network of the lab: only the full tunnel leads there.
push_route='redirect-gateway def1 bypass-dhcp' server full udp4 1198 10.240.11.224 <<'CONF'
remote-cert-tls client
tls-version-min 1.3
CONF
# One socket for both address families.
server tcp tcp6-server 1194 10.240.11.96 <<'CONF'
remote-cert-tls client
tls-version-min 1.3
CONF
server tcp-password tcp4-server 1195 10.240.11.128 <<'CONF'
verify-client-cert none
username-as-common-name
script-security 2
auth-user-pass-verify /etc/vpnrs/openvpn-verify via-file
tls-crypt vpnrs/OVPN_TLS_CRYPT
CONF
server tcp-rekey tcp4-server 1196 10.240.11.160 <<'CONF'
remote-cert-tls client
tls-version-min 1.3
reneg-sec 60
CONF
# Only an IPv6 DNS server, in both spellings, so that names prove the IPv6 path.
push_dns='DNS fd54:240:54::10' server dual udp4 1199 10.240.18.0 <<'CONF'
remote-cert-tls client
tls-version-min 1.3
reneg-sec 60
server-ipv6 fd54:240:11::1:0/112
push "route-ipv6 fd54:240:54::/64"
CONF
push_dns='DNS6 fd54:240:54::10' server tcp-dual tcp4-server 1197 10.240.18.32 <<'CONF'
remote-cert-tls client
tls-version-min 1.3
reneg-sec 60
server-ipv6 fd54:240:11::2:0/112
push "route-ipv6 fd54:240:54::/64"
CONF
# Names no IPv6 network of the lab: only the IPv6 default route leads there.
server full6 udp4 1200 10.240.18.64 <<'CONF'
remote-cert-tls client
tls-version-min 1.3
server-ipv6 fd54:240:11::3:0/112
push "redirect-gateway ipv6 !ipv4"
CONF
sleep 2
for name in cert password tls12 rekey full tcp tcp-password tcp-rekey dual tcp-dual full6; do
    systemctl is-active -q "openvpn-server@vpnrs-$name"
    ip -br addr show "vo-$name" >/dev/null
done
report_versions openvpn openssl

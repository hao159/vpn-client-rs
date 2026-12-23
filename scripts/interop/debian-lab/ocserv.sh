# ocserv: AnyConnect-compatible CSTP over TLS on TCP 443, password login, no DTLS. The
# stock openconnect client on this host logs in for the library, which needs a cookie.
. "$(dirname "$0")/base.sh"
TUNNELS='"vpns*"'
install_packages ocserv openconnect
configure_private_nic
configure_forwarding

install -d -m 700 /etc/vpnrs/ocserv
install -m 600 pki/server.pem pki/server.key secrets/OVPN_PASSWORD /etc/vpnrs/ocserv/
install -m 644 pki/ca.pem /etc/vpnrs/ocserv/ca.pem
rm -f /etc/vpnrs/ocserv/users
for user in vpnrs vpnrs-two; do
    printf '%s\n%s\n' "$(cat secrets/OVPN_PASSWORD)" "$(cat secrets/OVPN_PASSWORD)" \
        | ocpasswd -c /etc/vpnrs/ocserv/users "$user" >/dev/null
done
keep_original /etc/ocserv/ocserv.conf
cat > /etc/ocserv/ocserv.conf <<'CONF'
auth = "plain[passwd=/etc/vpnrs/ocserv/users]"
tcp-port = 443
run-as-user = nobody
run-as-group = daemon
socket-file = /run/ocserv-socket
server-cert = /etc/vpnrs/ocserv/server.pem
server-key = /etc/vpnrs/ocserv/server.key
tls-priorities = "NORMAL:%SERVER_PRECEDENCE:-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1"
isolate-workers = true
max-clients = 16
max-same-clients = 8
rate-limit-ms = 0
max-ban-score = 0
auth-timeout = 60
cookie-timeout = 300
keepalive = 60
dpd = 30
use-occtl = true
pid-file = /run/ocserv.pid
device = vpns
ipv4-network = 10.240.14.0
ipv4-netmask = 255.255.255.0
ping-leases = false
mtu = 1360
dns = 172.30.54.10
route = 172.30.54.0/255.255.255.0
ipv6-network = fd54:240:14::/64
ipv6-subnet-prefix = 128
route = fd54:240:54::/64
cisco-client-compat = false
CONF
# Prints one session cookie for USER, from a fresh login with the stock client.
cat > /usr/local/sbin/vpnrs-ocserv-cookie <<'SH'
#!/bin/sh
set -eu
# Without --no-external-auth openconnect prints a key bundle instead of one cookie.
openconnect --protocol=anyconnect --cookieonly --non-inter --no-external-auth --no-dtls \
    --passwd-on-stdin --user "${1:-vpnrs}" --no-system-trust --cafile /etc/vpnrs/ocserv/ca.pem \
    --resolve vpn.vpnrs.test:127.0.0.1 https://vpn.vpnrs.test \
    < /etc/vpnrs/ocserv/OVPN_PASSWORD 2>/dev/null
SH
chmod 700 /usr/local/sbin/vpnrs-ocserv-cookie
# The packaged socket unit would listen beside the service.
systemctl disable -q --now ocserv.socket 2>/dev/null || true
# A dependency of the package; the port it wants belongs to systemd-resolved.
systemctl disable -q --now dnsmasq 2>/dev/null || true
systemctl enable -q ocserv
systemctl restart ocserv
sleep 1
systemctl is-active -q ocserv
[ -n "$(vpnrs-ocserv-cookie)" ]
report_versions ocserv openconnect

# SoftEther VPN Server 5.2.5192: SSTP, OpenVPN over UDP 1194 and TCP 443, and L2TP/IPsec
# (IKEv1) in one process. Debian has no package; lab.sh compiles the published release,
# whose checksum is pinned in ../softether/Dockerfile. Clients share one Ethernet segment,
# a TAP device of this host: dnsmasq leases the addresses and the kernel routes, so the target sees the
# client's address instead of SoftEther's own translation (SecureNAT stays off).
. "$(dirname "$0")/base.sh"
TUNNELS='"tap_vpnrs"'
install_packages libsodium23 libreadline8t64 dnsmasq-base
configure_private_nic
configure_forwarding

app=/opt/vpnrs-softether state=/var/lib/vpnrs-softether
systemctl stop vpnrs-softether 2>/dev/null || true
install -d -m 755 "$app"
install -m 755 softether/vpnserver softether/vpncmd softether/hamcore.se2 softether/*.so "$app/"
# The configuration is written anew each time.
rm -rf "$state"; install -d -m 700 "$state"

cat > /etc/vpnrs/softether-dhcp.conf <<CONF
port=0
interface=tap_vpnrs
except-interface=lo
bind-interfaces
dhcp-range=10.240.13.10,10.240.13.100,255.255.255.0,1h
# No default route: only the network behind this gateway.
dhcp-option=3
dhcp-option=6,172.30.54.10
dhcp-option=121,172.30.54.0/24,10.240.13.1
# SoftEther gives up on a lease after five seconds; probing the address takes three.
no-ping
dhcp-leasefile=/run/vpnrs-softether-leases
CONF
cat > /etc/systemd/system/vpnrs-softether.service <<UNIT
[Unit]
Description=SoftEther VPN Server of the VPN interop lab
After=network-online.target
Wants=network-online.target
[Service]
Type=forking
Environment=LD_LIBRARY_PATH=$app
# The release is compiled with /tmp as its state directory.
BindPaths=$state:/tmp
ExecStart=$app/vpnserver start
# Its own command, which returns before the server has saved its configuration and ended.
ExecStop=/bin/sh -c '$app/vpnserver stop; for i in \$(seq 60); do pgrep -f "^$app/vpnserver execsvc" >/dev/null || exit 0; sleep 0.25; done'
TimeoutStopSec=20
ExecStartPost=/bin/sh -c 'for i in \$(seq 40); do ip link show tap_vpnrs >/dev/null 2>&1 && exec ip address replace 10.240.13.1/24 dev tap_vpnrs; [ -s $state/configured ] || exit 0; sleep 0.25; done; exit 1'
Restart=on-failure
# SoftEther registers with a public dynamic DNS and relay service by default. It may talk
# to private addresses only.
IPAddressDeny=any
IPAddressAllow=localhost 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/vpnrs-softether-dhcp.service <<'UNIT'
[Unit]
Description=Address leases for SoftEther clients
After=vpnrs-softether.service
BindsTo=vpnrs-softether.service
[Service]
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/vpnrs/softether-dhcp.conf
Restart=on-failure
RestartSec=1
[Install]
WantedBy=vpnrs-softether.service
UNIT
systemctl daemon-reload
systemctl start vpnrs-softether

umask 077
password="$(cat secrets/OVPN_PASSWORD)" admin="$(openssl rand -hex 16)"
printf '%s\n' "$admin" > /etc/vpnrs/softether-admin
# In a file, so that no secret is on a command line. The administrator password comes last.
cat > setup.txt <<CMD
ServerCertSet /LOADCERT:$PWD/pki/server-rsa.pem /LOADKEY:$PWD/pki/server-rsa.key
VpnAzureSetEnable no
ListenerDelete 992
ListenerDelete 1194
PortsUDPSet 1194
ProtoOptionsSet SSTP /NAME:Enabled /VALUE:yes
ProtoOptionsSet OpenVPN /NAME:Enabled /VALUE:yes
HubCreate VPNRS /PASSWORD:$(openssl rand -hex 16)
IPsecEnable /L2TP:yes /L2TPRAW:no /ETHERIP:no /PSK:$(cat secrets/IKE_PSK) /DEFAULTHUB:VPNRS
BridgeCreate VPNRS /DEVICE:vpnrs /TAP:yes
Hub VPNRS
$(for user in vpnrs-sstp vpnrs-ovpn vpnrs-l2tp; do
    echo "UserCreate $user /GROUP:none /REALNAME:none /NOTE:none"
    echo "UserPasswordSet $user /PASSWORD:$password"
done)
UserCreate alice@vpnrs.test /GROUP:none /REALNAME:none /NOTE:none
UserCertSet alice@vpnrs.test /LOADCERT:$PWD/pki/alice-rsa.pem
ServerPasswordSet $admin
Flush
CMD
vpncmd() { env LD_LIBRARY_PATH="$app" "$app/vpncmd" 127.0.0.1:5555 /SERVER "$@"; }
for _ in $(seq 40); do vpncmd /CMD About >/dev/null 2>&1 && break; sleep 0.5; done
vpncmd /IN:"$PWD/setup.txt" > setup.log 2>&1 || true
rm -f setup.txt
# Only command names and error lines: the log repeats the passwords.
if grep -q '^Error occurred' setup.log; then
    sed -nE 's/^VPN Server(\/[A-Za-z]+)?>([A-Za-z]+).*/\2/p; /^Error occurred/,+1p' setup.log | grep -B1 -A1 '^Error' >&2
    exit 1
fi
echo 1 > "$state/configured"
systemctl enable -q vpnrs-softether vpnrs-softether-dhcp
systemctl restart vpnrs-softether
systemctl start vpnrs-softether-dhcp
sleep 1
systemctl is-active -q vpnrs-softether vpnrs-softether-dhcp
ip -4 -o address show tap_vpnrs | grep -q 10.240.13.1/24
report_versions dnsmasq-base
echo "softether 5.2.5192 $(sha256sum "$app/vpnserver" | cut -c1-16)"

#!/bin/bash
# Provisions the disposable Debian guest that hosts stock OpenVPN and strongSwan for
# the desktop client checks (run.py). cloud-init runs it once as root; run.py copied it,
# the lab configurations and the DNS responder to /opt/vpnrs.
#
# The peers reuse the Linux lab's files: m2-server.conf for OpenVPN, m3-swanctl.conf and
# m3-strongswan.conf (kernel-libipsec ESP) for strongSwan, m1-dns-peer.py for DNS.
# Every key and password is made here for this guest only; the client's share is
# handed to run.py by control.py over the forwarded loopback port.
set -euo pipefail

src=/opt/vpnrs
pki=/srv/vpnrs/pki
client=/srv/vpnrs/client
gw_id=vpnrs-m3-gw.test
users="proto dns reauth"

say() { echo "vpnrs-guest: $*" > /dev/ttyS0 || true; echo "vpnrs-guest: $*" >&2; }
# run.py stops waiting at this line; every failed step, even an explicit exit, prints it.
on_exit() { local rc=$?; [ "$rc" -eq 0 ] || say "SETUP FAILED (exit $rc)"; }
trap on_exit EXIT

say "installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends openvpn strongswan-charon strongswan-swanctl \
    libcharon-extra-plugins libcharon-extauth-plugins socat iproute2 iptables openssl python3
# Only the processes started below may own the peers.
systemctl disable --now strongswan-starter strongswan openvpn 2>/dev/null || true
pkill -x charon 2>/dev/null || true

say "making a throwaway PKI"
umask 077
mkdir -p "$pki" "$client"
cd "$pki"
cat > req.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = placeholder
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
openssl req -x509 -config req.cnf -extensions v3_ca -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -nodes -days 2 -subj "/CN=vpnrs-desktop-ca-$(openssl rand -hex 4)" -keyout ca.key -out ca.crt 2>/dev/null
sign() {
    local name="$1" cn="$2" ext="$3" serial
    printf '%b' "$ext" > "$name.ext"
    openssl req -config req.cnf -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -subj "/CN=$cn" -keyout "$name.key" -out "$name.csr" 2>/dev/null
    serial="0x1$(openssl rand -hex 15)"
    openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -set_serial "$serial" \
        -days 2 -extfile "$name.ext" -out "$name.crt" 2>/dev/null
    openssl verify -CAfile ca.crt "$name.crt" >/dev/null
}
leaf='basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyAgreement\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n'
sign server vpnrs-m2-server "${leaf}extendedKeyUsage=serverAuth\n"
sign proto vpnrs-proto "${leaf}extendedKeyUsage=clientAuth\n"
sign gw "$gw_id" "${leaf}extendedKeyUsage=serverAuth,1.3.6.1.5.5.7.3.17\nsubjectAltName=DNS:${gw_id}\n"
rm -f ca.key ./*.csr ./*.ext req.cnf
cp ca.crt proto.crt proto.key "$client/"
for u in $users; do openssl rand -hex 16 > "$client/eap-$u.pass"; done

say "configuring OpenVPN"
mkdir -p /etc/openvpn/pki /etc/openvpn/ccd
cp ca.crt server.crt server.key /etc/openvpn/pki/
cp "$src/m2-server.conf" /etc/openvpn/vpnrs-base.conf
printf 'ifconfig-push 10.208.0.2 255.255.255.0\n' > /etc/openvpn/ccd/vpnrs-proto

say "configuring strongSwan"
python3 -I - "$src/m3-strongswan.conf" > /etc/strongswan.conf <<'PY'
import sys
lines = open(sys.argv[1]).read().splitlines()
levels = "\n".join("            %s = %d" % kv for kv in
                   [("ike", 2), ("cfg", 2), ("chd", 2), ("net", 1), ("knl", 1)])
fields = {"@LOG_LEVELS@": levels, "@CHARON_EXTRA@": ""}
if any(lines.count(key) != 1 for key in fields):
    sys.exit("invalid strongswan.conf template")
for line in lines:
    print(fields.get(line, line))
PY
sed 's/@IKE_PROPOSALS@/default/' "$src/m3-swanctl.conf" > /etc/swanctl/swanctl.conf
cp gw.crt /etc/swanctl/x509/gw.crt
cp gw.key /etc/swanctl/private/gw.key
{
    echo "secrets {"
    for u in $users; do
        printf '    eap-%s {\n        id = vpnrs-%s@vpnrs-m3.test\n        secret = "%s"\n    }\n' \
            "$u" "$u" "$(cat "$client/eap-$u.pass")"
    done
    echo "}"
} > /etc/swanctl/conf.d/secrets.conf
# Debian confines charon with AppArmor, which containers (the Linux labs) do not apply;
# its profile refuses the lab's log file, so this guest runs charon unconfined, as they do.
if [ -f /etc/apparmor.d/usr.lib.ipsec.charon ] && command -v apparmor_parser >/dev/null; then
    apparmor_parser -R /etc/apparmor.d/usr.lib.ipsec.charon 2>/dev/null || true
fi
/usr/lib/ipsec/charon > /var/log/charon.out 2>&1 &
for _ in $(seq 1 100); do [ -S /var/run/charon.vici ] && break; sleep 0.2; done
[ -S /var/run/charon.vici ] || { say "charon did not open its vici socket"; exit 1; }
swanctl --load-all --noprompt > /var/log/swanctl-load.txt 2>&1
plugins="$(grep -m1 'loaded plugins: ' /var/log/charon.log || true)"
case "$plugins" in
    *" kernel-libipsec "*"kernel-netlink"*) ;;
    *) say "charon did not load kernel-libipsec ahead of kernel-netlink: ${plugins:-no plugin list}"
       { tail -n 5 /var/log/charon.out; dmesg | grep -i apparmor | tail -n 5; } > /dev/ttyS0 2>&1 || true
       exit 1 ;;
esac

say "starting the echo and DNS services"
# The services bind the inner addresses before the OpenVPN tun exists, and keep them
# across server restarts.
sysctl -q -w net.ipv4.ip_nonlocal_bind=1
ip addr add 10.209.0.1/32 dev lo
cp "$src/m1-dns-peer.py" /usr/local/bin/m1-dns-peer.py
serve() { systemd-run --quiet --collect --unit "vpnrs-$1" "${@:2}"; }
udp_echo='import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 7))
while True:
    s.sendto(*s.recvfrom(65535))'
for ip in 10.208.0.1 10.209.0.1; do
    serve "tcp-echo-$ip" socat "TCP-LISTEN:7,bind=$ip,reuseaddr,fork" EXEC:cat
    # A forked socat UDP child keeps its first peer, so the UDP echo is a plain loop.
    serve "udp-echo-$ip" python3 -I -c "$udp_echo" "$ip"
done
# The answers the Linux labs give: fixed for OpenVPN (live_openvpn.rs), a run-unique
# name for IKEv2 (m3-fixture.sh), which run.py reads from the client files.
m3_name="svc-$(openssl rand -hex 4).m3.test"
printf '%s\n' "$m3_name" > "$client/m3-dns-name"
serve dns-m2 python3 -I /usr/local/bin/m1-dns-peer.py --bind 10.208.0.1 --port 53 \
    --stats-file /var/log/m2-dns-stats.json --service-name service.m2.test \
    --service-ipv4 10.208.0.11 --service-ipv6 fd08::11 --tcp-name tcp.m2.test \
    --tcp-ipv4 10.208.0.12 --noreply-name noreply.m2.test
serve dns-m3 python3 -I /usr/local/bin/m1-dns-peer.py --bind 10.209.0.1 --port 53 \
    --stats-file /var/log/m3-dns-stats.json --service-name "$m3_name" \
    --service-ipv4 192.0.2.53 --service-ipv6 2001:db8::53 --tcp-name tcp.m3.test \
    --tcp-ipv4 192.0.2.53 --noreply-name noreply.m3.test

say "starting the control service"
chmod 600 "$client"/*
serve control python3 -I "$src/control.py"
say "READY"

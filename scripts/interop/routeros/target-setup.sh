#!/bin/sh
# Provision the private-LAN test target (172.30.50.10): TCP/UDP echo on 7, HTTP on 80,
# DNS on 53 with target.vpnrs.test and query logging. Run as root: ssh lab-target sh -s < this
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq socat nginx-light dnsmasq tcpdump curl iproute2 >/dev/null

for proto in tcp udp; do
  if [ $proto = tcp ]; then listen="TCP-LISTEN:7,reuseaddr,fork"; else listen="UDP-RECVFROM:7,fork"; fi
  cat > /etc/systemd/system/echo-$proto.service <<UNIT
[Unit]
Description=$proto echo on port 7
After=network-online.target
[Service]
ExecStart=/usr/bin/socat $listen EXEC:/bin/cat
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
done

echo "vpnrs-lab-target 172.30.50.10" > /var/www/html/index.html

cat > /etc/dnsmasq.d/vpnrs-lab.conf <<'CONF'
interface=eth0
bind-interfaces
no-resolv
server=1.1.1.1
server=8.8.8.8
address=/target.vpnrs.test/172.30.50.10
log-queries
CONF

systemctl daemon-reload
systemctl enable --now echo-tcp echo-udp nginx dnsmasq >/dev/null 2>&1
systemctl restart dnsmasq nginx

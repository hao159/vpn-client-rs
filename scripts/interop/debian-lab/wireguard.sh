# WireGuard server on the kernel implementation: one peer without and one with a
# pre-shared key. The server key is created here and never leaves the host.
. "$(dirname "$0")/base.sh"
TUNNELS='"wg-vpnrs"'
install_packages wireguard-tools
configure_private_nic
configure_forwarding

umask 077
mkdir -p /etc/wireguard
[ -s /etc/wireguard/vpnrs.key ] || wg genkey > /etc/wireguard/vpnrs.key
cat > /etc/wireguard/wg-vpnrs.conf <<CONF
[Interface]
PrivateKey = $(cat /etc/wireguard/vpnrs.key)
Address = 10.240.12.1/24, fd54:240:12::1/64
ListenPort = 51820
MTU = 1420

[Peer]
PublicKey = $(cat secrets/WG_A_PUB)
AllowedIPs = 10.240.12.2/32, fd54:240:12::2/128

[Peer]
PublicKey = $(cat secrets/WG_B_PUB)
PresharedKey = $(cat secrets/WG_B_PSK)
AllowedIPs = 10.240.12.3/32, fd54:240:12::3/128
CONF
systemctl enable -q wg-quick@wg-vpnrs
systemctl restart wg-quick@wg-vpnrs
wg pubkey < /etc/wireguard/vpnrs.key > /etc/vpnrs/wireguard.pub
chmod 644 /etc/vpnrs/wireguard.pub
[ "$(wg show wg-vpnrs peers | wc -l)" = 2 ]
report_versions wireguard-tools

# L2TP/IPsec: strongSwan in transport mode (IKEv1 and IKEv2, pre-shared key), xl2tpd and
# pppd with MS-CHAPv2. L2TP outside IPsec is dropped.
. "$(dirname "$0")/base.sh"
TUNNELS='"ppp*"'
# Debian's cloud kernel has no PPP.
install_packages charon-systemd strongswan-swanctl xl2tpd ppp linux-image-amd64
if ! modprobe ppp_generic 2>/dev/null; then
    entry="$(sed -n "s/.*menuentry_id_option '\(gnulinux-[^']*\)'.*/\1/p" /boot/grub/grub.cfg \
        | grep -v -e cloud -e recovery -e simple | grep advanced)"
    menu="$(printf '%s\n' "$entry" | grep '^gnulinux-advanced-' | head -1)"
    kernel="$(printf '%s\n' "$entry" | grep -v '^gnulinux-advanced-' | head -1)"
    [ -n "$menu" ] && [ -n "$kernel" ] || { echo "no PPP-capable kernel in the boot menu" >&2; exit 1; }
    mkdir -p /etc/default/grub.d
    echo "GRUB_DEFAULT='$menu>$kernel'" > /etc/default/grub.d/90-vpnrs.cfg
    update-grub >/dev/null 2>&1
    echo "reboot into the kernel with PPP, then provision again" >&2
    exit 75
fi
configure_private_nic
configure_forwarding

cat > /etc/vpnrs/l2tp.nft <<'NFT'
table inet vpnrs_l2tp
delete table inet vpnrs_l2tp
table inet vpnrs_l2tp {
    chain input {
        type filter hook input priority 0; policy accept;
        udp dport 1701 meta ipsec missing counter drop
    }
}
NFT
nft -c -f /etc/vpnrs/l2tp.nft
mkdir -p /etc/systemd/system/xl2tpd.service.d
# The init script of the package does not wait for the end of the old process, so a restart
# could keep the old configuration.
cat > /etc/systemd/system/xl2tpd.service.d/vpnrs.conf <<'UNIT'
[Service]
Type=exec
RemainAfterExit=no
KillMode=control-group
Restart=on-failure
RuntimeDirectory=xl2tpd
ExecStartPre=/usr/sbin/nft -f /etc/vpnrs/l2tp.nft
ExecStart=
ExecStart=/usr/sbin/xl2tpd -D
ExecStop=
UNIT

child='children {
            l2tp {
                mode = transport
                local_ts = dynamic[udp/1701]
                remote_ts = dynamic[udp]
                esp_proposals = default
                # Often, so that a run of minutes crosses it; after 110 % the SA is gone.
                rekey_time = 5m
            }
        }'
(umask 077; cat > /etc/swanctl/conf.d/vpnrs.conf <<CONF
connections {
    vpnrs-ike2 {
        version = 2
        dpd_delay = 30s
        local {
            auth = psk
            id = vpn.vpnrs.test
        }
        remote {
            auth = psk
            id = l2tp@vpnrs.test
        }
        $child
    }
    vpnrs-ike1 {
        version = 1
        proposals = aes256-sha256-ecp256,aes256-sha256-modp2048
        dpd_delay = 30s
        local {
            auth = psk
            id = vpn.vpnrs.test
        }
        remote {
            auth = psk
        }
        $child
    }
}
secrets {
    ike-psk {
        secret = "$(cat secrets/IKE_PSK)"
    }
}
CONF
)
keep_original /etc/xl2tpd/xl2tpd.conf
cat > /etc/xl2tpd/xl2tpd.conf <<'CONF'
[global]
port = 1701

[lns default]
ip range = 10.240.16.10-10.240.16.100
local ip = 10.240.16.1
require authentication = yes
refuse pap = yes
refuse chap = yes
name = vpnrs-l2tp-server
pppoptfile = /etc/ppp/options.vpnrs-l2tp
CONF
cat > /etc/ppp/options.vpnrs-l2tp <<'CONF'
require-mschap-v2
refuse-pap
refuse-chap
refuse-mschap
noccp
nodefaultroute
ms-dns 172.30.54.10
mtu 1300
mru 1300
lcp-echo-interval 15
lcp-echo-failure 4
CONF
(umask 077; sed -i '/^vpnrs-l2tp /d' /etc/ppp/chap-secrets
    printf 'vpnrs-l2tp vpnrs-l2tp-server "%s" *\n' "$(cat secrets/OVPN_PASSWORD)" >> /etc/ppp/chap-secrets)
systemctl daemon-reload
systemctl enable -q strongswan xl2tpd
systemctl restart strongswan xl2tpd
swanctl --load-all >/dev/null 2>&1
[ "$(swanctl --list-conns 2>/dev/null | grep -c '^vpnrs-')" = 2 ]
systemctl is-active -q xl2tpd
report_versions xl2tpd ppp charon-systemd

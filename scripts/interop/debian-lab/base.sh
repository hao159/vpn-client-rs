# Sourced by every server script, as root on a Debian VPN server. Installs the common
# tools, gives the private NIC its address and forwards only between tunnels and that NIC.
#
# PRIVATE_ADDR  address/prefix of the private NIC (from lab.sh)
# TUNNELS       nft interface patterns of the tunnels, set by the caller; empty for IPsec
# POOL          client pool of this server (from lab.sh)
# PRIVATE_ADDR6, POOL6  the same for IPv6, on a server whose tunnel carries it
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

install_packages() {
    set -- qemu-guest-agent curl ca-certificates iproute2 tcpdump nftables iperf3 openssl "$@"
    if ! dpkg-query -W -f '${db:Status-Status}\n' "$@" 2>/dev/null \
        | awk -v want=$# '$0 == "installed" { n++ } END { exit n != want }'; then
        apt-get update -qq
        apt-get install -y -qq "$@" >/dev/null
    fi
    # Without its device, when the agent is off in Proxmox, the unit would wait 90 seconds.
    if [ -e /dev/virtio-ports/org.qemu.guest_agent.0 ]; then
        systemctl start qemu-guest-agent
    else
        echo "note: qemu-guest-agent has no device"
    fi
}

keep_original() { # keep_original FILE: a package's file that we replace; teardown.sh puts it back
    [ -e "$1.vpnrs-orig" ] || cp -p "$1" "$1.vpnrs-orig"
}

private_nic() {
    # The one Ethernet NIC that does not carry the default route.
    local mgmt nics
    mgmt="$(ip -4 route show default | awk '{print $5; exit}')"
    [ -n "$mgmt" ] || { echo "no default route" >&2; return 1; }
    nics="$(for d in /sys/class/net/*; do [ -e "$d/device" ] && basename "$d"; done | grep -vx "$mgmt" || true)"
    [ "$(printf '%s\n' "$nics" | grep -c .)" = 1 ] || {
        echo "expected one NIC beside $mgmt, found: ${nics:-none}; attach net1 to the private bridge" >&2
        return 1
    }
    printf '%s\n' "$nics"
}

configure_private_nic() {
    local nic mac
    nic="$(private_nic)"
    mac="$(cat "/sys/class/net/$nic/address")"
    # A file of its own: cloud-init owns the configuration of the management NIC.
    if command -v netplan >/dev/null && ls /etc/netplan/*.yaml >/dev/null 2>&1; then
        (umask 077; cat > /etc/netplan/90-vpnrs-private.yaml <<YAML
network:
  version: 2
  ethernets:
    vpnrs-private:
      match: { macaddress: "$mac" }
      addresses: ["$PRIVATE_ADDR"${PRIVATE_ADDR6:+, "$PRIVATE_ADDR6"}]
      dhcp4: false
      dhcp6: false
      accept-ra: false
      optional: true
YAML
        )
        netplan generate
        networkctl reload
        networkctl reconfigure "$nic"
    elif [ -d /etc/network/interfaces.d ] && command -v ifup >/dev/null; then
        printf 'auto %s\niface %s inet static\n    address %s\n' "$nic" "$nic" "$PRIVATE_ADDR" \
            > /etc/network/interfaces.d/90-vpnrs-private
        ifup "$nic" 2>/dev/null || ip addr replace "$PRIVATE_ADDR" dev "$nic"
    else
        echo "neither netplan nor ifupdown manages this host" >&2; return 1
    fi
    for _ in $(seq 20); do
        ip -4 -o addr show dev "$nic" | grep -qF "$PRIVATE_ADDR" && break
        sleep 0.5
    done
    ip -4 -o addr show dev "$nic" | grep -qF "$PRIVATE_ADDR"
    PRIVATE_NIC="$nic"
}

configure_forwarding() {
    local from="ip saddr $POOL" to="ip daddr $POOL" from6="ip6 saddr ${POOL6:-}" to6="ip6 daddr ${POOL6:-}" mgmt
    if [ -n "${TUNNELS:-}" ]; then
        from="iifname { $TUNNELS } $from"; to="oifname { $TUNNELS } $to"
        from6="iifname { $TUNNELS } $from6"; to6="oifname { $TUNNELS } $to6"
    fi
    echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/90-vpnrs.conf
    if [ -n "${POOL6:-}" ]; then
        # The management NIC stays a host, which learns its address from its router.
        mgmt="$(ip -4 route show default | awk '{print $5; exit}')"
        printf 'net.ipv6.conf.all.forwarding = 1\nnet.ipv6.conf.%s.forwarding = 0\n' "$mgmt" \
            >> /etc/sysctl.d/90-vpnrs.conf
    fi
    sysctl -q -p /etc/sysctl.d/90-vpnrs.conf
    mkdir -p /etc/vpnrs
    # No path from a tunnel to the management network, and no translation: the target
    # sees the tunnel address and routes back by itself.
    cat > /etc/vpnrs/forward.nft <<NFT
table inet vpnrs_forward
delete table inet vpnrs_forward
table inet vpnrs_forward {
    chain forward {
        type filter hook forward priority 0; policy drop;
        oifname "$PRIVATE_NIC" $from counter accept
        iifname "$PRIVATE_NIC" $to counter accept
        ${POOL6:+oifname "$PRIVATE_NIC" $from6 counter accept}
        ${POOL6:+iifname "$PRIVATE_NIC" $to6 counter accept}
        counter
    }
}
NFT
    nft -c -f /etc/vpnrs/forward.nft
    cat > /etc/systemd/system/vpnrs-forward.service <<'UNIT'
[Unit]
Description=Forwarding rules of the VPN interop lab
After=nftables.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/vpnrs/forward.nft
ExecStop=/usr/sbin/nft delete table inet vpnrs_forward
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable -q vpnrs-forward
    systemctl restart vpnrs-forward
}

report_versions() {
    . /etc/os-release
    echo "os: $PRETTY_NAME $(cat /etc/debian_version), kernel $(uname -r)"
    dpkg-query -W -f '${Package} ${Version}\n' "$@"
}

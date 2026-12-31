# strongSwan IKEv2 gateway (charon-systemd, swanctl). The client's identity selects the
# login: bob and soak-NN EAP-MSCHAPv2, alice EAP-TLS, psk a pre-shared key, and dual
# EAP-MSCHAPv2 with IPv6 beside IPv4. The others have no IPv6.
. "$(dirname "$0")/base.sh"
TUNNELS=
install_packages charon-systemd strongswan-swanctl libcharon-extra-plugins \
    libstrongswan-extra-plugins libstrongswan-standard-plugins
configure_private_nic
configure_forwarding

etc=/etc/swanctl
install -m 644 pki/ca.pem "$etc/x509ca/vpnrs-ca.pem"
install -m 644 pki/server.pem "$etc/x509/vpnrs-server.pem"
install -m 600 pki/server.key "$etc/private/vpnrs-server.key"

connection() { # connection NAME LOCAL_AUTH REMOTE_AUTH IDENTITY [POOL6 NETWORK6]
    cat <<CONF
    vpnrs-$1 {
        version = 2
        proposals = default
        send_cert = always
        dpd_delay = 30s
        pools = vpnrs-$1${5:+, $5}
        local {
            auth = $2
            id = vpn.vpnrs.test
$([ "$2" = psk ] || echo "            certs = vpnrs-server.pem")
        }
        remote {
            auth = $3
            id = $4
$([ "$3" = psk ] || echo "            eap_id = $4")
        }
        children {
            net {
                local_ts = 172.30.54.0/24${6:+, $6}
                esp_proposals = default
            }
        }
    }
CONF
}
(umask 077; {
    echo 'connections {'
    connection mschapv2 pubkey eap-mschapv2 bob@vpnrs.test
    connection tls pubkey eap-tls alice@vpnrs.test
    connection psk psk psk psk@vpnrs.test
    connection soak pubkey eap-mschapv2 '*@soak.vpnrs.test'
    connection dual pubkey eap-mschapv2 dual@vpnrs.test vpnrs-dual6 fd54:240:54::/64
    cat <<CONF
}
pools {
    vpnrs-mschapv2 {
        addrs = 10.240.10.0/27
        dns = 172.30.54.10
    }
    vpnrs-tls {
        addrs = 10.240.10.32/27
        dns = 172.30.54.10
    }
    vpnrs-psk {
        addrs = 10.240.10.64/27
        dns = 172.30.54.10
    }
    vpnrs-soak {
        addrs = 10.240.10.96/27
        dns = 172.30.54.10
    }
    # Only an IPv6 DNS server, so that names prove the IPv6 path.
    vpnrs-dual {
        addrs = 10.240.10.128/27
    }
    vpnrs-dual6 {
        addrs = fd54:240:10::100/120
        dns = fd54:240:54::10
        subnet = fd54:240:54::/64
    }
}
secrets {
    eap-bob {
        id-bob = bob@vpnrs.test
        id-dual = dual@vpnrs.test
        secret = "$(cat secrets/EAP_PASSWORD)"
    }
    eap-soak {
$(for n in $(seq -w 10); do echo "        id-$n = $n@soak.vpnrs.test"; done)
        secret = "$(cat secrets/EAP_PASSWORD)"
    }
    ike-psk {
        id-client = psk@vpnrs.test
        id-server = vpn.vpnrs.test
        secret = "$(cat secrets/IKE_PSK)"
    }
}
CONF
} > "$etc/conf.d/vpnrs.conf")
# strongSwan's TLS 1.2 lacks the Extended Master Secret, which EAP-TLS keys need; TLS 1.3
# does not have that weakness but is off by default.
cat > /etc/strongswan.d/vpnrs-tls.conf <<'CONF'
charon-systemd {
    tls {
        version_max = 1.3
    }
}
CONF
systemctl enable -q strongswan
systemctl restart strongswan
swanctl --load-all >/dev/null
[ "$(swanctl --list-conns | grep -c '^vpnrs-')" = 5 ]
report_versions charon-systemd strongswan-swanctl

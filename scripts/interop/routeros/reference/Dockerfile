# Known-good reference clients for the RouterOS lab: each protocol is first proven with
# its stock client, then with vpn-client-rs against the same server.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      wireguard-tools wireguard-go openvpn strongswan-swanctl strongswan-charon \
      libstrongswan-extra-plugins libcharon-extra-plugins libcharon-extauth-plugins eapoltest sstp-client xl2tpd ppp openconnect \
      iproute2 nftables iputils-ping socat curl dnsutils tcpdump ca-certificates procps \
 && rm -rf /var/lib/apt/lists/*

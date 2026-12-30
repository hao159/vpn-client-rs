#!/usr/bin/env bash
# Writes the dev host's routes, addresses, links, resolver config and tun devices to a file.
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root" >&2
    exit 1
fi
out="${1:?usage: host-snapshot.sh <outfile>}"

# macOS: routes without the entries the system clones for each neighbour (flags L and W),
# which come and go with ordinary traffic.
if [ "$(uname -s)" = Darwin ]; then
    {
        for family in inet inet6; do
            echo "## netstat -rn -f $family"
            netstat -rn -f "$family" | awk 'NF >= 4 && $3 !~ /[LW]/ { print $1, $2, $3, $4 }'
        done
        echo "## ifconfig"
        ifconfig | awk '/^[a-z]/ { print $1, $NF } /^\tinet/ { print "  ", $1, $2, $3, $4 }'
        echo "## scutil --dns"; scutil --dns
    } > "$out"
    exit 0
fi

# Router-advertised routes count down their lifetime; the remaining time is not a change.
{
    echo "## ip -4 route"; ip -4 route | sed -E 's/ expires [0-9]+sec//'
    echo "## ip -6 route"; ip -6 route | sed -E 's/ expires [0-9]+sec//'
    echo "## ip -br addr"; ip -br addr
    echo "## ip -br link"; ip -br link
    echo "## cat /etc/resolv.conf"; cat /etc/resolv.conf
    echo "## ip -d link show type tun"; ip -d link show type tun 2>/dev/null || true
} > "$out"

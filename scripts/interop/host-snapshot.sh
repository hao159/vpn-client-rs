#!/usr/bin/env bash
# Writes the dev host's routes, addresses, links, resolver config and tun devices to a file.
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root" >&2
    exit 1
fi
out="${1:?usage: host-snapshot.sh <outfile>}"

{
    echo "## ip -4 route"; ip -4 route
    echo "## ip -6 route"; ip -6 route
    echo "## ip -br addr"; ip -br addr
    echo "## ip -br link"; ip -br link
    echo "## cat /etc/resolv.conf"; cat /etc/resolv.conf
    echo "## ip -d link show type tun"; ip -d link show type tun 2>/dev/null || true
} > "$out"

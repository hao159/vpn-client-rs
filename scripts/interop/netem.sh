#!/usr/bin/env bash
# Turns 1% packet loss on the peer container's eth0 on or off.
set -euo pipefail
source "$(dirname "$0")/env.sh"

case "${1:-}" in
    on) vm 'docker exec vpnrs-wg-peer tc qdisc replace dev eth0 root netem loss 1%' ;;
    off) vm 'docker exec vpnrs-wg-peer tc qdisc del dev eth0 root 2>/dev/null || true' ;;
    *) echo "usage: netem.sh on|off" >&2; exit 2 ;;
esac

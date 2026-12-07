#!/usr/bin/env bash
# Removes the peer container and network from the test VM and deletes the client key.
set -euo pipefail
source "$(dirname "$0")/env.sh"

rm -f "$VPNRS_OUT/profiles/vm.key"
vm 'docker rm -f vpnrs-wg-peer >/dev/null 2>&1 || true; docker network rm vpnrs-net >/dev/null 2>&1 || true'

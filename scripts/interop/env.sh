#!/usr/bin/env bash
# Shared settings for the interop scripts; sourced, not executed.
set -euo pipefail

: "${VPNRS_VM:?set VPNRS_VM to user@host of the Docker test host that runs the WireGuard peer}"
VPNRS_VM_KEY="${VPNRS_VM_KEY:-$HOME/.ssh/vpn_testvm}"
VPNRS_WG_PORT="${VPNRS_WG_PORT:-51900}"
VPNRS_MTU="${VPNRS_MTU:-1420}"
VPNRS_OUT="$(git rev-parse --show-toplevel)/target/interop"

vm() { ssh -i "$VPNRS_VM_KEY" -o BatchMode=yes "$VPNRS_VM" "$@"; }

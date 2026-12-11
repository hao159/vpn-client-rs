#!/usr/bin/env bash
# Shared settings for the interop scripts; sourced, not executed.
set -euo pipefail

: "${VPNRS_VM:?set VPNRS_VM to user@host of the Docker test host that runs the WireGuard peer}"
VPNRS_VM_KEY="${VPNRS_VM_KEY:-$HOME/.ssh/vpn_testvm}"
VPNRS_WG_PORT="${VPNRS_WG_PORT:-51900}"
VPNRS_MTU="${VPNRS_MTU:-1420}"
# WireGuard peer implementation for up.sh and run-matrix.sh: kernel, go or boringtun.
VPNRS_WG_IMPL="${VPNRS_WG_IMPL:-kernel}"
VPNRS_OUT="$(git rev-parse --show-toplevel)/target/interop"

vm() { ssh -i "$VPNRS_VM_KEY" -o BatchMode=yes "$VPNRS_VM" "$@"; }

# Prints tracked or untracked lines that look like a base64 WireGuard key. Skips fixed
# test values that are not secrets: the fuzz seeds' repeated-byte keys, PEM
# certificates under test fixtures and Go module checksums (go.sum `h1:` hashes). The
# run's own keys are checked exactly elsewhere.
key_shaped_strings() {
    git grep --untracked -nE '[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=' -- crates docs scripts plans Cargo.toml \
        ':(exclude)crates/vpn-client/src/testing/fuzz.rs' ':(exclude,glob)crates/*/tests/fixtures/**/*.pem' \
        ':(exclude,glob)**/go.sum' || true
}

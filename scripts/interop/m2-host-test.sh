#!/usr/bin/env bash
# No Docker, SSH or network operations. Use fixtures for inspect/route output.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
source "$here/m2-host.sh"
die() { echo "$*" >&2; exit 1; }
is_numeric_ip() { [ "$1" = 192.0.2.2 ]; }
docker() {
    case "$1" in
        inspect) echo "$metadata_fixture" ;;
        network) printf '%064d\n' 0 ;;
        *) die "unexpected Docker command" ;;
    esac
}
ip() { echo "$route_fixture"; }

reject() {
    local why="$1" result
    shift
    if result="$( "$@" 2>&1 )"; then die "unexpected success: $*"; fi
    [[ "$result" = *"$why"* ]] || die "wrong failure for $*: $result"
}

unset VPNRS_VM VPNRS_VM_PEER_IP VPNRS_VM_KEY VPNRS_M2_IMAGE
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
VPNRS_DISPOSABLE_DOCKER=0 reject "requires VPNRS_DISPOSABLE_DOCKER" m2_host auth-only-token
VPNRS_DISPOSABLE_DOCKER=1
reject "auth-only variant" m2_host auth
VPNRS_VM=invalid reject "VM and image overrides" m2_host auth-only
VPNRS_M2_IMAGE=invalid reject "VM and image overrides" m2_host auth-only
DOCKER_HOST=tcp://invalid reject "remote Docker configuration" m2_host auth-only
DOCKER_CONTEXT=remote reject "remote Docker configuration" m2_host auth-only
VPNRS_VM=invalid reject "VM and image overrides" m2_host dns
DOCKER_HOST=tcp://invalid reject "remote Docker configuration" m2_host dns

metadata_fixture="0 1 lab 192.0.2.2"
route_fixture="192.0.2.2 dev br-000000000000 src 192.0.2.1"
[ "$(m2_direct_ip server lab)" = 192.0.2.2 ] || die "expected direct bridge"
metadata_fixture="1 1 lab 192.0.2.2" reject "not isolated" m2_direct_ip server lab
metadata_fixture="0 2 lab 192.0.2.2" reject "not isolated" m2_direct_ip server lab
metadata_fixture="0 1 other 192.0.2.2" reject "not isolated" m2_direct_ip server lab
metadata_fixture="0 1 lab bad" reject "not isolated" m2_direct_ip server lab
route_fixture="192.0.2.2 via 192.0.2.3 dev br-000000000000 src 192.0.2.1" \
    reject "not directly" m2_direct_ip server lab
route_fixture="192.0.2.2 dev eth0 src 192.0.2.1" reject "not directly" m2_direct_ip server lab
echo "M2 bridge checks: one synthetic direct route and fourteen rejections passed"

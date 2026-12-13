#!/usr/bin/env bash
# Default: cached metadata only. Only --lab runs stock peers, locally, by explicit opt-in.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
fail() { echo "STOP: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || fail "missing $1"; }
usage() {
    echo 'usage: bash scripts/interop/verify-local.sh [--preflight|--focused|--workspace|--lab-check]' >&2
    echo '       VPNRS_DISPOSABLE_DOCKER=1 bash scripts/interop/verify-local.sh --lab auth-only|cli-auth-only|auth-only-token|client-natt' >&2
    exit 2
}
mode=${1:---preflight}
case "$mode" in
    --preflight|--focused|--workspace|--lab-check) [[ $# -le 1 ]] || usage ;;
    --lab)
        [[ $# -eq 2 ]] || usage
        case "$2" in auth-only|cli-auth-only|auth-only-token|client-natt) ;; *) usage ;; esac
        [[ -z ${CI:-}${GITHUB_ACTIONS:-} ]] || fail 'manual --lab only; refusing CI'
        [[ ${VPNRS_DISPOSABLE_DOCKER:-} == 1 ]] || fail 'requires explicit VPNRS_DISPOSABLE_DOCKER=1'
        ;;
    *) usage ;;
esac
[[ $EUID -ne 0 ]] || fail 'run as a normal user'
need git
need cargo
need rustc
need cc
need python3
# Block toolchain auto-install as well as Cargo downloads on an offline machine.
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
if command -v rustup >/dev/null; then
    rustup which --toolchain 1.100.1 cargo >/dev/null || fail 'cache Rust 1.100.1 first'
    export RUSTUP_TOOLCHAIN=1.100.1
fi
[[ $(rustc --version) == 'rustc 1.100.1 '* ]] || fail 'expected rustc 1.100.1'
[[ $(cargo --version) == 'cargo 1.100.1 '* ]] || fail 'expected cargo 1.100.1'
echo "Revision: $(git rev-parse HEAD)   OS: $(uname -sm)"
git diff --quiet HEAD -- Cargo.lock || fail 'Cargo.lock differs from HEAD'
cargo metadata --locked --offline --format-version 1 --filter-platform "$(rustc -vV | sed -n 's/^host: //p')" >/dev/null
echo 'OK: local toolchain + cached dependency metadata (not a session test)'
case "$mode" in
    --preflight) exit 0 ;;
    --focused)
        # Pure harness self-tests; m2-host-test replaces Docker and ip with fixtures.
        bash scripts/interop/m2-host-test.sh
        python3 -I scripts/interop/m3-natt-check.py selftest
        cargo test --locked --offline -p vpn-client-rs --all-features \
            --test registry --test sstp --test anyconnect_offline --test fortissl_offline
        cargo test --locked --offline --all-features --lib -p vpn-ipsec -p vpn-l2tp
        ;;
    --workspace)
        bash scripts/interop/check-features.sh
        cargo test --workspace --all-features --offline --locked --no-fail-fast
        ;;
    --lab-check|--lab)
        [[ $(uname -sm) == "Linux x86_64" && $BASH_VERSINFO -ge 4 ]] || fail 'lab requires native Linux x86-64 and Bash >= 4'
        [[ -z ${VPNRS_VM:-}${VPNRS_VM_KEY:-}${VPNRS_VM_PEER_IP:-}${VPNRS_M2_IMAGE:-} ]] || fail 'unset VM and image overrides'
        [[ -z ${DOCKER_CONTEXT:-}${DOCKER_TLS_VERIFY:-}${DOCKER_CERT_PATH:-} ]] || fail 'unset Docker context and TLS overrides'
        [[ ${DOCKER_HOST:-unix:///var/run/docker.sock} == unix:///var/run/docker.sock ]] || fail 'only local Docker is allowed'
        for bin in docker ip strace openssl; do need "$bin"; done
        [[ -S /var/run/docker.sock && -w /var/run/docker.sock ]] || fail 'local Docker socket unavailable'
        [[ -c /dev/net/tun ]] || fail 'missing /dev/net/tun'
        if [[ $mode == --lab-check ]]; then
            echo 'OK: static prerequisites only; no Docker command, SSH or live test was run.'
            exit 0
        fi
        # No fallback to the separate SSH harness. Never forward arbitrary arguments.
        export DOCKER_HOST=unix:///var/run/docker.sock
        case "$2" in
            auth-only|auth-only-token) scripts/interop/run-m2.sh --leak-audit "$2" ;;
            cli-auth-only) scripts/interop/run-m2.sh cli-auth-only ;;
            client-natt) scripts/interop/run-m3.sh client-natt ;;
        esac
        ;;
esac
git diff --quiet HEAD -- Cargo.lock || fail 'Cargo.lock changed'

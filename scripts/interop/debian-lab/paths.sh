#!/bin/bash
# The whole matrix of bad paths: one session per protocol and path, each behind path.sh.
#   paths.sh TEST_BINARY [PROFILE...]
# TEST_BINARY is the compiled test crates/vpn-client/tests/debian_lab.rs. Different profiles
# are measured at the same time, the paths of one profile one after the other.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
profiles="${VPNRS_DEBIAN_PROFILES:-$HOME/vpnrs-lab/profiles-debian}"
binary="$(realpath "$1")"; shift
[ $# -gt 0 ] || set -- wg ovpn-cert ovpn-tcp ike-mschapv2 l2tp-ike2 softether-sstp
paths=("" "loss 1%" "loss 5%" "loss 10%" "delay 60ms 15ms" "duplicate 10%" "delay 10ms reorder 75% 50%")

one() { # one PROFILE PATH
    local out
    # The words of the path are arguments of netem.
    # shellcheck disable=SC2086
    out="$(docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
        -v "$binary:/debian_lab:ro" -v "$profiles:/p:ro" -v "$here:/ref:ro" vpnrs-routeros-ref \
        timeout 200 /ref/path.sh "$1" together::one_session_over_the_given_path $2 2>&1)"
    if grep -q '^test result: ok' <<< "$out"; then
        echo "PASS ${2:-clean}: $(sed -n 's/^RESULT //p' <<< "$out")"
    else
        echo "FAIL ${2:-clean}: $1: $(grep -m1 -A1 panicked <<< "$out" | tail -1)"
    fi
}

row() { for path in "${paths[@]}"; do one "$1" "$path"; done; }

results="$(mktemp)"
for profile in "$@"; do row "$profile" & done | tee "$results"
wait
passed="$(grep -c '^PASS' "$results")" failed="$(grep -c '^FAIL' "$results")"
rm -f "$results"
echo "$passed passed, $failed failed"
[ "$failed" = 0 ]

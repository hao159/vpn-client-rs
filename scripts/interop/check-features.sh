#!/usr/bin/env bash
# No live gateway. Run from any directory after fetching pinned dependencies.
# Build the library separately: test-only dependencies must not mask a missing
# production feature. Also verify the exact public registry in each build.
set -euo pipefail
cd "$(dirname "$0")/../.."
registry() {
    local output
    output=$(cargo test "$@" --test registry -- --color never) || { echo "$output" >&2; return 1; }
    echo "$output"
    grep -Fxq 'test protocols_lists_compiled_engines_in_order ... ok' <<< "$output"
}
for feature in wireguard openvpn ipsec fortissl anyconnect sstp l2tp mock; do
    echo "Checking vpn-client-rs: $feature only"
    args=(--locked --offline -p vpn-client-rs --no-default-features --features "$feature")
    cargo build "${args[@]}"
    registry "${args[@]}"
done
registry --locked --offline -p vpn-client-rs --all-features

#!/usr/bin/env bash
# Live CLI and library interop on an unprivileged POSIX host. No Docker, VM,
# network namespace, routable endpoint, user profile or pre-existing daemon.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../.."
case "${1:-library}" in
    library|ipv6-psk|soak|foreground|daemon|restart|daemon-restart) test_case=${1:-library} ;;
    *) echo 'usage: run-loopback.sh [library|ipv6-psk|soak|foreground|daemon|restart|daemon-restart]' >&2; exit 2 ;;
esac
tmp=$(mktemp -d "${TMPDIR:-/tmp}/vpnrs-wg.XXXXXXXX")
pid=""
cleanup() {
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
(cd "$here/netstack-peer" && go build -mod=readonly -trimpath -o "$tmp/peer" .)
if [ "$test_case" != library ] && [ "$test_case" != ipv6-psk ] && [ "$test_case" != soak ]; then
    bin=$(cargo build --locked -p vpn-cli --message-format=json | python3 -I -c '
import json,sys
bins = [m["executable"] for m in map(json.loads, sys.stdin)
        if m.get("executable") and m["target"]["name"] == "vpn-client"]
if len(bins) != 1:
    sys.exit("expected exactly one vpn-client executable")
print(bins[0])
')
    args=(--cli "$bin" --peer "$tmp/peer")
    case "$test_case" in daemon|daemon-restart) args+=(--daemon) ;; esac
    case "$test_case" in restart|daemon-restart) args+=(--restart) ;; esac
    python3 -I "$here/wg-cli-rebind.py" "${args[@]}"
    exit
fi

export VPNRS_LIVE_PROFILE_DIR="$tmp/profiles" VPNRS_LIVE_PROFILE=desktop
unset VPNRS_LIVE_UDP_ECHO VPNRS_LIVE_DNS_NAME VPNRS_LIVE_DNS_ADDR
peer_args=()
if [ "$test_case" = ipv6-psk ]; then peer_args=(-outer6 -psk); fi
"$tmp/peer" "${peer_args[@]}" -profile-dir "$VPNRS_LIVE_PROFILE_DIR" -status-file "$tmp/handshake" >"$tmp/peer.log" 2>&1 &
pid=$!
for ((i = 0; i < 200; i++)); do
    grep -qx READY "$tmp/peer.log" && break
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
done
grep -qx READY "$tmp/peer.log" || { cat "$tmp/peer.log" >&2; exit 1; }
if [ "$test_case" = soak ]; then
    unset VPNRS_BULK_MB VPNRS_BULK_TIMEOUT_S
    tests=(live_bulk_verified live_rekey_soak_200s)
else
    tests=(live_echo live_dropped_packets_low live_stalled_reader live_single_peer_udp_dns live_dual_stack)
fi
cargo test --locked -p vpn-client-rs --test live_wireguard -- \
  --ignored --exact --test-threads=1 --show-output "${tests[@]}" | tee "$tmp/runner.log"
for name in "${tests[@]}"; do
    grep -Fxq "test $name ... ok" "$tmp/runner.log" || { echo "missing result for $name" >&2; exit 1; }
done
grep -Fq "test result: ok. ${#tests[@]} passed; 0 failed; 0 ignored;" "$tmp/runner.log"
grep -Fxq 'HANDSHAKE ok' "$tmp/handshake"
if [ "$test_case" = ipv6-psk ]; then
    grep -Eqx 'endpoint = "\[::1\]:[0-9]+"' "$VPNRS_LIVE_PROFILE_DIR/desktop.toml"
    grep -Fxq 'preshared_key_file = "desktop.psk"' "$VPNRS_LIVE_PROFILE_DIR/desktop.toml"
    grep -Fq 'first datagram from [::1]:' "$tmp/peer.log"
    grep -Fq 'first datagram to [::1]:' "$tmp/peer.log"
    echo "PASS IPv6 outer + PSK"
fi

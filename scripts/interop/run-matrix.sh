#!/usr/bin/env bash
# Runs the full live interop matrix against the kernel WireGuard peer on the test VM.
# Writes one `<step>: PASS` or `<step>: FAILED: <reason>` line per step to
# target/interop/matrix.txt and stops at the first failure; the peer is always torn down.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
source "$here/env.sh"
proxy_pid=""
cleanup() {
    "$here/netem.sh" off || true
    [ -n "$proxy_pid" ] && kill "$proxy_pid" 2>/dev/null || true
    "$here/down.sh" || true
    vm lsmod > "$VPNRS_OUT/lsmod-after.txt" || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

cd "$(git rev-parse --show-toplevel)"
mkdir -p "$VPNRS_OUT"
matrix="$VPNRS_OUT/matrix.txt"
: > "$matrix"

pass() { echo "$1: PASS" | tee -a "$matrix"; }
fail() { echo "$1: FAILED: $2" | tee -a "$matrix"; exit 1; }

# live <step> [ENV=VALUE...] -- <test names...>: runs ignored live tests, logging to <step>.log.
live() {
    local step="$1"; shift
    local envs=()
    while [ "$1" != "--" ]; do envs+=("$1"); shift; done
    shift
    env "${envs[@]}" cargo test -p vpn-client-rs --test live_wireguard \
        -- --ignored --nocapture --test-threads=1 "$@" 2>&1 | tee "$VPNRS_OUT/$step.log"
}

latest_handshake() { vm "docker exec vpnrs-wg-peer wg show wg0 latest-handshakes"; }

cargo build -p vpn-cli
cargo test -p vpn-client-rs --test live_wireguard --no-run

# 1. Host snapshot before.
"$here/host-snapshot.sh" "$VPNRS_OUT/before.txt" || fail host-snapshot-before "snapshot failed"
pass host-snapshot-before

# 2. Peer up at MTU 1420.
"$here/up.sh" || fail peer-up "up.sh failed"
export VPNRS_LIVE_PROFILE_DIR="$VPNRS_OUT/profiles" VPNRS_LIVE_PROFILE=vm
{
    echo "## apk list --installed wireguard-tools"
    vm 'docker exec vpnrs-wg-peer apk list --installed wireguard-tools'
    echo "## /etc/alpine-release"
    vm 'docker exec vpnrs-wg-peer cat /etc/alpine-release'
    echo "## uname -r"
    vm uname -r
} > "$VPNRS_OUT/versions.txt"
pass peer-up

# 3. Echo, 100 MiB bulk, drop accounting and stalled reader at MTU 1420.
live mtu1420 -- live_echo live_bulk_verified live_dropped_packets_low live_stalled_reader \
    || fail mtu1420 "live tests failed (see $VPNRS_OUT/mtu1420.log)"
pass mtu1420

# 4. Rekey soak, checked on both sides.
latest_handshake > "$VPNRS_OUT/hs-before.txt"
live soak -- live_rekey_soak_200s || fail soak "live_rekey_soak_200s failed (see $VPNRS_OUT/soak.log)"
latest_handshake > "$VPNRS_OUT/hs-after.txt"
soak_end=$(vm date +%s)
echo "soak_end=$soak_end" >> "$VPNRS_OUT/hs-after.txt"
hs_after=$(awk 'NR == 1 { print $2 }' "$VPNRS_OUT/hs-after.txt")
age=$((soak_end - hs_after))
echo "vm_handshake_age_at_soak_end_s=$age" >> "$VPNRS_OUT/hs-after.txt"
[ "$age" -le 95 ] || fail soak "VM handshake not refreshed (age ${age} s at soak end)"
pass soak

# 5. Idle expiry, on a fresh peer so no leftover TCP state triggers a data-driven rekey.
"$here/down.sh"
"$here/up.sh" || fail idle "up.sh failed"
live idle -- live_idle_545s || fail idle "live_idle_545s failed (see $VPNRS_OUT/idle.log)"
pass idle

# 6. 100 MiB bulk at MTU 1280.
"$here/down.sh"
VPNRS_MTU=1280 "$here/up.sh" || fail mtu1280 "up.sh at MTU 1280 failed"
live mtu1280 -- live_bulk_verified || fail mtu1280 "live_bulk_verified failed (see $VPNRS_OUT/mtu1280.log)"
pass mtu1280

# 7. 100 MiB bulk under 1% loss on the peer's egress, MTU 1280.
"$here/netem.sh" on || fail loss1pct "netem on failed"
live loss1pct VPNRS_BULK_TIMEOUT_S=900 -- live_bulk_verified \
    || fail loss1pct "live_bulk_verified failed (see $VPNRS_OUT/loss1pct.log)"
"$here/netem.sh" off
pass loss1pct

# 8. CLI proxy, loopback only.
"$here/down.sh"
"$here/up.sh" || fail cli-proxy "up.sh failed"
target/debug/vpn-client --profiles-dir "$VPNRS_OUT/profiles" proxy --profile vm \
    --listen 127.0.0.1:15007 --remote 10.99.0.1:7 2> "$VPNRS_OUT/proxy.log" &
proxy_pid=$!
ready=""
for _ in $(seq 30); do
    if grep -q 'listening on' "$VPNRS_OUT/proxy.log"; then ready=1; break; fi
    sleep 1
done
[ -n "$ready" ] || fail cli-proxy "proxy did not start"
reply=$(printf 'proxy-check\n' | nc -q1 127.0.0.1 15007) || fail cli-proxy "nc failed"
[ "$reply" = "proxy-check" ] || fail cli-proxy "unexpected reply '$reply'"
listeners=$(ss -Hltn 'sport = :15007' | awk '{ print $4 }')
echo "$listeners" > "$VPNRS_OUT/proxy-listeners.txt"
[ "$listeners" = "127.0.0.1:15007" ] || fail cli-proxy "unexpected listeners: $listeners"
kill -INT "$proxy_pid"
rc=0
wait "$proxy_pid" || rc=$?
proxy_pid=""
[ "$rc" -eq 0 ] || fail cli-proxy "proxy exited with $rc after SIGINT"
pass cli-proxy

# 9. wireguard_tcp example.
cargo run -p vpn-client-rs --example wireguard_tcp -- "$VPNRS_OUT/profiles" vm 10.99.0.1:7 \
    > "$VPNRS_OUT/example.out" 2> "$VPNRS_OUT/example.err" \
    || fail example "wireguard_tcp exited non-zero (see $VPNRS_OUT/example.err)"
grep -q hello "$VPNRS_OUT/example.out" || fail example "no echoed hello in the output"
pass example

# Key leak checks, while the client key still exists.
leaks=$(git grep --untracked -nE '[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=' -- crates docs scripts plans Cargo.toml || true)
[ -z "$leaks" ] || fail leak-check "base64 key-shaped strings in the tree: $(echo "$leaks" | cut -d: -f1,2 | tr '\n' ' ')"
rc=0
git grep --untracked -F -f "$VPNRS_OUT/profiles/vm.key" >/dev/null || rc=$?
[ "$rc" -eq 1 ] || fail leak-check "client key found in the tree (git grep exit $rc)"
pass leak-check

# 10. Host snapshot after; the dev host network must be unchanged.
"$here/host-snapshot.sh" "$VPNRS_OUT/after.txt" || fail host-unchanged "snapshot failed"
diff "$VPNRS_OUT/before.txt" "$VPNRS_OUT/after.txt" > "$VPNRS_OUT/snapshot.diff" \
    || fail host-unchanged "host network changed (see $VPNRS_OUT/snapshot.diff)"
"$here/down.sh"
pass host-unchanged

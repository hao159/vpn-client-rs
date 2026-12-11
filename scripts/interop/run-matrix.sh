#!/usr/bin/env bash
# Runs the full live interop matrix against a WireGuard peer on the test VM, chosen by
# VPNRS_WG_IMPL (kernel, go or boringtun; see up.sh). Writes one `<impl> <step>: PASS`,
# `<impl> <step>: N/A: <reason>` or `<impl> <step>: FAILED: <reason>` line per step to
# target/interop/matrix-<impl>.txt and stops at the first failure; the peer is always
# torn down. Step logs are target/interop/<impl>-<step>.log.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
source "$here/env.sh"
proxy_pid=""
cleanup() {
    if [ -n "${VPNRS_RUNTIME_DIR:-}" ]; then
        target/debug/vpn-client disconnect --all --stop >/dev/null 2>&1 || true
        rm -rf "$VPNRS_RUNTIME_DIR"
    fi
    "$here/netem.sh" off || true
    [ -n "$proxy_pid" ] && kill "$proxy_pid" 2>/dev/null || true
    "$here/down.sh" || true
    vm lsmod > "$VPNRS_OUT/lsmod-after.txt" || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

cd "$(git rev-parse --show-toplevel)"
mkdir -p "$VPNRS_OUT"
impl="$VPNRS_WG_IMPL"
matrix="$VPNRS_OUT/matrix-$impl.txt"
: > "$matrix"

pass() { echo "$impl $1: PASS" | tee -a "$matrix"; }
fail() { echo "$impl $1: FAILED: $2" | tee -a "$matrix"; exit 1; }
na() { echo "$impl $1: N/A: $2" | tee -a "$matrix"; }

# Steps that need behaviour only kernel WireGuard provides, as "<step>|<reason>" lines.
# A listed step is reported N/A on the userspace peers, never PASS.
KERNEL_ONLY=""

# applies <step>: true when the step runs on this implementation; otherwise records N/A.
applies() {
    local line
    [ "$impl" = kernel ] && return 0
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if [ "${line%%|*}" = "$1" ]; then
            na "$1" "${line#*|}"
            return 1
        fi
    done <<< "$KERNEL_ONLY"
    return 0
}

# live <step> [ENV=VALUE...] -- <test names...>: runs ignored live tests, logging to <step>.log.
live() {
    local step="$1"; shift
    local envs=()
    while [ "$1" != "--" ]; do envs+=("$1"); shift; done
    shift
    env "${envs[@]}" cargo test -p vpn-client-rs --test live_wireguard \
        -- --ignored --nocapture --test-threads=1 "$@" 2>&1 | tee "$VPNRS_OUT/$impl-$step.log"
}
log() { echo "$VPNRS_OUT/$impl-$1.log"; }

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
    echo "## peer implementation: $impl"
    case "$impl" in
        go) vm 'docker exec vpnrs-wg-peer apk list --installed wireguard-go' ;;
        boringtun) vm 'docker exec vpnrs-wg-peer boringtun-cli --version' ;;
        kernel) echo "Linux kernel WireGuard (see uname -r)" ;;
    esac
} > "$VPNRS_OUT/versions-$impl.txt"
pass peer-up

# 3. Echo, 100 MiB bulk, drop accounting and stalled reader at MTU 1420.
live mtu1420 -- live_echo live_bulk_verified live_dropped_packets_low live_stalled_reader \
    live_single_peer_udp_dns \
    || fail mtu1420 "live tests failed (see $(log mtu1420))"
pass mtu1420

# 4. Rekey soak, checked on both sides.
if applies soak; then
latest_handshake > "$VPNRS_OUT/$impl-hs-before.txt"
live soak -- live_rekey_soak_200s || fail soak "live_rekey_soak_200s failed (see $(log soak))"
latest_handshake > "$VPNRS_OUT/$impl-hs-after.txt"
soak_end=$(vm date +%s)
echo "soak_end=$soak_end" >> "$VPNRS_OUT/$impl-hs-after.txt"
hs_after=$(awk 'NR == 1 { print $2 }' "$VPNRS_OUT/$impl-hs-after.txt")
if [ "$impl" = boringtun ]; then
    # boringtun-cli's UAPI reports the time since the last handshake, not a Unix time
    # (boringtun 0.7.1 src/device/api.rs, last_handshake_time_sec).
    age=$hs_after
else
    age=$((soak_end - hs_after))
fi
echo "vm_handshake_age_at_soak_end_s=$age" >> "$VPNRS_OUT/$impl-hs-after.txt"
[ "$age" -le 95 ] || fail soak "VM handshake not refreshed (age ${age} s at soak end)"
pass soak
fi

# 5. Idle expiry, on a fresh peer so no leftover TCP state triggers a data-driven rekey.
if applies idle; then
"$here/down.sh"
"$here/up.sh" || fail idle "up.sh failed"
live idle -- live_idle_545s || fail idle "live_idle_545s failed (see $(log idle))"
pass idle
fi

# 6. 100 MiB bulk at MTU 1360: the lab path carries 1420-byte packets, so MTU 1360
# (1420 minus 60 bytes of WireGuard over IPv4) is the largest whose outer datagrams pass
# unfragmented. Compared with the MTU 1420 step it shows each peer's cost of
# fragmentation.
"$here/down.sh"
VPNRS_MTU=1360 "$here/up.sh" || fail mtu1360 "up.sh at MTU 1360 failed"
live mtu1360 -- live_bulk_verified || fail mtu1360 "live_bulk_verified failed (see $(log mtu1360))"
pass mtu1360

# 7. 100 MiB bulk at MTU 1280.
"$here/down.sh"
VPNRS_MTU=1280 "$here/up.sh" || fail mtu1280 "up.sh at MTU 1280 failed"
live mtu1280 -- live_bulk_verified || fail mtu1280 "live_bulk_verified failed (see $(log mtu1280))"
pass mtu1280

# 8. 100 MiB bulk under 1% loss on the peer's egress, MTU 1280.
"$here/netem.sh" on || fail loss1pct "netem on failed"
live loss1pct VPNRS_BULK_TIMEOUT_S=900 -- live_bulk_verified \
    || fail loss1pct "live_bulk_verified failed (see $(log loss1pct))"
"$here/netem.sh" off
pass loss1pct

# 9. CLI through the per-user daemon: connect, status, disconnect, then a loopback-only
# proxy. The daemon gets a private runtime directory for this run.
"$here/down.sh"
"$here/up.sh" || fail cli-proxy "up.sh failed"
VPNRS_RUNTIME_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vpnrs-matrix.XXXXXX")"
export VPNRS_RUNTIME_DIR
cli() { target/debug/vpn-client --profiles-dir "$VPNRS_OUT/profiles" "$@"; }
cli connect --profile vm > "$VPNRS_OUT/$impl-cli-connect.txt" 2>&1 \
    || fail cli-daemon "connect failed (see $VPNRS_OUT/$impl-cli-connect.txt)"
cli status --json > "$VPNRS_OUT/$impl-cli-status.json" || fail cli-daemon "status failed"
python3 -I -c 'import json, sys
s = json.load(open(sys.argv[1]))
ok = s["schema_version"] == 1 and [(x["profile"], x["state"]) for x in s["sessions"]] == [("vm", "connected")]
sys.exit(0 if ok else "unexpected status: " + json.dumps(s))' "$VPNRS_OUT/$impl-cli-status.json" \
    || fail cli-daemon "status --json does not show vm connected"
cli disconnect --profile vm > /dev/null || fail cli-daemon "disconnect failed"
[ "$(cli status)" = "no sessions" ] || fail cli-daemon "a session remains after disconnect"
pass cli-daemon
# Started from the binary, not the cli function, so \$! is the proxy itself.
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
cli disconnect --all --stop > /dev/null || fail cli-proxy "stopping the daemon failed"
rm -rf "$VPNRS_RUNTIME_DIR"
unset VPNRS_RUNTIME_DIR
pass cli-proxy

# 10. wireguard_tcp example.
cargo run -p vpn-client-rs --example wireguard_tcp -- "$VPNRS_OUT/profiles" vm 10.99.0.1:7 \
    > "$VPNRS_OUT/example.out" 2> "$VPNRS_OUT/example.err" \
    || fail example "wireguard_tcp exited non-zero (see $VPNRS_OUT/example.err)"
grep -q hello "$VPNRS_OUT/example.out" || fail example "no echoed hello in the output"
pass example

# Key leak checks, while the client key still exists.
leaks=$(key_shaped_strings)
[ -z "$leaks" ] || fail leak-check "base64 key-shaped strings in the tree: $(echo "$leaks" | cut -d: -f1,2 | tr '\n' ' ')"
rc=0
git grep --untracked -F -f "$VPNRS_OUT/profiles/vm.key" >/dev/null || rc=$?
[ "$rc" -eq 1 ] || fail leak-check "client key found in the tree (git grep exit $rc)"
pass leak-check

# 11. Host snapshot after; the dev host network must be unchanged.
"$here/host-snapshot.sh" "$VPNRS_OUT/after.txt" || fail host-unchanged "snapshot failed"
diff "$VPNRS_OUT/before.txt" "$VPNRS_OUT/after.txt" > "$VPNRS_OUT/snapshot.diff" \
    || fail host-unchanged "host network changed (see $VPNRS_OUT/snapshot.diff)"
"$here/down.sh"
pass host-unchanged

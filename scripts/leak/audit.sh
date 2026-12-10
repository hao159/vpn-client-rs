#!/usr/bin/env bash
# Traffic-leak audit: runs one test in its own process under strace and checks that the
# session it marks sends only to its printed endpoint or to this process's own sockets,
# never to port 53 or a resolver, and opens no TUN device or routing socket. Linux only.
#
#   audit.sh <package> <lib|test-target> <exact-test-name> [cargo args...]
#       e.g. audit.sh vpn-wireguard loopback_peer disconnect_is_clean
#   audit.sh --scenarios    the four offline scenarios (what CI runs)
#   audit.sh --self-check   the checker's synthetic self-test, then the negative-control
#                           tests, each of which must make the checker fail
#   audit.sh --live <log> <package> "<cargo test args>" <exact-test-name>
#                           an #[ignore] live test (run-m2.sh/run-m3.sh --leak-audit); the
#                           test output is copied to <log>
#
# Traces record no buffer contents (-s 0), so no key bytes. They stay under the ignored
# target/leak/<run>/ and are never uploaded. Rules: scripts/leak/check-trace.py.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(git -C "$here" rev-parse --show-toplevel)"
run_dir="${VPNRS_LEAK_DIR:-$root/target/leak/$(date -u +%Y%m%dT%H%M%SZ)-$$}"
STRACE_FLAGS=(-f -e trace=socket,connect,bind,getsockname,sendto,sendmsg,sendmmsg,openat,ioctl
    -e signal=none -s 0 -yy)

die() { echo "audit: $*" >&2; exit 1; }

# Prints the path of the test executable for <package> <lib|target> [cargo args...].
test_binary() {
    local package="$1" target="$2"
    shift 2
    local selector=(--test "$target")
    [ "$target" = lib ] && selector=(--lib)
    (cd "$root" && "${CARGO:-cargo}" test -p "$package" "${selector[@]}" "$@" --no-run \
        --message-format=json) | python3 -I -c '
import json, sys
target, exes = sys.argv[1], []
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    if msg.get("reason") == "compiler-artifact" and msg.get("executable") and msg.get("profile", {}).get("test"):
        kinds, name = msg["target"]["kind"], msg["target"]["name"]
        if (target == "lib" and "lib" in kinds) or (target != "lib" and name == target):
            exes.append(msg["executable"])
if len(exes) != 1:
    sys.exit(f"expected one test executable for {target}, found {exes}")
print(exes[0])
' "$target"
}

# Runs one test under strace; prints the trace path. Extra args go to cargo.
# AUDIT_IGNORED=1 also runs #[ignore] tests (the negative controls).
trace_test() {
    local package="$1" target="$2" name="$3"
    shift 3
    local exe dir
    exe="$(test_binary "$package" "$target" "$@")" || die "build failed for $package $target"
    dir="$run_dir/$package-$name"
    mkdir -p "$dir"
    chmod 700 "$run_dir" "$dir"
    local ignored=()
    [ "${AUDIT_IGNORED:-0}" = 1 ] && ignored=(--ignored)
    if ! strace "${STRACE_FLAGS[@]}" -o "$dir/trace" "$exe" --exact "$name" "${ignored[@]}" \
        --test-threads=1 --nocapture >"$dir/test.log" 2>&1; then
        tail -n 20 "$dir/test.log" >&2
        die "$package $name failed under strace"
    fi
    grep -q "test result: ok\. 1 passed" "$dir/test.log" || die "$package $name did not run"
    echo "$dir/trace"
}

audit_one() {
    local trace
    trace="$(trace_test "$@")" || return 1
    if python3 -I "$here/check-trace.py" "$trace"; then
        echo "PASS $1 $3"
    else
        echo "FAIL $1 $3" >&2
        return 1
    fi
}

scenarios() {
    local rc=0
    audit_one vpn-wireguard loopback_peer disconnect_is_clean || rc=1
    audit_one vpn-openvpn lib engine::tests::ip_packet_is_echoed_through_the_engine || rc=1
    audit_one vpn-ipsec lib engine::tests::one_packet_echoes_through_connect_and_the_packet_channel || rc=1
    audit_one vpn-client-rs fortissl_offline token_login_tcp_echo_and_clean_disconnect \
        --features fortissl || rc=1
    return $rc
}

self_check() {
    python3 -I "$here/check-trace.py" --self-test
    local rc=0 control trace
    for control in leak_control_direct_udp_to_an_inner_address leak_control_host_dns_lookup \
        leak_control_tun_device_open leak_control_routing_socket; do
        trace="$(AUDIT_IGNORED=1 trace_test vpn-wireguard loopback_peer "$control")" || {
            rc=1
            continue
        }
        if python3 -I "$here/check-trace.py" "$trace" >/dev/null 2>"$trace.verdict"; then
            echo "SELF-CHECK FAIL: $control passed the checker" >&2
            rc=1
        else
            echo "caught $control: $(cat "$trace.verdict")"
        fi
    done
    [ $rc -eq 0 ] && echo "self-check: PASS"
    return $rc
}

# --live: the cargo args come as one string, as in the run-m2/run-m3 case tables.
live() {
    [ $# -eq 4 ] || die "usage: audit.sh --live <log> <package> \"<cargo args>\" <exact-test-name>"
    local log="$1" package="$2" name="$4" target=lib args=() rest=() trace
    read -r -a args <<< "$3"
    while [ ${#args[@]} -gt 0 ]; do
        if [ "${args[0]}" = --test ] && [ ${#args[@]} -ge 2 ]; then
            target="${args[1]}"
            args=("${args[@]:2}")
        else
            rest+=("${args[0]}")
            args=("${args[@]:1}")
        fi
    done
    trace="$(AUDIT_IGNORED=1 trace_test "$package" "$target" "$name" "${rest[@]}")" || return 1
    cp "$(dirname "$trace")/test.log" "$log"
    python3 -I "$here/check-trace.py" "$trace"
}

command -v strace >/dev/null || die "strace is not installed"
case "${1:-}" in
    --scenarios) scenarios ;;
    --self-check) self_check ;;
    --live)
        shift
        live "$@"
        ;;
    "" | -h | --help) sed -n '2,16p' "$0" ;;
    *)
        [ $# -ge 3 ] || die "usage: audit.sh <package> <lib|test-target> <exact-test-name> [cargo args...]"
        audit_one "$@"
        ;;
esac

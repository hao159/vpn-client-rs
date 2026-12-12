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
#   audit.sh --daemon <profiles-dir> <profile> <echo ip:port> [--expect-leak]
#                           `vpn-client daemon` under strace with its own runtime directory
#                           and VPNRS_AUDIT_MARKERS=1; a second process drives connect, a
#                           proxy TCP echo, status and disconnect, and the daemon's trace is
#                           checked. --expect-leak is the negative control: the check must
#                           fail on port 53, a resolver socket or a resolver file.
#                           The endpoint marker is the server the engine reports. Scope:
#                           one session, one remote and one tunnel generation per trace
#                           (no failover, reconnect or reauthentication inside it); a
#                           second endpoint marker fails as out of scope. `status --json`
#                           must show the session connected with the profile's protocol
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

# Prints the path of the vpn-client binary, built in the debug profile.
cli_binary() {
    (cd "$root" && "${CARGO:-cargo}" build -q -p vpn-cli --message-format=json) | python3 -I -c '
import json, sys
exes = []
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    if msg.get("reason") == "compiler-artifact" and msg.get("executable") and msg["target"]["name"] == "vpn-client":
        exes.append(msg["executable"])
if len(exes) != 1:
    sys.exit(f"expected one vpn-client binary, found {exes}")
print(exes[0])
'
}

# --daemon: audits the daemon's own trace while other processes drive it.
daemon() {
    [ $# -ge 3 ] || die "usage: audit.sh --daemon <profiles-dir> <profile> <echo ip:port> [--expect-leak]"
    local profiles="$1" profile="$2" remote="$3" expect="${4:-}"
    local exe dir rt dpid ppid port=15017 reply verdict protocol
    exe="$(cli_binary)" || die "build failed for vpn-cli"
    dir="$run_dir/daemon-$profile"
    mkdir -p "$dir"
    chmod 700 "$run_dir" "$dir"
    # A short private path: a Unix socket path must stay under 108 bytes.
    rt="$(mktemp -d "${TMPDIR:-/tmp}/vpnrs-audit.XXXXXX")"
    AUDIT_RUNTIME_DIR="$rt"
    trap 'rm -rf "$AUDIT_RUNTIME_DIR"' EXIT
    export VPNRS_RUNTIME_DIR="$rt"
    cli() { "$exe" --profiles-dir "$profiles" "$@"; }

    VPNRS_AUDIT_MARKERS=1 strace "${STRACE_FLAGS[@]}" -o "$dir/trace" "$exe" daemon \
        >"$dir/daemon.out" 2>&1 &
    dpid=$!
    for _ in $(seq 100); do
        [ -S "$rt/control.sock" ] && break
        sleep 0.1
    done
    if [ ! -S "$rt/control.sock" ]; then
        kill "$dpid" 2>/dev/null || true
        tail -n 20 "$dir/daemon.out" "$rt/daemon.log" >&2 2>/dev/null || true
        die "the daemon did not start"
    fi

    if [ "$expect" = --expect-leak ]; then
        cli connect --profile "$profile" >"$dir/connect.log" 2>&1 || true
    else
        cli connect --profile "$profile" >"$dir/connect.log" 2>&1 \
            || { cat "$dir/connect.log" >&2; cli disconnect --all --stop >/dev/null 2>&1; die "connect failed"; }
        # Not through the cli function: $! must be the proxy itself, not a subshell
        # that ignores SIGINT as a background job.
        "$exe" --profiles-dir "$profiles" proxy --profile "$profile" --listen "127.0.0.1:$port" \
            --remote "$remote" >"$dir/proxy.out" 2>"$dir/proxy.log" &
        ppid=$!
        for _ in $(seq 100); do
            grep -q 'listening on' "$dir/proxy.log" && break
            sleep 0.1
        done
        reply="$(printf 'daemon-audit\n' | nc -q1 127.0.0.1 "$port" || true)"
        kill -INT "$ppid" 2>/dev/null || true
        wait "$ppid" || true
        cli status --json >"$dir/status.json" 2>&1 || true
        [ "$reply" = daemon-audit ] \
            || { cli disconnect --all --stop >/dev/null 2>&1; die "proxy echo failed (got '$reply')"; }
        protocol="$(sed -n 's/^protocol *= *"\([a-z]*\)".*/\1/p' "$profiles/$profile.toml")"
        python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
mine = [s for s in doc["sessions"] if s["profile"] == sys.argv[2]]
if len(mine) != 1:
    sys.exit(f"status does not list {sys.argv[2]} once: {doc}")
state, protocol = mine[0]["state"], mine[0]["protocol"]
if (state, protocol) != ("connected", sys.argv[3]):
    sys.exit(f"status shows {state} {protocol}, want connected {sys.argv[3]}")
print(f"status: {sys.argv[2]} {state} {protocol}")
' "$dir/status.json" "$profile" "$protocol" \
            || { cli disconnect --all --stop >/dev/null 2>&1; die "status check failed"; }
    fi
    cli disconnect --all --stop >"$dir/disconnect.log" 2>&1 || true
    for _ in $(seq 150); do
        kill -0 "$dpid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$dpid" 2>/dev/null; then
        kill "$dpid"
        die "the daemon did not stop"
    fi
    wait "$dpid" || true

    echo "trace: $dir/trace"
    if [ "$expect" = --expect-leak ]; then
        if verdict="$(python3 -I "$here/check-trace.py" --one-endpoint "$dir/trace" 2>&1)"; then
            die "negative control passed the checker ($dir/trace)"
        fi
        case "$verdict" in
            *"DNS port contacted"* | *"resolver socket"* | *"forbidden file"*) echo "caught daemon hostname endpoint: $verdict" ;;
            *) die "negative control failed for another reason: $verdict" ;;
        esac
    else
        python3 -I "$here/check-trace.py" --one-endpoint "$dir/trace" && echo "PASS daemon $profile"
    fi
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
    --daemon)
        shift
        daemon "$@"
        ;;
    "" | -h | --help) sed -n '2,27p' "$0" ;;
    *)
        [ $# -ge 3 ] || die "usage: audit.sh <package> <lib|test-target> <exact-test-name> [cargo args...]"
        audit_one "$@"
        ;;
esac

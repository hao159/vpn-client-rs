#!/usr/bin/env bash
# Runs M1 live WireGuard interop cases against run-owned containers on the test VM.
# Always tears down run-owned VM resources and compares the client host snapshot,
# even on failure, preserving the original failing status and reporting teardown
# and snapshot errors separately.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(git rev-parse --show-toplevel)"
CARGO_BIN="${CARGO:-$(command -v cargo 2>/dev/null || echo "$HOME/.cargo/bin/cargo")}"

die() {
    echo "run-m1: $*" >&2
    exit 1
}

if [ "$(id -u)" -eq 0 ]; then
    die "refusing to run as root"
fi

# Verify that a cargo test log executed and passed exactly one test under its exact name.
verify_exact_test_log() {
    local log_file="$1" expected_name="$2"
    [ -f "$log_file" ] || { echo "run-m1: missing test log $log_file" >&2; return 1; }

    python3 -c '
import re, sys

log_path, expected = sys.argv[1], sys.argv[2]
with open(log_path, "r", encoding="utf-8", errors="replace") as f:
    lines = [line.rstrip("\r\n") for line in f]

if lines.count("running 1 test") != 1:
    sys.exit(f"run-m1: expected exactly one \"running 1 test\" line in {log_path}")

prefix = f"test {expected} ... "
test_lines = [line for line in lines if re.match(r"^test \S+ \.\.\. ", line)]
if len(test_lines) != 1 or not test_lines[0].startswith(prefix):
    sys.exit(f"run-m1: expected single test line for {expected!r} in {log_path}, saw {test_lines!r}")

summaries = [line for line in lines if re.match(r"^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;", line)]
if len(summaries) != 1:
    sys.exit(f"run-m1: expected exact passing summary (1 passed; 0 failed; 0 ignored) in {log_path}")
' "$log_file" "$expected_name"
}

run_exact_live_test() {
    local log_file="$1" expected_name="$2"
    shift 2
    local envs=()
    while [ "$#" -gt 0 ]; do
        envs+=("$1")
        shift
    done

    local rc=0
    if [ "${#envs[@]}" -gt 0 ]; then
        env "${envs[@]}" "$CARGO_BIN" test -p vpn-client-rs --test live_wireguard \
            -- --ignored --exact --nocapture --test-threads=1 "$expected_name" \
            2>&1 | tee "$log_file" || rc=${PIPESTATUS[0]}
    else
        "$CARGO_BIN" test -p vpn-client-rs --test live_wireguard \
            -- --ignored --exact --nocapture --test-threads=1 "$expected_name" \
            2>&1 | tee "$log_file" || rc=${PIPESTATUS[0]}
    fi

    if [ "$rc" -ne 0 ]; then
        echo "run-m1: cargo test exited with $rc for $expected_name" >&2
        return "$rc"
    fi
    verify_exact_test_log "$log_file" "$expected_name"
}

check_no_key_leaks() {
    local dir
    local leaks
    leaks="$(git grep --untracked -nE '[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=' -- crates docs scripts plans Cargo.toml || true)"
    if [ -n "$leaks" ]; then
        echo "run-m1: base64 key-shaped strings found in tree: $(printf '%s\n' "$leaks" | cut -d: -f1,2 | tr '\n' ' ')" >&2
        return 1
    fi
    for dir in "$@"; do
        [ -d "$dir" ] || continue
        local keyfile rc
        for keyfile in "$dir"/*.key; do
            [ -f "$keyfile" ] || continue
            rc=0
            git grep --untracked -F -f "$keyfile" >/dev/null || rc=$?
            if [ "$rc" -ne 1 ]; then
                echo "run-m1: client key material found in tree (git grep exit $rc)" >&2
                return 1
            fi
        done
    done
}

case_cmd="${1:-}"
if [ -z "$case_cmd" ]; then
    echo "usage: run-m1.sh <overlap|udp|dns|rebind|all|check-exact-filter <test-name>>" >&2
    exit 2
fi

# Standalone negative-check helper for verifying that a nonexistent exact test filter fails.
if [ "$case_cmd" = "check-exact-filter" ]; then
    filter_name="${2:?usage: run-m1.sh check-exact-filter <test-name>}"
    tmp_log="$(mktemp)"
    trap 'rm -f "$tmp_log"' EXIT
    cd "$REPO_ROOT"
    run_exact_live_test "$tmp_log" "$filter_name"
    exit 0
fi

case "$case_cmd" in
    overlap|udp|dns|rebind|all) ;;
    *)
        echo "run-m1: unsupported case '$case_cmd' (supported: overlap, udp, dns, rebind, all, check-exact-filter)" >&2
        exit 2
        ;;
esac

if [ "$case_cmd" = "dns" ] || [ "$case_cmd" = "all" ]; then
    command -v strace >/dev/null 2>&1 \
        || die "strace is required on the client host for the live DNS trace (missing prerequisite)"
fi

source "$here/env.sh"

BASE_DIR="$REPO_ROOT/target/interop-m1"

if [ -n "${VPNRS_M1_RUN_ID:-}" ]; then
    RUN_ID="$VPNRS_M1_RUN_ID"
else
    rand_hex="$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    RUN_ID="m1-$(date -u +%Y%m%d%H%M%S)-$$-${rand_hex}"
fi
case "$RUN_ID" in
    *[!a-z0-9-]*|"") die "VPNRS_M1_RUN_ID must match [a-z0-9-]+" ;;
esac
mkdir -p "$BASE_DIR"
chmod 700 "$BASE_DIR"
RUN_DIR="$BASE_DIR/$RUN_ID"
if [ -e "$RUN_DIR" ]; then
    die "run directory $RUN_DIR already exists; refusing to reuse previous run artifacts"
fi
mkdir -p "$RUN_DIR"
chmod 700 "$RUN_DIR"

export VPNRS_M1_RUN_ID="$RUN_ID"
export VPNRS_M1_RUN_DIR="$RUN_DIR"

SUMMARY="$RUN_DIR/summary.txt"
: > "$SUMMARY"
fixture_armed=0
before_taken=0
controller_pid=""

cleanup_and_snapshot() {
    local main_rc=$?
    trap - EXIT INT TERM HUP
    set +e

    if [ -n "$controller_pid" ]; then
        kill "$controller_pid" 2>/dev/null || true
        wait "$controller_pid" 2>/dev/null || true
        controller_pid=""
    fi

    local teardown_rc=0
    local snapshot_rc=0

    if [ "$fixture_armed" -eq 1 ] && [ -f "$RUN_DIR/.owned-created" ]; then
        "$here/m1-fixture.sh" down
        teardown_rc=$?
        if [ "$teardown_rc" -eq 0 ]; then
            echo "teardown: PASS" | tee -a "$SUMMARY"
        else
            echo "teardown: FAILED (exit $teardown_rc)" | tee -a "$SUMMARY" >&2
        fi
    fi

    if [ "$before_taken" -eq 1 ]; then
        "$here/host-snapshot.sh" "$RUN_DIR/after.txt"
        local snap_cmd_rc=$?
        if [ "$snap_cmd_rc" -ne 0 ]; then
            snapshot_rc="$snap_cmd_rc"
            echo "host-snapshot: FAILED (after snapshot exit $snap_cmd_rc)" | tee -a "$SUMMARY" >&2
        elif ! diff -u "$RUN_DIR/before.txt" "$RUN_DIR/after.txt" > "$RUN_DIR/snapshot.diff"; then
            snapshot_rc=1
            echo "host-snapshot: FAILED (host network changed; see $RUN_DIR/snapshot.diff)" | tee -a "$SUMMARY" >&2
        else
            echo "host-snapshot: PASS" | tee -a "$SUMMARY"
        fi
    fi

    if [ "$main_rc" -ne 0 ]; then
        echo "run-m1: case failed with exit $main_rc (teardown_rc=$teardown_rc snapshot_rc=$snapshot_rc; logs: $RUN_DIR)" >&2
        exit "$main_rc"
    fi
    if [ "$teardown_rc" -ne 0 ]; then
        exit "$teardown_rc"
    fi
    if [ "$snapshot_rc" -ne 0 ]; then
        exit "$snapshot_rc"
    fi
    exit 0
}

# Install EXIT/signal traps BEFORE creating any VM resources.
trap cleanup_and_snapshot EXIT
trap 'exit 130' INT TERM HUP

cd "$REPO_ROOT"

# Build test and preflight binaries before touching VM state.
"$CARGO_BIN" build -p vpn-client-rs --example wireguard_tcp
"$CARGO_BIN" test -p vpn-client-rs --test live_wireguard --no-run

"$here/host-snapshot.sh" "$RUN_DIR/before.txt"
before_taken=1
echo "host-snapshot-before: PASS" | tee -a "$SUMMARY"

fixture_armed=1
"$here/m1-fixture.sh" up
echo "fixture-up: PASS" | tee -a "$SUMMARY"

"$here/m1-fixture.sh" preflight
echo "fixture-preflight: PASS" | tee -a "$SUMMARY"

run_case_overlap() {
    local target_filter="${VPNRS_M1_EXACT_FILTER:-live_overlapping_cidrs}"
    run_exact_live_test "$RUN_DIR/overlap.log" "$target_filter" \
        "VPNRS_LIVE_PROFILE_DIR=$RUN_DIR/profiles" \
        "VPNRS_M1_RUN_ID=$RUN_ID" \
        "VPNRS_M1_EXPECTED_A_FILE=$RUN_DIR/expected-a.txt" \
        "VPNRS_M1_EXPECTED_B_FILE=$RUN_DIR/expected-b.txt"
    echo "overlap-test: PASS" | tee -a "$SUMMARY"

    "$here/m1-fixture.sh" verify-overlap-logs | tee -a "$SUMMARY"
    echo "overlap-peer-logs: PASS" | tee -a "$SUMMARY"
}

run_case_udp() {
    local target_filter="${VPNRS_M1_EXACT_FILTER:-live_udp_echo}"
    run_exact_live_test "$RUN_DIR/udp.log" "$target_filter" \
        "VPNRS_LIVE_PROFILE_DIR=$RUN_DIR/profiles" \
        "VPNRS_M1_RUN_ID=$RUN_ID"
    echo "udp-test: PASS" | tee -a "$SUMMARY"
}

run_case_dns() {
    local test_bin
    test_bin="$("$CARGO_BIN" test -p vpn-client-rs --test live_wireguard --no-run --message-format=json \
        | python3 -c '
import json, sys
exe = None
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except Exception:
        continue
    if msg.get("reason") == "compiler-artifact" and msg.get("target", {}).get("name") == "live_wireguard":
        exe = msg.get("executable")
if not exe:
    sys.exit("could not locate live_wireguard test binary")
print(exe)
')"
    [ -x "$test_bin" ] || die "prebuilt live_wireguard executable not found at '$test_bin'"
    # Verify all traced profiles use numeric outer endpoint addresses.
    python3 -c '
import ipaddress, pathlib, re, sys
for p in sorted(pathlib.Path(sys.argv[1]).glob("*.toml")):
    text = p.read_text(encoding="utf-8")
    m = re.search(r"endpoint\s*=\s*\"([^\"]+)\"", text)
    if not m:
        sys.exit(f"missing endpoint in {p}")
    ep = m.group(1)
    host = ep.rsplit(":", 1)[0].strip("[]")
    ipaddress.ip_address(host)
' "$RUN_DIR/profiles"

    local target_filter="${VPNRS_M1_EXACT_FILTER:-live_tunnel_dns}"
    local rc=0
    env "VPNRS_LIVE_PROFILE_DIR=$RUN_DIR/profiles" "VPNRS_M1_RUN_ID=$RUN_ID" \
        strace -f -e trace=network -o "$RUN_DIR/dns.strace" \
        "$test_bin" --ignored --exact --nocapture --test-threads=1 "$target_filter" \
        2>&1 | tee "$RUN_DIR/dns.log" || rc=${PIPESTATUS[0]}
    [ "$rc" -eq 0 ] || die "traced live_tunnel_dns exited with $rc"
    verify_exact_test_log "$RUN_DIR/dns.log" "$target_filter"
    echo "dns-test: PASS" | tee -a "$SUMMARY"

    # shellcheck disable=SC1090
    source "$RUN_DIR/fixture-state.env"
    python3 -c '
import re, sys

trace_path, peer_ip, port_a, port_b = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
allowed_ports = {port_a, port_b}
allowed_seen = set()
with open(trace_path, "r", encoding="utf-8", errors="replace") as f:
    for lineno, line in enumerate(f, 1):
        if "htons(53)" in line or "/resolv" in line or "/nscd" in line or "systemd/resolve" in line:
            sys.exit(f"host DNS activity detected at {trace_path}:{lineno}: {line.strip()}")
        m = re.search(r"sin_port=htons\((\d+)\).*?sin_addr=inet_addr\(\"([^\"]+)\"\)", line)
        if not m:
            m = re.search(r"sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6,\s*\"([^\"]+)\"", line)
        if m:
            port, ip = m.group(1), m.group(2)
            if port == "0" and ip in ("0.0.0.0", "::"):
                continue
            if ip != peer_ip or port not in allowed_ports:
                sys.exit(f"unexpected host network destination {ip}:{port} at {trace_path}:{lineno}: {line.strip()}")
            allowed_seen.add((ip, port))

if len(allowed_seen) != 2:
    sys.exit(f"expected outer UDP activity to both fixture endpoints, saw {allowed_seen}")
print(f"strace verified: 0 host DNS syscalls; outer endpoints strictly {sorted(allowed_seen)}")
' "$RUN_DIR/dns.strace" "$peer_ip" "$peer_a_port" "$peer_b_port" | tee -a "$SUMMARY"
    echo "dns-strace: PASS" | tee -a "$SUMMARY"

    "$here/m1-fixture.sh" verify-dns-stats | tee -a "$SUMMARY"
    echo "dns-peer-stats: PASS" | tee -a "$SUMMARY"
}

run_case_rebind() {
    local barrier_dir="$RUN_DIR/rebind-barrier"
    mkdir -p "$barrier_dir"
    chmod 700 "$barrier_dir"

    (
        set -euo pipefail
        wait_file() {
            local f="$1" limit="$2" i=0
            while [ ! -f "$f" ]; do
                if [ "$i" -ge "$limit" ]; then
                    echo "rebind-controller: timed out waiting for $f" >&2
                    exit 1
                fi
                sleep 0.2
                i=$((i + 1))
            done
        }
        wait_file "$barrier_dir/ready" 300
        "$here/m1-fixture.sh" peer-a-wg-down
        printf 'down\n' > "$barrier_dir/down"
        wait_file "$barrier_dir/latched" 1100
        "$here/m1-fixture.sh" peer-a-wg-up
        printf 'restored\n' > "$barrier_dir/restored"
    ) > "$RUN_DIR/rebind-controller.log" 2>&1 &
    controller_pid=$!

    local target_filter="${VPNRS_M1_EXACT_FILTER:-live_session_rebind}"
    run_exact_live_test "$RUN_DIR/rebind.log" "$target_filter" \
        "VPNRS_LIVE_PROFILE_DIR=$RUN_DIR/profiles" \
        "VPNRS_M1_RUN_ID=$RUN_ID" \
        "VPNRS_M1_REBIND_BARRIER_DIR=$barrier_dir"

    wait "$controller_pid" || die "rebind controller failed (see $RUN_DIR/rebind-controller.log)"
    controller_pid=""

    local hs_out hs_ts
    hs_out="$("$here/m1-fixture.sh" peer-a-handshake)"
    printf '%s\n' "$hs_out" > "$RUN_DIR/rebind-peer-a-handshake.txt"
    hs_ts="$(printf '%s\n' "$hs_out" | awk 'NR == 1 { print $2 }')"
    case "$hs_ts" in
        ''|0|*[!0-9]*) die "peer-a recreated wg0 did not record a fresh handshake ('$hs_out')" ;;
    esac
    echo "rebind-peer-a-handshake: ts=${hs_ts} PASS" | tee -a "$SUMMARY"
    echo "rebind-test: PASS" | tee -a "$SUMMARY"
}

run_case_baseline() {
    "$here/m1-fixture.sh" up-baseline
    echo "baseline-up: PASS" | tee -a "$SUMMARY"

    "$here/m1-fixture.sh" baseline-handshake > "$RUN_DIR/soak-hs-before.txt"
    run_exact_live_test "$RUN_DIR/rekey-soak.log" "live_rekey_soak_200s" \
        "VPNRS_LIVE_PROFILE_DIR=$RUN_DIR/profiles-base" \
        "VPNRS_LIVE_PROFILE=vm"
    "$here/m1-fixture.sh" baseline-handshake > "$RUN_DIR/soak-hs-after.txt"
    local soak_end hs_after age
    soak_end="$("$here/m1-fixture.sh" vm-epoch)"
    hs_after="$(awk 'NR == 1 { print $2 }' "$RUN_DIR/soak-hs-after.txt")"
    age=$((soak_end - hs_after))
    echo "soak_end=$soak_end vm_handshake_age_at_soak_end_s=$age" >> "$RUN_DIR/soak-hs-after.txt"
    [ "$age" -le 95 ] || die "baseline VM handshake not refreshed (age ${age} s at soak end)"
    echo "baseline-rekey-soak: PASS (peer_hs_age=${age}s)" | tee -a "$SUMMARY"

    # Fresh baseline peer for idle expiry so no leftover TCP state triggers a data-driven rekey.
    "$here/m1-fixture.sh" down-baseline
    "$here/m1-fixture.sh" up-baseline
    run_exact_live_test "$RUN_DIR/idle-545s.log" "live_idle_545s" \
        "VPNRS_LIVE_PROFILE_DIR=$RUN_DIR/profiles-base" \
        "VPNRS_LIVE_PROFILE=vm" \
        "VPNRS_LIVE_IDLE_PROFILE=vm-idle"
    echo "baseline-idle-545s: PASS" | tee -a "$SUMMARY"
}

case "$case_cmd" in
    overlap) run_case_overlap ;;
    udp)     run_case_udp ;;
    dns)     run_case_dns ;;
    rebind)  run_case_rebind ;;
    all)
        run_case_overlap
        run_case_udp
        run_case_dns
        run_case_rebind
        run_case_baseline
        ;;
esac

check_no_key_leaks "$RUN_DIR/profiles" "$RUN_DIR/profiles-base"
echo "leak-check: PASS" | tee -a "$SUMMARY"

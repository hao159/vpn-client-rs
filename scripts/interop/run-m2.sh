#!/usr/bin/env bash
# Runs M2 OpenVPN interop cases against a run-owned stock OpenVPN 2.6 server on the
# test VM. Always tears down run-owned VM resources and compares the runner host
# snapshot, even on failure, preserving the original failing status and reporting
# teardown and snapshot errors separately.
#
# usage: run-m2.sh [--leak-audit] <oracle|probe|smoke|data|echo|all|tls12|capture-compress|capture-kat|cli|cli-auth-only|auth-only|check-exact-filter <name>>
#   --leak-audit      run the case's audited test under strace with scripts/leak/audit.sh
#                     rules: echo, auth-only or reneg (for the entire renegotiation soak).
#                     Traces stay in the run directory.
#   oracle            stock openvpn client through the published VM port + TCP echo, then the probe
#                     (VPNRS_M2_WRITE_FIXTURE=1 also refreshes tests/fixtures/push-reply-lab.txt)
#   probe             runner-side HARD_RESET_CLIENT_V2 reachability probe only
#   smoke|data|echo   probe, then one exact Cargo test (see CARGO_CASES)
#   all               oracle, probe, smoke, data, echo
#   tls12             smoke and data against a server limited to TLS 1.2 (EKM over TLS 1.2 with EMS)
#   capture-compress  one-time PUSH_REPLY capture from a server pushing "compress stub-v2"
#   capture-kat       oracle run at verb 7 with tls-version-max 1.2 (artifacts stay in the run dir)
#   reneg|reneg-client|auth|auth-only|auth-only-token|auth-token|tls-crypt|tls-auth|failover|failover-blackhole|dns
#                     the fixture variant of that name: a stock-client oracle with the
#                     variant's own check, the probe (not for tls-crypt/tls-auth, whose
#                     server drops an unauthenticated reset), the Cargo case and its
#                     server-log or fixture evidence; dns always runs under the leak audit
#   reneg-ignore      the reneg variant while the server's SOFT_RESET_V1 packets are dropped
#                     until its first renegotiation fails at hand-window: records whether
#                     the server keeps the old key (the echo stream goes on) or resets
#   tran-window       the oracle, then the same dropped renegotiation against a server with
#                     tran-window 30, under a rebinding session: when the server retires the
#                     old key, the session must reconnect on a fresh tunnel and echo again
#   auth-only         no client certificates: stock oracle, pinned password-only
#                     VpnClient connection, exact TCP echo and disconnect
#   auth-only-token   local only: 36 s of audited echoes and two token refreshes
#   cli-auth-only     the same certless variant through the full cli case below
#   cli               the auth variant through the vpn-client CLI (cli-live.sh openvpn):
#                     profiles import of a .ovpn, connect with the password typed into the
#                     relayed prompt on a pseudo-terminal, status --json, proxy, disconnect,
#                     then audit.sh --daemon and its negative control
# VPNRS_DISPOSABLE_DOCKER=1 opts auth-only cases and dns into the
# local native Linux bridge, with no SSH fallback or published host ports.
# For manual Cargo runs, use m2-fixture.sh up / down instead.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(git rev-parse --show-toplevel)"
CARGO_BIN="${CARGO:-$(command -v cargo 2>/dev/null || echo "$HOME/.cargo/bin/cargo")}"
FIXTURES_DIR="$REPO_ROOT/crates/vpn-openvpn/tests/fixtures"

# Cargo case table: case -> "<package>|<extra cargo test args>|<exact test name>".
# An empty entry means the case is not wired yet and the runner exits 2 before
# creating any VM resource.
declare -A CARGO_CASES=(
    [smoke]="vpn-openvpn|--test live_openvpn_steps|live_smoke"
    [data]="vpn-openvpn|--test live_openvpn_steps|live_data"
    [echo]="vpn-client-rs|--features openvpn --test live_openvpn|live_openvpn_echo"
    [reneg]="vpn-openvpn|--test live_openvpn_steps|live_reneg_soak"
    [reneg-ignore]="vpn-openvpn|--test live_openvpn_steps|live_reneg_soak"
    [tran-window]="vpn-client-rs|--features openvpn --test live_openvpn|live_openvpn_key_expiry_rebind"
    [reneg-client]="vpn-openvpn|--test live_openvpn_steps|live_reneg_client"
    [auth]="vpn-openvpn|--test live_openvpn_steps|live_auth"
    [auth-only]="vpn-client-rs|--features openvpn --test live_openvpn|live_openvpn_password_echo"
    [auth-only-token]="vpn-openvpn|--test live_openvpn_steps|live_password_only_token"
    [auth-token]="vpn-openvpn|--test live_openvpn_steps|live_auth_token"
    [tls-crypt]="vpn-openvpn|--test live_openvpn_steps|live_tls_crypt"
    [tls-auth]="vpn-openvpn|--test live_openvpn_steps|live_tls_auth"
    [failover]="vpn-openvpn|--test live_openvpn_steps|live_failover"
    [failover-blackhole]="vpn-openvpn|--test live_openvpn_steps|live_failover_blackhole"
    [dns]="vpn-client-rs|--features openvpn --test live_openvpn|live_openvpn_udp_dns"
)
# Run-id prefixes of the variant cases (run ids are at most 48 characters).
declare -A VARIANT_PREFIX=(
    [reneg]=m2rn [reneg-ignore]=m2ri [tran-window]=m2tw [reneg-client]=m2rc [auth]=m2au [auth-only]=m2ao [auth-only-token]=m2aot [auth-token]=m2at
    [tls-crypt]=m2tc [tls-auth]=m2ta [failover]=m2fo [failover-blackhole]=m2fb [dns]=m2dns
)

die() {
    echo "run-m2: $*" >&2
    exit 1
}

if [ "$(id -u)" -eq 0 ]; then
    die "refusing to run as root"
fi

# Verify that a cargo test log executed and passed exactly one test under its exact name.
verify_exact_test_log() {
    local log_file="$1" expected_name="$2"
    [ -f "$log_file" ] || { echo "run-m2: missing test log $log_file" >&2; return 1; }
    python3 -I -c '
import re, sys

log_path, expected = sys.argv[1], sys.argv[2]
with open(log_path, "r", encoding="utf-8", errors="replace") as f:
    lines = [line.rstrip("\r\n") for line in f]

if lines.count("running 1 test") != 1:
    sys.exit(f"run-m2: expected exactly one \"running 1 test\" line in {log_path}")

prefix = f"test {expected} ... "
test_lines = [line for line in lines if re.match(r"^test \S+ \.\.\. ", line)]
if len(test_lines) != 1 or not test_lines[0].startswith(prefix):
    sys.exit(f"run-m2: expected single test line for {expected!r} in {log_path}, saw {test_lines!r}")

summaries = [line for line in lines if re.match(r"^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;", line)]
if len(summaries) != 1:
    sys.exit(f"run-m2: expected exact passing summary (1 passed; 0 failed; 0 ignored) in {log_path}")
' "$log_file" "$expected_name"
}

# Splits a CARGO_CASES entry into package, extra args and exact test name.
cargo_case_parts() {
    local spec="${CARGO_CASES[$1]:-}"
    [ -n "$spec" ] || return 1
    IFS='|' read -r case_pkg case_args case_name <<< "$spec"
    [ -n "$case_pkg" ] && [ -n "$case_name" ] || die "malformed CARGO_CASES entry for '$1': '$spec'"
}

# Runs one exact ignored Cargo test with the fixture exports; extra env assignments follow the log args.
run_exact_live_test() {
    local log_file="$1" pkg="$2" args="$3" expected_name="$4"
    # --leak-audit: the marked live test runs under strace and the shared leak rules.
    if [ -n "${LEAK_AUDIT_TEST:-}" ] && [ "$expected_name" = "$LEAK_AUDIT_TEST" ]; then
        VPNRS_LEAK_DIR="$RUN_DIR/leak" CARGO="$CARGO_BIN" "$REPO_ROOT/scripts/leak/audit.sh" \
            --live "$log_file" "$pkg" "$args" "$expected_name" || return 1
        verify_exact_test_log "$log_file" "$expected_name"
        return
    fi
    local extra=()
    [ -n "$args" ] && read -r -a extra <<< "$args"
    local rc=0
    "$CARGO_BIN" test -p "$pkg" "${extra[@]}" \
        -- --ignored --exact --nocapture --test-threads=1 "$expected_name" \
        2>&1 | tee "$log_file" || rc=${PIPESTATUS[0]}
    if [ "$rc" -ne 0 ]; then
        echo "run-m2: cargo test exited with $rc for $expected_name" >&2
        return "$rc"
    fi
    verify_exact_test_log "$log_file" "$expected_name"
}

# --leak-audit (first argument): run the case's audited test under the leak-audit rules.
declare -A LEAK_AUDIT_CASES=([echo]=live_openvpn_echo [dns]=live_openvpn_udp_dns [auth-only]=live_openvpn_password_echo [auth-only-token]=live_password_only_token [reneg]=live_reneg_soak)
LEAK_AUDIT=0
LEAK_AUDIT_TEST=""
if [ "${1:-}" = "--leak-audit" ]; then
    LEAK_AUDIT=1
    shift
fi

case_cmd="${1:-}"
if [ -z "$case_cmd" ]; then
    echo "usage: run-m2.sh [--leak-audit] <oracle|probe|smoke|data|echo|all|tls12|capture-compress|capture-kat|cli|cli-auth-only|reneg|reneg-ignore|tran-window|reneg-client|auth|auth-only|auth-only-token|auth-token|tls-crypt|tls-auth|failover|failover-blackhole|dns|check-exact-filter <test-name>>" >&2
    exit 2
fi

# Standalone negative-check helper: a nonexistent exact filter must fail the log check.
if [ "$case_cmd" = "check-exact-filter" ]; then
    filter_name="${2:?usage: run-m2.sh check-exact-filter <test-name>}"
    cargo_case_parts smoke || { echo "run-m2: smoke case not wired yet" >&2; exit 2; }
    tmp_log="$(mktemp)"
    trap 'rm -f "$tmp_log"' EXIT
    cd "$REPO_ROOT"
    run_exact_live_test "$tmp_log" "$case_pkg" "$case_args" "$filter_name"
    exit 0
fi

variant="lab"
run_prefix="m2"
cargo_cases=()
case "$case_cmd" in
    oracle|probe) ;;
    smoke|data|echo) cargo_cases=("$case_cmd") ;;
    all) cargo_cases=(smoke data echo) ;;
    tls12) variant="tls12"; run_prefix="m2t12"; cargo_cases=(smoke data) ;;
    capture-compress) variant="compress-stub-v2"; run_prefix="m2cmp" ;;
    capture-kat) variant="kat"; run_prefix="m2kat" ;;
    reneg|reneg-client|auth|auth-only|auth-only-token|auth-token|tls-crypt|tls-auth|failover|failover-blackhole|dns)
        variant="$case_cmd"; run_prefix="${VARIANT_PREFIX[$case_cmd]}"; cargo_cases=("$case_cmd")
        ;;
    reneg-ignore) variant="reneg"; run_prefix="${VARIANT_PREFIX[$case_cmd]}"; cargo_cases=(reneg-ignore) ;;
    tran-window) variant="tran-window"; run_prefix="${VARIANT_PREFIX[$case_cmd]}"; cargo_cases=(tran-window) ;;
    cli) variant="auth"; run_prefix="m2cli" ;;
    cli-auth-only) variant="auth-only"; run_prefix="m2cliao" ;;
    *)
        echo "run-m2: unsupported case '$case_cmd'" >&2
        exit 2
        ;;
esac

if [ "$LEAK_AUDIT" = 1 ]; then
    for c in "${cargo_cases[@]}"; do
        LEAK_AUDIT_TEST="${LEAK_AUDIT_CASES[$c]:-$LEAK_AUDIT_TEST}"
    done
    [ -n "$LEAK_AUDIT_TEST" ] || die "--leak-audit needs a case that runs echo, auth-only, dns or reneg"
fi
# The tunnel-DNS case proves that no lookup leaves through the host: always audited.
if [ "$case_cmd" = dns ]; then
    LEAK_AUDIT_TEST="live_openvpn_udp_dns"
fi

for c in "${cargo_cases[@]}"; do
    if ! cargo_case_parts "$c"; then
        echo "run-m2: Cargo case '$c' not wired yet (fill CARGO_CASES in $0)" >&2
        exit 2
    fi
done

source "$here/m2-host.sh"
m2_host "$variant"
if [ "$m2_local" = 1 ] && [ "$case_cmd" != cli-auth-only ]; then
    # No unaudited library run in disposable mode. The CLI has its own audit.
    LEAK_AUDIT_TEST="${LEAK_AUDIT_CASES[$case_cmd]}"
fi

BASE_DIR="$REPO_ROOT/target/interop-m2"
rand_hex="$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
RUN_ID="${run_prefix}-$(date -u +%Y%m%d%H%M%S)-$$-${rand_hex}"
mkdir -p "$BASE_DIR"
chmod 700 "$BASE_DIR"
RUN_DIR="$BASE_DIR/$RUN_ID"
[ ! -e "$RUN_DIR" ] || die "run directory $RUN_DIR already exists; refusing to reuse previous run artifacts"
mkdir -p "$RUN_DIR"
chmod 700 "$RUN_DIR"

export VPNRS_M2_RUN_ID="$RUN_ID"
export VPNRS_M2_RUN_DIR="$RUN_DIR"
export VPNRS_M2_VARIANT="$variant"

SUMMARY="$RUN_DIR/summary.txt"
: > "$SUMMARY"
fixture_armed=0
before_taken=0

cleanup_and_snapshot() {
    local main_rc=$?
    trap - EXIT INT TERM HUP
    set +e

    local teardown_rc=0 snapshot_rc=0
    if [ "$fixture_armed" -eq 1 ]; then
        "$here/m2-fixture.sh" down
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
        echo "run-m2: case failed with exit $main_rc (teardown_rc=$teardown_rc snapshot_rc=$snapshot_rc; logs: $RUN_DIR)" >&2
        exit "$main_rc"
    fi
    [ "$teardown_rc" -eq 0 ] || exit "$teardown_rc"
    [ "$snapshot_rc" -eq 0 ] || exit "$snapshot_rc"
    echo "run-m2: case '$case_cmd' passed (run $RUN_ID; logs: $RUN_DIR)"
    exit 0
}

# Install EXIT/signal traps BEFORE creating any VM resources.
trap cleanup_and_snapshot EXIT
trap 'exit 130' INT TERM HUP

cd "$REPO_ROOT"

# Build Cargo test binaries before touching VM state.
for c in "${cargo_cases[@]}"; do
    cargo_case_parts "$c"
    extra=()
    [ -n "$case_args" ] && read -r -a extra <<< "$case_args"
    "$CARGO_BIN" test -p "$case_pkg" "${extra[@]}" --no-run
done
if [ "$case_cmd" = cli ] || [ "$case_cmd" = cli-auth-only ]; then
    "$CARGO_BIN" build -p vpn-cli
fi

"$here/host-snapshot.sh" "$RUN_DIR/before.txt"
before_taken=1
echo "host-snapshot-before: PASS" | tee -a "$SUMMARY"

fixture_armed=1
"$here/m2-fixture.sh" up | tee -a "$RUN_DIR/fixture-up.log" | sed '/^export /d'
[ -f "$RUN_DIR/ovpn-exports.sh" ] || die "fixture bring-up failed"
echo "fixture-up: PASS ($(source "$RUN_DIR/fixture-state.sh"; printf '%s, %s' "$image" "${openvpn_version% x86_64*}"))" | tee -a "$SUMMARY"
# shellcheck disable=SC1091
source "$RUN_DIR/ovpn-exports.sh"

run_oracle() {
    "$here/m2-fixture.sh" oracle strict | tee -a "$SUMMARY"
    echo "oracle: PASS" | tee -a "$SUMMARY"
}

run_probe() {
    "$here/m2-fixture.sh" probe | tee -a "$SUMMARY"
    echo "probe: PASS" | tee -a "$SUMMARY"
}

# Counts lines of the sanitized server log matching an extended regex.
server_log_count() {
    "$here/m2-fixture.sh" server-log >/dev/null
    grep -cE "$1" "$RUN_DIR/server.log" || true
}

# Server-side evidence for each Cargo case, read from the stock server's own log.
#   smoke: the prototype's session got a push with TLS-EKM key derivation
#   data:  no data-channel authentication, decryption or replay errors
#   echo:  the server received the client's exit notification on disconnect
#   reneg:        >= 8 server-started renegotiations of vpnrs-proto, all completed
#   reneg-client: no server-started one, >= 3 completed (client-started) ones
# Fixture counters are compared with their value before the test (case_evidence_before),
# since the oracle moves them too.
#   auth:         the verify script ran 3 times (right, wrong, longest wrong password)
#   auth-only:    one new verifier call, plus an exit from the Rust session
#   auth-token:   the verify script ran once in 150 s, >= 2 renegotiations completed
#   tls-*:        >= 2 renegotiations completed under the static key
#   failover*:    vpnrs-proto connected; blackhole: the dead remote's packets were dropped
#   dns:          the responder answered A and AAAA for service.m2.test over UDP
#   reneg-ignore: the first renegotiation failed at hand-window (recorded, not judged)
#   tran-window:  the renegotiation failed, then vpnrs-proto connected a second time
# Renegotiation lines carry the "vpnrs-proto/<addr>" prefix of an established client.
PROTO_RENEG_DONE='vpnrs-proto/[^ ]+ Control Channel: TLSv'
PROTO_SOFT_RESET='vpnrs-proto/[^ ]+ TLS: soft reset'
PROTO_TLS_ERROR='vpnrs-proto/[^ ]+ TLS Error'

expect_count() {
    local label="$1" pattern="$2" op="$3" want="$4" n
    n="$(server_log_count "$pattern")"
    echo "$label-evidence: $n server-log lines /$pattern/ (want $op $want)" | tee -a "$SUMMARY"
    [ "$n" "$op" "$want" ] || die "$label: server log has $n lines matching /$pattern/, want $op $want"
}

# The unsolicited PUSH_REPLY after each renegotiation is a token refresh;
# the initial PUSH_REPLY starts with the usual network configuration.
check_token_refresh() {
    local c="$1"
    expect_count "$c" "$PROTO_RENEG_DONE" -ge 2
    expect_count "$c" "$PROTO_TLS_ERROR" -eq 0
    expect_count "$c" "SENT CONTROL \[vpnrs-proto\]: 'PUSH_REPLY,auth-token" -ge 2
}

check_server_log() {
    local c="$1" exits_before="$2" before="${3:-}"
    case "$c" in
        reneg)
            expect_count "$c" "$PROTO_SOFT_RESET" -ge 8
            expect_count "$c" "$PROTO_RENEG_DONE" -ge 8
            expect_count "$c" "$PROTO_TLS_ERROR" -eq 0
            ;;
        reneg-client)
            expect_count "$c" "$PROTO_SOFT_RESET" -eq 0
            expect_count "$c" "$PROTO_RENEG_DONE" -ge 3
            expect_count "$c" "$PROTO_TLS_ERROR" -eq 0
            ;;
        auth-only|auth-only-token)
            local delta
            delta="$(( $("$here/m2-fixture.sh" evidence auth-count) - before ))"
            [ "$delta" -eq 1 ] || die "$c: verify script ran $delta time(s), want 1"
            [ "$(server_log_count 'OCC exit message received')" -gt "$exits_before" ] \
                || die "$c: server did not receive the session exit"
            echo "$c-evidence: one new password verification and a session exit" | tee -a "$SUMMARY"
            if [ "$c" = auth-only-token ]; then
                check_token_refresh "$c"
                [ "$(grep -c 'openvpn renegotiation completed' "$RUN_DIR/$c.log" || true)" -ge 2 ] \
                    || die "expected two client-side renegotiation completions"
            fi
            ;;
        auth|auth-token)
            local want=3 n
            [ "$c" = auth-token ] && want=1
            n="$(( $("$here/m2-fixture.sh" evidence auth-count) - before ))"
            echo "$c-evidence: verify script ran $n time(s) during the test (want $want)" | tee -a "$SUMMARY"
            [ "$n" -eq "$want" ] || die "$c: the verify script ran $n time(s), want $want"
            if [ "$c" = auth ]; then
                expect_count "$c" 'vpnrs-proto.*(Auth Username/Password verification failed|AUTH_FAILED)' -ge 2
            else
                check_token_refresh "$c"
            fi
            ;;
        tls-crypt|tls-auth)
            expect_count "$c" "$PROTO_RENEG_DONE" -ge 2
            expect_count "$c" "$PROTO_TLS_ERROR" -eq 0
            ;;
        failover|failover-blackhole)
            expect_count "$c" '\[vpnrs-proto\] Peer Connection Initiated' -ge 1
            if [ "$c" = failover-blackhole ]; then
                local drops
                drops="$(( $("$here/m2-fixture.sh" evidence blackhole-drops) - before ))"
                echo "$c-evidence: ${drops} packets to the dead remote dropped in the fixture during the test" | tee -a "$SUMMARY"
                [ "$drops" -gt 0 ] || die "$c: no packet of the test reached the blackhole rule"
            fi
            ;;
        dns)
            local stats
            stats="$("$here/m2-fixture.sh" evidence dns-stats)"
            echo "$c-evidence: responder stats before $before, after $stats" | tee -a "$SUMMARY"
            python3 -I -c '
import json, sys
before = json.loads(sys.argv[1]).get("names", {})
after = json.loads(sys.argv[2]).get("names", {})
for qtype in (1, 28):
    for channel in ("udp:service.m2.test.", "udp:tcp.m2.test.", "tcp:tcp.m2.test."):
        key = f"{channel}:{qtype}"
        if after.get(key, 0) - before.get(key, 0) < 1:
            sys.exit(f"missing new tunnel DNS query: {key}")
' "$before" "$stats" || die "dns: the tunnel queries did not reach the responder"
            ;;
        tran-window)
            expect_count "$c" 'vpnrs-proto/[^ ]+ TLS Error: TLS key negotiation failed' -ge 1
            # The reconnect is a fresh tunnel: a second full connection of vpnrs-proto.
            expect_count "$c" '\[vpnrs-proto\] Peer Connection Initiated' -ge 2
            grep -E 'vpnrs-proto/[^ ]+ (TLS|SIGUSR1|SIGTERM|Inactivity|Connection reset|move_session|MULTI|Authenticate|AEAD|key)|\[vpnrs-proto\] Peer Connection' "$RUN_DIR/server.log" \
                | grep -v 'TLS Error: TLS key negotiation failed\|TLS Error: TLS handshake failed' \
                | sed -E 's/^[0-9]{4}-[0-9]{2}-[0-9]{2} //' | sed "s/^/$c-server-log: /" | tee -a "$SUMMARY" || true
            ;;
        reneg-ignore)
            expect_count "$c" 'vpnrs-proto/[^ ]+ TLS Error: TLS key negotiation failed' -ge 1
            grep -E 'vpnrs-proto/[^ ]+ (TLS|SIGUSR1|SIGTERM|Inactivity|Connection reset|move_session|MULTI)' "$RUN_DIR/server.log" \
                | sed -E 's/^[0-9]{4}-[0-9]{2}-[0-9]{2} //' | sed "s/^/$c-server-log: /" | tee -a "$SUMMARY" || true
            ;;
        smoke)
            [ "$(server_log_count 'SENT CONTROL \[vpnrs-proto\]: .PUSH_REPLY.*(key-derivation tls-ekm|protocol-flags[^,]*tls-ekm)')" -ge 1 ] \
                || die "server log shows no TLS-EKM push to vpnrs-proto"
            [ "$(server_log_count 'peer-id [0-9]+')" -ge 1 ] || die "server log shows no peer-id"
            ;;
        data)
            ;;
        echo)
            [ "$(server_log_count 'OCC exit message received')" -gt "$exits_before" ] \
                || die "server log shows no exit notification from the echo client"
            ;;
    esac
    # data and the variant cases: no data-channel authentication, decryption or replay errors.
    case "$c" in
        # tran-window: packets on the retired key are expected to fail at the server.
        smoke|echo|tran-window) ;;
        *)
            [ "$(server_log_count 'Authenticate/Decrypt packet error|AEAD Decrypt error|bad packet ID|replay')" -eq 0 ] \
                || die "server log shows data-channel errors"
            ;;
    esac
    if [ "$variant" = "tls12" ]; then
        [ "$(server_log_count 'Control Channel: TLSv1\.2')" -ge 1 ] || die "server did not use TLS 1.2"
    fi
    echo "$c-server-log: PASS" | tee -a "$SUMMARY"
}

# Fixture counter a case's check compares with after the test; empty for other cases.
case_evidence_before() {
    case "$1" in
        auth|auth-only|auth-only-token|auth-token) "$here/m2-fixture.sh" evidence auth-count ;;
        failover-blackhole) "$here/m2-fixture.sh" evidence blackhole-drops ;;
        dns) "$here/m2-fixture.sh" evidence dns-stats ;;
    esac
}

# Client-side evidence lines of a test log.
print_test_evidence() {
    grep -E '^(established in|handshake [0-9]+ ms|icmp echo|tcp echo|udp echo|resolved|echo stream|failed over|(longest )?wrong password)' "$RUN_DIR/$1.log" \
        | sed "s/^/$1-evidence: /" | tee -a "$SUMMARY" || true
    grep -oE 'openvpn handshake completed.*' "$RUN_DIR/$1.log" \
        | sed "s/^/$1-handshake: /" | tee -a "$SUMMARY" || true
    echo "$1-evidence: client log shows $(grep -c 'openvpn renegotiation completed' "$RUN_DIR/$1.log" || true) completed renegotiations, $(grep -c 'openvpn renegotiation failed' "$RUN_DIR/$1.log" || true) failed" \
        | tee -a "$SUMMARY"
}

run_cargo_case() {
    cargo_case_parts "$1"
    local exits_before before
    exits_before="$(server_log_count 'OCC exit message received')"
    before="$(case_evidence_before "$1")"
    run_exact_live_test "$RUN_DIR/$1.log" "$case_pkg" "$case_args" "$case_name"
    echo "$1-test: PASS ($case_name)" | tee -a "$SUMMARY"
    print_test_evidence "$1"
    check_server_log "$1" "$exits_before" "$before"
}

# Prints the number of vpnrs-proto server-log lines matching an extended regex, read
# straight from the container (no run-directory copy) while a test runs.
live_proto_count() {
    vm "docker exec 'vpnrs-m2-${RUN_ID}-server' grep -cE '$1' /var/log/openvpn.log" 2>/dev/null || echo 0
}

# The client never answers the server's first renegotiation: drop the server's
# SOFT_RESET_V1 packets from 2 s after vpnrs-proto connects until the server reports
# the renegotiation failed (hand-window 5 s), then let later ones through. The echo
# stream runs for 150 s, past the server's ping-restart (120 s); whether it survives is
# the finding.
drop_first_renegotiation() {
    set +e
    local i
    for i in $(seq 1 150); do
        [ "$(live_proto_count '\[vpnrs-proto\] Peer Connection Initiated')" -ge 1 ] && break
        sleep 0.2
    done
    sleep 2
    "$here/m2-fixture.sh" drop-soft-reset on
    for i in $(seq 1 150); do
        [ "$(live_proto_count 'vpnrs-proto/[^ ]+ TLS Error: TLS key negotiation failed')" -ge 1 ] && break
        sleep 0.2
    done
    "$here/m2-fixture.sh" drop-soft-reset off
    echo "$case_cmd: drop window closed after the server reported the failed renegotiation"
}

run_reneg_ignore() {
    cargo_case_parts reneg-ignore
    local exits_before toggler rc=0
    exits_before="$(server_log_count 'OCC exit message received')"
    drop_first_renegotiation 2>&1 | tee -a "$SUMMARY" &
    toggler=$!
    VPNRS_OVPN_SOAK_SECS=150 run_exact_live_test "$RUN_DIR/reneg-ignore.log" "$case_pkg" "$case_args" "$case_name" \
        || rc=$?
    wait "$toggler" || true
    print_test_evidence reneg-ignore
    check_server_log reneg-ignore "$exits_before"
    if [ "$rc" -eq 0 ]; then
        echo "reneg-ignore-finding: the old key and session stayed usable after the ignored renegotiation (no echo gap over 1 s)" | tee -a "$SUMMARY"
    else
        echo "reneg-ignore-finding: the echo stream broke after the ignored renegotiation (test exit $rc)" | tee -a "$SUMMARY"
        return "$rc"
    fi
}

# The same ignored renegotiation with tran-window 30 under a rebinding session: the
# server retires the old key 30 s after the renegotiation started, and the session must
# reconnect on a fresh tunnel (live_openvpn_key_expiry_rebind).
run_tran_window() {
    cargo_case_parts tran-window
    local exits_before toggler rc=0
    exits_before="$(server_log_count 'OCC exit message received')"
    drop_first_renegotiation 2>&1 | tee -a "$SUMMARY" &
    toggler=$!
    run_exact_live_test "$RUN_DIR/tran-window.log" "$case_pkg" "$case_args" "$case_name" || rc=$?
    wait "$toggler" || true
    grep -E '^(state |key expiry rebind|echo outage)' "$RUN_DIR/tran-window.log" \
        | sed 's/^/tran-window-evidence: /' | tee -a "$SUMMARY" || true
    grep -oE '(openvpn lame-duck|no authenticated traffic|ping-restart|openvpn handshake completed)[^"]*' "$RUN_DIR/tran-window.log" \
        | sed 's/^/tran-window-client-log: /' | tee -a "$SUMMARY" || true
    [ "$rc" -eq 0 ] || { echo "tran-window: test failed (exit $rc)" | tee -a "$SUMMARY"; check_server_log tran-window "$exits_before" || true; return "$rc"; }
    echo "tran-window-test: PASS ($case_name)" | tee -a "$SUMMARY"
    check_server_log tran-window "$exits_before"
}

write_fixture() {
    local src="$1" dst="$2"
    mkdir -p "$FIXTURES_DIR"
    cp "$src" "$FIXTURES_DIR/$dst"
    chmod 644 "$FIXTURES_DIR/$dst"
    echo "fixture-file: crates/vpn-openvpn/tests/fixtures/$dst updated" | tee -a "$SUMMARY"
}

# Prints which key-related lines a verb-7 log contains, with every value redacted.
summarize_kat_log() {
    python3 -I -c '
import re, sys
path, label = sys.argv[1], sys.argv[2]
pat = re.compile(r"key|ekm|exporter|keying|master|secret|Data Channel|TLS-|TLSv|cipher|PUSH_REPLY", re.I)
seen = {}
def hexlen(m):
    return "<hex %dB>" % len(re.findall(r"[0-9a-fA-F]{2}", m.group(0)))
with open(path, encoding="utf-8", errors="replace") as f:
    for line in f:
        line = re.sub(r"^\d{4}-\d{2}-\d{2} [\d:]{8} ", "", line.rstrip("\n"))
        if not pat.search(line):
            continue
        shape = re.sub(r"(?:[0-9a-fA-F]{2}[ :]?){8,}", hexlen, line)
        shape = re.sub(r"\b[0-9a-fA-F]{16,}\b", lambda m: f"<hex {len(m.group(0)) // 2}B>", shape)
        shape = re.sub(r"\d+\.\d+\.\d+\.\d+(:\d+)?", "<addr>", shape)
        shape = re.sub(r"\[\d+\]", "[n]", shape)
        key = re.sub(r"\d+", "N", shape)
        if key not in seen:
            seen[key] = (shape, 0)
        seen[key] = (seen[key][0], seen[key][1] + 1)
print(f"kat {label}: {len(seen)} distinct key-related line shapes")
for shape, count in seen.values():
    print(f"kat {label} x{count}: {shape[:200]}")
' "$1" "$2"
}

case "$case_cmd" in
    oracle)
        run_oracle
        run_probe
        if [ "${VPNRS_M2_WRITE_FIXTURE:-0}" = "1" ]; then
            write_fixture "$RUN_DIR/push-reply.txt" push-reply-lab.txt
        fi
        ;;
    probe)
        run_probe
        ;;
    smoke|data|echo)
        run_probe
        run_cargo_case "$case_cmd"
        ;;
    all)
        run_oracle
        run_probe
        for c in "${cargo_cases[@]}"; do
            run_cargo_case "$c"
        done
        ;;
    tls12)
        run_probe
        for c in "${cargo_cases[@]}"; do
            run_cargo_case "$c"
        done
        ;;
    reneg|reneg-client|auth|auth-only|auth-only-token|auth-token|tls-crypt|tls-auth|failover|failover-blackhole|dns)
        run_oracle
        case "$case_cmd" in
            tls-crypt|tls-auth) ;;
            *) run_probe ;;
        esac
        run_cargo_case "$case_cmd"
        ;;
    reneg-ignore)
        run_probe
        run_reneg_ignore
        ;;
    tran-window)
        run_oracle
        run_probe
        run_tran_window
        ;;
    cli|cli-auth-only)
        run_oracle
        run_probe
        verified_before="$("$here/m2-fixture.sh" evidence auth-count)"
        # Under username-as-common-name the oracle uses the same identity.
        # Exclude its successful connection from the CLI's evidence.
        connected_before="$(server_log_count '\[vpnrs-proto\] Peer Connection Initiated')"
        # The prompted connect and the daemon audit each connect once with the run's
        # password (the negative control never reaches the server): two vpnrs-proto
        # connections and two verify-script runs.
        CLI_SUMMARY="$SUMMARY" CARGO="$CARGO_BIN" "$here/cli-live.sh" openvpn "$RUN_DIR/cli"
        verified="$(( $("$here/m2-fixture.sh" evidence auth-count) - verified_before ))"
        echo "cli-evidence: the verify script ran $verified time(s) for the CLI (want 2)" | tee -a "$SUMMARY"
        [ "$verified" -eq 2 ] || die "cli: the verify script ran $verified time(s), want 2"
        expect_count cli '\[vpnrs-proto\] Peer Connection Initiated' -ge "$((connected_before + 2))"
        [ "$(server_log_count 'Authenticate/Decrypt packet error|AEAD Decrypt error|bad packet ID|replay')" -eq 0 ] \
            || die "server log shows data-channel errors"
        echo "cli-server-log: PASS" | tee -a "$SUMMARY"
        ;;
    capture-compress)
        rc=0
        "$here/m2-fixture.sh" oracle capture | tee -a "$SUMMARY" || rc=${PIPESTATUS[0]}
        [ "$rc" -eq 0 ] || die "compression PUSH_REPLY capture failed"
        grep -q 'compress stub-v2' "$RUN_DIR/push-reply.txt" \
            || die "captured PUSH_REPLY does not carry 'compress stub-v2'"
        grep -iE 'compress|comp-|AUTH_FAILED|ERROR|Options error' "$RUN_DIR/oracle.log" \
            | sed -E 's/^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} //' | sort -u | head -n 10 \
            | sed 's/^/oracle-compress-log: /' || true
        write_fixture "$RUN_DIR/push-reply.txt" push-reply-compress-stub-v2.txt
        ;;
    capture-kat)
        run_oracle
        "$here/m2-fixture.sh" server-log >/dev/null
        chmod 600 "$RUN_DIR"/kat-*
        summarize_kat_log "$RUN_DIR/kat-server-verb7.log" server
        summarize_kat_log "$RUN_DIR/kat-oracle-verb7.log" oracle
        echo "kat-pcap: $(wc -c < "$RUN_DIR/kat-server.pcap") bytes recorded in the run directory" | tee -a "$SUMMARY"
        ;;
esac

# Run key material is checked against the tree by m2-fixture.sh before every key
# deletion, including the teardown that the EXIT trap runs next.

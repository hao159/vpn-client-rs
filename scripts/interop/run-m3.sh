#!/usr/bin/env bash
# Runs M3 IKEv2/IPsec interop cases against a run-owned stock strongSwan 6.0.1 gateway
# on the test VM. Always tears down run-owned VM resources and compares the runner host
# snapshot, even on failure, preserving the original failing status and reporting
# teardown and snapshot errors separately. The fixture compares the VM's IPsec kernel
# modules before up, after charon starts, and after down.
#
# usage: run-m3.sh [--leak-audit] <oracle|probe|kat|kat-rekey|rollback <step>|<cargo case>|all|all-lab|all-long|client-natt|client-fragment|nat|cli|check-exact-filter <name>>
#   --leak-audit     run the case's audited test under strace with scripts/leak/audit.sh
#                    rules: echo (live_ipsec_echo), or ike-rekey (live_ike_rekey, so its IKE
#                    and CHILD SA rekeys are inside one audited tunnel); traces stay in the
#                    run directory
#   oracle           stock strongSwan client through the published VM port, TCP echo,
#                    userspace-ESP proof, then the probe
#   probe            runner-side IKE_SA_INIT reachability probe only
#   kat              oracle pinned to aes256gcm16-prfsha256-ecp256 with a level-4 gateway log;
#                    writes kat.txt to the run directory (VPNRS_M3_WRITE_FIXTURE=1 also copies it
#                    to crates/vpn-ipsec/tests/fixtures/kat-strongswan-6.0.1.txt)
#   kat-rekey        oracle (plus a second oracle IKE SA on rw-rekey-pfs) with a level-4
#                    gateway log; the gateway rekeys a CHILD SA without and with ECP-256
#                    and an IKE SA, and kat-rekey.txt goes to the run directory
#                    (VPNRS_M3_WRITE_FIXTURE=1 also copies it to
#                    crates/vpn-ipsec/tests/fixtures/kat-rekey-strongswan-6.0.1.txt)
#   rollback <step>  fixture up with an injected failure after pki|network|gateway|secrets;
#                    passes when up fails and nothing the run owns remains
#   <cargo case>     probe, then one exact Cargo test as the case's own EAP user (see
#                    CARGO_CASES): smoke, retry, data, echo, child-rekey, ike-rekey,
#                    rekey-pfs, client-rekey, client-rekey-pfs, reauth, udp-dns
#   client-natt      opt-in ONLY on a disposable native Linux Docker runner; no VM, no SSH.
#                    Compare raw ESP (strongSwan control) to ESP-in-UDP (Rust client); always audits.
#                    See docs/reports/interop-ipsec-client-natt.md. Not included in all.
#   client-fragment  same isolated controls plus real RFC 7383 server fragmentation.
#   nat              opt-in ONLY on a disposable native Linux Docker runner. The strongSwan
#                    control and the Rust client each sit behind a masquerading router;
#                    the gateway must see only the router's address and translated port,
#                    and the router's table must map that port to the client's socket.
#                    The Rust client runs unprivileged in a container. Not included in all.
#   all              all-lab and all-long, then retry on a second (retry-variant) fixture
#   all-lab          oracle, probe, smoke, data, echo on one lab fixture
#   all-long         probe, then the rekey, reauthentication and UDP/DNS cases (60-105 s
#                    each) on one lab fixture
#   cli              the vpn-client CLI as the proto user (cli-live.sh ipsec): a TOML
#                    profile, connect with the password typed into the relayed prompt on a
#                    pseudo-terminal, status --json, proxy, disconnect, then audit.sh
#                    --daemon and its negative control
# For manual Cargo runs, use m3-fixture.sh up / down instead.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(git rev-parse --show-toplevel)"
CARGO_BIN="${CARGO:-$(command -v cargo 2>/dev/null || echo "$HOME/.cargo/bin/cargo")}"
FX_TAG="run-m3"
source "$here/lib-fixture.sh"
KAT_FIXTURE="$REPO_ROOT/crates/vpn-ipsec/tests/fixtures/kat-strongswan-6.0.1.txt"
KAT_REKEY_FIXTURE="$REPO_ROOT/crates/vpn-ipsec/tests/fixtures/kat-rekey-strongswan-6.0.1.txt"

# Cargo case table: case -> "<package>|<extra cargo test args>|<exact test name>|<eap user>".
# The test runs as that fixture user (its EAP identity, password and pool address), so
# it lands on the user's gateway connection, rw-<user>. An empty entry means the case is
# not wired yet and the runner exits 2 before creating any VM resource.
declare -A CARGO_CASES=(
    [smoke]="vpn-ipsec|--test live_ipsec_steps|live_ipsec_handshake|proto"
    [retry]="vpn-ipsec|--test live_ipsec_steps|live_ipsec_retry|retry"
    [data]="vpn-ipsec|--test live_ipsec_steps|live_ipsec_data|proto"
    [echo]="vpn-client-rs|--features ipsec --test live_ipsec|live_ipsec_echo|proto"
    [child-rekey]="vpn-ipsec|--test live_ipsec_steps|live_child_rekey|rekey"
    [ike-rekey]="vpn-ipsec|--test live_ipsec_steps|live_ike_rekey|rekey"
    [rekey-pfs]="vpn-ipsec|--test live_ipsec_steps|live_rekey_pfs|rekey-pfs"
    [client-rekey]="vpn-ipsec|--features testing --test live_ipsec_steps|live_client_rekey|client-rekey"
    [client-rekey-pfs]="vpn-ipsec|--features testing --test live_ipsec_steps|live_client_rekey_pfs|client-rekey-pfs"
    [reauth]="vpn-client-rs|--features ipsec --test live_ipsec|live_reauth_rebind|reauth"
    [udp-dns]="vpn-client-rs|--features ipsec --test live_ipsec|live_ipsec_udp_dns|dns"
)
LONG_CASES=(child-rekey ike-rekey rekey-pfs client-rekey client-rekey-pfs reauth udp-dns)

fx_refuse_root

cargo_case_parts() {
    local spec="${CARGO_CASES[$1]:-}"
    [ -n "$spec" ] || return 1
    IFS='|' read -r case_pkg case_args case_name case_user <<< "$spec"
    [ -n "$case_pkg" ] && [ -n "$case_name" ] && [ -n "$case_user" ] \
        || fx_die "malformed CARGO_CASES entry for '$1': '$spec'"
}

# --leak-audit (first argument): run the case's audited test under the leak-audit rules.
declare -A LEAK_AUDIT_CASES=([echo]=live_ipsec_echo [ike-rekey]=live_ike_rekey)
LEAK_AUDIT=0
LEAK_AUDIT_TEST=""
if [ "${1:-}" = "--leak-audit" ]; then
    LEAK_AUDIT=1
    shift
fi

case_cmd="${1:-}"
if [ -z "$case_cmd" ]; then
    echo "usage: run-m3.sh [--leak-audit] <oracle|probe|kat|kat-rekey|rollback <step>|<cargo case>|all|all-lab|all-long|client-natt|client-fragment|nat|cli|check-exact-filter <test-name>>" >&2
    exit 2
fi

# Standalone negative-check helper: a nonexistent exact filter must fail the log check.
if [ "$case_cmd" = "check-exact-filter" ]; then
    filter_name="${2:?usage: run-m3.sh check-exact-filter <test-name>}"
    cargo_case_parts smoke || { echo "run-m3: smoke case not wired yet" >&2; exit 2; }
    tmp_log="$(mktemp)"
    trap 'rm -f "$tmp_log"' EXIT
    cd "$REPO_ROOT"
    run_exact_live_test "$tmp_log" "$case_pkg" "$case_args" "$filter_name"
    exit 0
fi

variant="lab"
run_prefix="m3"
cargo_cases=()
fail_step=""
case "$case_cmd" in
    oracle|probe) ;;
    kat) variant="kat"; run_prefix="m3kat" ;;
    kat-rekey) variant="kat-rekey"; run_prefix="m3katr" ;;
    rollback)
        fail_step="${2:-}"
        case "$fail_step" in
            pki|network|gateway|secrets) ;;
            *) echo "run-m3: rollback needs a step: pki, network, gateway or secrets" >&2; exit 2 ;;
        esac
        run_prefix="m3rb"
        ;;
    smoke|data|echo|child-rekey|ike-rekey|rekey-pfs|client-rekey|client-rekey-pfs|reauth|udp-dns)
        cargo_cases=("$case_cmd")
        ;;
    client-natt|client-fragment)
        variant="client-natt"; run_prefix="m3natt"; cargo_cases=(echo); LEAK_AUDIT=1
        export VPNRS_M3_TEST_FRAGMENT=0
        if [ "$case_cmd" = client-fragment ]; then
            run_prefix="m3frag"
            export VPNRS_M3_TEST_FRAGMENT=1
        fi
        ;;
    nat) variant="nat"; run_prefix="m3nat"; cargo_cases=(echo) ;;
    retry) variant="retry"; run_prefix="m3rt"; cargo_cases=(retry) ;;
    all) ;;
    all-lab) cargo_cases=(smoke data echo) ;;
    all-long) cargo_cases=("${LONG_CASES[@]}") ;;
    cli) run_prefix="m3cli" ;;
    *)
        echo "run-m3: unsupported case '$case_cmd'" >&2
        exit 2
        ;;
esac

[ "$LEAK_AUDIT" = 0 ] || [ "$variant" != nat ] || fx_die "--leak-audit is not supported for nat: its client runs in a container without strace"
if [ "$LEAK_AUDIT" = 1 ] && [ "$case_cmd" != all ]; then
    for c in "${cargo_cases[@]}"; do
        LEAK_AUDIT_TEST="${LEAK_AUDIT_CASES[$c]:-$LEAK_AUDIT_TEST}"
    done
    [ -n "$LEAK_AUDIT_TEST" ] || fx_die "--leak-audit needs a case that runs echo or ike-rekey"
fi

# `all` needs two fixtures: the retry case needs the retry variant's gateway.
if [ "$case_cmd" = "all" ]; then
    if [ "$LEAK_AUDIT" = 1 ]; then "$0" --leak-audit all-lab || exit $?; else "$0" all-lab || exit $?; fi
    "$0" all-long || exit $?
    "$0" retry || exit $?
    echo "run-m3: case 'all' passed (lab fixtures: oracle, probe, smoke, data, echo; ${LONG_CASES[*]}; retry fixture: retry)"
    exit 0
fi

for c in "${cargo_cases[@]}"; do
    if ! cargo_case_parts "$c"; then
        echo "run-m3: Cargo case '$c' not wired yet (fill CARGO_CASES in $0)" >&2
        exit 2
    fi
done

if [ "$variant" = client-natt ]; then
    [ "${VPNRS_DISPOSABLE_DOCKER:-}" = 1 ] || fx_die "client-natt needs VPNRS_DISPOSABLE_DOCKER=1 on a disposable local Linux Docker lab"
    [ "$(uname -s)" = Linux ] && [ -S /var/run/docker.sock ] && [ -c /dev/net/tun ] \
        || fx_die "client-natt needs native Linux, a local Docker socket and /dev/net/tun"
    command -v strace >/dev/null || fx_die "client-natt needs strace to compare both UDP endpoints"
elif [ "$variant" = nat ]; then
    [ "${VPNRS_DISPOSABLE_DOCKER:-}" = 1 ] || fx_die "nat needs VPNRS_DISPOSABLE_DOCKER=1 on a disposable local Linux Docker lab"
    [ "$(uname -s)" = Linux ] && [ -S /var/run/docker.sock ] && [ -c /dev/net/tun ] \
        || fx_die "nat needs native Linux, a local Docker socket and /dev/net/tun"
else
    [ -n "${VPNRS_VM:-}" ] || fx_die "set VPNRS_VM (user@host of the Docker test VM)"
    source "$here/env.sh"
fi

BASE_DIR="$REPO_ROOT/target/interop-m3"
RUN_ID="${run_prefix}-$(date -u +%Y%m%d%H%M%S)-$$-$(fx_rand_hex 4)"
mkdir -p "$BASE_DIR"
chmod 700 "$BASE_DIR"
RUN_DIR="$BASE_DIR/$RUN_ID"
[ ! -e "$RUN_DIR" ] || fx_die "run directory $RUN_DIR already exists; refusing to reuse previous run artifacts"
mkdir -p "$RUN_DIR"
chmod 700 "$RUN_DIR"

export VPNRS_M3_RUN_ID="$RUN_ID"
export VPNRS_M3_RUN_DIR="$RUN_DIR"
export VPNRS_M3_VARIANT="$variant"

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
        VPNRS_M3_FAIL_AFTER_STEP="" "$here/m3-fixture.sh" down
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

    if [ -f "$RUN_DIR/modules-before-after-down.diff" ]; then
        if [ -s "$RUN_DIR/modules-before-after-down.diff" ]; then
            echo "vm-modules: FAILED (see $RUN_DIR/modules-before-after-down.diff)" | tee -a "$SUMMARY" >&2
        else
            echo "vm-modules: PASS (unchanged at before, after-start and after-down: $(tr '\n' ' ' < "$RUN_DIR/modules-before.txt"))" | tee -a "$SUMMARY"
        fi
    fi

    if [ "$main_rc" -ne 0 ]; then
        echo "run-m3: case failed with exit $main_rc (teardown_rc=$teardown_rc snapshot_rc=$snapshot_rc; logs: $RUN_DIR)" >&2
        exit "$main_rc"
    fi
    [ "$teardown_rc" -eq 0 ] || exit "$teardown_rc"
    [ "$snapshot_rc" -eq 0 ] || exit "$snapshot_rc"
    echo "run-m3: case '$case_cmd' passed (run $RUN_ID; logs: $RUN_DIR)"
    exit 0
}

# Install EXIT/signal traps BEFORE creating any VM resources.
trap cleanup_and_snapshot EXIT
trap 'exit 130' INT TERM HUP

cd "$REPO_ROOT"

# Build Cargo test binaries before touching VM state.
NAT_TEST_BIN=""
for c in "${cargo_cases[@]}"; do
    cargo_case_parts "$c"
    extra=()
    [ -n "$case_args" ] && read -r -a extra <<< "$case_args"
    if [ "$variant" = nat ]; then
        # The client container runs this exact binary; it has no toolchain.
        NAT_TEST_BIN="$("$CARGO_BIN" test -p "$case_pkg" "${extra[@]}" --no-run --message-format=json \
            | python3 -I -c '
import json, sys
bins = {m["executable"] for m in map(json.loads, sys.stdin)
        if m.get("reason") == "compiler-artifact" and m.get("executable") and m["profile"]["test"]}
if len(bins) != 1:
    sys.exit(f"expected exactly one test executable, got {sorted(bins)}")
print(bins.pop())
')" || fx_die "cannot build the test binary for case $c"
    else
        "$CARGO_BIN" test -p "$case_pkg" "${extra[@]}" --no-run
    fi
done
if [ "$case_cmd" = cli ]; then
    "$CARGO_BIN" build -p vpn-cli
fi

"$here/host-snapshot.sh" "$RUN_DIR/before.txt"
before_taken=1
echo "host-snapshot-before: PASS" | tee -a "$SUMMARY"

if [ "$case_cmd" = "rollback" ]; then
    # Armed first: if the fixture's own rollback fails, the EXIT trap still runs down.
    fixture_armed=1
    rc=0
    VPNRS_M3_FAIL_AFTER_STEP="$fail_step" "$here/m3-fixture.sh" up > "$RUN_DIR/fixture-up.log" 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || fx_die "fixture up succeeded despite the injected failure after '$fail_step'"
    grep -q "injected failure after step '$fail_step'" "$RUN_DIR/fixture-up.log" \
        || { tail -n 20 "$RUN_DIR/fixture-up.log" >&2; fx_die "fixture up failed before reaching step '$fail_step'"; }
    left_c="$(vm "docker ps -a -q --filter 'label=vpnrs.m3.run=${RUN_ID}'")"
    left_n="$(vm "docker network ls -q --filter 'label=vpnrs.m3.run=${RUN_ID}'")"
    [ -z "$left_c$left_n" ] || fx_die "rollback left labelled resources (containers='${left_c}', networks='${left_n}')"
    left_l="$(find "$RUN_DIR" \( -name '*.key' -o -name '*.pass' -o -name '*secrets*' -o -name 'secret-values.txt' -o -name 'server-raw.log' \) -print)"
    [ -z "$left_l" ] || fx_die "rollback left local secrets: ${left_l}"
    echo "rollback-$fail_step: PASS (up failed as injected; no container, network, key or password left)" | tee -a "$SUMMARY"
    exit 0
fi

fixture_armed=1
"$here/m3-fixture.sh" up | tee -a "$RUN_DIR/fixture-up.log" | { grep -v '^export ' || true; }
up_rc=${PIPESTATUS[0]}
[ "$up_rc" -eq 0 ] || fx_die "fixture bring-up failed (exit $up_rc)"
[ -f "$RUN_DIR/ipsec-exports.sh" ] || fx_die "fixture bring-up wrote no exports"
# shellcheck disable=SC1091,SC2154 # values come from the run's state file
echo "fixture-up: PASS ($(source "$RUN_DIR/fixture-state.sh"; printf 'strongSwan %s, %s' "$strongswan_version" "$image"))" | tee -a "$SUMMARY"
# shellcheck disable=SC1091,SC2154 # values come from the run's state file
echo "gateway-plugins: $(source "$RUN_DIR/fixture-state.sh"; printf '%s' "$gateway_plugins")" | tee -a "$SUMMARY"
# shellcheck disable=SC1091
source "$RUN_DIR/ipsec-exports.sh"

run_oracle() {
    "$here/m3-fixture.sh" oracle | tee -a "$SUMMARY"
    echo "oracle: PASS" | tee -a "$SUMMARY"
}

run_probe() {
    "$here/m3-fixture.sh" probe | tee -a "$SUMMARY"
    echo "probe: PASS" | tee -a "$SUMMARY"
}

run_cargo_case() {
    cargo_case_parts "$1"
    local id="vpnrs-${case_user}@vpnrs-m3.test" leftover user_env log_from
    leftover="$("$here/m3-fixture.sh" sas "$id")"
    [ "$leftover" = "0" ] || fx_die "LAB DEFECT: gateway still holds ${leftover} IKE SA(s) for ${id} before case $1"
    user_env="$("$here/m3-fixture.sh" user-env "$case_user")"
    "$here/m3-fixture.sh" server-log >/dev/null
    log_from=$(( $(wc -l < "$RUN_DIR/server.log") + 1 ))
    local esp_before esp_after started
    esp_before="$("$here/m3-fixture.sh" ipsec0)"
    started="$(date -u +%H:%M:%S)"
    if [ "$variant" = nat ]; then
        local rc=0
        "$here/m3-fixture.sh" nat-client "$NAT_TEST_BIN" "$case_name" > "$RUN_DIR/$1.log" 2>&1 || rc=$?
        if [ "$rc" -ne 0 ]; then
            tail -n 40 "$RUN_DIR/$1.log" >&2
            fx_die "the client behind the router exited with $rc for $case_name"
        fi
        verify_exact_test_log "$RUN_DIR/$1.log" "$case_name"
    else
        (
            eval "$user_env"
            run_exact_live_test "$RUN_DIR/$1.log" "$case_pkg" "$case_args" "$case_name"
        )
    fi
    esp_after="$("$here/m3-fixture.sh" ipsec0)"
    echo "$1-test: PASS ($case_name as ${case_user}, started ${started}Z, ended $(date -u +%H:%M:%S)Z)" | tee -a "$SUMMARY"
    # libtest prints a test's output after "test <name> ... " on the same line.
    grep -oE '(established in|handshake [0-9]+ ms|icmp echo|tcp echo|udp echo ok|dns ok|echo soak|driver: [0-9]+ x |reauthentication:|[0-9]+ s: (Reconnecting|Connecting|Connected)).*' "$RUN_DIR/$1.log" \
        | sed "s/^/$1-evidence: /" | tee -a "$SUMMARY" || true
    "$here/m3-fixture.sh" server-log >/dev/null
    # This case's own part of the gateway log; earlier cases share the gateway.
    tail -n "+${log_from}" "$RUN_DIR/server.log" > "$RUN_DIR/$1-server.log"
    check_gateway_log "$1" "$id" "$RUN_DIR/$1-server.log"
    if [ "$1" = "udp-dns" ]; then
        check_dns_stats
    fi
    if [ "$1" != "smoke" ] && [ "$1" != "retry" ]; then
        [ "$esp_after" -gt "$esp_before" ] \
            || fx_die "gateway ipsec0 counters did not grow across case $1 (${esp_before} -> ${esp_after})"
        echo "$1-userspace-esp: PASS (gateway ipsec0 packets ${esp_before} -> ${esp_after})" | tee -a "$SUMMARY"
    fi
    leftover="$("$here/m3-fixture.sh" sas "$id")"
    [ "$leftover" = "0" ] || fx_die "gateway still holds ${leftover} IKE SA(s) for ${id} after case $1"
    echo "$1-sas-after: PASS (none left for ${id})" | tee -a "$SUMMARY"
}

# Asserts that the gateway's own log (this case's slice) shows what the client claimed:
# the IKE and CHILD SAs, the virtual IP, the client's DELETE and, per case, the COOKIE
# and INVALID_KE, the rekeys, the PFS groups and AUTH_LIFETIME, each at least the given
# number of times; and that no rekey failed and no SA expired.
check_gateway_log() {
    local c="$1" id="$2" log="$3" conn addr spec min pattern n
    conn="rw-${case_user}"
    addr="$(eval "$("$here/m3-fixture.sh" user-env "$case_user")"; printf '%s' "${VPNRS_IPSEC_EXPECTED_ADDR%/*}")"
    local rekeyed_child="rekeyed CHILD_SA net\\{[0-9]+\\} with SPIs"
    local rekeyed_ike="IKE_SA ${conn}\\[[0-9]+\\] rekeyed between"
    local specs=(
        "1|IKE_SA ${conn}\\[[0-9]+\\] established"
        "1|CHILD_SA net\\{[0-9]+\\} established"
        "1|assigning virtual IP ${addr//./\\.} to peer '${id}'"
        "1|received DELETE for IKE_SA ${conn}\\["
    )
    case "$c" in
        retry) specs+=("1|N\\(COOKIE\\)" "1|requesting ECP_384") ;;
        child-rekey) specs+=("2|${rekeyed_child}") ;;
        ike-rekey) specs+=("1|${rekeyed_ike}" "3|${rekeyed_child}") ;;
        rekey-pfs) specs+=("2|${rekeyed_child}" "2|selected proposal: ESP:AES_GCM_16_256/ECP_256/NO_EXT_SEQ") ;;
        client-rekey) specs+=("3|${rekeyed_child}" "2|${rekeyed_ike}") ;;
        client-rekey-pfs)
            specs+=("3|${rekeyed_child}" "2|${rekeyed_ike}"
                "3|key exchange method ECP_256 unacceptable, requesting ECP_384"
                "3|selected proposal: ESP:AES_GCM_16_256/ECP_384/NO_EXT_SEQ")
            ;;
        reauth)
            specs+=("2|IKE_SA ${conn}\\[[0-9]+\\] established"
                "2|generating IKE_AUTH response [0-9]+ \\[.*N\\(AUTH_LFT\\)"
                "2|received DELETE for IKE_SA ${conn}\\[")
            ;;
    esac
    for spec in "${specs[@]}"; do
        min="${spec%%|*}"
        pattern="${spec#*|}"
        n="$(grep -cE "$pattern" "$log" || true)"
        [ "$n" -ge "$min" ] || fx_die "gateway log has ${n} x /${pattern}/ for case $c, expected at least ${min}"
        if [ "$min" -gt 1 ]; then
            echo "$c-gateway-count: ${n} x /${pattern}/ (at least ${min})" | tee -a "$SUMMARY"
        fi
    done
    if grep -E 'CHILD_SA rekeying failed|IKE_SA rekeying failed|no acceptable proposal found|closing expired CHILD_SA|did not reauthenticate' "$log" >&2; then
        fx_die "gateway log shows a failed rekey, an expired SA or a missed reauthentication for case $c"
    fi
    # libipsec reports ESP failures (ICV, decryption, replay) on its ESP lines.
    if grep -iE 'esp.*(fail|replay|invalid)' "$log" >&2; then
        fx_die "gateway log shows ESP errors for case $c"
    fi
    echo "$c-gateway-log: PASS (${#specs[@]} expected lines)" | tee -a "$SUMMARY"
    # Evidence for the report: what the gateway negotiated, from its sanitized log.
    grep -E 'selected proposal|EAP method [A-Z_0-9]+ succeeded|authentication of .+ successful|NAT|UDP encap|CHILD_SA net\{[0-9]+\} established|unacceptable, requesting|scheduling reauthentication' "$log" \
        | sed -E 's/^[^]]*\] //' | sort -u | sed "s/^/$c-gateway: /" | tee -a "$SUMMARY" || true
}

# The tunnel DNS responder saw the test's A and AAAA queries for the run's own name, over
# UDP to the gateway's inner address, which only the tunnel reaches.
check_dns_stats() {
    local stats="$RUN_DIR/udp-dns-stats.json"
    "$here/m3-fixture.sh" dns-stats > "$stats"
    python3 -I -c '
import json, sys
stats = json.load(open(sys.argv[1]))
name = sys.argv[2].rstrip(".") + "."
counts = []
for qtype, label in ((1, "A"), (28, "AAAA")):
    n = stats["names"].get(f"udp:{name}:{qtype}", 0)
    if n < 1:
        sys.exit(f"the tunnel DNS responder saw no {label} query for {name}: {stats}")
    counts.append(f"{label} x{n}")
print(f"udp-dns-responder: {name} " + ", ".join(counts) + " over UDP via the tunnel")
' "$stats" "$VPNRS_IPSEC_DNS_NAME" | tee -a "$SUMMARY"
}

case "$case_cmd" in
    oracle)
        run_oracle
        run_probe
        ;;
    probe)
        run_probe
        ;;
    kat)
        run_oracle
        python3 -I "$here/m3-kat-check.py" check "$RUN_DIR/kat.txt" | tee -a "$SUMMARY"
        if [ "${VPNRS_M3_WRITE_FIXTURE:-0}" = "1" ]; then
            mkdir -p "$(dirname "$KAT_FIXTURE")"
            cp "$RUN_DIR/kat.txt" "$KAT_FIXTURE"
            chmod 644 "$KAT_FIXTURE"
            echo "fixture-file: ${KAT_FIXTURE#"$REPO_ROOT"/} updated" | tee -a "$SUMMARY"
        fi
        ;;
    kat-rekey)
        run_oracle
        python3 -I "$here/m3-kat-check.py" check "$RUN_DIR/kat-rekey.txt" | tee -a "$SUMMARY"
        if [ "${VPNRS_M3_WRITE_FIXTURE:-0}" = "1" ]; then
            mkdir -p "$(dirname "$KAT_REKEY_FIXTURE")"
            cp "$RUN_DIR/kat-rekey.txt" "$KAT_REKEY_FIXTURE"
            chmod 644 "$KAT_REKEY_FIXTURE"
            echo "fixture-file: ${KAT_REKEY_FIXTURE#"$REPO_ROOT"/} updated" | tee -a "$SUMMARY"
        fi
        ;;
    all-long)
        run_probe
        for c in "${cargo_cases[@]}"; do
            run_cargo_case "$c"
        done
        ;;
    smoke|data|echo|retry|child-rekey|ike-rekey|rekey-pfs|client-rekey|client-rekey-pfs|reauth|udp-dns)
        run_probe
        run_cargo_case "$case_cmd"
        ;;
    client-natt|client-fragment)
        run_oracle
        run_cargo_case echo
        if [ "$case_cmd" = client-fragment ]; then
            # The case log starts AFTER the stock control disconnected. Require
            # the gateway itself to show the complete RFC 7383 response.
            python3 -I "$here/m3-fragment-check.py" "$RUN_DIR/echo-server.log" | tee -a "$SUMMARY"
        fi
        "$here/m3-fixture.sh" natt-evidence | tee -a "$SUMMARY"
        ;;
    nat)
        run_oracle
        run_cargo_case echo
        "$here/m3-fixture.sh" natt-evidence "$RUN_DIR/echo.log" | tee -a "$SUMMARY"
        ;;
    all-lab)
        run_oracle
        run_probe
        for c in "${cargo_cases[@]}"; do
            run_cargo_case "$c"
        done
        ;;
    cli)
        run_oracle
        run_probe
        case_user=proto
        cli_id="vpnrs-${case_user}@vpnrs-m3.test"
        [ "$("$here/m3-fixture.sh" sas "$cli_id")" = "0" ] \
            || fx_die "LAB DEFECT: the gateway holds IKE SAs for ${cli_id} before the CLI run"
        "$here/m3-fixture.sh" server-log >/dev/null
        cli_from=$(( $(wc -l < "$RUN_DIR/server.log") + 1 ))
        (
            eval "$("$here/m3-fixture.sh" user-env "$case_user")"
            CLI_SUMMARY="$SUMMARY" CARGO="$CARGO_BIN" "$here/cli-live.sh" ipsec "$RUN_DIR/cli"
        )
        "$here/m3-fixture.sh" server-log >/dev/null
        tail -n "+${cli_from}" "$RUN_DIR/server.log" > "$RUN_DIR/cli-server.log"
        # The prompted connect and the daemon audit each bring up one IKE SA (the negative
        # control never reaches the gateway), and each is deleted on disconnect.
        for spec in "2|IKE_SA rw-${case_user}\\[[0-9]+\\] established" "2|received DELETE for IKE_SA rw-${case_user}\\["; do
            n="$(grep -cE "${spec#*|}" "$RUN_DIR/cli-server.log" || true)"
            echo "cli-gateway-count: ${n} x /${spec#*|}/ (want ${spec%%|*})" | tee -a "$SUMMARY"
            [ "$n" -eq "${spec%%|*}" ] || fx_die "cli: gateway log has ${n} x /${spec#*|}/, want ${spec%%|*}"
        done
        if grep -E 'rekeying failed|no acceptable proposal found|closing expired CHILD_SA|EAP method .* failed|authentication of .* failed' "$RUN_DIR/cli-server.log" >&2; then
            fx_die "cli: the gateway log shows a failure"
        fi
        [ "$("$here/m3-fixture.sh" sas "$cli_id")" = "0" ] || fx_die "cli: IKE SAs for ${cli_id} remain"
        echo "cli-gateway-log: PASS (no IKE SA left for ${cli_id})" | tee -a "$SUMMARY"
        ;;
esac

# Run secrets are checked against the tree by m3-fixture.sh before every deletion,
# including the teardown that the EXIT trap runs next.

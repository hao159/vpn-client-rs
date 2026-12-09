#!/usr/bin/env bash
# Shared helpers for run-owned interop fixtures on the Docker test VM; sourced, not executed.
#
# The sourcing script sets, before calling any helper:
#   FX_TAG      prefix for messages (for example "m3-fixture")
#   RUN_LABEL   the run's ownership label (for example "vpnrs.m3.run=<run-id>")
#   REPO_ROOT   repository root
# and sources env.sh for `vm`. Only the M3 scripts use this library today; the
# M1 and M2 scripts keep their own copies.

fx_die() {
    echo "${FX_TAG}: $*" >&2
    exit 1
}

fx_refuse_root() {
    if [ "$(id -u)" -eq 0 ]; then
        fx_die "refusing to run as root"
    fi
}

# Validates a run id: [a-z0-9-]+, at most 48 characters.
fx_check_run_id() {
    case "$1" in
        *[!a-z0-9-]*|"") fx_die "run id must match [a-z0-9-]+ (got '$1')" ;;
    esac
    [ "${#1}" -le 48 ] || fx_die "run id longer than 48 characters"
}

fx_rand_hex() {
    head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'
}

is_numeric_ip() {
    python3 -I -c '
import ipaddress, sys
try:
    ipaddress.ip_address(sys.argv[1])
except ValueError:
    sys.exit(1)
' "$1"
}

# Prints the VM's numeric address: VPNRS_VM_PEER_IP, the host part of VPNRS_VM,
# its ssh_config HostName, or a DNS lookup, in that order.
resolve_vm_ip() {
    if [ -n "${VPNRS_VM_PEER_IP:-}" ]; then
        is_numeric_ip "$VPNRS_VM_PEER_IP" || fx_die "VPNRS_VM_PEER_IP must be a numeric IP (got '$VPNRS_VM_PEER_IP')"
        printf '%s\n' "$VPNRS_VM_PEER_IP"
        return 0
    fi
    local host="${VPNRS_VM#*@}" ssh_host resolved
    if ! is_numeric_ip "$host"; then
        ssh_host="$(ssh -G "$VPNRS_VM" 2>/dev/null | awk '$1 == "hostname" { print $2; exit }')"
        [ -n "$ssh_host" ] && host="$ssh_host"
    fi
    if is_numeric_ip "$host"; then
        printf '%s\n' "$host"
        return 0
    fi
    resolved="$(python3 -I -c '
import socket, sys
for fam in (socket.AF_INET, socket.AF_INET6):
    try:
        infos = socket.getaddrinfo(sys.argv[1], None, fam, socket.SOCK_DGRAM)
    except OSError:
        continue
    if infos:
        print(infos[0][4][0])
        sys.exit(0)
sys.exit(1)
' "$host" 2>/dev/null || true)"
    if [ -z "$resolved" ] || ! is_numeric_ip "$resolved"; then
        fx_die "cannot resolve a numeric VM IP from VPNRS_VM='$VPNRS_VM'; set VPNRS_VM_PEER_IP"
    fi
    printf '%s\n' "$resolved"
}

format_endpoint() {
    case "$1" in
        *:*) printf '[%s]:%s' "$1" "$2" ;;
        *)   printf '%s:%s' "$1" "$2" ;;
    esac
}

# Docker -p value publishing a container port on a Docker-assigned VM port: publish_spec <vm-ip> <port/proto>.
publish_spec() {
    case "$1" in
        *:*) printf '[%s]::%s' "$1" "$2" ;;
        *)   printf '%s::%s' "$1" "$2" ;;
    esac
}

# Prints the VM port Docker assigned to a container port: published_port <container> <port/proto>.
published_port() {
    local out port
    out="$(vm "docker port '$1' '$2'")" || fx_die "cannot query the published port of $1"
    port="$(printf '%s\n' "$out" | head -n1 | awk -F: '{ print $NF }')"
    case "$port" in
        ''|*[!0-9]*) fx_die "cannot parse the published port from '${out}'" ;;
    esac
    printf '%s\n' "$port"
}

# Copies a local file into a container without a bind mount, under umask 077.
feed_file() {
    local cname="$1" src="$2" dst="$3"
    vm "docker exec -i '${cname}' sh -c 'umask 077; mkdir -p \"\$(dirname ${dst})\"; cat > ${dst}'" < "$src" \
        || fx_die "cannot copy $(basename "$src") into ${cname}"
}

# Installs Debian packages inside a container (no recommends; list everything needed).
apt_install() {
    local cname="$1"
    shift
    vm "docker exec '${cname}' sh -c 'apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $* >/dev/null 2>&1'" \
        || fx_die "package install ($*) failed inside ${cname}"
}

# Fails if a docker network or any container of the given names, or anything with
# RUN_LABEL, already exists: check_no_conflicts <network> <container>...
check_no_conflicts() {
    local net="$1"
    shift
    vm "
        set -eu
        if docker network inspect '${net}' >/dev/null 2>&1; then
            echo 'conflict: docker network ${net} already exists' >&2; exit 1
        fi
        for cname in $*; do
            if docker container inspect \"\$cname\" >/dev/null 2>&1; then
                echo \"conflict: docker container \$cname already exists\" >&2; exit 1
            fi
        done
        if [ -n \"\$(docker ps -a -q --filter 'label=${RUN_LABEL}')\" ] || [ -n \"\$(docker network ls -q --filter 'label=${RUN_LABEL}')\" ]; then
            echo 'conflict: resources with label ${RUN_LABEL} already exist' >&2; exit 1
        fi
    " || fx_die "resource name/label conflict detected; refusing to touch resources this run does not own"
}

# Removes every container and network carrying RUN_LABEL; returns non-zero if any remain.
# Sets REMAINING_CONTAINERS and REMAINING_NETWORKS for the caller's cleanup report.
remove_labelled_resources() {
    local rc=0 rem_c rem_n
    vm "
        set -eu
        cids=\$(docker ps -a -q --filter 'label=${RUN_LABEL}')
        if [ -n \"\$cids\" ]; then docker rm -f \$cids >/dev/null; fi
        nids=\$(docker network ls -q --filter 'label=${RUN_LABEL}')
        if [ -n \"\$nids\" ]; then docker network rm \$nids >/dev/null; fi
    " || rc=1
    rem_c="$(vm "docker ps -a --format '{{.Names}}' --filter 'label=${RUN_LABEL}'" 2>/dev/null || echo CHECK_FAILED)"
    rem_n="$(vm "docker network ls --format '{{.Name}}' --filter 'label=${RUN_LABEL}'" 2>/dev/null || echo CHECK_FAILED)"
    # shellcheck disable=SC2034 # read by the sourcing script
    REMAINING_CONTAINERS="${rem_c:-none}"
    # shellcheck disable=SC2034 # read by the sourcing script
    REMAINING_NETWORKS="${rem_n:-none}"
    if [ -n "$rem_c" ] || [ -n "$rem_n" ]; then
        echo "${FX_TAG}: labelled resources remain (containers='${rem_c}', networks='${rem_n}')" >&2
        rc=1
    fi
    return "$rc"
}

# Fails if any fixed string listed in the given files (one per line, blank lines
# ignored) appears in a tracked or untracked, non-ignored file outside the allowed
# paths: check_tree_for_values <values-file> [allowed-path...]
check_tree_for_values() {
    local values="$1"
    shift
    [ -s "$values" ] || return 0
    local excludes=() p rc=0
    for p in "$@"; do
        excludes+=(":(exclude)$p")
    done
    git -C "$REPO_ROOT" grep --untracked -q -F -f <(grep -v '^[[:space:]]*$' "$values") -- . "${excludes[@]}" || rc=$?
    case "$rc" in
        1) return 0 ;;
        0)
            echo "${FX_TAG}: run secret values (from $(basename "$values")) found in these files:" >&2
            git -C "$REPO_ROOT" grep --untracked -l -F -f <(grep -v '^[[:space:]]*$' "$values") -- . "${excludes[@]}" >&2 || true
            return 1
            ;;
        *) echo "${FX_TAG}: leak check could not run (git grep exit $rc)" >&2; return 1 ;;
    esac
}

# Polls a file inside a container for an extended regex: wait_for_log <container> <file> <regex> <tries>.
wait_for_log() {
    vm "i=0; while [ \$i -lt $4 ]; do
            if docker exec '$1' grep -qE '$3' '$2' 2>/dev/null; then exit 0; fi
            i=\$((i + 1)); sleep 0.2
        done; exit 1"
}

# Verifies that a cargo test log executed and passed exactly one test under its exact name.
verify_exact_test_log() {
    local log_file="$1" expected_name="$2"
    [ -f "$log_file" ] || { echo "${FX_TAG}: missing test log $log_file" >&2; return 1; }
    python3 -I -c '
import re, sys

log_path, expected = sys.argv[1], sys.argv[2]
with open(log_path, "r", encoding="utf-8", errors="replace") as f:
    lines = [line.rstrip("\r\n") for line in f]

if lines.count("running 1 test") != 1:
    sys.exit(f"expected exactly one \"running 1 test\" line in {log_path}")

prefix = f"test {expected} ... "
test_lines = [line for line in lines if re.match(r"^test \S+ \.\.\. ", line)]
if len(test_lines) != 1 or not test_lines[0].startswith(prefix):
    sys.exit(f"expected single test line for {expected!r} in {log_path}, saw {test_lines!r}")

summaries = [line for line in lines if re.match(r"^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;", line)]
if len(summaries) != 1:
    sys.exit(f"expected exact passing summary (1 passed; 0 failed; 0 ignored) in {log_path}")
' "$log_file" "$expected_name"
}

# Runs one exact ignored Cargo test: run_exact_live_test <log> <package> <extra args> <test name>.
run_exact_live_test() {
    local log_file="$1" pkg="$2" args="$3" expected_name="$4"
    # --leak-audit: the marked live test runs under strace and the shared leak rules.
    if [ -n "${LEAK_AUDIT_TEST:-}" ] && [ "$expected_name" = "$LEAK_AUDIT_TEST" ]; then
        VPNRS_LEAK_DIR="$RUN_DIR/leak" CARGO="$CARGO_BIN" "$REPO_ROOT/scripts/leak/audit.sh" \
            --live "$log_file" "$pkg" "$args" "$expected_name" || return 1
        verify_exact_test_log "$log_file" "$expected_name"
        return
    fi
    local extra=() rc=0
    [ -n "$args" ] && read -r -a extra <<< "$args"
    "$CARGO_BIN" test -p "$pkg" "${extra[@]}" \
        -- --ignored --exact --nocapture --test-threads=1 "$expected_name" \
        2>&1 | tee "$log_file" || rc=${PIPESTATUS[0]}
    if [ "$rc" -ne 0 ]; then
        echo "${FX_TAG}: cargo test exited with $rc for $expected_name" >&2
        return "$rc"
    fi
    verify_exact_test_log "$log_file" "$expected_name"
}

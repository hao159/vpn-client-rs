#!/usr/bin/env bash
# The vpn-client CLI against a running lab fixture, as a user runs it, then the daemon
# leak audit on the same profile. run-m2.sh cli and run-m3.sh cli call it with the
# fixture's exports in the environment; it creates no VM resource of its own.
#
# usage: cli-live.sh <openvpn|ipsec> <work-dir>
#   openvpn  (the m2 auth or auth-only variant) writes a .ovpn whose auth-user-pass file holds the
#            run's username and password, and converts it with `vpn-client profiles
#            import`: the profile must get the username and never the password
#   ipsec    (the m3 lab fixture) writes a TOML profile without a password_file
# Then, through a daemon in a private runtime directory:
#   1. connect on a pseudo-terminal (cli-pty.py), typing the password into the one
#      prompt, which must carry the `[vpn-client <profile> → <server>]` prefix;
#   2. status --json: one session, connected, with the profile's protocol;
#   3. proxy: a TCP echo through the tunnel, then the session stays connected;
#   4. disconnect, and status lists no session;
#   5. the password is in no command output, profile file or daemon log;
#   6. audit.sh --daemon on a copy of the profile with a password_file, then the negative
#      control: a copy whose server is a host name must fail the checker.
# Secrets (the keys, the profile's password file, the .ovpn's auth file) live under
# <work-dir>/secret and are deleted on exit; logs and traces stay in <work-dir>.
#
# Environment: the fixture's VPNRS_OVPN_* or VPNRS_IPSEC_* exports; CARGO; CLI_SUMMARY
# (a file the result lines are appended to, default <work-dir>/summary.txt).
set -euo pipefail
# Profiles and their files must be owner-only, as the profile loader requires.
umask 077

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(git -C "$here" rev-parse --show-toplevel)"
CARGO_BIN="${CARGO:-$(command -v cargo 2>/dev/null || echo "$HOME/.cargo/bin/cargo")}"

die() {
    echo "cli-live: $*" >&2
    exit 1
}

[ $# -eq 2 ] || die "usage: cli-live.sh <openvpn|ipsec> <work-dir>"
protocol="$1"
work="$2"
case "$protocol" in
    openvpn)
        : "${VPNRS_OVPN_REMOTE:?} ${VPNRS_OVPN_CA:?}"
        if [ "${VPNRS_OVPN_VARIANT:-}" != auth-only ]; then
            : "${VPNRS_OVPN_CERT:?} ${VPNRS_OVPN_KEY:?}"
        fi
        : "${VPNRS_OVPN_AUTH_FILE:?the auth variant writes it} ${VPNRS_OVPN_SERVER_NAME:?}"
        server="$VPNRS_OVPN_REMOTE"
        pw_file="$VPNRS_OVPN_AUTH_FILE"
        pw_line=2
        echo_addr="10.208.0.1:7"
        port=15018
        ;;
    ipsec)
        : "${VPNRS_IPSEC_GATEWAY:?} ${VPNRS_IPSEC_CA:?} ${VPNRS_IPSEC_GATEWAY_ID:?}"
        : "${VPNRS_IPSEC_EAP_ID:?} ${VPNRS_IPSEC_PASSWORD_FILE:?}"
        server="$VPNRS_IPSEC_GATEWAY"
        pw_file="$VPNRS_IPSEC_PASSWORD_FILE"
        pw_line=1
        echo_addr="10.209.0.1:7"
        port=15019
        ;;
    *) die "usage: cli-live.sh <openvpn|ipsec> <work-dir>" ;;
esac
[ ! -e "$work" ] || die "$work already exists; refusing to reuse it"
if ss -ltnH "sport = :$port" 2>/dev/null | grep -q .; then
    die "127.0.0.1:$port is in use; stop its owner (ss -ltnp 'sport = :$port') and rerun"
fi

name="lab-$protocol"
secret="$work/secret"
profiles="$secret/profiles"
logs="$work/logs"
mkdir -p "$profiles" "$logs"
chmod 700 "$work" "$secret" "$profiles"
SUMMARY="${CLI_SUMMARY:-$work/summary.txt}"
note() { echo "cli-$protocol: $*" | tee -a "$SUMMARY"; }

# The password, for the leak checks below; never printed.
password="$(sed -n "${pw_line}p" "$pw_file")"
[ -n "$password" ] || die "$pw_file has no password on line $pw_line"
# Fails if a file under the given paths holds the password.
no_password_in() {
    if grep -rqF -- "$password" "$@"; then
        die "the password was found in $(grep -rlF -- "$password" "$@" | tr '\n' ' ')"
    fi
}

exe="$( (cd "$REPO_ROOT" && "$CARGO_BIN" build -q -p vpn-cli --message-format=json) | python3 -I -c '
import json, sys
exes = [m["executable"] for m in map(json.loads, filter(str.strip, sys.stdin))
        if m.get("reason") == "compiler-artifact" and m.get("executable")
        and m["target"]["name"] == "vpn-client"]
if len(exes) != 1:
    sys.exit(f"expected one vpn-client binary, found {exes}")
print(exes[0])
')" || die "build failed for vpn-cli"

# A short private runtime directory: a Unix socket path must stay under 108 bytes.
rt="$(mktemp -d "${TMPDIR:-/tmp}/vpnrs-cli.XXXXXX")"
export VPNRS_RUNTIME_DIR="$rt"
ppid=""
cleanup() {
    local rc=$?
    trap - EXIT INT TERM HUP
    set +e
    [ -n "$ppid" ] && kill -INT "$ppid" 2>/dev/null && wait "$ppid" 2>/dev/null
    "$exe" disconnect --all --stop >/dev/null 2>&1
    rm -rf "$rt" "$secret"
    [ ! -e "$secret" ] || { echo "cli-live: could not delete $secret" >&2; rc=1; }
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

cli() { "$exe" --profiles-dir "$profiles" "$@"; }

# Checks a `status --json` document: no session, or one connected session of $name
# with $protocol and no last error.
check_status() {
    python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
want, name, protocol = sys.argv[2], sys.argv[3], sys.argv[4]
assert doc["schema_version"] == 1, doc
sessions = doc["sessions"]
if want == "none":
    if sessions:
        sys.exit(f"expected no session, got {sessions}")
    print("no session")
    sys.exit(0)
if len(sessions) != 1:
    sys.exit(f"expected one session, got {sessions}")
s = sessions[0]
got = (s["profile"], s["state"], s["protocol"], s["last_error"])
want = (name, "connected", protocol, None)
if got != want:
    sys.exit(f"status shows {got}, want {want}")
print("%s %s protocol=%s session=%s up=%ss" % (*got[:3], s["session_id"], s["uptime_s"]))
' "$@"
}

# The profile, as a user would make it.
case "$protocol" in
    openvpn)
        ovpn="$secret/ovpn"
        mkdir -m 700 "$ovpn"
        cp "$VPNRS_OVPN_CA" "$ovpn/ca.crt"
        if [ "${VPNRS_OVPN_VARIANT:-}" != auth-only ]; then
            cp "$VPNRS_OVPN_CERT" "$ovpn/client.crt"
            install -m 600 "$VPNRS_OVPN_KEY" "$ovpn/client.key"
        fi
        # Username and password, as many .ovpn bundles ship them: the import must take
        # only the username.
        install -m 600 "$pw_file" "$ovpn/auth.txt"
        cat > "$ovpn/lab.ovpn" <<EOF
client
dev tun
proto udp
remote ${VPNRS_OVPN_REMOTE%:*} ${VPNRS_OVPN_REMOTE##*:}
nobind
ca ca.crt
remote-cert-tls server
verify-x509-name ${VPNRS_OVPN_SERVER_NAME} name
data-ciphers AES-256-GCM
auth-user-pass auth.txt
keepalive 10 60
explicit-exit-notify 1
verb 3
EOF
        if [ "${VPNRS_OVPN_VARIANT:-}" != auth-only ]; then
            printf 'cert client.crt\nkey client.key\n' >> "$ovpn/lab.ovpn"
        fi
        "$exe" profiles import "$ovpn/lab.ovpn" --name "$name" --profiles-dir "$profiles" \
            >"$logs/import.out" 2>"$logs/import.err" \
            || { cat "$logs/import.err" >&2; die "profiles import failed"; }
        [ "$(cat "$logs/import.out")" = "$profiles/$name.toml" ] \
            || die "import printed '$(cat "$logs/import.out")', not the profile path"
        grep -q "^username = \"$(sed -n 1p "$pw_file")\"$" "$profiles/$name.toml" \
            || die "the imported profile does not carry the auth file's username"
        ! grep -q password_file "$profiles/$name.toml" || die "the imported profile has a password_file"
        if [ "${VPNRS_OVPN_VARIANT:-}" = auth-only ]; then
            ! grep -Eq '^(cert_file|key_file) =' "$profiles/$name.toml" || die "unexpected client identity"
        fi
        no_password_in "$profiles" "$logs"
        note "import: PASS ($(grep -c . "$logs/import.err") stderr lines; username kept, password not copied; files: $(cd "$profiles" && ls | tr '\n' ' '))"
        ;;
    ipsec)
        cp "$VPNRS_IPSEC_CA" "$profiles/$name.ca.crt"
        cat > "$profiles/$name.toml" <<EOF
protocol = "ipsec"

[ipsec]
gateway = "${VPNRS_IPSEC_GATEWAY}"
gateway_id = "${VPNRS_IPSEC_GATEWAY_ID}"
ca_file = "$name.ca.crt"
eap_identity = "${VPNRS_IPSEC_EAP_ID}"
EOF
        note "profile: TOML without password_file"
        ;;
esac
cp "$profiles/$name.toml" "$logs/$name.toml"

# 1. connect, answering the relayed prompt on a terminal.
python3 -I "$here/cli-pty.py" "$pw_file" "$pw_line" "[vpn-client $name → $server]" \
    "$logs/connect.txt" -- "$exe" --profiles-dir "$profiles" connect --profile "$name" \
    >"$logs/connect.out" 2>&1 || { cat "$logs/connect.out" >&2; die "connect failed"; }
grep -q "connected $name session-" "$logs/connect.txt" || die "connect printed no session"
note "connect: PASS ($(grep -o 'answered one prompt: .*' "$logs/connect.out"); $(grep -o "connected $name session-[0-9]*" "$logs/connect.txt"))"

# 2. status --json.
cli status --json >"$logs/status-connected.json"
note "status: PASS ($(check_status "$logs/status-connected.json" one "$name" "$protocol"))"

# 3. proxy to the TCP echo behind the server. Not through the cli function: $! must be
# the proxy itself, not a subshell that ignores SIGINT as a background job.
"$exe" --profiles-dir "$profiles" proxy --profile "$name" --listen "127.0.0.1:$port" \
    --remote "$echo_addr" >"$logs/proxy.out" 2>"$logs/proxy.err" &
ppid=$!
for _ in $(seq 100); do
    grep -qs 'listening on' "$logs/proxy.out" "$logs/proxy.err" && break
    sleep 0.1
done
grep -qs 'listening on' "$logs/proxy.out" "$logs/proxy.err" || die "proxy did not listen"
line="vpnrs-cli-$protocol-$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
python3 -I -c '
import socket, sys
port, line = int(sys.argv[1]), sys.argv[2].encode() + b"\n"
with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
    s.sendall(line)
    got = b""
    while not got.endswith(b"\n"):
        chunk = s.recv(256)
        if not chunk:
            break
        got += chunk
if got != line:
    sys.exit(f"echo returned {got!r}, sent {line!r}")
' "$port" "$line" || die "proxy echo failed"
kill -INT "$ppid"
wait "$ppid" || true
ppid=""
cli status --json >"$logs/status-after-proxy.json"
note "proxy: PASS (TCP echo of ${#line} bytes through 127.0.0.1:$port to $echo_addr; then $(check_status "$logs/status-after-proxy.json" one "$name" "$protocol"))"

# 4. disconnect.
cli disconnect --profile "$name" >"$logs/disconnect.out" 2>&1 || die "disconnect failed"
grep -qx "disconnected $name" "$logs/disconnect.out" || die "disconnect printed '$(cat "$logs/disconnect.out")'"
cli status --json >"$logs/status-disconnected.json"
note "disconnect: PASS ($(check_status "$logs/status-disconnected.json" none "$name" "$protocol"))"

# 5. no password in any output, the profile or the daemon log.
cli disconnect --all --stop >/dev/null 2>&1 || die "the daemon did not stop"
cp "$rt/daemon.log" "$logs/daemon.log"
no_password_in "$logs" "$profiles"
note "secrets: PASS (the password is in no command output, transcript, status, profile file or the daemon log)"

# 6. the daemon leak audit, with a password file so no terminal is needed.
audit="$name-audit"
install -m 600 /dev/null "$profiles/$audit.pass"
printf '%s\n' "$password" > "$profiles/$audit.pass"
section='\[openvpn.user_auth\]'
[ "$protocol" = ipsec ] && section='\[ipsec\]'
sed "/^$section\$/a password_file = \"$audit.pass\"" "$profiles/$name.toml" > "$profiles/$audit.toml"
grep -q "password_file = \"$audit.pass\"" "$profiles/$audit.toml" || die "no password_file in $audit.toml"
VPNRS_LEAK_DIR="$work/leak" CARGO="$CARGO_BIN" "$REPO_ROOT/scripts/leak/audit.sh" \
    --daemon "$profiles" "$audit" "$echo_addr" >"$logs/audit.txt" 2>&1 \
    || { cat "$logs/audit.txt" >&2; die "daemon leak audit failed"; }
note "daemon-audit: PASS ($(grep -E '^(status:|trace clean)' "$logs/audit.txt" | tr '\n' ' '))"

# The negative control: the same profile with a host name as its server.
control="$name-control"
sed -E "s/\"${server%:*}:/\"vpnrs-leak-control.invalid:/" "$profiles/$audit.toml" > "$profiles/$control.toml"
grep -q 'vpnrs-leak-control.invalid:' "$profiles/$control.toml" || die "no host name in $control.toml"
VPNRS_LEAK_DIR="$work/leak" CARGO="$CARGO_BIN" "$REPO_ROOT/scripts/leak/audit.sh" \
    --daemon "$profiles" "$control" "$echo_addr" --expect-leak >"$logs/audit-control.txt" 2>&1 \
    || { cat "$logs/audit-control.txt" >&2; die "the negative control was not caught"; }
note "daemon-audit-control: PASS ($(grep -o 'caught daemon hostname endpoint: .*' "$logs/audit-control.txt"))"
no_password_in "$logs" "$work/leak"
note "all steps: PASS"

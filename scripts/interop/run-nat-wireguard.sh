#!/usr/bin/env bash
# WireGuard through a real address translator, then across a change of the translation.
#
# Opt-in ONLY on a disposable native Linux Docker runner (VPNRS_DISPOSABLE_DOCKER=1),
# as a non-root user of a rootful daemon; no VM, SSH or published port. A wireguard-go
# netstack peer listens on a run-owned WAN bridge. The client test (live_nat_rebinding)
# runs unprivileged in a container on an internal LAN bridge whose only route out is a
# router that masquerades it (nat-lib.sh). Requires a zero exit and, in summary.txt:
#
#   1. the peer's first datagram comes from the router's WAN address and a port in
#      the first range, which the router's table maps to the client's only UDP socket;
#   2. after the router moves to a second address and port range and drops its UDP
#      translations, the same socket's next datagram reaches the peer from the new
#      address and port, the peer roams to it, and the original TCP stream and a new
#      one echo with no reconnect.
#
# Everything the run creates carries its label and is removed on exit; the host's
# network snapshot must match before and after. Keys stay in the run directory and are
# deleted on exit; logs never contain them.
set -euo pipefail
umask 077

here="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(git rev-parse --show-toplevel)"
FX_TAG="run-nat-wireguard"
CARGO_BIN="${CARGO:-$(command -v cargo 2>/dev/null || echo "$HOME/.cargo/bin/cargo")}"
source "$here/lib-fixture.sh"
source "$here/nat-lib.sh"

fx_refuse_root
[ "${VPNRS_DISPOSABLE_DOCKER:-}" = 1 ] || fx_die "needs VPNRS_DISPOSABLE_DOCKER=1 on a disposable local Linux Docker lab"
[ "$(uname -s)" = Linux ] && [ -S /var/run/docker.sock ] || fx_die "needs native Linux and a local Docker socket"
unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
export DOCKER_HOST=unix:///var/run/docker.sock
vm() { sh -c "$1"; }

# The same pinned image as m3-fixture.sh.
IMAGE="debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
PEER_PORT=51820
TEST_NAME=live_nat_rebinding
RUN_ID="natwg-$(date -u +%Y%m%d%H%M%S)-$$-$(fx_rand_hex 4)"
fx_check_run_id "$RUN_ID"
RUN_LABEL="vpnrs.nat.run=${RUN_ID}"
WAN="vpnrs-nat-${RUN_ID}-wan"
LAN="vpnrs-nat-${RUN_ID}-lan"
ROUTER="vpnrs-nat-${RUN_ID}-router"
PEER="vpnrs-nat-${RUN_ID}-peer"
CLIENT="vpnrs-nat-${RUN_ID}-client"
RUN_DIR="$REPO_ROOT/target/interop-nat/$RUN_ID"
SHARE="$RUN_DIR/share"
SUMMARY="$RUN_DIR/summary.txt"
USER_SPEC="$(id -u):$(id -g)"

mkdir -p "$REPO_ROOT/target/interop-nat"
[ ! -e "$RUN_DIR" ] || fx_die "run directory $RUN_DIR already exists"
mkdir -p "$SHARE/barrier"
chmod 700 "$RUN_DIR" "$SHARE"
: > "$SUMMARY"

note() { echo "$*" | tee -a "$SUMMARY"; }

armed=0
before_taken=0
test_pid=""
cleanup() {
    local rc=$? down_rc=0 snap_rc=0
    trap - EXIT INT TERM HUP
    set +e
    if [ -n "$test_pid" ]; then
        kill "$test_pid" 2>/dev/null
        wait "$test_pid" 2>/dev/null
    fi
    if [ "$armed" = 1 ]; then
        remove_labelled_resources || down_rc=1
        # The client's private key and the peer's state never outlive the run.
        rm -rf -- "$SHARE/profiles" || down_rc=1
        if [ "$down_rc" = 0 ]; then note "teardown: PASS"; else note "teardown: FAILED"; fi
    fi
    if [ "$before_taken" = 1 ]; then
        if "$here/host-snapshot.sh" "$RUN_DIR/after.txt" && diff -u "$RUN_DIR/before.txt" "$RUN_DIR/after.txt" > "$RUN_DIR/snapshot.diff"; then
            note "host-snapshot: PASS"
        else
            note "host-snapshot: FAILED (see $RUN_DIR/snapshot.diff)"
            snap_rc=1
        fi
    fi
    if [ "$rc" -ne 0 ] || [ "$down_rc" -ne 0 ] || [ "$snap_rc" -ne 0 ]; then
        echo "${FX_TAG}: failed (exit ${rc}, teardown ${down_rc}, snapshot ${snap_rc}; logs: ${RUN_DIR})" >&2
        [ "$rc" -ne 0 ] || rc=1
        exit "$rc"
    fi
    echo "${FX_TAG}: PASS (run ${RUN_ID}; logs: ${RUN_DIR})"
    exit 0
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

cd "$REPO_ROOT"
command -v go >/dev/null || fx_die "needs Go for the netstack peer"
(cd "$here/netstack-peer" && CGO_ENABLED=0 go build -mod=readonly -trimpath -o "$RUN_DIR/peer" .)
TEST_BIN="$("$CARGO_BIN" test --locked -p vpn-client-rs --test live_wireguard --no-run --message-format=json \
    | python3 -I -c '
import json, sys
bins = {m["executable"] for m in map(json.loads, sys.stdin)
        if m.get("reason") == "compiler-artifact" and m.get("executable") and m["profile"]["test"]}
if len(bins) != 1:
    sys.exit(f"expected exactly one test executable, got {sorted(bins)}")
print(bins.pop())
')" || fx_die "cannot build the live_wireguard test binary"

"$here/host-snapshot.sh" "$RUN_DIR/before.txt"
before_taken=1
check_no_conflicts "$WAN" "$ROUTER" "$PEER" "$CLIENT"
armed=1

vm "docker network create --driver bridge --label vpnrs.nat=1 --label '${RUN_LABEL}' --label vpnrs.nat.role=wan '${WAN}' >/dev/null" \
    || fx_die "cannot create the WAN bridge"
docker run -d --name "$PEER" --label vpnrs.nat=1 --label "$RUN_LABEL" --label vpnrs.nat.role=peer \
    --network "$WAN" --user "$USER_SPEC" --cap-drop ALL \
    -v "$RUN_DIR/peer:/opt/vpnrs/peer:ro" -v "$SHARE:/lab" "$IMAGE" sleep infinity >/dev/null \
    || fx_die "cannot start the peer container"
peer_ip="$(nat_ip "$PEER" "$WAN")"
docker exec -d "$PEER" sh -c "exec /opt/vpnrs/peer -listen ${peer_ip}:${PEER_PORT} -profile-dir /lab/profiles -status-file /lab/handshake > /lab/peer.log 2>&1" \
    || fx_die "cannot start the netstack peer"
for _ in $(seq 100); do
    grep -qx READY "$SHARE/peer.log" 2>/dev/null && break
    sleep 0.1
done
grep -qx READY "$SHARE/peer.log" || { cat "$SHARE/peer.log" >&2; fx_die "the peer did not start"; }
grep -Fxq "endpoint = \"${peer_ip}:${PEER_PORT}\"" "$SHARE/profiles/desktop.toml" \
    || fx_die "the client profile does not name the peer's WAN address"

nat_router_up "$WAN" "$LAN" "$ROUTER" vpnrs.nat "$RUN_LABEL"
note "router: masquerades LAN ${NAT_LAN_SUBNET} as ${NAT_ROUTER_WAN} (UDP ports ${NAT_FIRST_PORTS}); peer ${peer_ip}:${PEER_PORT} on WAN ${NAT_WAN_SUBNET}"

docker run -d --name "$CLIENT" --label vpnrs.nat=1 --label "$RUN_LABEL" --label vpnrs.nat.role=client \
    --network "$WAN" --cap-add NET_ADMIN \
    -v "$TEST_BIN:/opt/vpnrs/live-test:ro" -v "$SHARE:/lab" "$IMAGE" sleep infinity >/dev/null \
    || fx_die "cannot start the client container"
apt_install "$CLIENT" iproute2
nat_attach "$CLIENT" "$WAN" "$LAN" "$peer_ip"
client_ip="$(nat_ip "$CLIENT" "$LAN")"
[ "$(docker exec --user "$USER_SPEC" "$CLIENT" awk '/^CapEff:/ { print $2 }' /proc/self/status)" = 0000000000000000 ] \
    || fx_die "the client would run with capabilities"
note "client: ${client_ip} on internal LAN, route to WAN only via ${NAT_ROUTER_LAN}, no capabilities"

docker exec --user "$USER_SPEC" -e VPNRS_LIVE_PROFILE_DIR=/lab/profiles -e VPNRS_LIVE_PROFILE=desktop \
    -e VPNRS_NAT_BARRIER_DIR=/lab/barrier "$CLIENT" \
    /opt/vpnrs/live-test --ignored --exact --nocapture --test-threads=1 "$TEST_NAME" \
    > "$RUN_DIR/test.log" 2>&1 &
test_pid=$!

# Waits for a barrier file the test writes, failing early if the test exits first.
wait_barrier() {
    local i
    for ((i = 0; i < $2 * 10; i++)); do
        [ -e "$SHARE/barrier/$1" ] && return 0
        kill -0 "$test_pid" 2>/dev/null || { tail -n 30 "$RUN_DIR/test.log" >&2; fx_die "the test exited before '$1'"; }
        sleep 0.1
    done
    tail -n 30 "$RUN_DIR/test.log" >&2
    fx_die "the test did not reach '$1' within $2 s"
}

# Checks one phase: the client's only UDP socket, the router's single translation of it
# and the peer's view of its source. observe <phase> <outside-ip> <first-port> <last-port>
# <peer-log-pattern>; prints the socket's local port and inode as <port>/<inode>.
observe() {
    local udp mappings
    udp="$(docker exec "$CLIENT" cat /proc/net/udp)" || fx_die "cannot read the client's UDP table"
    mappings="$(nat_mappings "$ROUTER")" || fx_die "cannot read the router's translations"
    python3 -I -c '
import re, sys
phase, client, peer, peer_port, outside, first, last, log_pattern, udp, mappings, peer_log, summary = sys.argv[1:]
with open(peer_log, encoding="utf-8", errors="replace") as f:
    peer_log = f.read()

def endpoint(raw):
    addr, port = raw.split(":")
    return ".".join(str(b) for b in bytes.fromhex(addr)[::-1]), int(port, 16)

# Docker'"'"'s embedded resolver listens on 127.0.0.11 in every user-defined network.
sockets = [(endpoint(f[1]), endpoint(f[2]), f[9]) for f in map(str.split, udp.splitlines()[1:]) if f]
sockets = [s for s in sockets if not s[0][0].startswith("127.")]
if len(sockets) != 1 or sockets[0][1] != (peer, int(peer_port)):
    sys.exit(f"{phase}: expected one client UDP socket connected to the peer, got {sockets}")
(_, local_port), _, inode = sockets[0]
rows = [r.split() for r in mappings.splitlines()]
own = [r for r in rows if len(r) == 6 and r[0] == client and r[2] == peer and r[3] == peer_port]
if len(own) != 1:
    sys.exit(f"{phase}: expected one translation of {client} to {peer}:{peer_port}, got {len(own)}")
_, sport, _, _, out_ip, out_port = own[0]
if int(sport) != local_port or out_ip != outside or not int(first) <= int(out_port) <= int(last):
    sys.exit(f"{phase}: router maps {client}:{sport} to {out_ip}:{out_port}; want socket port "
             f"{local_port} as {outside}:{first}-{last}")
seen = re.findall(log_pattern + r" ([\d.]+:\d+)$", peer_log, re.MULTILINE)
if seen != [f"{out_ip}:{out_port}"]:
    sys.exit(f"{phase}: the peer logged {seen}, want exactly {out_ip}:{out_port}")
line = (f"{phase}: socket {client}:{local_port} -> router {out_ip}:{out_port} -> "
        f"peer {peer}:{peer_port}; peer saw {out_ip}:{out_port}")
print(line, file=sys.stderr)
with open(summary, "a", encoding="utf-8") as f:
    print(line, file=f)
print(f"{local_port}/{inode}")
' "$1" "$client_ip" "$peer_ip" "$PEER_PORT" "$2" "$3" "$4" "$5" "$udp" "$mappings" "$SHARE/peer.log" "$SUMMARY"
}

wait_barrier ready 90
# The peer records its first handshake on a 100 ms poll, which can trail the first echo.
for _ in $(seq 50); do
    grep -Fxq 'HANDSHAKE ok' "$SHARE/handshake" 2>/dev/null && break
    sleep 0.1
done
grep -Fxq 'HANDSHAKE ok' "$SHARE/handshake" || fx_die "the peer recorded no handshake"
first_socket="$(observe before "$NAT_ROUTER_WAN" "${NAT_FIRST_PORTS%-*}" "${NAT_FIRST_PORTS#*-}" 'first datagram from')"

nat_rebind "$ROUTER"
note "rebind: router now translates UDP to ${NAT_ROUTER_WAN2} (ports ${NAT_REBOUND_PORTS}); old translations deleted"
: > "$SHARE/barrier/rebound"
wait_barrier echoed 90
second_socket="$(observe after "$NAT_ROUTER_WAN2" "${NAT_REBOUND_PORTS%-*}" "${NAT_REBOUND_PORTS#*-}" 'datagram source changed to')"
[ "$first_socket" = "$second_socket" ] || fx_die "the client's UDP socket changed (${first_socket} -> ${second_socket})"
note "same-socket: PASS (client port ${first_socket%/*}, same inode, before and after; only the translation moved)"

: > "$SHARE/barrier/release"
rc=0
wait "$test_pid" || rc=$?
test_pid=""
[ "$rc" -eq 0 ] || { tail -n 40 "$RUN_DIR/test.log" >&2; fx_die "the test exited with ${rc}"; }
verify_exact_test_log "$RUN_DIR/test.log" "$TEST_NAME" || fx_die "the test log is not one exact pass"
grep -o 'nat rebinding: .*' "$RUN_DIR/test.log" | tee -a "$SUMMARY"
note "PASS WireGuard NAT rebinding"

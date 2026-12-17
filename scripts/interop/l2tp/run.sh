#!/usr/bin/env bash
# Only the disposable guest sees an IPsec kernel, never the runner. No secrets
# are generated until after boot. No logs, guest or binary are uploaded.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../../.."
[[ $# == 1 && "$1" =~ ^--(preflight|guest)$ && $(id -u) != 0 && $(uname -sm) == 'Linux x86_64' ]] || exit 2
work="$(mktemp -d)"
cleanup() {
    local id
    if [[ -s "$work/cid" ]]; then
        id="$(cat "$work/cid")"
        if [[ "$id" =~ ^[a-f0-9]{64}$ ]]; then
            docker_local rm -f "$id" >/dev/null 2>&1 || true
        fi
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
case_name=handshake::transport::socket::stock_checksum_policy
copy_binary() {
    python3 -I -c '
import json, sys, shutil, os
tests = [v["executable"] for v in map(json.loads, sys.stdin)
         if v.get("executable") and v["target"]["name"] == sys.argv[2]]
if len(tests) != 1: raise SystemExit("missing L2TP test executable")
shutil.copyfile(tests[0], sys.argv[1])
os.chmod(sys.argv[1], 0o755)
' "$work/$1" "$2"
}
cargo test --locked --offline --lib -p vpn-ipsec --features l2tp-rekey --no-run --message-format=json |
    copy_binary client vpn_ipsec
cargo test --locked --offline -p vpn-client-rs --no-default-features --features l2tp-lab \
    --test l2tp_lab --no-run --message-format=json | copy_binary consumer l2tp_lab
"$work/consumer" --exact --list --ignored --format terse public_l2tp_lab_session |
    grep -Fx "public_l2tp_lab_session: test"
"$work/consumer" --exact public_l2tp_refuses_ordinary_hosts |
    grep -F 'test result: ok. 1 passed; 0 failed; 0 ignored;'
"$work/client" --exact --list --ignored --format terse "$case_name" | grep -Fx "$case_name: test"
for test in cancelling_a_request_never_admits_ppp_and_requires_the_final_ack \
            connected_socket_carries_protected_control_then_marked_ike_delete \
            protected_udp_socket_mutual_tls_ipcp_udp_tcp_echo_and_stop \
            ppp::ipv4::protected_echo_survives_ipcp_and_does_not_reset_the_parent_deadline \
            ppp::ipv4::silent_peer_stale_replies_and_busy_outbound_cannot_keep_the_child_alive \
            ppp::ipv4::renewal::pfs_rekey_socket_retries_exact_marked_request_and_ignores_stale_esp \
            ppp::ipv4::post_ipcp_echo_budget_and_renegotiation_stay_fail_closed; do
    "$work/client" --exact "handshake::tests::transport_review::control::$test" |
        grep -F 'test result: ok. 1 passed; 0 failed; 0 ignored;'
done
name="handshake::transport::socket::lab::scripted_lns"
"$work/client" --exact --list --ignored --format terse "$name" | grep -Fx "$name: test"
bash -n "$here/init"
if [[ "$1" == --preflight ]]; then
    echo 'Preflight only; guest NOT RUN.'
    exit 0
fi

unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH BUILDX_BUILDER BUILDKIT_HOST
docker_local() { docker --host unix:///var/run/docker.sock "$@"; }
cp "$here"/{Dockerfile,init,strongswan.conf,swanctl.conf,xl2tpd.conf} "$work/"
docker_local build --iidfile "$work/id" "$work"
image="$(cat "$work/id")"
rm -f -- "$work/id"
[[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
bash scripts/interop/host-snapshot.sh "$work/pre"
timeout --kill-after=10s 300s docker --host unix:///var/run/docker.sock run --rm --cidfile "$work/cid" --network none \
    --read-only --security-opt no-new-privileges --cap-drop ALL --user 65534:65534 \
    --pids-limit 64 --memory 2304m --ulimit core=0 --log-driver none --pull=never "$image" \
    | tr -d '\r' | grep -E '^LAB: [A-Za-z0-9 .:+_-]+$' | tee "$work/result"
grep -Fxq 'LAB: passed' "$work/result"
bash scripts/interop/host-snapshot.sh "$work/post"
cmp -s "$work/pre" "$work/post"
echo 'L2TP guest offline, host network unchanged'

#!/usr/bin/env bash
# Manual lab. No remote engines, user-supplied endpoints or credentials.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../../.."
if [[ ! "${1:-}" =~ ^--(preflight|prepare|run)$ ||
      ( $# != 1 && ( $# != 2 || ! "$2" =~ ^--(dual|disjoint|recovery|blackhole)$ ) ) ]]; then
    echo "Usage: bash scripts/interop/ocserv/run.sh --preflight|--prepare|--run [--dual|--disjoint|--recovery|--blackhole]" >&2
    exit 2
fi
if [[ $(id -u) == 0 || $(uname -sm) != 'Linux x86_64' ]]; then
    echo "Run as an unprivileged user on Linux x86-64" >&2
    exit 2
fi
if [[ "$1" != --preflight ]]; then
    if [[ -n ${CI:-} || -n ${GITHUB_ACTIONS:-} ]]; then
        echo "This disposable lab is for manual local use only; refusing CI" >&2
        exit 2
    fi
    if [[ ! -S /var/run/docker.sock || ! -w /var/run/docker.sock ]]; then
        echo "A local Docker Engine socket is required" >&2
        exit 2
    fi
    if [[ "$1" == --run && ! -c /dev/net/tun ]]; then
        echo "The isolated container needs a local /dev/net/tun" >&2
        exit 2
    fi
fi
mode=()
ipv6=(--sysctl net.ipv6.conf.default.disable_ipv6=1)
synthetic=userspace_tcp_udp_dns_and_route_filter_over_verified_tls
if [[ "${2:-}" == --recovery ]]; then
    # IPv4 server; the managed session reconnects through a relay that resets it.
    mode=("$2")
    synthetic=managed_dual_stack_refreshes_cookie_and_never_reuses_retired_udp_sockets
elif [[ "${2:-}" == --blackhole ]]; then
    # IPv4 server; the relay silences the path and only the client's dead-peer
    # timer can notice.
    mode=("$2")
    synthetic=managed_cstp_probes_a_silent_peer_then_stops_when_login_is_declined
elif [[ $# == 2 ]]; then
    mode=("$2")
    ipv6=(--sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0)
    synthetic=dual_stack_ipv6_tcp_dns_and_same_port_udp_enforce_split_policy
    if [[ "$2" == --disjoint ]]; then
        synthetic=disjoint_ipv6_policy_cannot_downgrade_to_ipv4_only
    fi
fi
unset DOCKER_CONTEXT DOCKER_HOST DOCKER_TLS_VERIFY DOCKER_CERT_PATH BUILDX_BUILDER BUILDKIT_HOST
docker_local() { docker --host unix:///var/run/docker.sock "$@"; }
work="$(mktemp -d)"
cid=""
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ -n "$cid" ]]; then
        docker_local rm --force "$cid" >/dev/null || rc=1
        remaining="$(docker_local ps --all --quiet --filter "id=$cid")" || rc=1
        [[ -z "$remaining" ]] || rc=1
    fi
    if [[ -f "$work/before.txt" ]]; then
        if "$here/../host-snapshot.sh" "$work/after.txt" && cmp -s "$work/before.txt" "$work/after.txt"; then
            echo "host-snapshot: PASS"
        else
            echo "host-snapshot: FAILED" >&2
            rc=1
        fi
    fi
    rm -rf -- "$work" || rc=1
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

python3 -I -B "$here/lab.py" --preflight "${mode[@]}"
cargo test --offline --locked -p vpn-client-rs --no-default-features --features anyconnect \
    --test live_ocserv --no-run --message-format=json |
    python3 -I -c '
import json, os, shutil, sys
paths = [item["executable"] for item in map(json.loads, sys.stdin)
         if item["reason"] == "compiler-artifact" and item["target"]["name"] == "live_ocserv"
         and item["executable"]]
if len(paths) != 1:
    sys.exit("expected exactly one live_ocserv executable")
shutil.copyfile(paths[0], sys.argv[1])
os.chmod(sys.argv[1], 0o755)
' "$work/live_ocserv"
[[ "$("$work/live_ocserv" --ignored --list --format terse)" == $'stock_ocserv_blackhole_recovery: test\nstock_ocserv_disjoint_ipv6: test\nstock_ocserv_dual_stack_echo: test\nstock_ocserv_ipv4_echo: test\nstock_ocserv_managed_recovery: test' ]]
if [[ "$1" == --preflight ]]; then
    # One local simulated peer. Reject a renamed, skipped or filtered-out case.
    cargo test --offline --locked -p vpn-client-rs --no-default-features --features anyconnect \
        --test anyconnect_offline -- --exact "$synthetic" \
        --color never | tee "$work/result"
    grep -q '^test result: ok. 1 passed; 0 failed; 0 ignored;' "$work/result"

    echo "Rust stock peer case compiled and listed; live gateway NOT RUN"
    exit 0
fi

# Minimal build context. Install stock packages before creating credentials.
cp "$here/"{Dockerfile,lab.py,ocserv.conf} "$work/"
if [[ "${2:-}" == --blackhole ]]; then
    # A short advertised DPD bounds detection of the silent path to ~10 seconds.
    sed -i 's/^dpd = .*/dpd = 5/' "$work/ocserv.conf"
elif [[ $# == 2 && "$2" != --recovery ]]; then
    # The only DNS resolver is on the IPv6 route. Provide one host lease
    # per family, never a default route; MTU includes the tunnel overhead.
    sed -i -e '/^dns = /d' -e 's/^mtu = .*/mtu = 1460/' \
        -e 's/^dpd = .*/dpd = 5/' "$work/ocserv.conf"
    cat >> "$work/ocserv.conf" <<'CONF'
ipv6-network = fd6e:217:50::/48
ipv6-subnet-prefix = 128
dns = 2001:db8:7::7
route = 2001:db8:7::7/128
CONF
fi
# The fixture child must be able to read its code despite the runner's umask.
chmod 0644 "$work/"{Dockerfile,lab.py,ocserv.conf}
# Tie the cached image to the precise reviewed context, including this binary.
# --run never builds, fetches or falls back to another image.
digest="$(cd "$work" && sha256sum Dockerfile lab.py ocserv.conf live_ocserv | sha256sum)"
tag="vpnrs-ocserv:${digest%% *}"
if [[ "$1" == --prepare ]]; then
    docker_local build --tag "$tag" "$work"
    docker_local image inspect "$tag" >/dev/null
    echo "Local image ready: $tag; live gateway NOT RUN"
    exit 0
fi
image="$(docker_local image inspect --format '{{.Id}}' "$tag")" || {
    echo "No local image for this binary and fixture. Run --prepare first." >&2
    exit 1
}
[[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
# No build after this point. Host snapshots stay private and are discarded
# by the exit trap, including after a failed session.
"$here/../host-snapshot.sh" "$work/before.txt"
# Private namespace: no host mounts, network, port publishing or host routes.
# Only the local server and setup need privileges. No NEWNET/SYS_ADMIN,
# disabled seccomp, privileged mode or host Docker access inside the fixture.
# Enable IPv6 only for the dual-stack fixture, inside this namespace.
cid="$(docker_local create \
    --pull=never --network none --read-only --security-opt=no-new-privileges \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add SETUID --cap-add SETGID \
    --cap-add CHOWN --cap-add KILL --device /dev/net/tun:/dev/net/tun:rw \
    --tmpfs /run:rw,nosuid,nodev,noexec,size=16m,mode=755 \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777 \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 "${ipv6[@]}" \
    --pids-limit 96 --ulimit core=0 --log-driver none "$image" "${mode[@]}")"
timeout --kill-after=10s 110s docker --host unix:///var/run/docker.sock start -a "$cid"
[[ "$(docker_local inspect --format '{{.State.Status}}:{{.State.ExitCode}}' "$cid")" == exited:0 ]]

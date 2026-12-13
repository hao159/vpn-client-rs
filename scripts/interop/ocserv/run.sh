#!/usr/bin/env bash
# Deliberately no VM fallback, environment endpoints, credentials or remote Docker.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../../.."
[[ $(id -u) != 0 && $# == 1 ]] || exit 2
case "$1" in
    --preflight) live=0 ;;
    --run)
        live=1
        [[ "$GITHUB_REPOSITORY" == hao159/vpn-client-rs &&
           "$GITHUB_EVENT_NAME" == push &&
           "$GITHUB_REF" == refs/heads/ci/ocserv-peer-lab &&
           "$RUNNER_ENVIRONMENT" == github-hosted &&
           "$RUNNER_OS" == Linux && "$RUNNER_ARCH" == X64 ]] || exit 2
        [[ -S /var/run/docker.sock && -c /dev/net/tun ]] || {
            echo "Disposable runner requires Docker and TUN" >&2
            exit 1
        }
        ;;
    *) exit 2 ;;
esac

docker_local() { docker --host unix:///var/run/docker.sock "$@"; }
work="$(mktemp -d)"
cid=""
image=""
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ -n "$cid" ]]; then
        docker_local rm --force "$cid" >/dev/null || rc=1
        remaining="$(docker_local ps --all --quiet --filter "id=$cid")" || rc=1
        [[ -z "$remaining" ]] || rc=1
    fi
    if [[ -n "$image" ]]; then
        docker_local image rm "$image" >/dev/null || rc=1
    fi
    rm -rf -- "$work" || rc=1
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

python3 -I -B "$here/lab.py" --preflight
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
[[ "$("$work/live_ocserv" --ignored --list --format terse)" == "stock_ocserv_ipv4_echo: test" ]]
if [[ $live == 0 ]]; then
    echo "Rust stock peer case compiled and listed; live gateway NOT RUN"
    exit 0
fi

# Minimal build context. Install stock packages before creating credentials.
cp "$here/"{Dockerfile,lab.py,ocserv.conf} "$work/"
# The fixture child must be able to read its code despite the runner's umask.
chmod 0644 "$work/"{Dockerfile,lab.py,ocserv.conf}
tag="vpnrs-ocserv:$(openssl rand -hex 12)"
docker_local build --tag "$tag" "$work"
image="$tag"
# Private namespace: no host mounts, network, port publishing or host routes.
# Only the local server and setup need privileges. No NEWNET/SYS_ADMIN,
# disabled seccomp, privileged mode or host Docker access inside the fixture.
# The server and negotiated lease are IPv4-only. Prevent the kernel from
# enabling automatic IPv6 traffic on the newly created TUN in THIS isolated
# namespace. The real CSTP parser still rejects unnegotiated IPv6 records.
cid="$(docker_local create \
    --network none --read-only --security-opt=no-new-privileges \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add SETUID --cap-add SETGID \
    --cap-add CHOWN --cap-add KILL --device /dev/net/tun:/dev/net/tun:rw \
    --tmpfs /run:rw,nosuid,nodev,noexec,size=16m,mode=755 \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777 \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 --sysctl net.ipv6.conf.default.disable_ipv6=1 \
    --pids-limit 96 --ulimit core=0 --log-driver none "$image")"
timeout --kill-after=10s 110s docker --host unix:///var/run/docker.sock start -a "$cid"
[[ "$(docker_local inspect --format '{{.State.Status}}:{{.State.ExitCode}}' "$cid")" == exited:0 ]]

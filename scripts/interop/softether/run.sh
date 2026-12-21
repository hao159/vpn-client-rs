#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../.."
# No argument: two one-shot clients. --recovery or --blackhole: a managed
# client behind a loopback relay that resets or silences its connection once.
[[ ( $# == 0 || ( $# == 1 && "$1" =~ ^--(recovery|blackhole)$ ) ) && "$(id -u)" != 0 && "$(uname -sm)" == "Linux x86_64" ]]
[[ -S /var/run/docker.sock ]]
unset DOCKER_CONTEXT DOCKER_HOST DOCKER_TLS_VERIFY DOCKER_CERT_PATH BUILDX_BUILDER BUILDKIT_HOST
local_docker() { docker --host unix:///var/run/docker.sock "$@"; }
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cargo test --locked --offline -p vpn-client-rs --no-default-features --features sstp \
    --test sstp_softether --no-run --message-format=json |
    python3 -I -c '
import sys,json,shutil,os
paths = [m["executable"] for m in map(json.loads, sys.stdin) if m["reason"] == "compiler-artifact"
         and m["target"]["name"] == "sstp_softether" and m["executable"]]
if len(paths) != 1:
    sys.exit("expected exactly one SoftEther lab binary")
shutil.copyfile(paths[0], sys.argv[1])
os.chmod(sys.argv[1], 0o755)
' "$work/consumer"
[[ "$("$work/consumer" --include-ignored --list --format terse)" == $'a_recovery_allows_one_lost_transport_and_one_reconnect_only: test\nsoftether_blackhole_recovery: test\nsoftether_client_pair: test\nsoftether_managed_recovery: test' ]]
cp scripts/interop/softether/{Dockerfile,fixture.py} "$work/"
chmod 0644 "$work/fixture.py"
local_docker build --progress plain --iidfile "$work/image" "$work"
image="$(cat "$work/image")"
[[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
# Both client and server are disposable non-root processes. No external link,
# host mount, published port, NET_ADMIN, TUN, bind mount or persisted logs.
# The silent path waits for two 60-second idle probe intervals.
limit=200
[[ "${1:-}" == --blackhole ]] && limit=320
timeout -k 10 "$limit" docker --host unix:///var/run/docker.sock run --rm \
    --pull=never --network none --read-only --security-opt=no-new-privileges \
    --cap-drop ALL --user 65534:65534 --pids-limit 256 --ulimit core=0 \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=96m,mode=1777 --log-driver none "$image" "$@"

#!/usr/bin/env bash
# Build both sides without network or user configuration. No endpoint argument.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../.."
[[ "$#" == 1 && ( "$1" == smoke || "$1" == soak || "$1" == isolated ) ]] || exit 2
[[ "$(uname -s)" == Linux && "$(id -u)" != 0 ]] || exit 2
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GO111MODULE=off
go build -trimpath -o "$work/peer" scripts/interop/sstp/peer.go
cargo test --locked --offline -p vpn-client-rs --no-default-features --features sstp \
    --test sstp_lab --no-run --message-format=json |
    python3 -I -c '
import sys,json,shutil,os
paths = [m["executable"] for m in map(json.loads, sys.stdin) if m["reason"] == "compiler-artifact"
         and m["target"]["name"] == "sstp_lab" and m["executable"]]
if len(paths) != 1:
    sys.exit("expected exactly one SSTP lab binary")
shutil.copyfile(paths[0], sys.argv[1])
os.chmod(sys.argv[1], 0o755)
' "$work/consumer"
[[ "$("$work/consumer" --ignored --list --format terse)" == "scripted_go_peer: test" ]]
if [[ "$1" != isolated ]]; then
    timeout -k 5 110 "$work/peer" "$1" "$work/consumer"
    exit
fi
# Hosted runner: minimal build context, read-only root, no net, caps, host
# mounts, credentials or container logs. The fixture creates its own keys.
[[ -S /var/run/docker.sock ]]
unset DOCKER_CONTEXT DOCKER_HOST DOCKER_TLS_VERIFY DOCKER_CERT_PATH BUILDX_BUILDER BUILDKIT_HOST
local_docker() { docker --host unix:///var/run/docker.sock "$@"; }
chmod 0755 "$work/peer"
cp scripts/interop/sstp/Dockerfile "$work/"
image="$(local_docker build --network none --quiet "$work")"
[[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
timeout -k 10 115 docker --host unix:///var/run/docker.sock run --rm \
    --pull=never --network none --read-only --security-opt=no-new-privileges \
    --cap-drop ALL --user 65534:65534 --pids-limit 64 --ulimit core=0 \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=4m,mode=1777 --log-driver none "$image"

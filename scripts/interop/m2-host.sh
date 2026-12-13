#!/usr/bin/env bash
# Sourced by both run-m2.sh and m2-fixture.sh. The two transports never
# fall back to one another: a misconfigured local lab must not try SSH.
m2_host() {
    m2_local="${VPNRS_DISPOSABLE_DOCKER:-0}"
    case "$m2_local" in
        0)
            [ "$1" != auth-only-token ] || die "auth-only-token requires VPNRS_DISPOSABLE_DOCKER=1"
            source "$here/env.sh"
            return
            ;;
        1) ;;
        *) die "VPNRS_DISPOSABLE_DOCKER must be 0 or 1" ;;
    esac
    case "$1" in
        auth-only|auth-only-token|dns) ;;
        *) die "local M2 Docker requires an auth-only variant or dns" ;;
    esac
    [ -z "${VPNRS_VM:-}${VPNRS_VM_PEER_IP:-}${VPNRS_VM_KEY:-}${VPNRS_M2_IMAGE:-}" ] \
        || die "local M2 Docker refuses VM and image overrides"
    [ -z "${DOCKER_CONTEXT:-}${DOCKER_TLS_VERIFY:-}${DOCKER_CERT_PATH:-}" ] \
        && [ "${DOCKER_HOST:-unix:///var/run/docker.sock}" = unix:///var/run/docker.sock ] \
        || die "local M2 Docker refuses remote Docker configuration"
    [ "$(uname -s)" = Linux ] && [ -S /var/run/docker.sock ] && [ -c /dev/net/tun ] \
        || die "local M2 Docker needs native Linux, a local Docker socket and /dev/net/tun"
    command -v strace >/dev/null || die "local M2 Docker needs strace"
    export DOCKER_HOST=unix:///var/run/docker.sock
    local security
    security="$(docker info --format '{{.SecurityOptions}}')" || die "local Docker unavailable"
    case "$security" in *rootless*) die "local M2 Docker needs a rootful daemon" ;; esac
    # As in M3: container packages must pass apt verification. The explicit
    # digest also disables select_image's fallback to a floating tag.
    m2_local_image="debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
    vm() { sh -c "$1"; }
}

# Direct access to one private server. A published port, a second network,
# or a route via a gateway is a fixture error, never a substitute for interop.
m2_direct_ip() {
    local server="$1" network="$2" ip bridge metadata
    metadata="$(docker inspect --format '{{if .HostConfig.PortBindings}}1{{else}}0{{end}} {{len .NetworkSettings.Networks}} {{range $n,$v := .NetworkSettings.Networks}}{{$n}} {{$v.IPAddress}}{{end}}' "$server")" \
        || die "cannot inspect server networking"
    ip="${metadata##* }"
    [ "$metadata" = "0 1 $network $ip" ] && is_numeric_ip "$ip" \
        || die "server is not isolated on the fixture network"
    bridge="$(docker network inspect -f '{{.Id}}' "$network")" || die "cannot inspect bridge"
    [[ "$bridge" =~ ^[a-f0-9]{64}$ ]] || die "bad bridge identifier"
    ip -4 route get "$ip" | grep -F " dev br-${bridge:0:12} " | grep -v ' via ' >/dev/null \
        || die "server is not directly on the fixture bridge"
    printf '%s\n' "$ip"
}

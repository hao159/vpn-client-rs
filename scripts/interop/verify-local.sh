#!/usr/bin/env bash
# Default: cached metadata only. Only --lab runs stock peers, locally, by explicit opt-in.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
fail() { echo "STOP: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || fail "missing $1"; }
usage() {
    echo 'usage: bash scripts/interop/verify-local.sh [--preflight|--focused|--recovery|--workspace|--lab-check]' >&2
    echo '       VPNRS_DISPOSABLE_DOCKER=1 bash scripts/interop/verify-local.sh --lab auth-only|cli-auth-only|auth-only-token|dns|client-natt|client-fragment|nat|nat-wireguard' >&2
    exit 2
}
mode=${1:---preflight}
case "$mode" in
    --preflight|--focused|--recovery|--workspace|--lab-check) [[ $# -le 1 ]] || usage ;;
    --lab)
        [[ $# -eq 2 ]] || usage
        case "$2" in auth-only|cli-auth-only|auth-only-token|dns|client-natt|client-fragment|nat|nat-wireguard) ;; *) usage ;; esac
        [[ -z ${CI:-}${GITHUB_ACTIONS:-} ]] || fail 'manual --lab only; refusing CI'
        [[ ${VPNRS_DISPOSABLE_DOCKER:-} == 1 ]] || fail 'requires explicit VPNRS_DISPOSABLE_DOCKER=1'
        ;;
    *) usage ;;
esac
[[ $EUID -ne 0 ]] || fail 'run as a normal user'
need git
need cargo
need rustc
need cc
need python3
# Block toolchain auto-install as well as Cargo downloads on an offline machine.
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
if command -v rustup >/dev/null; then
    rustup which --toolchain 1.100.1 cargo >/dev/null || fail 'cache Rust 1.100.1 first'
    export RUSTUP_TOOLCHAIN=1.100.1
fi
[[ $(rustc --version) == 'rustc 1.100.1 '* ]] || fail 'expected rustc 1.100.1'
[[ $(cargo --version) == 'cargo 1.100.1 '* ]] || fail 'expected cargo 1.100.1'
echo "Revision: $(git rev-parse HEAD)   OS: $(uname -sm)"
git diff --quiet HEAD -- Cargo.lock || fail 'Cargo.lock differs from HEAD'
cargo metadata --locked --offline --format-version 1 --filter-platform "$(rustc -vV | sed -n 's/^host: //p')" >/dev/null
echo 'OK: local toolchain + cached dependency metadata (not a session test)'
case "$mode" in
    --preflight) exit 0 ;;
    --focused)
        # Pure harness self-tests; m2-host-test replaces Docker and ip with fixtures.
        bash scripts/interop/m2-host-test.sh
        python3 -I scripts/interop/m3-natt-check.py selftest
        cargo test --locked --offline -p vpn-client-rs --all-features \
            --test registry --test sstp --test anyconnect_offline --test fortissl_offline
        cargo test --locked --offline --all-features --lib -p vpn-ipsec -p vpn-l2tp
        ;;
    --recovery)
        # A misspelled/renamed cargo test filter otherwise exits successfully
        # with zero cases. Require the named successes, not just an exit code.
        check() {
            local package=$1 target=$2 output name
            local args=(--locked --offline --all-features -p "$package")
            shift 2
            if [[ $target = lib ]]; then
                args+=(--lib)
            else
                args+=(--test "$target")
            fi
            echo "Checking $package / $target"
            output=$(cargo test "${args[@]}" -- --color never --exact --test-threads=1 "$@") ||
                { echo "$output" >&2; fail "$package / $target"; }
            echo "$output"
            for name in "$@"; do
                grep -Fxq "test $name ... ok" <<< "$output" || fail "missing success: $package / $name"
            done
        }
        check vpn-core session_lifecycle \
            a_tunnel_lost_right_after_each_reconnect_backs_off \
            a_tunnel_that_stayed_up_resets_the_backoff \
            shutdown_during_a_rebind_prompt_still_disconnects \
            managed_shutdown_cancels_pending_install_and_retires_candidate
        check vpn-client-rs lib \
            client::tests::managed_rebind_retry_exhaustion_marks_failed \
            client::tests::managed_rebind_rejects_mismatched_config_and_releases_candidate \
            client::tests::managed_rebind_repeated_recoveries_stale_cleanup_and_b_isolation
        check vpn-wireguard loopback_peer peer_restart_recovers timers_survive_inbound_flood
        check vpn-openvpn lib \
            engine::tests::ping_restart_fires_under_busy_outbound_traffic \
            engine::tests::an_unanswered_renegotiation_expires_the_key_and_the_session_rebinds \
            engine::tests::a_rebind_with_another_address_fails_the_session
        check vpn-ipsec lib \
            driver::tests::silent_gateway_is_declared_lost_after_the_retransmits \
            driver::tests::an_unanswered_rekey_request_loses_the_tunnel \
            engine::tests::the_gateway_authentication_lifetime_rebinds_before_it_ends \
            handshake::tests::transport_review::control::ppp::ipv4::renewal::protected_child_rotation_and_delete_resume_only_on_fresh_keys
        check vpn-fortissl lib \
            engine::tests::answered_echoes_keep_a_silent_tunnel \
            engine::tests::inner_traffic_defers_the_idle_timeout_but_not_the_auth_timeout
        check vpn-client-rs fortissl_offline \
            cancelling_an_interactive_login_ends_the_prompt_and_event_stream \
            denied_push_reports_the_pending_request_then_failure_once
        check vpn-sstp driver valid_inbound_frames_reset_idle_and_a_silent_probe_expires_once
        check vpn-client-rs sstp managed_sstp_renegotiates_eap_after_loss_but_honors_peer_disconnect
        check vpn-client-rs anyconnect_offline \
            managed_dual_stack_refreshes_cookie_and_never_reuses_retired_udp_sockets \
            managed_cstp_does_not_publish_a_changed_lease \
            managed_cstp_probes_a_silent_peer_then_stops_when_login_is_declined \
            disconnect_cancels_pending_cookie_refresh_without_another_connection \
            cstp_server_login_refusal_never_prompts_or_retries
        echo 'PASS: local recovery checks (fixtures only; stock and vendor gateways NOT RUN)'
        ;;
    --workspace)
        bash scripts/interop/check-features.sh
        cargo test --workspace --all-features --offline --locked --no-fail-fast
        ;;
    --lab-check|--lab)
        [[ $(uname -sm) == "Linux x86_64" && $BASH_VERSINFO -ge 4 ]] || fail 'lab requires native Linux x86-64 and Bash >= 4'
        [[ -z ${VPNRS_VM:-}${VPNRS_VM_KEY:-}${VPNRS_VM_PEER_IP:-}${VPNRS_M2_IMAGE:-} ]] || fail 'unset VM and image overrides'
        [[ -z ${DOCKER_CONTEXT:-}${DOCKER_TLS_VERIFY:-}${DOCKER_CERT_PATH:-} ]] || fail 'unset Docker context and TLS overrides'
        [[ ${DOCKER_HOST:-unix:///var/run/docker.sock} == unix:///var/run/docker.sock ]] || fail 'only local Docker is allowed'
        for bin in docker ip strace openssl; do need "$bin"; done
        [[ -S /var/run/docker.sock && -w /var/run/docker.sock ]] || fail 'local Docker socket unavailable'
        [[ -c /dev/net/tun ]] || fail 'missing /dev/net/tun'
        if [[ $mode == --lab-check ]]; then
            echo 'OK: static prerequisites only; no Docker command, SSH or live test was run.'
            exit 0
        fi
        # No fallback to the separate SSH harness. Never forward arbitrary arguments.
        export DOCKER_HOST=unix:///var/run/docker.sock
        case "$2" in
            auth-only|auth-only-token|dns) scripts/interop/run-m2.sh --leak-audit "$2" ;;
            cli-auth-only) scripts/interop/run-m2.sh cli-auth-only ;;
            client-natt|client-fragment|nat) scripts/interop/run-m3.sh "$2" ;;
            nat-wireguard) need go; scripts/interop/run-nat-wireguard.sh ;;
        esac
        ;;
esac
git diff --quiet HEAD -- Cargo.lock || fail 'Cargo.lock changed'

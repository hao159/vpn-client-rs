---
phase: 7
title: "Live interop on the test VM"
status: completed
priority: P1
effort: "6h"
dependencies: [6]
---

# Phase 7: Live interop on the test VM

## Goal
Prove the WireGuard slice against an independent implementation, the Linux kernel WireGuard peer in a Docker container on the test VM. The proof covers echo, 100 MiB verified bulk each direction (MTU 1420, MTU 1280 and under 1% loss), a 200 s rekey soak, a 545 s idle-then-connect, a stalled-reader run, the CLI proxy and the `wireguard_tcp` example. The dev host's network configuration must stay unchanged, with no root and no tun device.

## Context
- VM: `hao@10.222.1.115`, ssh key `~/.ssh/vpn_testvm`, user in `docker` group, no sudo. Kernel 5.15 with `wireguard` module loaded by the owner (verified 2026-12-07 with `lsmod`). UDP from the dev host to a Docker-published port reached a container on 2026-12-07 (port 51900).
- The VM is shared. Only create/remove resources named `vpnrs-*`. Network `vpnrs-net` subnet `172.31.250.0/24` (check it is unused first, task 7.1). Never touch other containers.
- Container peer runs with `--cap-add NET_ADMIN` (not `--privileged`). Echo service runs in the same container's network namespace bound to `10.99.0.1:7`, so no forwarding/NAT is needed.
- Test keys are generated inside the container; the client private key travels over ssh into `target/interop/` (gitignored, mode 0600). Never print it.

## Files to Create
- `scripts/interop/env.sh`, `scripts/interop/up.sh`, `scripts/interop/down.sh`, `scripts/interop/host-snapshot.sh`, `scripts/interop/netem.sh`
<!-- Red Team: Single matrix wrapper - 2026-12-07 -->
- `scripts/interop/run-matrix.sh`
- `crates/vpn-client/tests/live_wireguard.rs`
- `docs/reports/interop-wireguard-2026-12.md` (results)

## Tasks

### Task 7.1 — Interop scripts
- Goal: idempotent scripts that create and destroy the peer and capture host snapshots.
<!-- Red Team: Single matrix wrapper - 2026-12-07 -->
- Target files: the six scripts (all `#!/usr/bin/env bash`, `set -euo pipefail`, `chmod +x`).
- Steps:
  1. `env.sh` (sourced by the others): `VPNRS_VM="${VPNRS_VM:-hao@10.222.1.115}"`, `VPNRS_VM_KEY="${VPNRS_VM_KEY:-$HOME/.ssh/vpn_testvm}"`, `VPNRS_WG_PORT="${VPNRS_WG_PORT:-51900}"`, `VPNRS_MTU="${VPNRS_MTU:-1420}"`, `VPNRS_OUT="$(git rev-parse --show-toplevel)/target/interop"`, function `vm() { ssh -i "$VPNRS_VM_KEY" -o BatchMode=yes "$VPNRS_VM" "$@"; }`.
  2. `up.sh` (in this order; every failure prints the quoted message to stderr and exits 1):
<!-- Red Team: VM preflight checks - 2026-12-07 -->
     0. Preflight, before creating anything:
        - `mkdir -p "$VPNRS_OUT"; vm lsmod > "$VPNRS_OUT/lsmod-before.txt"`.
        - `vm "lsmod | grep -q '^wireguard '"` else print `wireguard module not loaded`, exit 1.
        - Route overlap: if `vm 'docker network inspect vpnrs-net' >/dev/null 2>&1` fails (network not yet created) and `vm "ip route | grep -q '172.31.250.'"` succeeds, print `172.31.250.0/24 already routed on the VM by something else`, exit 1.
     a. `vm "docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' \$(docker network ls -q)"` must not contain `172.31.250.`, unless the network named `vpnrs-net` already exists. Otherwise print an error and exit 1.
     b. `vm 'docker rm -f vpnrs-wg-peer >/dev/null 2>&1 || true; docker network inspect vpnrs-net >/dev/null 2>&1 || docker network create --label vpnrs=1 --subnet 172.31.250.0/24 vpnrs-net'`.
<!-- Red Team: Bind published port to VM IP - 2026-12-07 -->
     c. `VM_IP="${VPNRS_VM#*@}"`; `vm "docker run -d --name vpnrs-wg-peer --label vpnrs=1 --network vpnrs-net --cap-add NET_ADMIN -p ${VM_IP}:${VPNRS_WG_PORT}:51820/udp alpine:3 sleep infinity"` (with defaults this is `-p 10.222.1.115:51900:51820/udp`).
     d. `vm 'docker exec vpnrs-wg-peer apk add --no-cache wireguard-tools iproute2 iproute2-tc socat >/dev/null'`.
<!-- Red Team: Netem preflight - 2026-12-07 -->
     d2. Netem preflight: `vm 'docker exec vpnrs-wg-peer tc qdisc add dev lo root netem delay 0ms && docker exec vpnrs-wg-peer tc qdisc del dev lo root'` else print `netem unavailable: ask the owner to load sch_netem`, run `down.sh`, exit 1.
     e. Generate keys inside the container: `vm 'docker exec vpnrs-wg-peer sh -c "umask 077; mkdir -p /etc/wireguard; wg genkey > /etc/wireguard/peer.key; wg genkey > /etc/wireguard/client.key; wg pubkey < /etc/wireguard/peer.key > /etc/wireguard/peer.pub; wg pubkey < /etc/wireguard/client.key > /etc/wireguard/client.pub"'`.
     f. Bring up wg0: `vm "docker exec vpnrs-wg-peer sh -c 'ip link add wg0 type wireguard && wg set wg0 listen-port 51820 private-key /etc/wireguard/peer.key peer \$(cat /etc/wireguard/client.pub) allowed-ips 10.99.0.2/32 && ip addr add 10.99.0.1/24 dev wg0 && ip link set wg0 mtu ${VPNRS_MTU} up'"`.
     g. Start echo: `vm "docker exec -d vpnrs-wg-peer socat TCP-LISTEN:7,bind=10.99.0.1,fork,reuseaddr EXEC:cat"`.
     h. Fetch the client material: `mkdir -p "$VPNRS_OUT/profiles"; chmod 700 "$VPNRS_OUT/profiles"; umask 077; vm 'docker exec vpnrs-wg-peer cat /etc/wireguard/client.key' > "$VPNRS_OUT/profiles/vm.key"; chmod 600 "$VPNRS_OUT/profiles/vm.key"`; `PEER_PUB=$(vm 'docker exec vpnrs-wg-peer cat /etc/wireguard/peer.pub')`. (Host umask is 0002 and `Profile::load` rejects a group-writable directory, so the explicit `chmod 700` is required.)
     i. Write `$VPNRS_OUT/profiles/vm.toml` in the phase 6 format: `private_key_file = "vm.key"`, `addresses = ["10.99.0.2/32"]`, `mtu = ${VPNRS_MTU}`, peer `public_key = "$PEER_PUB"`, `endpoint = "${VPNRS_VM#*@}:${VPNRS_WG_PORT}"`, `allowed_ips = ["10.99.0.0/24"]`, `persistent_keepalive = 25`.
<!-- Red Team: Idle profile without keepalive - 2026-12-07 -->
     i2. Write `$VPNRS_OUT/profiles/vm-idle.toml`: identical to `vm.toml` but with no `persistent_keepalive` line (keepalives would trigger rekeys and the session would never expire). `live_idle_545s` uses it.
     i3. `chmod 600 "$VPNRS_OUT/profiles/vm.toml" "$VPNRS_OUT/profiles/vm-idle.toml"` (`>` keeps an existing file's mode and `down.sh` does not remove the TOML files).
     i3. `vm lsmod > "$VPNRS_OUT/lsmod-after-up.txt"`.
     j. Print `peer up; profile: $VPNRS_OUT/profiles/vm.toml` (no key material).
  3. `down.sh`: `vm 'docker rm -f vpnrs-wg-peer >/dev/null 2>&1 || true; docker network rm vpnrs-net >/dev/null 2>&1 || true'`; `rm -f "$VPNRS_OUT/profiles/vm.key"`.
  4. `host-snapshot.sh <outfile>`: write to `<outfile>` the output of `ip -4 route`, `ip -6 route`, `ip -br addr`, `ip -br link`, `cat /etc/resolv.conf`, and `ip -d link show type tun 2>/dev/null || true`, each preceded by a `## <command>` line. It refuses to run as root (`[ "$(id -u)" -ne 0 ]`).
  5. `netem.sh on|off`: `on` → `vm 'docker exec vpnrs-wg-peer tc qdisc replace dev eth0 root netem loss 1%'`; `off` → `vm 'docker exec vpnrs-wg-peer tc qdisc del dev eth0 root 2>/dev/null || true'`.
<!-- Red Team: Single matrix wrapper - 2026-12-07 -->
  6. `run-matrix.sh` (no args) runs all of Task 7.3 steps 1–10 in order. First lines after `source env.sh`: `proxy_pid=""`; `cleanup() { "$(dirname "$0")/netem.sh" off || true; [ -n "$proxy_pid" ] && kill "$proxy_pid" 2>/dev/null || true; "$(dirname "$0")/down.sh" || true; vm lsmod > "$VPNRS_OUT/lsmod-after.txt" || true; }`; `trap cleanup EXIT`. It writes one line per step to `$VPNRS_OUT/matrix.txt` as `<step-name>: PASS` or `<step-name>: FAILED: <reason>` and exits 1 at the first `FAILED`.
- Success criteria: `up.sh` then `vm 'docker exec vpnrs-wg-peer wg show wg0'` shows `listening port: 51820`; `down.sh` leaves no `vpnrs-*` container or network.
- Verify: `scripts/interop/up.sh && source scripts/interop/env.sh && vm 'docker exec vpnrs-wg-peer wg show wg0 listen-port'` prints `51820`; then `scripts/interop/down.sh && vm "docker ps -a --filter name=vpnrs- -q; docker network ls --filter name=vpnrs- -q"` prints nothing.

### Task 7.2 — Live tests
- Goal: `#[ignore]` tests that run against the VM profile.
- Target files: `crates/vpn-client/tests/live_wireguard.rs`; add `[[test]] name = "live_wireguard"` with `required-features = ["wireguard"]` to `crates/vpn-client/Cargo.toml`. Use `vpn_client::Direction` for `PacketsDropped` matching.
- Steps:
  1. Helper `fn live_profile() -> (PathBuf, String)`: reads env `VPNRS_LIVE_PROFILE_DIR` and `VPNRS_LIVE_PROFILE`; if either is missing, `panic!("set VPNRS_LIVE_PROFILE_DIR and VPNRS_LIVE_PROFILE; see scripts/interop/up.sh")`. Remote is `10.99.0.1:7`.
  2. Tests, each `#[tokio::test(flavor = "multi_thread")] #[ignore = "needs the interop VM"]`:
     - `live_echo`: connect, echo `b"hello vpn-client-rs"`, disconnect.
<!-- Red Team: Bulk size and timeout - 2026-12-07 -->
     - `live_bulk_verified`: size `VPNRS_BULK_MB` (default 100) MiB, so 100 MiB is sent and 100 MiB echoed back; concurrently write `pattern(7, size)` and read the echo back, comparing chunk by chunk against a regenerated pattern; print `throughput_mib_s=<value>` (round-trip bytes / elapsed) to stdout. Timeout from env `VPNRS_BULK_TIMEOUT_S` (default 600 s; raised from 300 s after measuring 0.6–2.8 % ambient path loss each way, user decision 2026-12-07 together with the smoltcp 200 ms minimum RTO); the loss run sets 900.
<!-- Red Team: Rekey soak evidence - 2026-12-07 -->
     - `live_rekey_soak_200s`: `let t0 = Instant::now()` right after connect; take events and spawn a task that drains them into `Arc<Mutex<Vec<(Instant, SessionEvent)>>>`. For 200 s send 1 KiB every 100 ms and verify each echo (zero stream errors). Pass iff at least one `HandshakeCompleted` has `at - t0 > Duration::from_secs(115)`; print `handshakes_after_115s=<n>` and every handshake offset in seconds.
<!-- Red Team: Idle expiry expectation - 2026-12-07 -->
     <!-- Advice checkpoint: idle test without pre-idle traffic - 2026-12-07 -->
     - `live_idle_545s`: profile name from env `VPNRS_LIVE_IDLE_PROFILE` (default `vm-idle`, no keepalive). `let t_start = Instant::now()` immediately BEFORE connect; every offset in this test is measured from `t_start`. Connect, take events and drain them into a timestamped vec as above. Open NO stream and send NO data before the idle period (boringtun 0.7.1 re-handshakes 120 s after a handshake if any data packet was sent since it, which would move expiry to ≈660 s). Sleep until `t_start + 560 s`. Expected per the phase 5 `ConnectionExpired` contract: the session does NOT go to `Failed`; boringtun reports `ConnectionExpired` and the driver emits exactly one `SessionEvent::ConnectionExpired` with offset in [540 s, 560 s]; the driver does NOT start a handshake on its own; the next outbound packet does. Assert: (a) exactly one `ConnectionExpired` with offset in [540, 560] s; (a2) no `HandshakeCompleted` with offset in (10, 540) s; (b) `session.state() == SessionState::Connected` at `t_start + 560 s`; (c) then a new `tcp_connect` + echo of `b"after-idle"` succeeds within 15 s; (d) at least one `HandshakeCompleted` with offset > 540 s exists after step (c). Print `expired_at_s=<x>` and `rehandshake_at_s=<y>`. Test timeout 600 s.
<!-- Red Team: Drop accounting from both sources - 2026-12-07 -->
     - `live_dropped_packets_low`: run a 20 MiB bulk echo while collecting events. Compute `event_drops` = sum of all `PacketsDropped { count, .. }` and `(ns_in, ns_out) = session.netstack_drops()` after the bulk. Print `event_drops_inbound=<a> event_drops_outbound=<b> netstack_drops_in=<c> netstack_drops_out=<d>` on one line. Assert `event_drops < 150` and `ns_in + ns_out < 150` (each ≈1% of the ~15 000 data packets per direction at MTU 1420).
<!-- Red Team: Stalled reader keeps driver alive - 2026-12-07 -->
     - `live_stalled_reader`: stream A writes 4 MiB of `pattern(3, 4 MiB)` and does not read for 150 s (the peer's echo blocks on TCP flow control); concurrently stream B does a 64-byte echo round trip every 5 s for 150 s (30 round trips), each with a 5 s timeout. Assert all 30 B round trips succeed and A's `write_all` either finishes or is still pending without error. Then read A's echo fully and compare with the pattern. No handshake-timing assertion.
- Success criteria: compiles; ignored by default.
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-client-rs --test live_wireguard` exits 0 and <!-- Red Team: Updated ignored count - 2026-12-07 --> prints `6 ignored` (`live_echo`, `live_bulk_verified`, `live_rekey_soak_200s`, `live_idle_545s`, `live_dropped_packets_low`, `live_stalled_reader`).

### Task 7.3 — Run the interop matrix
- Goal: every live test ran and passed, with the host unchanged.
- Target files: `docs/reports/interop-wireguard-2026-12.md`.
<!-- Red Team: Matrix via wrapper; strict results - 2026-12-07 -->
- Steps: all run by `scripts/interop/run-matrix.sh` in this order (every `cargo test` adds `--ignored --nocapture --test-threads=1` after `--`; first failure → script exits 1 → Failure Protocol):
  1. `scripts/interop/host-snapshot.sh target/interop/before.txt`.
  2. `scripts/interop/up.sh`; `export VPNRS_LIVE_PROFILE_DIR=$PWD/target/interop/profiles VPNRS_LIVE_PROFILE=vm`; record `vm 'docker exec vpnrs-wg-peer apk info -v wireguard-tools'` and `vm uname -r` into `$VPNRS_OUT/versions.txt`.
  3. `cargo test -p vpn-client-rs --test live_wireguard -- --ignored --nocapture --test-threads=1 live_echo live_bulk_verified live_dropped_packets_low live_stalled_reader` (100 MiB bulk, MTU 1420).
  <!-- Advice checkpoint: VM soak check vs soak end - 2026-12-07 -->
  4. Soak: `vm "docker exec vpnrs-wg-peer wg show wg0 latest-handshakes" > $VPNRS_OUT/hs-before.txt`; run `live_rekey_soak_200s`; `vm "docker exec vpnrs-wg-peer wg show wg0 latest-handshakes" > $VPNRS_OUT/hs-after.txt`. then `soak_end=$(vm date +%s)`. Pass iff the test passes AND `soak_end − (second column of hs-after) ≤ 95` (a rekey at about 120 s leaves about 80 s; without a rekey it is at least 200 s); else `FAILED: VM handshake not refreshed`.
  5. `live_idle_545s` (uses `vm-idle`).
  6. MTU 1280: `scripts/interop/down.sh; VPNRS_MTU=1280 scripts/interop/up.sh`; run `live_bulk_verified` (default 100 MiB).
  <!-- Advice checkpoint: loss row at MTU 1280 - 2026-12-07 -->
  7. Loss (peer still at MTU 1280 from step 6; report row `1% loss, peer→client, MTU 1280`): `scripts/interop/netem.sh on`; run `VPNRS_BULK_TIMEOUT_S=900 cargo test … live_bulk_verified` (100 MiB); `scripts/interop/netem.sh off`.
  8. CLI proxy: `scripts/interop/down.sh; scripts/interop/up.sh`; `cargo build -p vpn-cli`; `target/debug/vpn-client --profiles-dir target/interop/profiles proxy --profile vm --listen 127.0.0.1:15007 --remote 10.99.0.1:7 2> target/interop/proxy.log & proxy_pid=$!`; poll every 1 s up to 30 s for `grep -q 'listening on' target/interop/proxy.log` (else `FAILED: proxy did not start`); `printf 'proxy-check\n' | nc -q1 127.0.0.1 15007` prints `proxy-check`; `ss -ltn 'sport = :15007'` shows only `127.0.0.1:15007`; `kill -INT $proxy_pid; wait $proxy_pid` returns 0; `proxy_pid=""`.
  9. Example: `cargo run -p vpn-client-rs --example wireguard_tcp -- target/interop/profiles vm 10.99.0.1:7` exits 0 and its stdout contains `hello` (the echoed `hello\n`, preceded by the received byte count `6`).
  10. `scripts/interop/host-snapshot.sh target/interop/after.txt`; `diff target/interop/before.txt target/interop/after.txt` prints nothing; `scripts/interop/down.sh` (trap also runs it).
  11. Write the report from `$VPNRS_OUT/matrix.txt` and the test output: date, VM kernel, wireguard-tools version, commit SHA, each command with its result written strictly as `PASS` or `FAILED: <reason>` (no other status words, no "pass/fail" header), throughput (1420 MTU, 1280 MTU, 1% loss), handshake offsets, VM `latest-handshakes` before/after, drop counts (event and netstack separately), idle `expired_at_s`/`rehandshake_at_s`, snapshot diff result, and the statement "interop verified against Linux kernel WireGuard 5.15 only; other peers unverified".
- Success criteria: all steps PASS; report written with real numbers from the runs.
- Verify: `scripts/interop/run-matrix.sh` exits 0; `grep -c 'PASS' docs/reports/interop-wireguard-2026-12.md` ≥ 10 and `grep -c 'FAILED' docs/reports/interop-wireguard-2026-12.md` prints `0`.

## Failure Protocol
If any Verify step does not meet its stated pass condition, STOP this phase.
Do not improvise a fix, retry blindly, or reason around the failure.
Spawn the `kongming` subagent for next-step counsel and pass:
- the phase and task id,
- what you attempted (the steps you ran),
- the exact command and its full output,
- the pass condition it failed to meet.
Apply kongming's guidance, then re-run the Verify step.
If `kongming` cannot be spawned in this environment, STOP and report the same
failure evidence to the user. Never continue by self-reasoning.

## Phase Verification
- `scripts/interop/down.sh` was run last; `vm "docker ps -a --filter name=vpnrs- -q"` prints nothing.
<!-- Advice checkpoint: leak greps include untracked - 2026-12-07 -->
- `git status --short target/` prints nothing (artifacts ignored); `git grep --untracked -n 'PRIVATE\|BEGIN' -- scripts docs` shows no key material.
<!-- Red Team: Key leak check - 2026-12-07 -->
<!-- Advice checkpoint: leak greps include untracked - 2026-12-07 -->
- Before `down.sh` deletes the key (run inside `run-matrix.sh` before step 10): `git grep --untracked -nE '[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=' -- crates docs scripts plans Cargo.toml` prints nothing (scoped: the untracked tool trees `.claude`, `.omp` hold unrelated test vectors), and `git grep --untracked -F -f target/interop/profiles/vm.key` exits 1 with no output.
- Commit: `test(interop): verify WireGuard slice against kernel WireGuard peer`.

## Risk Assessment
- Signal: handshake never completes from the dev host. Response: run `vm 'docker exec vpnrs-wg-peer wg show wg0'` (latest handshake, endpoint) and the UDP probe from the brainstorm report; then Failure Protocol. Fallback per advice: run the client test binary inside a second container on `vpnrs-net` (replan required).
<!-- Advice checkpoint: VM soak check vs soak end - 2026-12-07 -->
- Signal: soak sees no handshake after 115 s, or VM latest handshake older than 95 s at soak end. This is the known timer-starvation risk; Failure Protocol, do not lengthen the test.
- Signal: bulk throughput < 1 MiB/s at MTU 1420. Record the number, mark it as a known performance limitation, continue; do not tune here.

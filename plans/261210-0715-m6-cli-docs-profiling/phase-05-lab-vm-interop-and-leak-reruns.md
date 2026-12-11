---
phase: 5
title: "Lab VM interop and leak re-runs"
status: completed
priority: P1
effort: "16h"
dependencies: [1]
---

# Phase 5: Lab VM interop and leak re-runs

## Goal

The lab VM is available again (user, 2026-12-09). On it:
- close M5's open live leak runs;
- audit the new daemon path for leaks;
- run the WireGuard matrix against wireguard-go, an independent implementation, and boringtun, a packaging check that shares the client's core, besides Linux kernel WireGuard.

Steps 1, 2 and 4, and the matrix runs, can start after phase 1. Step 3 and the CLI part of step 5 wait for phase 3.

## Context

- **Open M5 item:** [leak-audit-0.1.0](../../docs/reports/leak-audit-0.1.0.md) still says "Live results: Not run yet" (`:51`). The hooks exist:
  - `run-m1.sh` applies `scripts/leak/check-trace.py` to `live_tunnel_dns` (`scripts/interop/run-m1.sh:283-306`);
  - `run-m2.sh --leak-audit echo` and `run-m3.sh --leak-audit echo`;
  - `scripts/leak/audit.sh --live`.
- **The checker needs markers.** `check-trace.py` judges only the traffic between the marker paths the test process opens (`/vpnrs-audit/endpoint/<ip:port>`, `session-begin`, `session-end`), and it fails without them (`scripts/leak/check-trace.py:9-16, 101-113`). A detached daemon opens no markers. <!-- Red Team: daemon leak audit -->
- **Peer setup.** `scripts/interop/up.sh` builds a kernel peer in the `vpnrs-wg-peer` container (`:28-40`) and refuses to run without the `wireguard` module (`:12`). It serves a TCP echo only (`socat`, `:43`).
- **Matrix runner.** `run-matrix.sh` stops at the first failure (`:3-4, :24`) and has no way to skip a step. It reads handshake state live with `wg show ... latest-handshakes` (`:37, :56-66`).
- **Independence.** The client is built on boringtun (`Cargo.toml:23`), so a boringtun peer shares its noise, timer and cookie code. <!-- Red Team: boringtun independence -->
- **Live tests.** Each live run compares host snapshots (`host-snapshot.sh`). Run-owned resources carry the `vpnrs` label. `env.sh` requires `VPNRS_VM` and `VPNRS_VM_KEY` (default `~/.ssh/vpn_testvm`, which is present on the client host).

## Files

- Modify: `scripts/interop/up.sh`:
  - a `VPNRS_WG_IMPL=kernel|go|boringtun` switch, default `kernel`;
  - the module check runs only for `kernel`;
  - a UDP echo (`socat UDP4-RECVFROM:7,bind=10.99.0.1,fork EXEC:cat`) and a DNS answer for `desktop.test` → `10.99.0.7`, for phase 6's `live_single_peer_udp_dns`, served by `m1-dns-peer.py` if its arguments allow a fixed record, else by a pinned `dnsmasq --address`.
- Modify: `scripts/interop/env.sh` (document the switch), `scripts/interop/run-matrix.sh` (step names carry the implementation; a `na <step> <reason>` helper, used only for steps listed as kernel-only for the chosen implementation, prints `<step>: N/A: <reason>` and continues)
- Modify: `crates/vpn-cli/src/daemon/mod.rs` (when `VPNRS_AUDIT_MARKERS=1` is set on Linux, open the checker's marker paths around each session, exactly as the library tests do; the hook is documented and does nothing else), `scripts/leak/audit.sh` (a `--daemon` mode: start `vpn-client daemon` in the foreground under `strace -f` with its own runtime directory and the marker variable, then drive `connect`, a `proxy` TCP echo, `status` and `disconnect` from a second process, and check the daemon trace)
- Modify: `docs/reports/leak-audit-0.1.0.md` (Live results, daemon row), `docs/PROTOCOL_MATRIX.md` (WireGuard peers verified)
- Create: `docs/reports/interop-wireguard-m6-2026-12.md`

## Steps

1. **Preflight.** `VPNRS_VM` is set in the shell, and `ssh -i "$VPNRS_VM_KEY" -o BatchMode=yes "$VPNRS_VM" true` succeeds. Docker, the `wireguard` module and `sch_netem` are present. A missing prerequisite is a blocker, not a pass.
2. **Leak re-runs.** No code change is expected. Run:
   - `run-m1.sh all`;
   - `run-m2.sh --leak-audit echo`;
   - `run-m3.sh --leak-audit echo`.

   Record the run ids, the checker verdicts and the snapshot comparisons in the leak report's Live results, and remove "Not run yet". A checker failure is a finding: fix it with a test in this phase, or stop and report.
3. **Daemon leak audit** (after phase 3 lands). Run `audit.sh --daemon` against the kernel peer's profile. The checker must pass on the daemon's trace. Add its negative control: a daemon started with an endpoint given by hostname must fail the port-53/resolver rule. Record the result in the leak report.
4. **Peer switch in `up.sh`.**
   - `go`: the container gets `--device /dev/net/tun` (on the VM, never the client host). It installs `wireguard-go` from Alpine's package repository and starts `wireguard-go wg0` before the same `wg set` and `ip addr` commands.
   - `boringtun`: the same, with `boringtun-cli wg0 --disable-drop-privileges`. Use a pinned release binary checked by SHA-256 in the script, or `cargo install boringtun-cli --version <pinned> --locked` in a builder container, whichever exists at a fixed version. Note the source in the report.
   - Verify the package and release versions at implementation time and pin them in the script. Do not assume a version.
   - `down.sh` needs no change: it removes the container by name.
5. **Matrix runs.** Run the matrix on one commit three times: `VPNRS_WG_IMPL=go run-matrix.sh`, `VPNRS_WG_IMPL=boringtun run-matrix.sh`, and a `kernel` baseline. A step that depends on behaviour a userspace peer does not provide (for example a `latest-handshakes` age check) is listed in the script as kernel-only and reported `N/A` with its reason by `na`, never `PASS`. On each implementation, also run the phase 3 CLI live check and `live_single_peer_udp_dns`.
6. **Report.** `interop-wireguard-m6-2026-12.md` records the commit, the VM kernel, the peer versions, a step × implementation table and the host snapshot result per run. It labels the boringtun column "same core as the client; checks packaging, not independent interop". Update PROTOCOL_MATRIX's WireGuard "verified against" entry to match.

## Verification

- Every `run-matrix.sh` summary line is `PASS` or a script-produced `N/A` with a reason. The `host-snapshot.sh` diffs are empty for every run.
- The `check-trace.py` verdicts for the three library live leak runs and the daemon run are recorded with their run ids. The daemon negative control fails as expected.
- `docker ps -a --filter label=vpnrs=1` on the VM is empty after `down.sh`.

## Risk

- Alpine may not ship `wireguard-go`, or a boringtun binary may not run in the container. Signal: the install step fails. Response: build from the upstream tag in a builder stage on the VM, pinned by commit. If neither works within 2h, record the blocker in the report and continue with the other implementation.
- Userspace peers need `/dev/net/tun` in the container. This applies on the VM only. The client host keeps its "no TUN" invariant, and the leak checker would catch a client-side open.

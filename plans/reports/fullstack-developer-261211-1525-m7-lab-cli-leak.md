# M7 lab interop: CLI, leak audits and the shared report

Date: 2026-12-11 (America/Los_Angeles). Branch `test/m7-lab-cli-leak`, from `origin/main` at `b0e40bc`.
Scope: steps 3, 4 and 7 of `plans/261211-1127-m7-production-openvpn-ipsec/phase-11-lab-interop-and-leak-runs.md`, plus the bullet on `scripts/leak/audit.sh` and `check-trace.py` in its Files list. The OpenVPN and IPsec cases (steps 1, 2, 5 and 6) were done in PRs #42 and #43. Their evidence is reused, not rerun.

A separate PR, #44 (`fix/relay-test-log-wait`), fixes the flaky vpn-cli relay test.

## Result

Every remaining item passed. No client bug and no fixture bug were found. Two bugs in the new driver script were found during its first run and fixed (see "Problems found").

| Item | Run id | Result |
| --- | --- | --- |
| CLI, OpenVPN (`run-m2.sh cli`, auth variant) | `m2cli-20261211234215-2243952-3946b2ce` | PASS: import, prompted connect, `status --json` (`openvpn`), proxy echo, disconnect, no password anywhere; daemon audit clean; negative control caught |
| CLI, IPsec (`run-m3.sh cli`, `proto` user) | `m3cli-20261211234257-2244842-b300b08d` | PASS: the same steps (`ipsec`); daemon audit clean; negative control caught |
| `run-m2.sh --leak-audit reneg` | `m2rn-20261211234626-2246480-352075f1` | PASS: trace clean, 10 renegotiations inside the window, 1050 of 1050 echoes, longest gap 103 ms |
| `run-m3.sh --leak-audit ike-rekey` | `m3-20261211234911-2248179-798d02d0` | PASS: trace clean, 1 IKE and 3 CHILD rekeys inside the window, 210 of 210 echoes, longest gap 501 ms |
| `audit.sh --self-check` (offline) | local | PASS: the checker self-test, and 4 of 4 negative controls caught |

Every lab run printed `teardown: PASS` and `host-snapshot: PASS`; the IPsec runs also printed `vm-modules: PASS`. After the last run, the VM had no `vpnrs` container or network.

The earlier OpenVPN CLI attempt `m2cli-20261211233824-2240353-34e7707e` is not counted. It passed import, connect, status, proxy, disconnect and the secrets check, then failed at the daemon audit (see "Problems found"). It tore down cleanly.

## What changed

- `crates/vpn-openvpn/tests/live_openvpn_steps.rs`: `live_reneg_soak` writes leak-audit markers. `session-begin` comes before the connect, `endpoint/<remote>` comes from the engine's `RemoteSelected`, and `session-end` comes after the driver stops.
- `crates/vpn-ipsec/tests/live_ipsec_steps.rs`: the shared `soak` writes the same markers. `expect_handshake` now returns the gateway the engine reported.
- `scripts/leak/check-trace.py`: new `--one-endpoint` rule. More than one endpoint marker fails the trace as out of scope (a second remote or tunnel generation). It has a self-test case.
- `scripts/leak/audit.sh --daemon`: runs the checker with `--one-endpoint`. It requires `status --json` to show the session `connected` with the profile's `protocol`, and its header states the scope.
- `scripts/interop/run-m2.sh`, `run-m3.sh`:
  - `--leak-audit` chooses the audited test from the case: `echo` or `reneg` for m2, and `echo` or `ike-rekey` for m3;
  - new `cli` case.
- `scripts/interop/cli-live.sh` (new): drives the CLI for one protocol, then runs the daemon audit and its negative control.
- `scripts/interop/cli-pty.py` (new): runs one command on a pty and answers exactly one prompt with the expected prefix. It fails if the secret reaches the terminal output.
- `docs/reports/interop-openvpn-ipsec-m7-2026-12.md` (new), `docs/reports/leak-audit-0.1.0.md` (M7 runs, a limit), `docs/PROTOCOL_MATRIX.md`, `CHANGELOG.md`.

## Docs

- **`PROTOCOL_MATRIX.md`:**
  - every OpenVPN and IPsec row that was "unverified live" and now has a live case is marked verified, with its test and run ids;
  - the client CHILD rekey row now describes the offer as the key-share group first and then every other supported group, and adds the strongSwan delete-both behaviour;
  - "CLI" leaves both not-supported lists, and each protocol gets a CLI row;
  - the OpenVPN auth cell says live with a client certificate, offline without one.
- **`CHANGELOG.md`:**
  - a new `### Fixed` entry for the IPsec rekey offer fix (PR #43); there was none before;
  - four "the live check is pending" phrases now point to the M7 report, since those checks have run.

## Checks

- `cargo fmt --all --check`: pass.
- `ak host gate -- cargo clippy --workspace --all-targets --all-features -- -D warnings`: pass.
- `ak host gate -- cargo test -p vpn-openvpn -p vpn-ipsec --all-features` and `cargo test -p vpn-ipsec --tests`: pass. The live tests are ignored.
- `bash -n` on the changed scripts, `py_compile` on `cli-pty.py`, `check-trace.py --self-test`, and a local link and anchor check of the edited docs: pass.
- `ak host gate` never held on disk alone, so `--min-free-gb` was not used.

## Problems found and fixed (driver script only)

- **Proxy wait hang.** `cli proxy … &` backgrounded a subshell. A background subshell ignores SIGINT, so `wait` hung; `audit.sh` warns about exactly this. The proxy is now started directly. During that first run I sent SIGINT to the proxy process I had started, to unblock it.
- **Profile permissions.** The audit copy of the profile was created under umask 022, and the profile loader rightly refused it (`must not be writable by group/others`). The script now sets `umask 077`.

## Secrets

- The password is read from the fixture's run file and typed into the pty. It is never printed.
- Command output, the terminal transcripts, the `status` documents, the profile files, the daemon log and the leak traces are each checked not to contain it.
- The profile directory, the `.ovpn` bundle (including its copy of the auth file) and the audit `password_file` live under `<run>/cli/secret`, which is deleted on exit. The fixtures' teardown leak checks passed: no run key or password is in the tree.

## Lab hygiene

Every container and network carried its run label, and teardown removed them. The CLI daemons ran in private `mktemp` runtime directories and were stopped with `disconnect --all --stop`. No `vpn-client` process remained afterwards.

## Unresolved questions

- None blocking. Phase 11's status in the plan store was not changed: both PRs are open and unmerged.

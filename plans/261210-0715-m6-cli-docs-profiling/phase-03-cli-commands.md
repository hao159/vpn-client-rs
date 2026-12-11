---
phase: 3
title: "CLI commands"
status: completed
priority: P1
effort: "12h"
dependencies: [2]
---

# Phase 3: CLI commands

## Goal

The target CLI from `docs/master-prompt.md:514-540` works for WireGuard profiles: `connect`, `status`, `disconnect` and `proxy`, with stable exit codes and a versioned `status --json`. `profiles list` keeps working, and today's standalone `proxy` stays available as `proxy --foreground`.

## Context

- Today:
  - `crates/vpn-cli/src/main.rs`: exit codes 0/1/2 (`failure()` at `:94-98`), `--profiles-dir`, `-v`;
  - `profiles.rs`: `list`;
  - `proxy.rs`: a standalone session, a loopback listener, `--max-connections`, Ctrl-C disconnect (`:36-107`);
  - `tests/cli.rs`.
- Phase 2 provides the daemon, the control client (`control.rs` in the new `vpn-cli` library target), sessions keyed by (profiles dir, name), and the per-profile lock.
- User decisions (2026-12-09):
  - WireGuard profiles only, and no prompt relay;
  - `proxy` goes through the daemon by default, with `--foreground` opt-in;
  - an unknown request version is refused, so adding prompts later is a protocol version bump.
- `Session::netstack_drops` returns an `(inbound, outbound)` pair (`crates/vpn-client/src/session.rs:269-271`).

## Commands

| Command | Behaviour | Exit |
| --- | --- | --- |
| `connect --profile NAME` | Starts the daemon if needed, connects, and prints `connected NAME <session id>` once the session is up. If the profile is already connected from the same directory, prints the same and exits 0. The same name from another directory is refused. | 0 / 1 runtime / 2 usage or profile error |
| `status [--json]` | One line per session: profile, profiles dir, state, session id, uptime and netstack drops. With no daemon it prints `no sessions`, exits 0, and does not start one. | 0 / 1 |
| `disconnect --profile NAME` / `disconnect --all [--stop]` | Disconnects through the daemon. `--stop` also shuts the daemon down. Unknown profile, or no daemon: exit 1 with `not connected: NAME`. | 0 / 1 / 2 (neither or both of `--profile`/`--all`) |
| `proxy --profile NAME --listen A --remote B [--max-connections N]` | Connects the profile through the daemon if needed, starting the daemon, and attaches a listener. The listener lives in the daemon until this command exits (Ctrl-C). The profile stays connected afterwards if it was connected before; otherwise the command disconnects it on exit. If the daemon fails its identity check, the command exits 1 with a message suggesting `--foreground`. | 0 / 1 / 2 |
| `proxy --foreground ...` | Today's standalone behaviour. It takes the per-profile lock first, so a profile the daemon holds is refused with `connected in the daemon: use proxy without --foreground`, and the daemon refuses to connect a profile that a foreground proxy holds. | 0 / 1 / 2 |
| `profiles list` | Unchanged. | unchanged |

<!-- Red Team: proxy same key; user decision: daemon default, --foreground opt-in -->

- `status --json`: `{"schema_version":1,"sessions":[{"profile":..,"profiles_dir":..,"session_id":..,"state":..,"uptime_s":..,"netstack_drops":{"inbound":..,"outbound":..}}]}`. <!-- Red Team: drops schema --> The field set is the ADR 0010 contract: adding fields is compatible, while removing or renaming one bumps `schema_version`.
- No secret, key, key-file content or endpoint key is printed by any command.

## Files

- Create: `crates/vpn-cli/src/session_cmds.rs` (`connect`, `status`, `disconnect`)
- Modify: `crates/vpn-cli/src/main.rs` (subcommands), `crates/vpn-cli/src/proxy.rs` (daemon attach, plus `--foreground` with the per-profile lock), `crates/vpn-cli/tests/cli.rs` (existing proxy tests move to `--foreground` where they test the standalone path; `cli_help_lists_proxy` is extended to every subcommand)
- Create: `crates/vpn-cli/tests/cli_daemon.rs` (end to end through the real binary, with `TestPeer` profiles, a temporary runtime directory and the phase 2 drop guard)
- Modify: `CHANGELOG.md` (`[Unreleased]`: the new commands, and that `proxy` now runs through the daemon unless `--foreground` is given)

## Steps

1. Command parsing with clap, including the mutually exclusive `--profile`/`--all`, and the usage errors (exit 2) before any daemon contact.
2. Wire each command to the phase 2 control client. Map typed daemon errors to exit codes (profile errors → 2, everything else → 1), as `failure()` does today.
3. `proxy`: the daemon path and the `--foreground` path, with the per-profile lock in both directions.
4. Tests through the binary (`CARGO_BIN_EXE_vpn-client`), on all three OSes:
   - `connect` then `status --json`: validate the schema and the inbound/outbound drop fields;
   - a second `connect` of the same profile;
   - the same name from another `--profiles-dir` is refused;
   - `disconnect --profile`, `disconnect --all`, and `disconnect --all --stop` (the daemon is gone afterwards);
   - `status` with no daemon does not spawn one: no daemon process appears and no lock is held in the runtime directory, which holds on Windows too because the pipe name derives from that directory;
   - `proxy` relays one TCP echo to the `TestPeer` through the daemon, and its listener is gone after the `proxy` process is killed;
   - `proxy --foreground` keeps today's behaviour, and the existing tests stay green;
   - `proxy --foreground` is refused while the daemon holds the profile, and `connect` is refused while a foreground proxy holds it;
   - usage errors return 2.
5. Live check on Linux against the lab VM peer (the `scripts/interop/up.sh` profile): `connect`, a TCP echo via `proxy`, `status`, `disconnect`. Phase 5 runs it under the leak audit and records it.

## Verification

- `ak host gate -- cargo test -p vpn-cli --all-features` passes; CI `check` is green on three OSes.
- `vpn-client --help` lists `profiles`, `connect`, `status`, `disconnect` and `proxy`. The `cli_help_matches_guide` test (in `tests/cli.rs`, added by phase 7) compares the help text with `docs/guide/cli.md`.

## Risk

- Exit-code or JSON changes after release break scripts. Response: the contract lives in ADR 0010 and the schema test, and changes go through the CHANGELOG like library breaks.
- `proxy` now needs the daemon by default, which is a behaviour change for existing users. Response: the CHANGELOG entry and the `--foreground` hint in the error message.

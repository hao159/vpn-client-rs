# Phase implementation report: daemon prompt relay and protocols

## Executed phase

- Phase: `phase-10-daemon-prompt-relay-and-protocols`
- Plan: `plans/261211-1127-m7-production-openvpn-ipsec/`
- Branch: `feat/m7-daemon-prompt-relay`, on `origin/main` after PR #40
- Status: completed

## What changed

- **Control protocol v2** (`crates/vpn-cli/src/daemon/protocol.rs`). `VERSION = 2`. New daemon frames `Prompt { id, kind, profile, remote, label }` and `PromptCancel { id }`. New client frames `PromptReply::{PromptAnswer { id, text }, PromptDismiss { id }}`. `text` is a `SecretText` (`Zeroizing<String>`, redacted `Debug`), and frame buffers are zeroized when read and written. A parse error on a frame whose `op` is a prompt reply becomes the fixed text `invalid prompt reply`. `write_frame_at` and `read_frame_at` handle another version, and `read_first_byte` with `read_frame_rest` let the daemon tell a late frame from a detach byte. `SessionInfo` gains `protocol` and `last_error`.
- **Daemon** (`daemon/mod.rs`, new `daemon/prompt_relay.rs`):
  - For `Connect` and `ProxyAttach`, a `Conversation` splits the stream. A reader task forwards `PromptReply` frames, and the handler relays `ChannelPrompter` prompts and cancels while the connect runs.
  - The per-profile name lock stays held, and the 300 s `interactive_timeout` is the only timer.
  - After the final response, late replies are discarded for 500 ms. After that, any byte from a proxy client detaches it, as before.
  - `SessionPrompter` relays while the issuing stream is attached and keeps the first relayed password in a `SecretString` to answer later password prompts. With the stream gone, any other prompt is dismissed and the last error is settled as the reauthentication message.
  - Failed sessions stay in `status` as `failed` with `last_error`, until the profile is connected or disconnected again. They do not block the idle exit.
  - A version mismatch is refused in the client's own version.
  - The endpoint audit marker now comes from `SessionEvent::RemoteSelected`. WireGuard has no such event and keeps its config marker.
  - The test seam is a `ConfigFactory`, plus `serve_with_factory` behind the new `testing` feature.
- **IPsec engine:** emits `RemoteSelected` once per attempt, after it resolves the gateway.
- **vpn-client:** `Session::capabilities()` and a `sanitize_text` re-export. These two small additions sit outside the phase's file list; `status` needs `Capabilities.protocol`, and `vpn-cli` reaches `vpn-core` only through `vpn-client`.
- **Client** (`control.rs`, `session_cmds.rs`, `proxy.rs`):
  - `request_with_prompts` answers through an `Answerer` on a blocking thread and reads frames from a buffer, so reading stays cancel-safe. A cancelled prompt's answer is not sent.
  - `prompt_text` builds `[vpn-client <profile> → <remote>] <label>: `, with remote and label reduced to printable ASCII.
  - `TerminalAnswerer` reads the answer with `rpassword`. Without a terminal it refuses with `profile needs a password; run in a terminal or add password_file`.
  - `proxy --foreground` uses a local terminal prompter.
  - A v1 daemon gets the v1 `Shutdown` fallback on `disconnect --all --stop`, and other commands say to run that.
  - `status` text appends the protocol and `error: ...`.
- **Docs:** `docs/guide/cli.md` (new Prompts section, upgrades, `status` fields), `profiles.md`, `troubleshooting.md`, the `docs/SECURITY_MODEL.md` control-daemon rows, and `CHANGELOG.md`.

## Tests

- New tests in `daemon/relay_tests.rs`:
  - an answered prompt and a dismissed one;
  - a client that leaves mid-prompt;
  - the interactive timeout, with paused time;
  - concurrent connects that each get only their own prompt;
  - a second client of the same profile that waits and never sees the prompt;
  - late replies drained without detaching a proxy, and a byte after the drain that detaches it;
  - a reconnect that reuses the kept password;
  - an OTP reconnect that ends `failed` with the reauthentication message;
  - a v1 client refused in v1;
  - client-side answering and refusal;
  - redaction across the log (trace level), `status`, `Debug` and error responses, for accepted, late, unknown-id and malformed answers.
- New tests elsewhere:
  - in `protocol.rs`: prompt frame round trips, version refusal in both directions, the exact v1 `Shutdown` bytes, and malformed prompt replies;
  - in `control.rs`: ESC, OSC and CSI labels and the fixed prefix;
  - in `cli_daemon.rs`: the non-terminal refusal through the daemon and in the foreground with a real IPsec profile, and a fake v1 daemon that `status` reports and `disconnect --all --stop` stops;
  - in `daemon.rs`: a prompt relayed over the real endpoint through `serve_with_factory`;
  - in vpn-ipsec: `RemoteSelected` asserted in two engine tests.
- Commands run (all through `ak host gate`, no `--min-free-gb` needed):
  - `cargo test -p vpn-cli --all-features`: pass.
  - `cargo test -p vpn-ipsec --all-features engine`: pass.
  - `cargo test --workspace --all-features`: pass.
  - `cargo clippy --workspace --all-targets --all-features -- -D warnings`: clean.
  - `cargo fmt --all --check`: clean.
  - `cargo build -p vpn-cli --no-default-features`: pass.
  - `RUSTDOCFLAGS=-D warnings cargo doc -p vpn-cli -p vpn-client-rs --all-features --no-deps`: clean.
  - `cargo deny check`: advisories, bans, licenses and sources ok. `rpassword` 7.5.5 and `rtoolbox` add only a duplicate-`windows-sys` warning.

## Deviations and decisions

- **Mock reconnects.** The mock engine cannot rebind: `connect_rebinding` returns `Unsupported` for it. The reconnect tests therefore run a new mock attempt through the session's own `SessionPrompter`, which is what a rebind generation calls. The `Failed` transition is then scripted on the session watcher, as the existing `reconnecting_sessions_stay_listed_until_they_fail` test does. The watcher now passes the state it observed to `remove_ended`.
- **Reauthentication message.** The plan's template `run vpn-client connect <profile>` became `reauthentication needed: run vpn-client connect --profile <name>`. The CLI takes `--profile`, so the bare form would not run.
- **Prompt remote.** Both engines prompt before they pick a server, so the `remote` in a prompt is the configured value (OpenVPN `remotes` joined by `, `, or the IPsec `gateway`), not the resolved address.
- **The `failed` state in `status`.** Before this change, `status` dropped a session as soon as it failed, so the last error could not be shown. Failed entries now stay, and `reconnecting_sessions_stay_listed_until_they_fail` asserts the `failed` entry instead of an empty list.
- **Phase file.** Its status was not edited; the orchestrator owns plan status.

## Unresolved questions

- Is the runnable `--profile` form of the reauthentication message acceptable in place of the literal template?

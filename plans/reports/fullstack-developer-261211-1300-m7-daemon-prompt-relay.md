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

- **Mock reconnects.** Superseded by the review fixes below: the mock engine can now rebind (`MockEngine::rebinding`), and the reconnect tests run real rebinds. The watcher passes the state it observed to `remove_ended`.
- **Reauthentication message.** The plan's template `run vpn-client connect <profile>` became `reauthentication needed: run vpn-client connect --profile <name>`. The CLI takes `--profile`, so the bare form would not run.
- **Prompt remote.** Both engines prompt before they pick a server, so the `remote` in a prompt is the configured value (OpenVPN `remotes` joined by `, `, or the IPsec `gateway`), not the resolved address.
- **The `failed` state in `status`.** Before this change, `status` dropped a session as soon as it failed, so the last error could not be shown. Failed entries now stay, and `reconnecting_sessions_stay_listed_until_they_fail` asserts the `failed` entry instead of an empty list.
- **Phase file.** Its status was not edited; the orchestrator owns plan status.

## Review fixes

Four commits on the branch: `209bc12`, `ec67947`, `412c4de` and `41c1460`.

1. **Terminal and exit when a request ends mid-prompt.** `request_with_prompts` keeps the open read in a guard. When the guard is dropped with the read still pending (a final response, or any early return), it calls the new `Answerer::abandon`. `TerminalAnswerer` saves the `/dev/tty` termios before each no-echo read (rustix `termios` feature, safe API) and restores it in `abandon`. `main` calls `runtime.shutdown_background()` after `block_on`, so the process does not wait for the blocking read. Test: `the_final_response_returns_without_waiting_for_a_pending_answer` (a stuck answerer; the request returns within 5 s and `abandon` ran).
2. **`PromptCancel` before the final response.** `Conversation::respond` first drains queued cancels, then writes `PromptCancel` for every prompt still open, in id order, and dismisses it. Test: `an_open_prompt_is_cancelled_before_the_final_response` (the daemon stops mid-prompt). It fails without the fix.
3. **A cancelled queued prompt is not forwarded.** `forward` skips a prompt that `PromptAnswers::is_open` no longer lists. Test: `a_prompt_cancelled_before_it_was_relayed_never_reaches_the_client` (the first prompt times out in the queue and only the retry is relayed). It fails without the fix.
4. **One terminal read in `proxy --foreground`.** `TerminalPrompter` keeps the running read in a slot behind a tokio mutex. A new prompt waits for a stale read to end before it asks. `cancel` prints the same notice as the relayed path, and a guard abandons a pending read when the command returns. Test: `a_timed_out_prompt_keeps_the_terminal_until_its_read_ends` (mock engine with a 200 ms interactive timeout; at most one read runs, one cancel notice, two reads).
5. **Real end-to-end rebind tests.** `MockEngine::rebinding(lost, after)` (vpn-core, `mock` feature) ends the first `lost` tunnels with `TunnelLost`, and `ConnectConfig::supports_rebinding` and `connect_rebinding` accept such a mock. `connect_rebinding_rejects_mock_config` still covers a plain mock. New daemon tests:
   - `a_lost_tunnel_reconnects_with_the_relayed_password_and_asks_the_client_nothing`: a second tunnel is established, `status` is `connected` with no error, and the client's stream gets no frame.
   - `a_lost_tunnel_that_needs_a_new_one_time_code_ends_failed_with_reauthentication`: `status` shows `failed` with the reauthentication message after the session's Failed-then-Warning events.

   The two scripted reconnect tests were removed, since these replace them. The first connect test keeps its connect half.
6. **Kept passwords by label.** `SessionPrompter` keeps a map from prompt label to password. Labels are stable per profile (`OpenVPN password for <user>`, `IPsec password for <identity>`). Test: `a_kept_password_answers_only_a_prompt_with_its_own_label`.
7. **Cancel notice.** The notice now reads `the prompt is no longer wanted; press Enter`. Neither the daemon nor vpn-core passes a reason with a cancel (a deadline and the end of an attempt look the same), so none is claimed.
8. **Docs.**
   - SECURITY_MODEL: the relayed-secret row notes that serde_json's unescape buffer and rpassword's internal copies are not wiped. The rows also name the new tests.
   - troubleshooting: the notice, and two prompting commands in one terminal racing for input.
   - cli.md: the notice, abandoning a read, one read at a time in the foreground, and label-keyed passwords.
   - CHANGELOG: `status --json` lists failed entries, `disconnect` of a failed session exits 0, and `MockEngine::rebinding`.

Also fixed: `rpassword` and `secrecy` were listed a second time under the Windows-only dependencies of `vpn-cli`. The duplicate is removed.

Verification:
- `cargo test -p vpn-cli --all-features` passes (42 lib, 1 bin, and the integration suites), and the lib and bin tests passed 6 runs in a row.
- `cargo test -p vpn-core --all-features` and `cargo test -p vpn-core -p vpn-client-rs --all-features --lib` pass.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` and `cargo fmt --all --check` are clean.
- `cargo build -p vpn-cli --no-default-features` passes, and rustdoc with `-D warnings` is clean.

Limit: on Windows, `abandon` cannot restore the console mode without raw console FFI, which the crate does not use. It still prints a newline, and the process exits without waiting.

## Unresolved questions

- Is the runnable `--profile` form of the reauthentication message acceptable in place of the literal template?
- On Windows, an abandoned prompt read leaves the console mode as rpassword set it, unless the shell resets it. Restoring it needs the console API through FFI. Is that acceptable, or should a follow-up add it?

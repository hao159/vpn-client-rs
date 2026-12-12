---
phase: 10
title: "Daemon prompt relay and protocols"
status: completed
priority: P1
effort: "22h"
dependencies: [9]
---

# Phase 10: Daemon prompt relay and protocols

## Goal

`connect`, `status`, `disconnect` and `proxy` handle OpenVPN and IPsec profiles through the daemon. Password and OTP prompts reach the terminal of the command that asked for the connection. A later reconnect reuses a relayed password, and ends with a clear status when it needs a fresh OTP.

## Context

- **Protocol.** `VERSION = 1`, and any other version is refused (`crates/vpn-cli/src/daemon/protocol.rs:14, 179-195, 229-232`). The `Request` variants carry no credential (`:30-56`). Hand-written `"v":1` frames sit in tests (`protocol.rs:286, 299, 315`).
- **Dispatch.** Dispatch starts at `daemon/mod.rs:389`. `handle` owns the stream and calls `self.connect(&target, ...)` without it (`mod.rs:388-391, 579`). `connect` holds the per-profile name lock for the whole attempt (`mod.rs:431-433`). After `ProxyListening`, any byte detaches a proxy (`mod.rs:612`).
- **Malformed frames.** A malformed frame is logged and echoed with the serde error text (`mod.rs:382-384`; `protocol.rs:224-235`). That text can quote a string value.
- **Session options.** `SessionOptions.interactive_timeout` defaults to 300 s (`crates/vpn-core/src/session.rs:98`).
- **Prompts.** Server text in prompts: `PromptRequest::Secret { label }` has no sanitize contract (`crates/vpn-core/src/prompt.rs:31-39`). `sanitize_text` exists (`crates/vpn-core/src/packet.rs:208`).
- **Tests.** The daemon builds every session from `Profile::load` (`mod.rs:455-458`). The mock engine already has prompt steps (`crates/vpn-core/src/mock.rs:25, 85-86`), but no profile can produce it, so tests need a seam. <!-- Red Team: test seam -->
- **ADR 0010.** No secret crosses the control channel. ADR 0011 (phase 1) amends this: the relayed answer is the only exception.
- **`unsafe` (ADR 0009).** A new `unsafe` block needs a new ADR (`docs/adr/0009-versioning-and-releases.md:48`). The only `unsafe` module is the Windows ACL module in `vpn-client-rs`.
- **User decision (2026-12-11).** The daemon keeps a relayed password, zeroized, for the session and reuses it on reconnect. A reconnect that needs a fresh OTP ends the session with status `reauthentication needed: run vpn-client connect <profile>`.
- **Earlier phases.** Phase 2 makes the daemon use `connect_rebinding`, and phase 8 adds the `vpn-cli` protocol features.

## Files

- Modify: `crates/vpn-cli/src/daemon/protocol.rs`:
  - `VERSION = 2`.
  - Daemon to client: `Prompt { id, kind: secret|otp, profile, remote, label }` and `PromptCancel { id }`. Client to daemon: `PromptAnswer { id, text }` and `PromptDismiss { id }`.
  - Prompt frames are valid only between a `Connect`/`ProxyAttach` request and its `Connected`/`ProxyListening` or failure response.
  - `PromptAnswer.text` deserializes into a zeroizing type. Frames are read into `Zeroizing<Vec<u8>>`. Any parse error on a frame whose `op` is a prompt frame maps to a fixed string. <!-- Red Team: redaction of malformed frames -->
  - Tests build frames from `VERSION`, not literals.
- Modify: `crates/vpn-cli/src/daemon/mod.rs`:
  - **Handler restructure.** For `Connect` and `ProxyAttach`, split the stream into a reader and a writer task, and feed answers through an mpsc channel into a `ChannelPrompter` (`prompt.rs:89-114`).
  - **Timeout.** Use `SessionOptions.interactive_timeout` (300 s) and add no timer of its own.
  - **Late frames.** After the response, the daemon reads and discards any late prompt frames for a short drain period before a proxy stream counts bytes as a detach.
  - **Name lock.** The per-profile name lock stays held while a prompt is open; the guide states that a second command for the same profile waits.
  - **Session prompter.** The session's prompter, built per session at the first `connect`, behaves as follows:
    - while the issuing stream is attached, it relays;
    - it keeps the first answer to a `Secret` prompt in a `SecretString` for the session's life and answers later `Secret` prompts with it;
    - it dismisses `Otp` prompts once the stream is gone. Phase 2 turns that dismissal into `Failed` with a warning, and the daemon records `reauthentication needed: run vpn-client connect <profile>` as the session's last error.
  - **Test seam.** A `#[cfg(any(test, feature = "testing"))]` config factory (`Fn(&Key) -> Result<ConnectConfig>`) replaces `Profile::load` in tests.
  - **Audit marker.** The endpoint audit marker comes from the session event that names the remote in use (phase 5; the IPsec engine emits the same event), not from the profile.
- Modify: `crates/vpn-cli/src/session_cmds.rs`, `proxy.rs`:
  - Answer prompts by reading from the terminal without echo with `rpassword`, a dependency of `vpn-cli` only (user decision, Validation Session 1). <!-- Updated: Validation Session 1 - rpassword chosen -->
  - If `rpassword` fails `cargo deny`, stop and ask the user: new `unsafe` needs a new ADR (ADR 0009).
  - Every label is passed through `sanitize_text` and printed after a fixed prefix the server cannot control: `[vpn-client <profile> → <remote>]`. <!-- Red Team: prompt phishing -->
  - When stdin is not a terminal, dismiss the prompt and exit 1 with "profile needs a password; run in a terminal or add password_file".
  - **Upgrade path.** On the old daemon's version refusal, `disconnect --all --stop` falls back to sending a v1 `Shutdown` frame, and other commands tell the user to run it. <!-- Red Team: upgrade path -->
- Modify: `status` (human and `--json`) to show `protocol`, taken from `Capabilities.protocol`, and the last error. Adding fields keeps `schema_version` 1 (ADR 0010). These consumers stay compatible and get checked:
  - `crates/vpn-cli/src/session_cmds.rs:17, 147, 169`;
  - `crates/vpn-cli/tests/cli_daemon.rs:123, 231`;
  - `scripts/interop/run-matrix.sh:156-161`;
  - `scripts/leak/audit.sh:184`;
  - `docs/guide/cli.md:126-142`.
- Modify: `crates/vpn-cli/tests/cli_daemon.rs`, `daemon.rs`, `tests/support/mod.rs` (end-to-end tests through the config factory with the mock engine's prompt steps)
- Modify: `crates/vpn-cli/src/daemon/log.rs`: assert that labels are logged and answers never are.
- Modify: `docs/guide/cli.md`, `docs/guide/troubleshooting.md`, `docs/SECURITY_MODEL.md` (control daemon: the relayed secret and how long it is kept), `CHANGELOG.md`

## Steps

1. Protocol v2 messages, with serde round-trip and refusal tests (version mismatch in both directions), and the v1 `Shutdown` fallback.
2. The handler restructure and the session prompter. Tests:
   - a prompt answered; one dismissed;
   - the client disconnecting mid-prompt;
   - the interactive timeout (paused time);
   - two concurrent connects, each getting only its own prompts;
   - a second client attached to the same profile never receiving the first client's prompt;
   - a late answer after the response, drained without detaching a proxy;
   - after `connect` has exited, a mock reconnect reusing the kept password without prompting;
   - after `connect` has exited, a mock reconnect that needs an OTP ending `Failed` with the reauthentication message in `status`.
3. Client-side no-echo prompting, sanitization with the fixed prefix (tests with ESC and OSC bytes in labels), and the non-terminal refusal.
4. Protocol status fields. Disconnect and the idle exit behave as for WireGuard.
5. Redaction: a known answer fed through the relay must be absent from the daemon log, the `status --json` output, the session `Debug` output and every error response. This includes a late answer, a mistyped answer and an answer for an unknown id.

## Verification

- `ak host gate -- cargo test -p vpn-cli --all-features` on Linux; CI covers macOS and Windows.
- `cargo deny check` passes with the terminal-input crate.

## Risk

- No-echo input on Windows without new `unsafe`. Signal: no maintained crate passes `deny.toml`. Response: stop and ask the user, since a new `unsafe` block needs a new ADR.

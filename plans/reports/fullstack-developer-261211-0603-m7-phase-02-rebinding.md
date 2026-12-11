# Phase 2: session rebinding for OpenVPN and IPsec

Branch `feat/m7-session-rebinding`, PR #30 (not merged).

## What changed

- `crates/vpn-client/src/client.rs`: `connect_rebinding` now accepts OpenVPN and IPsec. Fortinet SSL VPN and mock still return `Unsupported`. A new public method, `ConnectConfig::supports_rebinding()`, says which configurations it accepts, and the engine choice moved into a helper, `rebinding_engine`. The rustdoc lists which losses trigger a rebind and what happens when the configuration changes or a prompt is dismissed. The `lib.rs` overview line was also updated, because it still said "WireGuard" only.
- `crates/vpn-openvpn/src/engine.rs`, `crates/vpn-ipsec/src/engine.rs`: the module docs now list which driver exits are `TunnelLost`. The engines got no `new_rebinding`: both drivers already return `TunnelLost` for loss, and the engines keep no state between attempts.
- `crates/vpn-core/src/session.rs`: when a rebind returns `Cancelled` and no shutdown was requested, the session now ends `Failed` with `Warning("tunnel rebind failed: a prompt was dismissed")`. A rebind ended by shutdown still goes `Disconnecting` and then `Disconnected`.
- `crates/vpn-cli/src/daemon/mod.rs`: a new `pub async fn connect_session` picks `connect_rebinding` or `connect` by calling `supports_rebinding()`. The daemon uses it, and so does `crates/vpn-cli/src/proxy.rs` for `--foreground`.
- Docs: `CHANGELOG.md` has three Unreleased/Changed entries, including the change in WireGuard CLI behaviour. `docs/PROTOCOL_MATRIX.md` has a rebinding row for each engine, and the WireGuard row is updated. `docs/guide/library.md` was updated.

## Test evidence

- OpenVPN, `crates/vpn-openvpn/src/engine/tests.rs`:
  - `a_lost_tunnel_rebinds_with_a_new_generation`: the server sends its exit notification. The session goes `Reconnecting{0}` and then `Connected`. The second generation echoes, the first channel is closed in both directions, and the server sees two connections.
  - `a_rebind_with_another_address_fails_the_session`: the second push assigns `10.208.0.3`. The session ends `Failed` with the "negotiated tunnel configuration changed" warning, and nothing is installed.
  - Both tests use a new in-test server that accepts several connections.
- IPsec, `crates/vpn-ipsec/src/engine/tests.rs`: the same two tests under paused time.
  - Loss comes from an unanswered liveness check on the first IKE SA.
  - The gateway records 2 IKE SAs and 1 DELETE, which belongs to the second SA when the session disconnects.
- vpn-core, `crates/vpn-core/tests/session_lifecycle.rs`:
  - `a_rebind_whose_prompt_is_dismissed_fails_with_the_reason` wraps `MockEngine` and keeps its prompt step. The test checks for `Failed`, the warning, and only 2 attempts (no retry).
  - `shutdown_during_a_rebind_prompt_still_disconnects` checks that the session ends `Disconnected` with no `Failed` state and no warning.
- vpn-cli: `daemon::tests::reconnecting_sessions_stay_listed_until_they_fail`.
- Commands, all passing:
  - `ak host gate -- cargo test -p vpn-core -p vpn-client-rs -p vpn-cli --all-features`
  - `ak host gate -- cargo test --workspace --all-features` (37 suites ok)
  - `ak host gate -- cargo clippy --workspace --all-targets --all-features -- -D warnings`
  - `cargo fmt --all --check`
  - `cargo build -p vpn-client-rs --no-default-features --features {mock,ipsec,fortissl}` with no warnings

## Deviations from the phase file

1. **Daemon test.** The phase asks for "a mock session that loses its tunnel". This is not possible as written: `connect_rebinding` must keep refusing mock, and the mock driver never returns `TunnelLost`. The test therefore inserts a real mock session and runs the daemon's real `watch_session` on a scripted state sequence: `Reconnecting`, `Connecting`, `Reconnecting`, `Connecting`, `Connected`, then `Failed`. It checks that the entry stays through every state and is removed on `Failed` with its lock released. The `Disconnected` path was already covered by the existing test. Proving the same thing with a live engine would need a public engine seam in `vpn-client` and a `Cargo.toml` change, which are outside this phase's files.
2. **Where the engine proofs live.** They run in each engine crate's own `engine/tests.rs`, through `vpn_core::TunnelSession::connect_managed`, not through `vpn_client::Session`. The scripted servers are `pub(crate)` or `cfg(test)`, and reaching them from `vpn-client` would need manifest changes.
   - These tests check "old sockets fail closed" at the packet-channel level: the old generation's channel is closed in both directions.
   - At socket level, `SessionSlot` fencing (old sockets and lookups failing closed) is engine-agnostic and was already covered by the existing managed tests in `vpn-client`'s `client.rs`.
3. **IPsec test gateway.** The scripted gateway is in `crates/vpn-ipsec/src/handshake/tests.rs`, not in `testing/builders.rs` as the phase file says. It gained two test-only fields: `silent_liveness_first_sa` and `later_address`.
4. **Overview doc.** `crates/vpn-client/src/lib.rs` got a one-line rustdoc fix, which is outside the listed files.

## Unresolved

- OpenVPN and IPsec rebinding are not yet verified live (a later lab phase).

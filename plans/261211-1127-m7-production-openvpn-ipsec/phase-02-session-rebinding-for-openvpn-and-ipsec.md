---
phase: 2
title: "Session rebinding for OpenVPN and IPsec"
status: completed
priority: P1
effort: "12h"
dependencies: [1]
---

# Phase 2: Session rebinding for OpenVPN and IPsec

<!-- Red Team: added after three reviewers traced that no reconnect path exists for OpenVPN and IPsec (user decision 2026-12-11: add rebinding for both) -->

## Goal

When an established OpenVPN or IPsec tunnel ends with `TunnelLost`, the same `Session` reconnects through the managed rebinding path, as WireGuard sessions already do. The daemon and `proxy` use that path for every protocol.

## Context

- `VpnClient::connect` builds a raw session. `monitor_raw` turns any driver exit, `TunnelLost` included, into `SessionState::Failed` with no retry (`crates/vpn-core/src/session.rs:446-452, 638-668`).
- The managed loop (`supervise_managed`, `session.rs:695-775`) rebinds only on `TunnelLost`. `connect_rebinding` refuses OpenVPN, IPsec, FortiSSL and mock with `Unsupported` (`crates/vpn-client/src/client.rs:195-240`). WireGuard opts in through `WireGuardEngine::new_rebinding` (`crates/vpn-wireguard/src/engine.rs:47-53`).
- A rebind whose negotiated `TunnelConfig` differs from the first is terminal: `Config("rebind rejected: negotiated tunnel configuration changed")` (`session.rs:303-311`). The user decision (2026-12-11) keeps this rule: a reconnect that gets a different address or routes ends the session with that error.
- A rebind that ends `Cancelled` becomes `Disconnected` with no warning (`session.rs:766-770`). A dismissed prompt during a rebind lands here, so the user would see a clean disconnect instead of a reason.
- The daemon calls the raw `self.client.connect(config, ConnectOptions::default())` (`crates/vpn-cli/src/daemon/mod.rs:467-469`). `watch_session` removes the entry on `Failed` (`mod.rs:724-743`). `proxy --foreground` uses its own connect call (`crates/vpn-cli/src/proxy.rs:124`).
- Drivers already return `TunnelLost` for loss (`crates/vpn-ipsec/src/driver.rs:176, 319`; `crates/vpn-openvpn/src/driver.rs:134, 191`).

## Files

- Modify: `crates/vpn-openvpn/src/engine.rs`, `crates/vpn-ipsec/src/engine.rs`: a `new_rebinding` constructor, as in WireGuard, if the engines need a flag. Otherwise the existing constructors serve both paths, and the module docs say which errors are `TunnelLost`.
- Modify: `crates/vpn-client/src/client.rs`: `connect_rebinding` accepts `OpenVpn` and `Ipsec`. FortiSSL and mock keep `Unsupported`. Rustdoc updated.
- Modify: `crates/vpn-core/src/session.rs`: a rebind that ends `Cancelled` because a prompt was dismissed (not because of a shutdown) becomes `Failed` with a `SessionEvent::Warning` that names the reason. A rebind ended by a shutdown stays `Disconnected`.
- Modify: `crates/vpn-cli/src/daemon/mod.rs`, `crates/vpn-cli/src/proxy.rs`: use `connect_rebinding` for every protocol it accepts; fall back to `connect` for the others.
- Modify: `crates/vpn-core/tests/session_lifecycle.rs`, `crates/vpn-client/tests/multi_session.rs` (or a new `rebinding.rs`), `crates/vpn-cli/tests/daemon.rs`
- Modify: `docs/guide/library.md` (rebinding now covers OpenVPN and IPsec), `docs/PROTOCOL_MATRIX.md` (session rebinding rows), `CHANGELOG.md`

## Steps

1. Offline proof per engine. With the scripted OpenVPN server (`crates/vpn-openvpn/src/testing/fixtures.rs`) and the scripted gateway (`crates/vpn-ipsec/src/testing/builders.rs`), make the established driver return `TunnelLost`. Assert that the session goes `Reconnecting` → `Connected` with a new generation, that old sockets fail closed, and that new sockets work.
2. A reconnect with a different assigned address ends `Failed` with the "configuration changed" error, for both engines.
3. Make the dismissed-prompt rebind case `Failed` with a reason, and test it with the mock engine's prompt step (`crates/vpn-core/src/mock.rs:25, 85-86`).
4. Switch the daemon and the foreground proxy to `connect_rebinding`. Daemon tests: a mock session that loses its tunnel stays in the table through `Reconnecting`, and is removed only on `Failed` or `Disconnected`.

## Verification

- `ak host gate -- cargo test -p vpn-core -p vpn-client-rs -p vpn-cli --all-features`
- Clippy with warnings denied; CI green on three OSes.

## Risk

- The daemon changes behaviour for WireGuard too: sessions now rebind instead of failing. The user confirmed this (Validation Session 1), and it matches the WireGuard rebinding verified live in M1 (`live_session_rebind`). The CHANGELOG states it. <!-- Updated: Validation Session 1 - all protocols rebind in the CLI -->

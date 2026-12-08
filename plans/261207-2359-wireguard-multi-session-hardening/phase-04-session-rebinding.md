---
phase: 4
title: "Session rebinding"
status: completed
priority: P1
effort: 12h
dependencies: [1, 2, 3]
---

# Phase 4: Session rebinding

## Goal and contract

Keep one public `Session`, ID, registry entry and state/event stream across a real tunnel loss. Open new sockets on the recovered tunnel; never migrate old streams, datagrams or lookups. Make automatic rebinding an explicit `VpnClient::connect_rebinding(config, options)` choice for WireGuard; preserve default `connect` and the established idle/rekey behavior. `Session::watch_state` exposes the existing state watch; event delivery remains best effort. No new negotiated-config semantics: same `TunnelConfig` required on rebind, otherwise fail closed.

Today [the core monitor](../../crates/vpn-core/src/session.rs) marks driver exit `Failed`, and the façade takes the packet channel once in [client.rs](../../crates/vpn-client/src/client.rs). [The existing restart test](../../crates/vpn-wireguard/tests/loopback_peer.rs) demonstrates in-driver recovery, not a rebind. [boringtun 0.7.1](https://docs.rs/crate/boringtun/0.7.1/source/src/noise/timers.rs) reports the same `ConnectionExpired` for failed rekey (90 s attempts) and idle key expiry (540 s); opt-in deliberately treats either as a new generation, leaving normal rekey and the default idle path intact.

## Files

- Modify `vpn-core/src/{session,state,error,engine,lib}.rs` and `vpn-core/tests/session_lifecycle.rs`; `vpn-wireguard/src/{engine,driver}.rs`; `vpn-netstack/src/{stack,tcp,udp,lib}.rs`; `vpn-client/src/{client,session,lib,dns}.rs`, its `Cargo.toml` (test tracing if needed), and `vpn-client/tests/live_wireguard.rs` (all under `crates/`). Put façade lifecycle tests alongside the private managed-connect helper in `client.rs`, with a test-only scripted `VpnEngine`; keep `multi_session.rs` as a regression test.
- Extend `scripts/interop/{m1-fixture,run-m1}.sh`; update `README.md`, `docs/{ROADMAP,ARCHITECTURE,PROTOCOL_MATRIX,SECURITY_MODEL}.md` and add a dated M1 interop report only after the corresponding evidence exists.

## Tasks & acceptance

<!-- Red team: authenticated publication, admission fencing, deterministic cleanup and live causal proof -->

- [x] Share engine-attempt logic in core and add a managed install/retire handoff for one generation. Preserve `TunnelSession::connect`/`take_packets` for raw consumers; no per-packet relay. In opt-in WireGuard, typed driver loss (expiry) drives recovery, not lossy events or ICMP; cancelled, clean, panicked and unclassified exits do not retry. Reuse the same credentials. Managed connect/reconnect requires a boringtun-verified response to this attempt’s fresh initiation before publication; a responder slot created by an incoming initiation alone does not qualify. Reuse boringtun’s packet/result APIs, not custom crypto; add a controlled test for the distinction.
- [x] On recoverable loss, fence admissions, retire/stop/join the old stack, then make bounded attempts with `SessionOptions::reconnect` and `connect_timeout`. Use `Connected → Reconnecting → Connecting → Connected/Failed` and a fresh retry budget per loss. Submit explicit shutdown intent and fence admissions **before** the disconnect future’s first wait; parent/drop/explicit cancellation all have priority over install and retry. Keep the driver alive for the final TCP RST poll when possible. The supervisor owns cleanup even if the caller stops waiting; take the candidate driver immediately upon engine return, cancel-and-join on rejection, and on timeout abort and observe termination of the **current** driver before retrying or reporting teardown complete.
- [x] Publish a new stack/channel only after fresh peer confirmation, `TunnelConfig` equality and successful stack setup. Use a short per-session generation lock plus a retirement fence checked under the old stack’s socket admission lock, so a cloned old handle cannot admit sockets after retirement. Do not hold locks across `.await`. Pending DNS pins the generation across UDP/TCP, and cannot succeed using a replacement. Wake and release old sockets and their packet/buffer storage after the final poll; stale handle polls and drops must detect closure before looking up removed handles. Discard queued stack datagrams and never move an old packet to a new channel. Keep stable ID, state watch, event receiver, registry entry and cumulative drop counters.
- [x] Script a private managed façade test engine to return fresh packet channels, typed loss and optionally a different negotiated config; do not add a new public mock protocol behavior. Prove success, full events, retry exhaustion, config rejection with candidate resources released, caller disconnect cancellation during retirement, parent/drop races, timeout abort of the current generation, admission paused after handle clone, stale TCP/UDP/DNS cleanup across repeated recoveries, and isolation of B. Preserve existing raw/session and ordinary WireGuard rekey coverage.
- [x] Live: establish traffic on both peers, delete/recreate only A’s kernel WireGuard interface using the same key and published outer endpoint, and hold it down while client traffic induces expiry. Record boringtun’s failed-rekey timeout branch (not merely `ConnectionExpired`), with expiry and restore deadlines well below the 540 s idle window. Arm a run-local barrier before outage; while the peer is still down, latch the test’s observed post-loss `Reconnecting` **or** `Connecting` plus fenced admission; restore on that latch, not a dropped event or one transient watch value. Budget retries for the bounded VM restore, then require a fresh authenticated generation, unchanged ID/registry, failed old handles, fresh TCP/UDP/DNS success and uninterrupted B traffic. A simple recovering echo is not a pass.

**Extension trace:** OpenVPN may push changed addresses, routes or DNS. The session-socket and per-generation packet-channel contracts stay stable; its engine and acceptance rules for renegotiated configuration would change. Test a replacement with mismatched configuration now to prove M1 does not publish stale configuration. No new protocol abstraction or implementation in M1.

## Verification

- `ak host gate --max-wait 0 -- cargo test -p vpn-core --features mock --test session_lifecycle`
- `ak host gate --max-wait 0 -- cargo test -p vpn-client-rs --all-features --lib --test multi_session --test tunnel_dns` and `ak host gate --max-wait 0 -- cargo test -p vpn-wireguard --test loopback_peer peer_restart_recovers`.
- Run `ak host gate --max-wait 0 -- bash scripts/interop/run-m1.sh all` from the non-root Linux client against the lab VM. Include all M1 cases, with `live_session_rebind --ignored --exact` for the restart (`rebind` isolates this case). Include `live_idle_545s` and `live_rekey_soak_200s` once each for baseline default behavior, using a run-owned M1 fixture mode with the legacy profiles’ keepalive choices and plain echo. Verify both client and peer rekey evidence. Never use legacy fixed-name setup/teardown in the shared lab.
- Local offline gate: `cargo fmt --all --check`; through the host gate, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`, `cargo build -p vpn-client-rs --no-default-features --features mock`, and `cargo deny check`. Before closing M1, require passing existing CI check jobs on Linux/macOS/Windows and the deny job on the reviewed revision; record live Linux and CI evidence separately before updating status.

Evidence: the [Linux M1 interop and local offline gates](../../docs/reports/interop-wireguard-m1-2026-12.md) passed. [GitHub Actions](https://github.com/hao159/vpn-client-rs/actions/runs/48005537708) passed Linux, macOS, Windows and `deny` on the reviewed implementation commit `ab844ec`.

**Risk / rollback:** A restarted peer can recover inside the original driver without exercising session rebinding. Require observed reconnect plus a new authenticated generation and old-handle closure. If the test cannot reliably force a real drop, capture timer/handshake evidence and fix the fixture instead of passing on a successful echo alone.

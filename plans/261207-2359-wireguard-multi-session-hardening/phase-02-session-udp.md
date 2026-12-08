---
phase: 2
title: "Session UDP"
status: completed
priority: P1
effort: 9h
dependencies: [1]
---

# Phase 2: Session UDP

## Goal

Offer bounded datagram sockets over the existing session stack; no OS UDP API on the inner path. The [pinned smoltcp UDP adapter](https://github.com/smoltcp-rs/smoltcp/blob/7de37764f793ad70c44096d746f9f8715496709b/src/socket/udp.rs) provides one waker per direction, consumes oversized receives, and does not prevent a duplicate bind; enforce the application contract above it.

## Files

- Modify workspace `Cargo.toml` (enable smoltcp `socket-udp`), `crates/vpn-netstack/src/{stack,tcp,ports,error,lib}.rs`; create `crates/vpn-netstack/src/udp.rs` and `crates/vpn-netstack/tests/pipe_udp.rs`; extend `pipe_tcp.rs` if needed to cover the mixed socket cap.
- Modify `crates/vpn-client/src/{session,lib}.rs`; extend `m1-fixture.sh`, `run-m1.sh`, `live_wireguard.rs`. `NetStackConfig` stays source-compatible.

## Tasks & acceptance

<!-- Red team: bounded rings, shutdown cutoff, two-way channel closure and listener liveness -->

- [x] Expose synchronous `Session::udp_bind(SocketAddr)` and matching `NetStack::udp_bind`; export the session `UdpSocket` with `local_addr`, async `send_to` and async `recv_from`. Resolve wildcard for the requested family to the stack’s concrete configured address. Validate the bind, address family, port and unsupported IPv6 scope/flow values before use; reject same-family duplicate binds. UDP reservations are family- and stack-scoped, separate from TCP. For port zero draw an OS-random starting point on each allocation and probe free ports without unbounded retries; release reservations on drop.
- [x] Bound UDP metadata and bytes: eight is a ceiling per direction, not guaranteed usable depth under ring wrap padding. Reject sends over `mtu - 28` (IPv4) or `mtu - 48` (IPv6) before queueing. A full queue waits; successful send means whole datagram enqueued, not delivered. Preserve empty datagrams and source endpoint. A short receive buffer consumes one datagram and returns a typed truncation error; overflow drops the new datagram. Honor `UdpMetadata.local_address` to avoid delivering broadcast or multicast to the concrete bind.
- [x] Serialize same-direction waiters with cancel-safe async gates; allow simultaneous send and receive. Register the smoltcp waker under the stack mutex, notify after enqueue, and never hold the mutex across `.await`. Observe cancellation and *either* packet-channel closure before ordinary dispatch; watch `tx.closed()` even when never blocked and the RX half is still open. Close and wake UDP before final TCP RST polling. Only smoltcp-queued datagrams are guaranteed discarded on ordinary shutdown: packets already committed to the old engine channel may still leave that engine, but can never be moved to a replacement.
- [x] Enforce the existing total socket budget when TCP replenishes its listener pool. A cap-exhausted empty pool registers a listener waiter under the stack mutex; releasing a slot wakes and allows replenishment, and stack shutdown wakes the waiter with `Closed`. Test both with TCP and UDP contending for the last slot.
- [x] Add paired-stack tests for IPv4/IPv6 boundaries, zero length, source, short buffer, invalid/duplicate binds, port release, mixed-size ring wrap, full queue/resume, cancelled pending send not emitted, and pending send/receive wake on shutdown and outbound-only closure while RX remains open. Use permits/barriers to race cancellation with returning capacity and distinguish stack-queued from channel-committed datagrams. Add live WireGuard UDP echo on `10.99.0.1:7007` with exact payload and source.

## Verification

- `ak host gate --max-wait 0 -- cargo test -p vpn-netstack --test pipe_udp --test pipe_tcp`
- `ak host gate --max-wait 0 -- cargo test -p vpn-client-rs --all-features --test multi_session`
- `ak host gate --max-wait 0 -- bash scripts/interop/run-m1.sh udp` on the designated VM; the runner executes `live_udp_echo --ignored --exact` and compares the client host before/after.

**Risk / rollback:** Reject impossible sends immediately; the pinned buffer maps both impossible and temporarily full queues to `BufferFull`. If TCP refill cannot enforce the shared cap without stalling, resolve and test it in `stack.rs`/`tcp.rs`; do not silently permit extra sockets or split to an unrelated cap.

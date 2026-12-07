---
phase: 4
title: "Userspace netstack"
status: completed
priority: P1
effort: "8h"
dependencies: [3]
---

# Phase 4: Userspace netstack

## Goal
`vpn-netstack` runs one smoltcp TCP/IP stack per session over a `vpn_core::NetstackPackets` channel and exposes `TcpStream` (tokio `AsyncRead + AsyncWrite`) and `TcpListener`, with bounded memory, backpressure, malformed-packet tolerance and clean shutdown.

## Context
- ADR 0003. smoltcp 0.14.0 API verified in the registry source on 2026-12-07:
<!-- Red Team: Verified smoltcp semantics - 2026-12-07 -->
  - Verified behaviour (do not re-litigate): smoltcp has NO listen backlog — one listening socket accepts one connection, and a listening socket that received a SYN locks to that 4-tuple; a SYN with no matching listening socket is answered with RST. `Config::new` sets `random_seed: 0` and TCP ISNs derive from it, so the seed MUST be set from the OS RNG. `poll_delay` returns `Option<smoltcp::time::Duration>` (not std). `set_timeout`/`set_keep_alive` take `Option<smoltcp::time::Duration>`. `add_default_ipv4_route`/`add_default_ipv6_route` return `Result`. `tcp::Socket::rx_fin_received` is private — never use it. A TCP socket with unsent data makes `poll_delay` return `Some(0)`.
  - `smoltcp::phy::Device` with GAT tokens: `fn receive(&mut self, ts: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)>`, `fn transmit(&mut self, ts: Instant) -> Option<Self::TxToken<'_>>`, `fn capabilities(&self) -> DeviceCapabilities`.
  - `RxToken::consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R`; `TxToken::consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R`.
  - `iface::Config::new(HardwareAddress::Ip)`, `Interface::new(config, &mut device, now)`, `iface.update_ip_addrs(|addrs| …)` (default capacity 2 addresses), `iface.routes_mut().add_default_ipv4_route(gw)` / `add_default_ipv6_route(gw)`, `iface.poll(now, &mut device, &mut sockets) -> PollResult`, `iface.poll_delay(now, &sockets) -> Option<Duration>`, `iface.context()`.
  - `socket::tcp::Socket::new(rx, tx)` with `tcp::SocketBuffer::new(vec![0; n])`; `connect(cx, remote, local)`, `listen(port)`, `send_slice`, `recv_slice`, `can_send`, `can_recv`, `may_send`, `may_recv`, `state`, `close`, `abort`, `set_congestion_control(CongestionControl::Cubic)`, `set_nagle_enabled`, `set_timeout`, `set_keep_alive`, `register_recv_waker`, `register_send_waker` (wakers need the `async` feature, enabled in phase 2).
  - Time: `smoltcp::time::Instant::now()` (std feature).
<!-- Red Team: Drop counters outside mutex - 2026-12-07 -->
- Concurrency model: `Arc<Shared>` where `Shared { inner: std::sync::Mutex<Inner>, notify: tokio::sync::Notify, counters: Arc<DropCounters> }` with `DropCounters { dropped_in: AtomicU64, dropped_out: AtomicU64 }` (counters live outside the mutex; `ChannelDevice` holds a clone of the same `Arc<DropCounters>`); `Inner { iface, sockets: SocketSet<'static>, device: ChannelDevice, ports: PortAllocator, closing: Vec<SocketHandle>, shutdown_called: HashSet<SocketHandle>, listener_handles: HashSet<SocketHandle>, listeners: HashMap<u16, Vec<SocketHandle>>, closed: bool }`. Never hold the mutex across `.await`.
- Imports used throughout: `use smoltcp::time::Duration as SmolDuration;` (all smoltcp timeouts), `std::time::Duration` (tokio sleeps/timeouts).
- Drop counters count **netstack-side** drops only (outbound: channel full/closed; inbound: malformed or oversize packet). The WireGuard driver's `PacketsDropped` events (phase 5) count driver-side drops; the two are never summed.
- Disconnect RST flush to the peer is done by the phase 5 driver; this phase only guarantees `shutdown()` queues the RSTs into the outbound channel before returning.

## Files to Create / Modify
- Modify: `crates/vpn-netstack/src/lib.rs`
- Create: `crates/vpn-netstack/src/{error.rs,config.rs,device.rs,ports.rs,stack.rs,tcp.rs}`
- Create: `crates/vpn-netstack/tests/pipe_tcp.rs`, `crates/vpn-netstack/tests/support/mod.rs`
<!-- Red Team: OS RNG dependency - 2026-12-07 -->
- Modify: `crates/vpn-netstack/Cargo.toml` — add `getrandom = { workspace = true }` to `[dependencies]` if phase 2 did not already list it (workspace pins `getrandom = "0.4"`).

## Public contract
```rust
#[derive(Debug, thiserror::Error)] #[non_exhaustive]
pub enum NetStackError {
    #[error("netstack is shut down")] Closed,
    #[error("connect timed out")] ConnectTimeout,
    #[error("connection refused or reset")] ConnectionReset,
    #[error("no free local ports")] NoFreePorts,
    #[error("socket limit {0} reached")] TooManySockets(usize),
    #[error("address family not configured on this stack: {0}")] AddressFamily(std::net::SocketAddr),
    #[error("invalid netstack config: {0}")] Config(String),
}
pub const LISTEN_BACKLOG: usize = 16; // listening sockets pooled per TcpListener
#[derive(Debug, Clone)]
pub struct NetStackConfig { pub addresses: Vec<ipnet::IpNet>, pub mtu: u16, pub tcp_rx_buffer: usize, pub tcp_tx_buffer: usize, pub max_sockets: usize, pub connect_timeout: std::time::Duration }
impl NetStackConfig { pub fn from_tunnel(cfg: &vpn_core::TunnelConfig) -> Self } // buffers 512 KiB each, max_sockets 256, connect_timeout 10 s
pub struct NetStack { /* Arc<Shared>, CancellationToken, JoinHandle<()> */ }
impl NetStack {
    pub fn spawn(config: NetStackConfig, packets: vpn_core::NetstackPackets) -> Result<NetStack, NetStackError>;
    pub async fn tcp_connect(&self, remote: std::net::SocketAddr) -> Result<TcpStream, NetStackError>;
    pub async fn tcp_listen(&self, port: u16) -> Result<TcpListener, NetStackError>;
    pub fn dropped_outbound(&self) -> u64;
    pub fn dropped_inbound(&self) -> u64;
    pub async fn shutdown(self);
}
pub struct TcpStream { /* Arc<Shared>, SocketHandle */ }   // impl AsyncRead, AsyncWrite, Drop; fn peer_addr(&self) -> SocketAddr
pub struct TcpListener { /* Arc<Shared>, port: u16, pool: Vec<SocketHandle> (LISTEN_BACKLOG listening sockets) */ }
impl TcpListener { pub async fn accept(&mut self) -> Result<(TcpStream, std::net::SocketAddr), NetStackError>; }
```
<!-- Red Team: Listener backlog contract - 2026-12-07 -->
- `accept()` after `NetStack::shutdown()` (or after the run loop exits) returns `Err(NetStackError::Closed)`; it never hangs.

## Tasks

### Task 4.1 — Config, errors, port allocator
- Goal: `error.rs`, `config.rs`, `ports.rs` per contract.
- Target files: those files; `lib.rs` declares modules and re-exports `NetStack, NetStackConfig, NetStackError, TcpStream, TcpListener, LISTEN_BACKLOG`.
- Steps:
  1. `NetStackConfig::validate()` (private, called by `spawn`): addresses non-empty, at most 2 (smoltcp default capacity), at most one IPv4 and one IPv6; mtu 576..=9000; buffers ≥ 4096; `max_sockets` ≥ 1.
<!-- Red Team: Randomized ephemeral ports - 2026-12-07 -->
  2. `PortAllocator { next: u16, in_use: HashSet<u16> }` over 49152..=65535. `PortAllocator::new()` draws a random start: `let mut b = [0u8; 2]; getrandom::fill(&mut b).expect("OS RNG unavailable"); let next = 49152 + (u16::from_le_bytes(b) % 16384);`. Also provide `PortAllocator::with_start(start: u16)` (`#[cfg(test)]`, asserts `start >= 49152`) for deterministic unit tests. `allocate() -> Option<u16>` scans at most 16384 candidates from `next`, wrapping from 65535 back to 49152, skipping ports in `in_use`; on success inserts the port and sets `next` to the following port (wrapping). `release(port)` removes it from `in_use`. Unit tests (in `ports.rs`): `allocates_all_16384_then_fails` (16384 allocations succeed, all distinct, all in 49152..=65535; the 16385th returns `None`), `release_then_reallocate` (after exhausting, release one port; the next `allocate()` returns exactly that port), `wraps_from_top` (`with_start(65535)`: first allocation is 65535, second is 49152), `random_start_in_range` (`new().next` is in 49152..=65535).
- Success criteria: unit tests pass.
<!-- Red Team: Exact unit test count - 2026-12-07 -->
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-netstack --lib` exits 0 and prints `test result: ok. 4 passed`.

### Task 4.2 — ChannelDevice
- Goal: a smoltcp `Device` over the packet channel with strict validation and non-blocking transmit.
- Target files: `crates/vpn-netstack/src/device.rs`.
- Steps:
<!-- Red Team: Device tx-blocked flag and shared counters - 2026-12-07 -->
  1. `struct ChannelDevice { rx_queue: VecDeque<Bytes>, tx: mpsc::Sender<Bytes>, mtu: usize, counters: Arc<DropCounters>, tx_blocked: bool }`, where `counters: Arc<DropCounters>` where `pub(crate) struct DropCounters { pub dropped_in: AtomicU64, pub dropped_out: AtomicU64 }`, and `Shared` holds the same `Arc<DropCounters>` as its `counters` field (so the counters are outside the mutex and the device increments them without a cycle through `Shared`). `NetStack::dropped_inbound()/dropped_outbound()` read `shared.counters.dropped_in/dropped_out` with `Ordering::Relaxed`. Tokens: `RxTok(Bytes)` and `TxTok<'a>(&'a mpsc::Sender<Bytes>, &'a AtomicU64)` (the second field is `&counters.dropped_out`).
  2. `receive`: pop front of `rx_queue`; return `(RxTok(pkt), TxTok(..))`.
  3. `transmit`: when `tx.capacity() == 0` set `self.tx_blocked = true` and return `None` (smoltcp retries later = backpressure); else `Some(TxTok)`.
  4. `TxTok::consume(len, f)`: `let mut buf = BytesMut::zeroed(len); let r = f(&mut buf);` then `tx.try_send(buf.freeze())`; on `Full` or `Closed` increment `dropped_out` (Relaxed). Return `r`.
  5. `capabilities()`: `medium = Medium::Ip`, `max_transmission_unit = mtu`, `max_burst_size = None`, checksums default (compute and verify).
  6. Inbound validation happens before enqueue (task 4.3): `vpn_core::is_plausible_ip_packet(&pkt, mtu)`; failures increment `counters.dropped_in` (Relaxed).
- Success criteria: compiles; behaviour covered by task 4.5.
- Verify: `ak host gate --max-wait 2m -- cargo build -p vpn-netstack` exits 0.

### Task 4.3 — Stack task and lifecycle
- Goal: `stack.rs` implements `NetStack::spawn`, the poll loop, `dropped_*`, and `shutdown`.
- Target files: `crates/vpn-netstack/src/stack.rs`.
- Steps:
<!-- Red Team: Random ISN seed and route Result - 2026-12-07 -->
  1. `spawn`: validate config; build `ChannelDevice` with `packets.tx` and a fresh `Arc<DropCounters>`; `let mut config = Config::new(HardwareAddress::Ip); let mut b = [0u8; 8]; getrandom::fill(&mut b).expect("OS RNG unavailable"); config.random_seed = u64::from_le_bytes(b);` then `Interface::new(config, &mut device, Instant::now())`; push each address as `IpCidr::new(ip.into(), prefix_len)`; for the IPv4 address call `routes_mut().add_default_ipv4_route(own_v4).expect("route table has capacity")`, same for IPv6 with `add_default_ipv6_route(own_v6).expect("route table has capacity")` (own address as gateway is valid for `Medium::Ip`; task 4.5 test `connect_off_subnet` proves it). Create `Shared`, a `CancellationToken`, and spawn `run(shared, packets.rx, cancel)`.
  2. `run` loop:
     ```text
     loop {
       let (delay, tx_blocked) = { lock inner; drain up to 256 packets from rx with try_recv into device.rx_queue (validate each);
                     device.tx_blocked = false;
                     // Advice checkpoint: split borrows for poll - 2026-12-07
                     iface.poll(now, &mut device, &mut sockets);   // split borrows first: let Inner { iface, device, sockets, .. } = &mut *guard;
                     reap_closing(&mut inner);            // step 3
                     refill_listeners(&mut inner);        // task 4.4 step 5
                     let d = iface.poll_delay(now, &sockets);
                     (d, device.tx_blocked) };            // unlock before awaiting
       let delay: std::time::Duration = delay
           .map(|d| std::time::Duration::from_micros(d.total_micros()))
           .unwrap_or(std::time::Duration::from_millis(250))
           .max(std::time::Duration::from_millis(1));
       select! { biased;
         _ = cancel.cancelled() => break,
         // Advice checkpoint: reserve arm breaks on Err - 2026-12-07
         permit = tx.reserve(), if tx_blocked => { if permit.is_err() { break; } }   // an Ok permit is dropped here, returning the slot
         pkt = rx.recv() => match pkt { Some(p) => push validated p into rx_queue under lock, None => break },
         _ = shared.notify.notified() => {},
         _ = tokio::time::sleep(delay), if !tx_blocked => {},
       }
     }
     on exit: lock; set inner.closed = true; abort() every TCP socket (smoltcp wakes registered wakers on state change and queues an RST for each synchronized connection); run ONE final iface.poll(now, &mut device, &mut sockets) so those RSTs are written into the outbound channel; unlock; shared.notify.notify_waiters().
     ```
<!-- Red Team: Tx-blocked spin and poll-delay conversion - 2026-12-07 -->
     Notes for the executor: `tx` is a clone of the outbound `mpsc::Sender<Bytes>` kept by `run` (the device owns the other clone). `tx.reserve()` resolves to `Result<Permit, SendError>`; on `Err` (receiver gone) `break`. The `if tx_blocked` / `if !tx_blocked` guards prevent a busy spin: while the channel is full the loop does not wake on the 0-ms `poll_delay` that unsent data produces, only on channel capacity, inbound packets, notify, or cancel. The delay conversion is exactly `std::time::Duration::from_micros(d.total_micros())` (smoltcp's `Duration::total_micros()` returns `u64`); do not rely on a `From` impl. The 1 ms floor prevents a hot loop when `poll_delay` returns 0 for other reasons.
  <!-- Advice checkpoint: prune listener_handles - 2026-12-07 -->
  3. `reap_closing`: for each handle in `inner.closing`: if socket `state()` is `Closed` or `TimeWait`, remove it from `sockets`, remove it from `inner.shutdown_called`, and release its local port (release the port only when `inner.listener_handles.remove(&handle)` returns `false`; always remove the handle from `listener_handles` when its socket is removed); keep others.
  <!-- Advice checkpoint: shutdown(mut self) with Option task - 2026-12-07 -->
  4. `shutdown(mut self)`: `self.cancel.cancel(); if let Some(t) = self.task.take() { let _ = t.await; }` (field `task: Option<JoinHandle<()>>`, because `NetStack` implements `Drop`). When it returns, `inner.closed == true` and the final poll has queued RSTs to the outbound channel. `Drop for NetStack`: cancel the token.
  5. `dropped_outbound/dropped_inbound`: read `shared.counters.dropped_out` / `dropped_in` with `Ordering::Relaxed`. Rustdoc on both: "Packets dropped inside the netstack (outbound: channel full/closed; inbound: malformed or larger than MTU). Driver-side drops are reported separately by the protocol engine."
- Success criteria: compiles.
- Verify: `ak host gate --max-wait 2m -- cargo build -p vpn-netstack` exits 0.

### Task 4.4 — TcpStream and TcpListener
- Goal: async TCP over the stack.
- Target files: `crates/vpn-netstack/src/tcp.rs`.
- Steps:
  <!-- Advice checkpoint: cancel-safe tcp_connect - 2026-12-07 -->
  1. `tcp_connect(remote)`: return `AddressFamily` if no configured address matches the family of `remote`. Under lock: if `closed` → `Closed`; if `sockets.iter().count() >= max_sockets` → `TooManySockets`; allocate a port (`NoFreePorts`); create a socket with `vec![0; tcp_rx_buffer]` / `vec![0; tcp_tx_buffer]`; `set_congestion_control(CongestionControl::Cubic)`; `set_nagle_enabled(false)`; `set_keep_alive(Some(SmolDuration::from_secs(25)))`; `set_timeout(Some(SmolDuration::from_secs(60)))`; `connect(iface.context(), remote, local_port)`; add to `sockets`. Unlock, `notify.notify_one()`. Then await with `tokio::time::timeout(connect_timeout, poll_fn(...))` where the poll fn locks, checks the socket: `SynSent` → `register_send_waker(cx.waker())` and Pending; `Closed` → Ready(Err(ConnectionReset)); any other state → Ready(Ok) (the peer may already have sent FIN). Build `let stream = TcpStream { shared, handle }` right after adding the socket, before the first `.await`; on timeout or error call `abort()` under the lock and return the error. Dropping `stream` (including when the caller cancels this future) pushes the handle to `closing`.
<!-- Red Team: EOF vs reset without private FIN flag - 2026-12-07 -->
  2. `AsyncRead::poll_read`: lock; if `closed` → `Err(io::ErrorKind::NotConnected)`. If `can_recv()` → `recv_slice(buf.initialize_unfilled())`, `advance`, unlock, `notify_one()`, Ready(Ok). Else if `!may_recv()`: match `state()`:
     - `CloseWait | LastAck | Closing | TimeWait` → Ready(Ok(())) with 0 bytes (EOF: peer sent FIN).
     - `Closed` and `inner.shutdown_called.contains(&handle)` → Ready(Ok(())) (EOF after our own orderly close).
     - `Closed` and the app never called shutdown/close → Ready(Err(io::ErrorKind::ConnectionReset)).
     - any other state → Ready(Ok(())) (EOF).
     Else `register_recv_waker`, Pending. Never call `rx_fin_received` (private in smoltcp 0.14).
  3. `AsyncWrite::poll_write`: `can_send()` → `send_slice`, unlock, `notify_one()`, Ready(Ok(n)); `!may_send()` → `Err(BrokenPipe)`; else `register_send_waker`, Pending. `poll_flush` → Ready(Ok(())). `poll_shutdown` → `close()`, insert handle into `inner.shutdown_called`, `notify_one()`, Ready(Ok(())).
  4. `Drop for TcpStream`: lock (if poisoned, return); if state is not `Closed` call `close()` and insert into `shutdown_called`; push handle to `closing`; `notify_one()`.
<!-- Red Team: Listener backlog pool - 2026-12-07 -->
  5. `tcp_listen(port)`: under lock: `closed` → `Err(Closed)`; if `sockets.iter().count() + LISTEN_BACKLOG > max_sockets` → `Err(TooManySockets(max_sockets))`. Create `LISTEN_BACKLOG` (= 16) sockets via helper `new_listen_socket(cfg, port) -> tcp::Socket` (buffers as in step 1, `set_nagle_enabled(false)`, `set_keep_alive(Some(SmolDuration::from_secs(25)))`, `set_timeout(Some(SmolDuration::from_secs(10)))` so a half-open SYN that never completes frees its slot, then `listen(port)`); add each to `sockets`, record handles in `inner.listener_handles`, store them in `TcpListener.pool: Vec<SocketHandle>`. Also register the pool in `inner.listeners: HashMap<u16, Vec<SocketHandle>>` (keyed by port) so `refill_listeners` can maintain it.
     <!-- Advice checkpoint: accepted socket 60 s timeout - 2026-12-07 -->
     - `accept(&mut self)` = `poll_fn`: lock; if `inner.closed` → Ready(Err(Closed)). Scan `pool` in order; the first socket whose state is `Established` or `CloseWait` is taken: call `set_timeout(Some(SmolDuration::from_secs(60)))` on it (the 10 s value is only for half-open handshakes); remove it from `pool`, `listener_handles`, and `inner.listeners[port]`; create a replacement via `new_listen_socket` and push its handle to all three while STILL holding the lock; read `remote_endpoint()` → `SocketAddr`; unlock; `notify_one()`; Ready(Ok((TcpStream, addr))). If none is ready: `register_recv_waker(cx.waker())` on every pooled socket, Pending. The run loop's final `notify_waiters()` plus socket `abort()` on exit wake a pending `accept`, which then observes `closed` and returns `Err(Closed)`.
     <!-- Advice checkpoint: refill re-arms listeners in place - 2026-12-07 -->
     - `refill_listeners(&mut Inner)` (called in the run loop after `reap_closing`): for every `(port, pool)` in `inner.listeners`, any pooled handle whose state is `Closed` is re-armed IN PLACE: `sockets.get_mut::<tcp::Socket>(h).listen(*port).expect("closed socket can listen")`. `listen` resets a closed socket and keeps its timeout, keep-alive and nagle settings. Never remove and re-add a socket here: smoltcp reuses slot indices, so a new handle would leave `TcpListener.pool` stale. Destructure first (`let Inner { listeners, sockets, .. } = inner;`) to satisfy the borrow checker.
     - `Drop for TcpListener`: lock (if poisoned, return); `abort()` every pooled socket, push each to `closing`, remove the port from `inner.listeners`; `notify_one()`.
- Success criteria: compiles with zero clippy warnings.
- Verify: `ak host gate --max-wait 2m -- cargo clippy -p vpn-netstack --all-targets -- -D warnings` exits 0.

### Task 4.5 — Pipe integration tests
- Goal: prove TCP between two stacks joined by in-memory channels.
- Target files: `crates/vpn-netstack/tests/support/mod.rs`, `crates/vpn-netstack/tests/pipe_tcp.rs`.
- Steps:
  1. Support `fn pipe(capacity: usize) -> (NetstackPackets, NetstackPackets)`: two `mpsc::channel(capacity)` pairs crossed (A.tx → B.rx, B.tx → A.rx). `fn pattern(seed: u64, len: usize) -> Vec<u8>` deterministic xorshift64 bytes. `async fn echo_server(listener)` spawning `tokio::io::copy` per accepted stream (split with `tokio::io::split`).
  2. Stack A: `10.0.0.2/24`; stack B: `10.0.0.1/24`; mtu 1420; B listens on port 7 running `echo_server`.
  3. Tests (each wrapped in a 20 s `timeout`):
     - `echo_small`: write `b"hello"`, read back exactly `b"hello"`.
     - `bulk_8mib_verified`: concurrently write `pattern(42, 8 MiB)` and read 8 MiB back; assert equal.
<!-- Red Team: Concurrency equals backlog - 2026-12-07 -->
     - `sixteen_concurrent_streams`: 16 (== `LISTEN_BACKLOG`) tasks connect concurrently, with no client retries, each echoing 64 KiB of distinct patterns; all equal.
     - `refused_port`: `tcp_connect(10.0.0.1:9)` returns `Err(ConnectionReset)` in < 2 s.
     - `connect_off_subnet`: A configured `10.0.0.2/32`, B `10.0.0.1/32`; connect from A to `10.0.0.1:7` works (proves the default route).
     - `malformed_inbound_ignored`: clone B's `NetstackPackets::tx` before spawning B (that sender feeds A's inbound); before connecting, send through it 100 buffers of random length 1..2000 filled with `pattern` bytes plus one 9000-byte buffer; then `echo_small` succeeds and `dropped_inbound() >= 1` on A.
     - `socket_reuse`: B with `max_sockets` default, A with `max_sockets = 8`; 200 sequential connect/echo/drop cycles succeed (proves reaping and port release).
     - `shutdown_closes`: open an echo stream from A to B and echo once; `A.shutdown()` completes within 1 s; afterwards a read on that A-side stream returns `Err(_)` or `Ok(0)` within 1 s (never hangs).
<!-- Red Team: Backlog, shutdown and ISN tests - 2026-12-07 -->
     - `half_open_syn_does_not_block_listener`: clone B's inbound sender (the A→B channel tx) before spawning; inject one raw IPv4 TCP SYN built by support `fn raw_syn(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, seq: u32) -> Bytes` (uses `smoltcp::wire::{Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr, TcpControl, TcpSeqNumber, IpProtocol, ChecksumCapabilities}`; src `10.0.0.99`, src_port 40000, dst `10.0.0.1:7`) and never answer it; then `A.tcp_connect(10.0.0.1:7)` + `echo_small` completes within 2 s.
     - `accept_returns_after_shutdown`: B listens on port 8; spawn a task awaiting `listener.accept()`; sleep 100 ms; `B.shutdown()`; the task's result is `Err(NetStackError::Closed)` within 1 s.
     - `two_stacks_use_different_isn`: two separate stacks A1 and A2 (both `10.0.0.2/24`), each over its own raw pipe with no peer stack; each calls `tcp_connect(10.0.0.1:7)` (spawned, never awaited to completion); read the first packet from each raw receiver within 1 s, parse with `Ipv4Packet::new_checked` → `TcpPacket::new_checked`, assert `syn() && !ack()`; assert the two `seq_number()` values differ.
     - `backpressure_times_out`: pipe capacity 4 where the B side is a raw `NetstackPackets` that is never read (no stack B); stack A with `connect_timeout = 1 s`; `tcp_connect(10.0.0.1:7)` returns `Err(NetStackError::ConnectTimeout)` in < 3 s.
<!-- Red Team: Updated test count - 2026-12-07 -->
- Success criteria: 12 integration tests pass; total runtime < 60 s.
- Verify: `ak host gate --max-wait 2m -- cargo test -p vpn-netstack` exits 0 and prints `test result: ok. 4 passed` for the lib unit tests and `test result: ok. 12 passed` for `pipe_tcp`.

## Failure Protocol
If any Verify step does not meet its stated pass condition, STOP this phase.
Do not improvise a fix, retry blindly, or reason around the failure.
Spawn the `kongming` subagent for next-step counsel and pass:
- the phase and task id,
- what you attempted (the steps you ran),
- the exact command and its full output,
- the pass condition it failed to meet.
Apply kongming's guidance, then re-run the Verify step.
If `kongming` cannot be spawned in this environment, STOP and report the same
failure evidence to the user. Never continue by self-reasoning.

## Phase Verification
- `cargo fmt --all --check`; `ak host gate --max-wait 2m -- cargo clippy --workspace --all-targets --all-features -- -D warnings`; `ak host gate --max-wait 2m -- cargo test --workspace --all-features` all exit 0.
- Commit: `feat(netstack): add smoltcp userspace TCP stack over packet channels`.

## Risk Assessment
- Unverified: smoltcp has no path-MTU discovery or SACK. Signal: bulk test throughput collapses at mtu 1280 in phase 7. Response: record the number; do not tune inside this phase.
- Signal: a stream hangs because a waker is never re-registered after `notify`. Response: Failure Protocol with the hanging test name.

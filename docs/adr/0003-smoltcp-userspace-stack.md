# ADR 0003: smoltcp userspace network stack

## Status

Accepted, 2026-12-07

## Context

Mode A gives applications TCP connections over the tunnel without a tun device, route or DNS change. Something must turn the engine's IP packets into TCP streams inside the process. smoltcp 0.14.0 (0BSD, 2026-08-17) is the de-facto Rust userspace TCP/IP stack and is used by onetun for the same purpose. Each VPN session needs its own stack so that sessions on overlapping CIDRs stay isolated.

## Decision

- Use smoltcp 0.14 with features `std`, `async`, `medium-ip`, `proto-ipv4`, `proto-ipv6`, `socket-tcp`, `socket-tcp-cubic` (default features off).
- One stack task per session owns the smoltcp `Interface` and drives it from the session's packet channel and a poll deadline.
- Stream handles and the stack task share state through `Arc<std::sync::Mutex<…>>`. The lock is never held across an `.await`.
- UDP sockets (and therefore tunnel DNS) are deferred to the multi-session milestone.

## Consequences

- Each session is isolated by construction: its sockets live in its own `SocketSet`.
- A blocking mutex keeps the stack simple and fast, at the cost of a strict rule (no lock across `.await`) that code review must enforce.
- smoltcp has no listen backlog: one listening socket accepts one connection, so listeners keep a pool of listening sockets.
- No path-MTU discovery: MTU comes from the tunnel configuration. smoltcp sends SACK blocks but ignores received ones, and fast retransmit resends one segment, so by itself it recovers multi-segment loss by retransmission timeout.
- smoltcp 0.14.0 hard-codes a 1 s minimum RTO. On the interop path (7 ms RTT, 0.6–2.8 % ambient loss each way) that stalled bulk transfers for 1 s per loss episode, about 93 % of the elapsed time. The workspace therefore pins smoltcp to main rev `7de3776`, which adds `set_min_rto`, and sets 200 ms (the Linux value) on every socket. An 8 MiB echo at MTU 1420 went from 93 s to 6.7 s. The pin is removed once a smoltcp release contains `set_min_rto`.
- Open defects of smoltcp at the pinned revision (checked 2026-12-22): Cubic grows its window by one segment for each ACK and leaves recovery at the first new ACK, which slows uploads after a loss ([#1275](https://github.com/smoltcp-rs/smoltcp/issues/1275)); a lost FIN is not repeated if three duplicate ACKs arrive while only it is outstanding ([#1276](https://github.com/smoltcp-rs/smoltcp/issues/1276)); a fast retransmit can send up to one segment beyond a peer window smaller than a segment ([#1234](https://github.com/smoltcp-rs/smoltcp/issues/1234)). None damages data. The 130 s stream timeout ends a connection with a lost FIN. No fork: own changes to a TCP implementation would need their own review and upkeep, so the client waits for upstream.
- smoltcp rounds the advertised window down to the window scale, so its right edge can move back over bytes that the peer has already sent. While the application does not read, the window is then closed and every later segment of the peer lies outside it. smoltcp answers such segments but does not count them for its timeout, and window probes never count, so it aborted streams of a live peer. The stack therefore times the peer itself (`flows.rs`): any segment of the connection except SYN and RST counts, and after 130 s of silence the stream is reset. A stream that the application has dropped keeps smoltcp's timeout, so that a probing peer cannot hold its buffers.
- Two more gaps of smoltcp are filled outside it, on the packets that enter and leave the stack (`flows.rs`), which keeps the decision against a fork:
  - An ACK whose SACK blocks show more than two packets held behind a gap (RFC 6675) is followed by three bare duplicates of it, once for each gap, so smoltcp repeats the missing segment at once. It counts only duplicates without data and with an unchanged window, which a peer that also sends data rarely produces.
  - After a retransmission timeout smoltcp numbers its bare ACKs and resets with the sequence number it went back to. The peer must ignore such a segment, and if both ends do this, neither accepts an ACK again. Segments without data therefore leave with the highest number sent (RFC 9293), or with the number that the peer expects while its window is closed.

## Alternatives considered

- A tun device with the OS TCP stack: forbidden in Mode A.
- A tokio actor holding the stack behind message passing: avoids the mutex but adds a round trip per read and write.
- Other userspace stacks (for example lwIP via FFI): C code and weaker Rust integration.

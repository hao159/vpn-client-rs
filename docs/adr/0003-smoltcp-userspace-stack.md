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
- Path-MTU discovery and SACK retransmit are not known to be supported `[UNVERIFIED]`; MTU comes from the tunnel configuration.

## Alternatives considered

- A tun device with the OS TCP stack: forbidden in Mode A.
- A tokio actor holding the stack behind message passing: avoids the mutex but adds a round trip per read and write.
- Other userspace stacks (for example lwIP via FFI): C code and weaker Rust integration.

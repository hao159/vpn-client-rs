# ADR 0004: Engine contract

## Status

Accepted, 2026-12-07

## Context

The master prompt (§6) asks for more than a `connect`/`disconnect`/`status` trait: the contract must cover bidirectional packet transport, packet ownership, bounded channels and backpressure, cancellation, events, assigned addresses and DNS, rekeying, shutdown and capability discovery. OpenVPN, IKEv2/ESP and Fortinet SSL VPN all carry IP packets (`docs/research/protocol-landscape.md`), and Omnitun's engines exchange IP packets over channels (`docs/research/omnitun.md`).

## Decision

- `VpnEngine::connect(&self, EngineContext) -> Result<EstablishedTunnel>`. A successful connect returns an `EstablishedTunnel` holding:
  - a `TunnelConfig` (assigned addresses, MTU, DNS servers, routes the peer allows; protocol-specific fields stay optional);
  - a bounded, bidirectional channel of IP packets as `Bytes`, which transfers packet ownership between the engine and the netstack;
  - the engine's driver task, which owns the protocol state, the transport socket and the timers.
- Events (state changes, handshakes, warnings, drops) go to the session through a bounded mpsc channel with `try_send`; a full event queue drops events (logged at debug), never blocking the data path.
- Cancellation uses `tokio_util::sync::CancellationToken` from `EngineContext`; cancelling stops the driver and closes the packet channel.
- Session-level retry with exponential backoff covers connect failures only. Mid-session re-establishment is engine-internal (WireGuard re-handshakes on its own timers); session-level rebinding of a live session to a new tunnel is not supported yet.

Protocol registry: the registry is the `ConnectConfig` enum (one variant per compiled-in protocol) plus cargo features (`wireguard`, `openvpn`, `ipsec`, `mock`) plus `pub fn protocols() -> Vec<Capabilities>` in `vpn_client`, which lists the capabilities of compiled-in engines. Each engine exposes an associated `pub fn static_capabilities() -> Capabilities`, so no engine instance is needed to answer `protocols()`.

## Consequences

- Control plane (`connect`, `TunnelConfig`, events) and data plane (packet channel, driver) are separate, and the netstack depends only on the packet channel.
- Engines never see sockets of the application, routes or DNS; any future packet-based engine plugs into the same netstack.
- Bounded channels mean an engine must handle a full queue without stalling its timers.
- A protocol that is socket-based rather than packet-based would need a second contract; none is planned.

## Alternatives considered

- The master prompt's `connect(&mut self)` / `disconnect` / `status` trait: lifecycle only, no data plane.
- Omnitun's `connect` → settings then `run(PacketIo)` on one mutable engine: workable, but it keeps the engine object borrowed for the session's life and has no capability discovery.
- Unbounded channels: simpler, but no backpressure and unbounded memory.
- Dynamic plugin registry (engines registered at run time by name, or loaded from shared libraries): no use case now, adds unsafe or global state; the enum plus features is checked at compile time.

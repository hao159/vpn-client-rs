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
- Session-level retry with exponential backoff covers connect failures only. Mid-session re-establishment is engine-internal (WireGuard re-handshakes on its own timers); session-level rebinding of a live session to a new tunnel is not supported yet (it is since [ADR 0011](0011-production-openvpn-and-ipsec.md); see also the last amendment).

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

## Amendment: interactive authentication (2026-12-08)

The decision above is unchanged. [ADR 0008](0008-fortinet.md) adds interactive authentication to the contract:

- `EngineContext.connect_timeout` is replaced by `deadline: ConnectDeadline`, a handle shared by the session's outer wait and the engine for one attempt. Engines read it on every wait (`instant()`, `sleep_until()`, `with_margin()`), never once at the start.
- `EngineContext.prompter` carries `SessionOptions.prompter`. `ctx.prompt(PromptRequest)` asks the application, and `ctx.interactive(fut)` runs any wait on the user (a prompt, a browser login callback). Both pause the deadline, bounded by `SessionOptions.interactive_timeout` per attempt, and both end with `Cancelled` when the attempt is cancelled.
- A prompt with no prompter fails with `Rejected`; a dismissed prompt fails with `Cancelled`. `VpnClient` checks `ConnectConfig::needs_prompter()` before the first attempt and returns `Config` instead.
- Browser logins and push approvals are reported as `SessionEvent::OpenBrowser` and `SessionEvent::PushPending`, not as prompts.
- An answer is never replayed: each attempt prompts again with a new `PromptId`, and the session tells the prompter (`Prompter::cancel`) when an attempt ends with a prompt still open.
- `Capabilities::interactive_auth` means "may require interactive authentication"; an engine that can prompt reports `true` whatever its configuration.

## Amendment, 2026-12-22: a reconnect may take a new configuration

A rebinding session used to end as `Failed` whenever a reconnect negotiated another address, route, DNS server or MTU. That stays the default, because sockets, access rules and logs of an application may depend on the address. Servers that lease addresses from a pool (RouterOS, most PPP servers) made such a session unusable, so the application can now accept the change:

- `SessionOptions::accept_new_tunnel_config`, or `accept_new_address = true` in a profile, takes the new configuration as a whole. It does not skip any check: the replacement is authenticated and validated like a first connect, and a profile's own route limits still apply.
- Every tunnel has its own userspace stack, built from its configuration. The old stack, with its address, routes and sockets, is closed before the replacement is set up, so nothing of it can remain. The host has no tunnel interface, address or route to update, because sessions are userspace only (Mode A).
- The new configuration becomes current in the same step that makes the session `Connected`. `SessionEvent::TunnelConfigChanged` with the old and the new configuration comes just before that state change. An unchanged configuration is silent.
- When a replacement cannot be used, its tunnel and stack are dropped together, nothing is announced, and the retry policy decides what follows. There is no return to the old address: the server has already given it up.
- Name lookups use the DNS servers of the tunnel they run on.

## Amendment, 2026-12-22: a policy for recoveries

`ReconnectPolicy` had one set of numbers for the first connect and for every lost tunnel, no time limit and no jitter, and gave every loss its full number of attempts. Its fields are public and callers write it as a literal, so a new field would break them. A second type governs recoveries alone:

- `TunnelSession::connect_managed_with` and `VpnClient::connect_with_recovery` take a `RecoveryPolicy`: attempts, first and longest delay, jitter, a time limit, and whether to return after an orderly server close. `connect` still never reconnects, and `connect_rebinding` behaves as before, with one exception: a restart notice of an OpenVPN server during the setup is now a failed attempt for every caller, where it used to end the session.
- A recovery lasts until a tunnel has stayed up for `max_backoff`, and for at least 30 seconds. Tunnels lost sooner use up attempts, so a server that accepts and drops the client at once cannot hold it in a loop. One that drops it after a longer time can, but only at that rate.
- `VpnError::Rejected` ends a recovery at once: refused credentials, failed certificate or identity checks, and security policy refusals. An engine must report these with it, and anything another attempt may cure with another error.
- `VpnError::AuthenticationFailed` is new, for a failed authentication that may be forged or outdated: an IKEv2 gateway that failed to prove its identity, or refused the client, in at least two of the three tries of a connect, an unauthenticated alert that refuses the client's certificate (TLS 1.2 only: with TLS 1.3 such an alert is authenticated, and final, or cannot be about the certificate), and a password that an OpenVPN server refuses at a renegotiation. `connect` and `connect_rebinding` treat it as before, as a failed attempt or a lost tunnel. A session with a `RecoveryPolicy` treats it as a refusal, in its first connect too. Of several OpenVPN remotes, one that refuses the certificate decides what is reported, whatever its place. This lets an attacker on the path end a recovery, which was preferred to repeating a login that the server refused.
- A socket error of an established tunnel is a lost tunnel under a `RecoveryPolicy` and ends other sessions.
- `VpnError::ServerClosed` is new, for a tunnel the server ended in order (SSTP Call Disconnect, CSTP disconnect). It ends the session unless `after_server_close` is set, because a client cannot tell a restart from an administrator who removes the user. With the option the client logs in again in full, and a removed user is refused there. An IKE DELETE, a closed L2TP call and an OpenVPN restart notice stay lost tunnels: gateways also send them when a lifetime ends or a service restarts, and stock clients return.
- A server that closes while a tunnel is being set up refuses it: an L2TP StopCCN, CDN or PPP termination, a deleted ISAKMP SA, an HTTP error of a CSTP gateway. A CSTP cookie may serve only one login, so even 502 to 504 is final there. An OpenVPN restart notice and 502 to 504 of SSTP are failed attempts.
- The time limit of a recovery stands still while a new tunnel is up. It therefore does not bound a server that keeps accepting and dropping the client; the number of attempts does.
- Once an IKEv2 gateway has authenticated, all its refusals are final, also a full address pool. Another try would send the password, and perhaps a one-time code or push request, again.
- Events name the loss, each failed attempt with the delay that follows, the new tunnel with its downtime, and the kind of reason a session gave up for.
- Between two tunnels the session has no stack. Its sockets and lookups fail; none can leave outside the tunnel.

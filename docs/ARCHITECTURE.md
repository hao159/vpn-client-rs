# Architecture

Status of every statement: **verified** means a named test or file proves it; **unverified** means it is a design statement not covered by a test. Live interop evidence is recorded in `docs/reports/interop-wireguard-2026-12.md` (phase 7).

## Overview

vpn-client-rs runs VPN tunnels inside the application process. A `VpnClient` creates `Session`s; each session owns one protocol engine (`VpnEngine`), one bounded packet channel and one userspace TCP/IP stack (`NetStack`, built on smoltcp). Applications open TCP connections with `Session::tcp_connect`; those connections exist only inside the session's stack and leave the process as encrypted UDP datagrams to the VPN peer. Nothing touches host interfaces, routes or DNS, and no TUN device is created (Mode A, userspace).

WireGuard (via boringtun) is the only real protocol. A mock engine (`MockEngine`, feature `mock`) exists for tests.

## Crates

| Crate (package) | Responsibility | Depends on |
| --- | --- | --- |
| `vpn-core` | Engine contract (`VpnEngine`, `EngineContext`, `EstablishedTunnel`), `Capabilities`, `TunnelSession` lifecycle with retry/backoff and cancellation, `SessionState`/`SessionEvent`, bounded `packet_channel`, packet plausibility check, `MockEngine` (feature `mock`) | tokio, tokio-util, bytes, ipnet, async-trait, thiserror, tracing |
| `vpn-netstack` | `NetStack`: smoltcp interface driven by a Tokio task over the packet channel; `TcpStream` (`AsyncRead`/`AsyncWrite`), `TcpListener` with `LISTEN_BACKLOG`, ephemeral port allocator, drop counters | vpn-core, smoltcp (git rev 7de3776), getrandom, tokio, bytes |
| `vpn-wireguard` | `WireGuardEngine`: UDP socket, boringtun `Tunn`, driver task (encapsulate/decapsulate, timers, allowed-IPs filter); key wrappers `PrivateKey`, `PublicKey`, `PresharedKey`; `WireGuardConfig`, `PeerConfig` | vpn-core, boringtun 0.7.1, secrecy, zeroize, base64, socket2, libc (unix) |
| `vpn-client-rs` (lib `vpn_client`) | Public façade: `VpnClient`, `Session`, `ConnectConfig`, `ConnectOptions`, TOML `Profile` loading, `proxy::ensure_loopback`, `protocols()` registry; features `wireguard` (default) and `mock` | vpn-core, vpn-netstack, vpn-wireguard (optional), serde, toml |
| `vpn-cli` (binary `vpn-client`) | `vpn-client profiles list` and `vpn-client proxy --profile --listen --remote [--max-connections]` | vpn-client-rs, clap, tracing-subscriber |

## Data path

```mermaid
flowchart LR
    App["Application"] --> TC["Session::tcp_connect"]
    TC --> NS["vpn-netstack NetStack (smoltcp)"]
    NS -->|"bounded packet channel (Bytes)"| DRV["vpn-wireguard driver (boringtun Tunn)"]
    DRV --> UDP["tokio UdpSocket (connected)"]
    UDP --> Peer["WireGuard peer"]
```

- Outbound: smoltcp emits IP packets through `ChannelDevice` into the packet channel; the driver checks the inner destination against the peer's allowed IPs, encapsulates with boringtun and sends the datagram on the connected UDP socket.
- Inbound: the driver decapsulates, accepts the packet only when its inner source is inside the allowed IPs and `vpn_core::is_plausible_ip_packet` passes (length 20..=MTU, version 4/6), then `try_send`s it to the stack. Verified offline by `tcp_echo_through_tunnel` and `bulk_4mib_through_tunnel` (`crates/vpn-wireguard/tests/loopback_peer.rs`) and `filter.rs` unit tests (`allowed_checks_membership`, `v4_src_dst`, `v6_src_dst`, `truncated_packet_is_none`).
- Live path against Linux kernel WireGuard 5.15 (Docker peer on the test VM), verified in [the interop report](reports/interop-wireguard-2026-12.md): 100 MiB echoed and compared at MTU 1420 (34.01 s), MTU 1280 (29.68 s) and MTU 1280 with 1 % added loss (54.03 s), debug build (`live_bulk_verified`); 0 `PacketsDropped` and 0 netstack drops in a 20 MiB echo (`live_dropped_packets_low`).

## Control path

`SessionState` transitions, exactly as `SessionState::can_transition_to` allows them (verified by `state_transition_table` and `state_disconnected_is_terminal` in `crates/vpn-core/src/state.rs`):

```mermaid
stateDiagram-v2
    [*] --> Connecting
    Connecting --> Connected
    Connecting --> Reconnecting
    Connecting --> Disconnecting
    Connecting --> Failed
    Connecting --> Disconnected
    Reconnecting --> Connecting
    Reconnecting --> Disconnecting
    Reconnecting --> Failed
    Reconnecting --> Disconnected
    Connected --> Disconnecting
    Connected --> Failed
    Disconnecting --> Disconnected
    Disconnecting --> Failed
    Failed --> Disconnected
    Disconnected --> [*]
```

- Retry with exponential backoff (`ReconnectPolicy`, default 3 attempts, 500 ms doubling to 8 s) applies to the initial connect only (verified: `retries_then_succeeds`, `retries_exhausted`, `connect_timeout_applies`).
- Once `Connected`, a driver exit moves the session to `Failed` (verified: `driver_exit_marks_failed`). There is no session-level re-establishment after a tunnel drop.
- Cancellation: `disconnect`, the parent `CancellationToken` and dropping the session all end in `Disconnected` (verified: `connect_then_disconnect`, `cancel_during_connect`, `parent_cancel_marks_disconnected`, `drop_marks_disconnected`, `drop_cancels_driver`). A driver that does not stop within `shutdown_timeout` (default 5 s) is aborted (verified: `shutdown_timeout_aborts_driver`).
- WireGuard rekeying is handled inside boringtun's timers; it is not a `SessionState` transition. Live rekey evidence (`live_rekey_soak_200s`, [interop report](reports/interop-wireguard-2026-12.md)): client `HandshakeCompleted` at 0.0 s and 120.3 s over a 200 s soak with 2001 verified round trips, and the VM's `latest-handshakes` advanced during the soak. Idle expiry (`live_idle_545s`): one `ConnectionExpired` at 540.0 s, session still `Connected` at 560 s, and the next outbound packet started a fresh handshake.

## Concurrency and backpressure

- **Stack task.** Each `NetStack` runs one Tokio task that owns the smoltcp `Interface` and `SocketSet` behind `Shared::inner` (`std::sync::Mutex`). Rule: the lock is never held across `.await`; socket operations lock, act, release and wake the task through a `Notify`. The task reads at most `INBOUND_BATCH` (256) inbound packets per iteration and sleeps until smoltcp's next timer, at most `IDLE_POLL` (250 ms) and at least `MIN_POLL` (1 ms). smoltcp timestamps come from a monotonic clock, not the wall clock.
- **Driver task.** Each WireGuard session runs one driver task: a `select!` over outbound packets, a 250 ms `TIMER_INTERVAL` tick for boringtun timers (placed so that it is not starved under inbound load; verified: `timers_survive_inbound_flood`) and UDP receive. The UDP receive buffer is enlarged to 4 MiB with `socket2` (best effort).
- **Bounded channels.** The packet channel has `DEFAULT_PACKET_CAPACITY` = 1024 packets per direction (`SessionOptions::packet_capacity`), the event channel 64 events (verified bounded: `channel_is_bounded`, `packet_channel_is_bounded`). Nothing grows without bound on a slow consumer.
- **Drop counters.** When the inbound channel is full, the driver drops the packet and counts it; drop counts are reported as `SessionEvent::PacketsDropped` about once per second (every fourth tick). The netstack counts its own drops (`Session::netstack_drops()`); outbound writes that find the channel full set `tx_blocked` and the stack task waits for capacity instead of spinning. A full event queue drops events (logged at debug). TCP flow control above the stack applies backpressure to writers (verified: `backpressure_times_out`).
- **Socket limits.** `NetStackConfig::max_sockets` defaults to 256; ephemeral ports are allocated from 49152–65535 starting at a random offset (verified: `allocates_all_16384_then_fails`, `random_start_in_range`, `socket_reuse`).
- **UDP errors.** ICMP-driven UDP errors (connection refused/reset, host/network unreachable, would-block, `EMSGSIZE`) are transient and only counted (verified: `message_too_long_is_transient`, `other_io_errors_end_the_driver`, `peer_restart_recovers`). Consequence: a dead network leaves the session `Connected` until WireGuard's own expiry raises `ConnectionExpired`.

## Operating modes

- **Mode A (userspace):** implemented. `OperatingMode::Userspace` is the only mode the WireGuard engine advertises.
- **Mode B (system TUN, routes, DNS):** not implemented. `OperatingMode::System` exists as an enum value only; no engine advertises it.

## Adding a protocol

1. Implement `VpnEngine` in a new crate: `capabilities()`, plus an associated `static_capabilities()` so the registry can describe the engine without constructing it, and `connect(EngineContext) -> Result<EstablishedTunnel>`. The engine returns its `TunnelConfig`, the `NetstackPackets` side of a `packet_channel`, and a driver `JoinHandle` that stops when `ctx.cancel` is cancelled.
2. Add a `ProtocolKind` variant, a `ConnectConfig` variant and a cargo feature in `vpn-client-rs`, and add the engine's `static_capabilities()` to `vpn_client::protocols() -> Vec<Capabilities>` (verified: `protocols_lists_compiled_engines`).
3. There is no dynamic plugin registry; engines are compiled in behind features.

Worked example, OpenVPN (not started; see ADR 0004 and `docs/research/protocol-landscape.md`): a hypothetical OpenVPN engine crate would run the TLS control channel and the data channel in its driver, push decrypted IP packets into the packet channel, and fill `TunnelConfig` from the server's pushed options (addresses, routes, DNS). A new cargo feature would add a matching `ConnectConfig` variant. The netstack and session layers would stay unchanged. This is a design statement, unverified.

## Known limitations

- TCP only; UDP sockets and tunnel DNS are not implemented. Destinations are IP addresses.
- `tcp_listen` exists in `vpn-netstack` (used by tests) but is not exposed by the `vpn_client` façade.
- One peer per WireGuard session; at most one IPv4 and one IPv6 tunnel address.
- No session-level reconnect after a tunnel drop; after `ConnectionExpired`, persistent keepalive stops until the next outbound packet (differs from kernel WireGuard).
- smoltcp: no path-MTU discovery; it sends SACK options but ignores received SACK, so multi-segment loss recovers by retransmission timeout (minimum RTO 200 ms via the pinned git revision). Unverified beyond the tests named above.
- IPv6 inner traffic is implemented but unverified live.
- Live interop has run on Linux only. macOS and Windows build and pass the offline tests in CI; live behaviour there is unverified.

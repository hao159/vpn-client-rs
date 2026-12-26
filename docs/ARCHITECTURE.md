# Architecture

Status of every statement: **verified** means a named test or file proves it; **unverified** means it is a design statement not covered by a test. Live evidence: [initial WireGuard interop](reports/interop-wireguard-2026-12.md), [M1 interop](reports/interop-wireguard-m1-2026-12.md), [OpenVPN M2 interop](reports/interop-openvpn-m2-2026-12.md), [IKEv2/IPsec M3 interop](reports/interop-ipsec-m3-2026-12.md).

## Overview

vpn-client-rs runs VPN tunnels inside the application process. A `VpnClient` creates `Session`s, each with its own bounded packet channel and userspace TCP/IP stack (`NetStack`, built on smoltcp). TCP, UDP and tunnel DNS use that stack; the outer transport sends encrypted UDP datagrams to the VPN peer. There is no TUN device and no host interface, route or DNS configuration change (Mode A, userspace).

WireGuard (via boringtun) is the default protocol. OpenVPN and IKEv2/IPsec are experimental prototypes behind non-default features. A mock engine (`MockEngine`, feature `mock`) exists for tests.

## Crates

| Crate (package) | Responsibility | Depends on |
| --- | --- | --- |
| `vpn-core` | Engine contract (`VpnEngine`, `EngineContext`, `EstablishedTunnel`), `Capabilities`, `TunnelSession` lifecycle with retry/backoff and cancellation, `SessionState`/`SessionEvent`, bounded `packet_channel`, packet plausibility check, shared engine helpers (replay window, IPv4 inner-packet filters, text sanitizer, transient UDP error classification), `MockEngine` (feature `mock`) | tokio, tokio-util, bytes, ipnet, async-trait, thiserror, tracing, libc (unix) |
| `vpn-netstack` | `NetStack`: smoltcp interface driven by a Tokio task over the packet channel; `TcpStream` (`AsyncRead`/`AsyncWrite`), `TcpListener` with `LISTEN_BACKLOG`, ephemeral port allocator, drop counters | vpn-core, smoltcp (git rev 7de3776), getrandom, tokio, bytes |
| `vpn-wireguard` | `WireGuardEngine`: UDP socket, boringtun `Tunn`, driver task (encapsulate/decapsulate, timers, allowed-IPs filter); key wrappers `PrivateKey`, `PublicKey`, `PresharedKey`; `WireGuardConfig`, `PeerConfig` | vpn-core, boringtun 0.7.1, secrecy, zeroize, base64, socket2, libc (unix) |
| `vpn-openvpn` | Experimental `OpenVpnEngine` (UDP; client certificate, username/password with `auth-token`, or both): failover across up to eight remotes per connect attempt, sans-I/O control channel (`wire`, `reliable`, tls-auth/tls-crypt wrapping in `control_auth` with `StaticKey` files, rustls TLS with a custom server certificate verifier, key method 2 with credentials, push parsing), AES-256-GCM data channel (`DATA_V2`, or `DATA_V1` when the server assigns no peer id) with replay window, driver task (control, data, ping/ping-restart, route filters); `OpenVpnConfig`, `ClientCert`, `ClientKey`, `UserAuth`, `ControlAuthConfig` | vpn-core, rustls 0.23 (ring provider, no aws-lc), rustls-webpki, ring, aes, ctr, secrecy, zeroize, socket2 |
| `vpn-ipsec` | Experimental `IpsecEngine` (IKEv2 initiator, EAP-MSCHAPv2, ESP in UDP): wire codec, key schedule and SK protection, hand-written gateway certificate verifier (RFC 7427 ECDSA), handshake with the credential firewall, AES-GCM ESP with replay window, driver task (IKE and ESP demultiplexing, liveness checks, keepalives, DELETE, CHILD SA and IKE SA rekeys in both directions with collision handling, the gateway's authentication lifetime); `IpsecConfig`, `EapPassword` | vpn-core, ring, rustls-webpki, md4, des, zeroize, socket2 |
| `vpn-trust` | Internal: the configured CA certificates with their validity and CRLs, for every engine that verifies a peer certificate; as a `webpki` check or a `rustls` server verifier ([ADR 0014](adr/0014-certificate-revocation-by-supplied-crls.md)) | rustls, rustls-webpki |
| `vpn-client-rs` (lib `vpn_client`) | Public façade: `VpnClient`, `Session`, `ConnectConfig`, `ConnectOptions`, TOML `Profile` loading, `proxy::ensure_loopback`, `protocols()` registry; features `wireguard` (default), `openvpn` and `ipsec` (experimental, not default) and `mock` | vpn-core, vpn-netstack, vpn-wireguard (optional), vpn-openvpn (optional), vpn-ipsec (optional), serde, toml |
| `vpn-cli` (binary `vpn-client`) | `vpn-client profiles list` and `vpn-client proxy --profile --listen --remote [--max-connections]` | vpn-client-rs, clap, tracing-subscriber |

## Data path

```mermaid
flowchart LR
    App["Application"] --> S["Session: TCP / UDP / DNS"]
    S --> NS["vpn-netstack NetStack (smoltcp)"]
    NS -->|"bounded packet channel (Bytes)"| DRV["vpn-wireguard driver (boringtun Tunn)"]
    DRV --> UDP["tokio UdpSocket (connected)"]
    UDP --> Peer["WireGuard peer"]
```

- Outbound: smoltcp emits IP packets through `ChannelDevice` into the packet channel; the driver checks the inner destination against the peer's allowed IPs, encapsulates with boringtun and sends the datagram on the connected UDP socket.
- Inbound: the driver decapsulates, accepts the packet only when its inner source is inside the allowed IPs and `vpn_core::is_plausible_ip_packet` passes (length 20..=MTU, version 4/6), then `try_send`s it to the stack. Verified offline by `tcp_echo_through_tunnel` and `bulk_4mib_through_tunnel` (`crates/vpn-wireguard/tests/loopback_peer.rs`) and `filter.rs` unit tests (`allowed_checks_membership`, `v4_src_dst`, `v6_src_dst`, `truncated_packet_is_none`).
- OpenVPN uses the same path with the `vpn-openvpn` driver in place of boringtun: outbound packets must be routed (pushed routes plus the tunnel subnet) and are sealed as AES-256-GCM `DATA_V2`, or `DATA_V1` when the server assigned no peer id; inbound packets are accepted only after AEAD verification and the replay window, with a source inside the routes and the pushed address as destination. Verified live by `live_openvpn_echo` against OpenVPN 2.6.23 ([OpenVPN M2 interop](reports/interop-openvpn-m2-2026-12.md)).
- IKEv2/IPsec uses the same path with the `vpn-ipsec` driver: outbound packets must fall inside the routes built from the gateway's narrowed traffic selectors and are sealed as AES-GCM ESP, sent in UDP on the IKE socket. Inbound ESP is accepted only after the SPI check, the replay pre-check and AEAD verification, with a source inside the routes and the assigned address as destination. IKE messages, NAT keepalives and ESP share one socket and are told apart by the non-ESP marker and the SPI. Verified live by `live_ipsec_echo` against strongSwan 6.0.1 ([IKEv2/IPsec M3 interop](reports/interop-ipsec-m3-2026-12.md)).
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
    Connected --> Reconnecting
    Connected --> Disconnecting
    Connected --> Failed
    Disconnecting --> Disconnected
    Disconnecting --> Failed
    Failed --> Disconnected
    Disconnected --> [*]
```

- The default `connect` path retries only initial connection; a driver exit after `Connected` ends the session as `Failed` (`driver_exit_marks_failed`).
- Opt-in [`connect_rebinding`](../crates/vpn-client/src/client.rs) keeps session identity while replacing the expired WireGuard tunnel and stack as one generation. A freshly authenticated peer is required, and the same tunnel configuration unless the application sets `accept_new_tunnel_config` ([ADR 0004](adr/0004-engine-contract.md#amendment-2026-12-22-a-reconnect-may-take-a-new-configuration)). Existing sockets and DNS lookups belong to the retired generation and cannot use the replacement ([M1 interop](reports/interop-wireguard-m1-2026-12.md)).
- `connect_with_recovery` is the same machinery with a [`RecoveryPolicy`](../crates/vpn-core/src/recovery.rs): attempts, time limit, jitter and orderly server closes ([ADR 0004](adr/0004-engine-contract.md#amendment-2026-12-22-a-policy-for-recoveries)). `Rejected` never leads to another attempt on any path.
- Cancellation: `disconnect`, the parent `CancellationToken` and dropping the session all end in `Disconnected` (verified: `connect_then_disconnect`, `cancel_during_connect`, `parent_cancel_marks_disconnected`, `drop_marks_disconnected`, `drop_cancels_driver`). A driver that does not stop within `shutdown_timeout` (default 5 s) is aborted (verified: `shutdown_timeout_aborts_driver`).
- WireGuard rekeying is handled inside boringtun's timers; it is not a `SessionState` transition. Live rekey evidence (`live_rekey_soak_200s`, [interop report](reports/interop-wireguard-2026-12.md)): client `HandshakeCompleted` at 0.0 s and 120.3 s over a 200 s soak with 2001 verified round trips, and the VM's `latest-handshakes` advanced during the soak. Idle expiry (`live_idle_545s`): one `ConnectionExpired` at 540.0 s, session still `Connected` at 560 s, and the next outbound packet started a fresh handshake.

## Concurrency and backpressure

- **Stack task.** Each `NetStack` runs one Tokio task that owns the smoltcp `Interface` and `SocketSet` behind `Shared::inner` (`std::sync::Mutex`). Rule: the lock is never held across `.await`; socket operations lock, act, release and wake the task through a `Notify`. The task reads at most `INBOUND_BATCH` (256) inbound packets per iteration and sleeps until smoltcp's next timer, at most `IDLE_POLL` (250 ms) and at least `MIN_POLL` (1 ms). smoltcp timestamps come from a monotonic clock, not the wall clock.
- **Driver task.** Each WireGuard session runs one driver task: a `select!` over outbound packets, a 250 ms `TIMER_INTERVAL` tick for boringtun timers (placed so that it is not starved under inbound load; verified: `timers_survive_inbound_flood`) and UDP receive. The UDP receive buffer is enlarged to 4 MiB with `socket2` (best effort).
- **Bounded channels.** The packet channel has `DEFAULT_PACKET_CAPACITY` = 1024 packets per direction (`SessionOptions::packet_capacity`), the event channel 64 events (verified bounded: `channel_is_bounded`, `packet_channel_is_bounded`). Nothing grows without bound on a slow consumer.
- **Drop counters.** When the inbound channel is full, the driver drops the packet and counts it; drop counts are reported as `SessionEvent::PacketsDropped` about once per second (every fourth tick). The netstack counts its own drops (`Session::netstack_drops()`); outbound writes that find the channel full set `tx_blocked` and the stack task waits for capacity instead of spinning. A full event queue drops events (logged at debug). TCP flow control above the stack applies backpressure to writers (verified: `backpressure_times_out`).
- **Socket limits.** `NetStackConfig::max_sockets` defaults to 256; ephemeral ports are allocated from 49152–65535 starting at a random offset (verified: `allocates_all_16384_then_fails`, `random_start_in_range`, `socket_reuse`).
- **UDP errors.** ICMP-driven UDP errors (connection refused/reset, host/network unreachable, would-block, `EMSGSIZE`, and on Unix the ICMP errnos without a portable kind) are transient and only counted (verified: `message_too_long_is_transient`, `other_io_errors_end_the_driver`, `peer_restart_recovers`). Consequence: a dead network leaves a WireGuard session `Connected` until WireGuard's own expiry raises `ConnectionExpired`. The OpenVPN and IPsec drivers share `vpn_core::is_transient_udp_error` (verified: `icmp_caused_udp_errors_are_transient`, `icmp_errors_on_the_socket_are_counted_not_fatal`) and rely on their liveness checks instead.

## CLI control daemon

Decided in [ADR 0010](adr/0010-cli-control-daemon.md); user-facing behaviour in the [CLI guide](guide/cli.md). Besides `profiles list` and `proxy`, the `vpn-cli` package has `connect`, `status` and `disconnect`, which, like the default `proxy`, are clients of a per-user daemon (`vpn-client daemon`, started on demand) that holds every CLI session in one process. Sessions stay in Mode A; the daemon changes no host setting.

- **Control channel** ([`transport.rs`](../crates/vpn-cli/src/daemon/transport.rs), [`protocol.rs`](../crates/vpn-cli/src/daemon/protocol.rs)): a Unix socket, or on Windows an `interprocess` named pipe with a DACL for the user and SYSTEM, in a runtime directory that must be private to the user. Requests and responses are length-prefixed JSON frames; the protocol is internal and versioned, and another version is refused. Verified: `daemon_starts_on_demand_and_proves_its_identity`, `clients_refuse_a_runtime_directory_others_can_enter` (`crates/vpn-cli/tests/daemon.rs`).
- **Daemon identity** ([`auth.rs`](../crates/vpn-cli/src/daemon/auth.rs)): the daemon writes a random secret to `daemon.secret` before it binds, and answers each client's nonce with an HMAC-SHA256 over it, so a process squatting the endpoint is refused. Verified: `a_daemon_that_cannot_prove_the_secret_is_refused`.
- **Sessions and locks** ([`mod.rs`](../crates/vpn-cli/src/daemon/mod.rs)): sessions are keyed by (canonical profiles directory, profile name); an instance lock (`daemon.lock`) makes one daemon per runtime directory, and a profile-name lock keeps one profile out of the daemon and a `proxy --foreground` (or two of them) at once; a daemon whose runtime directory is replaced by another daemon's exits. Verified: `of_two_daemons_racing_on_one_directory_exactly_one_survives`, `one_profile_never_runs_in_the_daemon_and_a_foreground_proxy_at_once`, `a_daemon_whose_runtime_directory_is_recreated_exits_and_leaves_the_new_endpoint_alone` (`crates/vpn-cli/tests/daemon.rs`) (`crates/vpn-cli/tests/cli_daemon.rs`).
- **Lifetime**: the daemon exits after an idle timeout (60 s), on a shutdown request or signal (after disconnecting every session), and when its runtime directory disappears; it logs to `daemon.log` without keys or secrets. Verified: `an_idle_daemon_exits_after_its_timeout`, `the_daemon_exits_when_its_runtime_directory_is_deleted`.

## Operating modes

- **Mode A (userspace):** implemented. `OperatingMode::Userspace` is the only mode the WireGuard engine advertises.
- **Mode B (system TUN, routes, DNS):** not implemented. `OperatingMode::System` exists as an enum value only; no engine advertises it.

## Adding a protocol

1. Implement `VpnEngine` in a new crate: `capabilities()`, plus an associated `static_capabilities()` so the registry can describe the engine without constructing it, and `connect(EngineContext) -> Result<EstablishedTunnel>`. The engine returns its `TunnelConfig`, the `NetstackPackets` side of a `packet_channel`, and a driver `JoinHandle` that stops when `ctx.cancel` is cancelled.
2. Add a `ProtocolKind` variant, a `ConnectConfig` variant and a cargo feature in `vpn-client-rs`, and add the engine's `static_capabilities()` to `vpn_client::protocols() -> Vec<Capabilities>` (verified: `protocols_lists_compiled_engines_in_order`).
3. There is no dynamic plugin registry; engines are compiled in behind features.

Worked example, OpenVPN ([ADR 0006](adr/0006-openvpn-rust-native.md)): `vpn-openvpn` runs the TLS control channel and the data channel in its driver, pushes decrypted IP packets into the packet channel and fills `TunnelConfig` from the pushed `ifconfig`, `route`, `dhcp-option DNS` and `tun-mtu`. The feature `openvpn` adds `ConnectConfig::OpenVpn` and `ProtocolKind::OpenVpn`; `protocols()` lists WireGuard, OpenVPN, then Mock. The only shared change was the terminal `VpnError::Rejected`, which sessions never retry (`rejected_connect_is_not_retried`). The netstack and session layers were unchanged; verified live by `live_openvpn_echo` ([OpenVPN M2 interop](reports/interop-openvpn-m2-2026-12.md)).

## Known limitations

- `tcp_listen` exists in `vpn-netstack` (used by tests) but is not exposed by the `vpn_client` façade.
- One peer per WireGuard session; at most one IPv4 and one IPv6 tunnel address.
- On the default connect path, after `ConnectionExpired`, persistent keepalive stops until the next outbound packet (differs from kernel WireGuard).
- smoltcp: no path-MTU discovery; it sends SACK options but ignores received SACK, so multi-segment loss recovers by retransmission timeout (minimum RTO 200 ms via the pinned git revision). Unverified beyond the tests named above.
- IPv6 inner traffic is implemented but unverified live.
- Live interop has run on Linux only. macOS and Windows builds and offline tests pass in CI.
- OpenVPN is a prototype: UDP or TCP, split tunnel only (a pushed `redirect-gateway` is refused), renegotiation by either side, optional tls-auth or tls-crypt (v1) on the control channel, IPv4 inner traffic only, session rebinding through `connect_rebinding`, no profiles or CLI ([ADR 0006](adr/0006-openvpn-rust-native.md)).
- IKEv2/IPsec is a prototype: UDP-encapsulated ESP only, ECDSA gateway certificates and EAP-MSCHAPv2 only, rekeys are answered and started by the client on fixed lifetimes, a gateway `AUTH_LIFETIME` ends the tunnel at 90 % for a reconnect, no IKE fragmentation, IPv4 inner traffic only, session rebinding through `connect_rebinding`, no profiles or CLI ([ADR 0007](adr/0007-ipsec-rust-native.md)).

# Using the library

The `vpn_client` crate (package `vpn-client-rs`) opens VPN sessions inside your process. Each [`Session`](../../crates/vpn-client/src/session.rs) owns one tunnel and one userspace TCP/IP stack (smoltcp), so two sessions with the same tunnel addresses never share routes, sockets or ports, and nothing on the host changes: no TUN device, route or resolver setting ([ARCHITECTURE](../ARCHITECTURE.md)). Only connections you open through a session use its tunnel.

Add the dependency as in [install.md](install.md#use-the-library). The API is async and runs on Tokio. This page describes the current source; for a release, read the page at its tag. `v0.2.0-beta.2` does not have the constructors yet ([what changed](#moving-from-020-beta2)). Unless noted, a snippet is cut from an example under [`crates/vpn-client/examples/`](../../crates/vpn-client/examples/), which CI compiles (`cargo clippy --all-targets`); the run command is under each one. For the full API, build the rustdoc ([install.md](install.md#api-documentation)).

## Connect and open a TCP stream

Load a [profile](profiles.md), turn it into a `ConnectConfig` (this reads and checks the key files), and connect. `connect` returns once the tunnel is up. From [`wireguard_tcp.rs`](../../crates/vpn-client/examples/wireguard_tcp.rs):

```rust
let profile = Profile::load(&PathBuf::from(dir), name)?;
let client = VpnClient::new();
let session = client
    .connect(profile.into_connect_config()?, ConnectOptions::default())
    .await?;
eprintln!("connected {}", session.id());

let result = exchange(&session, remote).await;
session.disconnect().await?;
let reply = result?;
```

`tcp_connect` returns a `TcpStream` that implements Tokio's `AsyncRead` and `AsyncWrite`:

```rust
let mut stream = session.tcp_connect(remote).await?;
stream.write_all(b"hello\n").await?;
let mut buf = vec![0u8; 1024];
let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf)).await??;
buf.truncate(n);
Ok(buf)
```

Run it: `cargo run -p vpn-client-rs --example wireguard_tcp -- <profiles-dir> <profile> <remote-addr>`. [`tcp_proxy.rs`](../../crates/vpn-client/examples/tcp_proxy.rs) relays loopback connections like `vpn-client proxy --foreground`.

`disconnect` shuts down the network stack, then the tunnel. Dropping a `Session` also ends it, without waiting. `VpnClient::sessions()` lists the ids of the live sessions.

## Build the configuration in code

A profile is one way to a `ConnectConfig`. An application that keeps its settings elsewhere builds the configuration itself. From [`config_in_code.rs`](../../crates/vpn-client/examples/config_in_code.rs):

```rust
// The constructor takes what every tunnel needs; the other fields have defaults.
let mut peer = PeerConfig::new(
    PublicKey::from_base64(peer_key)?,
    endpoint,
    vec!["0.0.0.0/0".parse()?],
);
peer.persistent_keepalive = Some(25);
let mut config = WireGuardConfig::new(private_key, vec![address.parse()?], peer);
config.dns = vec!["10.99.0.1".parse()?];

let mut options = ConnectOptions::default();
options.session.connect_timeout = Duration::from_secs(10);
let session = VpnClient::new()
    .connect(ConnectConfig::WireGuard(config), options)
    .await?;
```

Run it: `cargo run -p vpn-client-rs --example config_in_code -- <private-key-file> <tunnel-address> <peer-public-key> <endpoint> <remote-addr>`.

| `ConnectConfig` | Start from |
| --- | --- |
| `WireGuard` | `WireGuardConfig::new(private_key, addresses, PeerConfig::new(public_key, endpoint, allowed_ips))` |
| `OpenVpn` | `OpenVpnConfig::new(remotes, ca_pem)`, then `client_cert`, or `user_auth` with `verify_x509_name`, or both |
| `Ipsec` | `IpsecConfig::default()`, then `gateway`, `gateway_id`, `ca_pem`, `eap_identity` |
| `L2tp` | `L2tpConfig::new(ipsec, ppp, routes)`, see [below](#l2tpipsec) |
| `Sstp`, `AnyConnect` | their `new`, see [below](#experimental-library-adapters) |
| `FortiSsl` | `FortiSslConfig::default()`, then `gateway`, `server_name`, `ca_pem`, `auth` |

Defaults are the strict choice, and `connect` checks the whole configuration before it sends anything. Most of these types have a `validate` to check earlier. They are `#[non_exhaustive]`: a struct literal does not compile outside the library, so a later version can add a field without breaking your code.

With OpenVPN, `config.redirect_gateway = true` sends every IPv4 destination of the session through the tunnel, also when the server pushes only some routes; `config.redirect_gateway_ipv6` does the same for IPv6 when the server assigns an IPv6 address. It changes nothing for the rest of your process or the host.

With IKEv2, `config.ipv6 = true` asks the gateway for IPv6 beside IPv4. It is off by default because some gateways refuse a tunnel that asks for both.

### Moving from 0.2.0-beta.2

Struct literals of the settings types no longer compile. Create the value, then set what differs:

```rust
// Before
let options = ConnectOptions {
    session: SessionOptions {
        connect_timeout: Duration::from_secs(10),
        ..SessionOptions::default()
    },
};
// After
let mut options = ConnectOptions::default();
options.session.connect_timeout = Duration::from_secs(10);
```

| Type | Replace the literal with |
| --- | --- |
| `ConnectOptions`, `SessionOptions`, `IpsecConfig`, `FortiSslConfig` | `default()`, then set the fields |
| `ReconnectPolicy` | `ReconnectPolicy::new(max_attempts, initial_backoff, max_backoff)`, or `default()` |
| `WireGuardConfig`, `PeerConfig`, `OpenVpnConfig` | `new(...)`, then set the fields that are not at their default |
| `L2tpConfig` | `L2tpConfig::new(ipsec, ppp, routes)`, as before, then set `ike_version` or `local_port` |

Import `SessionOptions`, `VpnError`, `CancellationToken`, `SecretString`, `IpNet`, `Ipv4Net`, `Ipv6Net` and `pki_types` from `vpn_client`, and drop the dependencies on `vpn-core`, `tokio-util`, `secrecy`, `ipnet` and `rustls-pki-types` if they were only for these.

## UDP and DNS through the tunnel

From [`udp_dns.rs`](../../crates/vpn-client/examples/udp_dns.rs):

```rust
// Only the session's tunnel DNS servers are asked; the host resolver is never used.
let addresses = session.resolve(name).await?;
println!("{name}: {addresses:?}");

// `0.0.0.0:0` binds the tunnel's IPv4 address and an ephemeral port.
let socket = session.udp_bind("0.0.0.0:0".parse()?)?;
socket.send_to(b"ping", remote).await?;
let mut buf = [0u8; 1500];
let (n, from) =
    tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await??;
println!("{n} bytes from {from}");
Ok(())
```

Run it: `cargo run -p vpn-client-rs --example udp_dns -- <profiles-dir> <profile> <name> <udp-remote-addr>`.

- `udp_bind` takes a local address on the tunnel: an unspecified IP (`0.0.0.0`, `::`) means the tunnel's address of that family, port 0 an ephemeral port. `send_to` and `recv_from` carry one datagram each; a datagram larger than the MTU allows is refused, not fragmented.
- `resolve` asks only the DNS servers of the session (the profile's `dns` list, or the servers the gateway pushed), over the session's own stack. The host resolver is never used, and there is no shared cache. Servers that are not routable unicast addresses of a family the tunnel has are skipped; with none left, `resolve` fails with `DnsError::NoServers` before sending anything.
- Names are absolute: no search domains are appended. A lookup queries A and AAAA in parallel and returns the addresses found for either. Each exchange waits at most 1 second. A server that does not answer is asked again in later rounds, up to 3 tries per server and family, all within a 5-second overall deadline, so one lost datagram does not lose a family, and a silent server fails a lookup in about 3 seconds (`DnsError::Timeout`). A truncated UDP answer is retried over TCP through the tunnel, and CNAME chains are followed. Offline tests: [`crates/vpn-client/tests/tunnel_dns.rs`](../../crates/vpn-client/tests/tunnel_dns.rs).
- Errors are `Error::Dns(DnsError)`: `InvalidName`, `NoServers`, `NotFound` (NXDOMAIN), `NoRecords` (no A or AAAA), `Timeout`, `Protocol`, `Net`, `Io`; the enum is `#[non_exhaustive]` ([`error.rs`](../../crates/vpn-client/src/error.rs)).

UDP and tunnel DNS are verified live for WireGuard on Linux ([PROTOCOL_MATRIX](../PROTOCOL_MATRIX.md#feature-matrix-wireguard)); [M7](../reports/interop-openvpn-ipsec-m7-2026-12.md) also verified them against one OpenVPN and one IPsec peer on Linux. Scripted tests are not live vendor verification.

## Timeouts, retries and cancellation

`ConnectOptions::session` is a `SessionOptions` ([`session.rs`](../../crates/vpn-core/src/session.rs)):

| Field | Default | Meaning |
| --- | --- | --- |
| `connect_timeout` | 15 s | Limit for each connect attempt, not counting time spent waiting on the user. |
| `interactive_timeout` | 300 s | Total time each attempt may spend waiting on the user (prompts and browser logins). |
| `reconnect` | 3 attempts, backoff 0.5 s doubling up to 8 s | `ReconnectPolicy` for the initial connect (and each tunnel loss on a rebinding session). |
| `shutdown_timeout` | 5 s | Limit for the engine to stop on disconnect; then it is aborted. |
| `cancel` | a new token | Parent `CancellationToken`: cancelling it ends the session, also during connect. |
| `prompter` | none | Answers interactive authentication; see below. |
| `accept_new_tunnel_config` | `false` | Lets a rebinding session take [a new address](#a-new-address-after-a-reconnect). |
| `packet_capacity`, `event_capacity` | 1024, 64 | Bounded channel sizes. |

From [`session_events.rs`](../../crates/vpn-client/examples/session_events.rs):

```rust
// Cancelling `cancel` ends the session, also while it is still connecting.
let cancel = CancellationToken::new();
let mut options = ConnectOptions::default();
options.session.connect_timeout = Duration::from_secs(10);
options.session.reconnect =
    ReconnectPolicy::new(5, Duration::from_secs(1), Duration::from_secs(16));
options.session.cancel = cancel.clone();
let ctrl_c = cancel.clone();
tokio::spawn(async move {
    let _ = tokio::signal::ctrl_c().await;
    ctrl_c.cancel();
});
```

## Events, state and rebinding

The same example connects with `connect_rebinding` and follows the session:

```rust
// `connect_rebinding` replaces an expired WireGuard tunnel on the same session;
// sockets opened before the replacement fail closed and must be reopened.
let mut session = VpnClient::new().connect_rebinding(config, options).await?;
let mut events = session.take_events().ok_or("events already taken")?;
let mut state = session.watch_state();
loop {
    tokio::select! {
        Some(event) = events.recv() => match event {
            SessionEvent::HandshakeCompleted => println!("handshake completed"),
            SessionEvent::ConnectionExpired => println!("connection expired"),
            other => println!("event: {other:?}"),
        },
        changed = state.changed() => {
            if changed.is_err() {
                break;
            }
            let now = *state.borrow_and_update();
            println!("state: {now:?}");
        }
        () = cancel.cancelled() => break,
    }
}
println!("final state: {:?}", session.state());
session.disconnect().await?;
```

Run it: `cargo run -p vpn-client-rs --example session_events -- <profiles-dir> <profile>`, then press Ctrl-C.

- `watch_state` follows `SessionState`: `Connecting`, `Reconnecting { attempt }`, `Connected`, `Disconnecting`, `Disconnected` (ended cleanly) and `Failed`. The allowed transitions are drawn in [ARCHITECTURE](../ARCHITECTURE.md#control-path).
- On `connect` and `connect_rebinding`, `take_events` hands out the event receiver once. `SessionEvent` reports state changes, `HandshakeCompleted`, `ConnectionExpired`, `PacketsDropped`, warnings, and, for engines that need them, `OpenBrowser { url }` and `PushPending`. The channel is bounded; events are dropped when you do not read them.
- With plain `connect`, WireGuard handles idle expiry and re-handshakes inside the same tunnel; a tunnel that fails after `Connected` ends the session as `Failed`.
- `connect_rebinding` (WireGuard, OpenVPN, IPsec, L2TP, SSTP and CSTP with a fresh-cookie provider; Fortinet SSL VPN, one-shot CSTP and ordinary mock engines return `Unsupported`; check `ConnectConfig::supports_rebinding()`) replaces a lost tunnel with a freshly authenticated one on the same `Session`. A tunnel is lost on WireGuard connection expiry, on OpenVPN `ping-restart` or a server exit notification, and on an IPsec liveness failure, a gateway DELETE of the IKE or child SA, an SA that expires without a successful rekey, or 90 % of a gateway `AUTH_LIFETIME`, which needs a fresh authentication (rekeys in either direction keep the tunnel). For SSTP and CSTP a lost transport or unanswered liveness probe can trigger recovery; an explicit gateway disconnect or failed trust check cannot. The session goes `Reconnecting`, then `Connecting`, and retries under `ReconnectPolicy`. A tunnel lost less than `max_backoff` after it came up counts as a failed attempt: the reconnect first waits the backoff for the number of such tunnels in a row (0.5 s, 1 s, 2 s, ... up to 8 s by default), so a server that ends every tunnel at once cannot make the session reconnect in a tight loop. A tunnel that stayed up longer reconnects at once and resets the count. Sockets and lookups from before the replacement fail closed; open new ones.
  - A reconnect that negotiates a different address, routes, DNS servers or MTU ends the session as `Failed`, with a warning that the negotiated configuration changed, unless you accept [a new address](#a-new-address-after-a-reconnect).
  - A reconnect that needs a prompt the user dismisses ends as `Failed` with a warning naming the dismissed prompt; disconnecting during the reconnect still ends as `Disconnected`.
  - WireGuard rebinding is verified live on Linux (`live_session_rebind`, [M1 interop](../reports/interop-wireguard-m1-2026-12.md)); OpenVPN and IPsec have [Linux rebind results](../reports/interop-openvpn-ipsec-m7-2026-12.md) for ping restart and authentication lifetime, respectively.
- The CLI daemon and `vpn-client proxy --foreground` use `connect_rebinding` where the protocol supports it, or what the profile's [`[reconnect]` table](profiles.md#reconnecting) says.

### Limits for reconnecting

`connect_with_recovery` takes a `RecoveryPolicy` for tunnels lost after the first connect:

```rust
let mut policy = RecoveryPolicy::default(); // 10 attempts, 1 s to 30 s, 5 minutes
policy.max_attempts = 20;
policy.timeout = Some(Duration::from_secs(900));
let session = VpnClient::new().connect_with_recovery(config, options, policy).await?;
```

- `ReconnectAttemptFailed`, `Reconnected` and `TunnelLost` follow a recovery. `ReconnectStopped { cause, reason }` comes after the state `Failed`: `Refused`, `ServerClosed`, `ConfigurationChanged`, `AttemptsExhausted`, `TimedOut`, `PromptDismissed` or `Internal`.
- A tunnel lost within `max_backoff`, or within 30 seconds if that is longer, counts as a failed attempt of the same recovery.
- `after_server_close` also reconnects after an orderly disconnect from an SSTP or CSTP gateway (`VpnError::ServerClosed`). It is off, because an administrator who removes a user looks the same as a restart.
- Refused logins, failed certificate checks and security policy refusals are never retried. Some of them are reported as `VpnError::AuthenticationFailed`, because they are not authenticated or may be outdated; `connect` and `connect_rebinding` do retry those within `SessionOptions::reconnect`, and `connect_with_recovery` does not, in its first connect either.
- After an IKE DELETE, a closed L2TP call or an OpenVPN restart notice the session logs in again whatever `after_server_close` says. A server that closes while a new tunnel is being set up ends the session as `Refused`, except for an OpenVPN restart notice and an HTTP 401 or 502 to 504 of SSTP. A Windows server answers 401 for a moment while it starts; SSTP sends no login over HTTP, and a refused PPP login still ends the session.
- `timeout` counts only time without a tunnel.
- `ReconnectStopped` is lost if the event queue is full. The state `Failed` is not.
- `disconnect` and the parent token end a recovery at any point.

### A new address after a reconnect

A server that leases addresses from a pool may give a reconnecting client another
one. `SessionOptions::accept_new_tunnel_config` (`accept_new_address = true` in a
[profile](profiles.md#reconnecting-to-another-address)) keeps the session then. It
is off by default.

```rust
let mut options = ConnectOptions::default();
options.session.accept_new_tunnel_config = true;
let mut session = VpnClient::new().connect_rebinding(config, options).await?;
// ... in the event loop:
if let SessionEvent::TunnelConfigChanged { previous, current } = event {
    println!("address {:?} -> {:?}", previous.addresses, current.addresses);
}
```

- The address, routes, DNS servers and MTU change together, before the session is `Connected` again. The event is dropped if you do not read the queue; `current_tunnel_config()` always returns the ones in use, and `tunnel_config()` keeps returning those of the first connect.
- Sockets of the old tunnel are closed, as on every reconnect. Open new ones, and update whatever remembers the old address.
- The host has nothing to clean up: a session has no network interface, and changes no host address, route or DNS setting.
- A reconnect that fails emits no such event. The old address is not restored, because its tunnel is gone; the retry policy continues, and the session ends as `Failed` when it is exhausted.

## Interactive authentication

For browser login or push notifications that must be handled *during* authentication, use `VpnClient::connect_with_events(config, options, tx)`. Pass a bounded Tokio MPSC sender and drain its receiver concurrently, before awaiting the final session. This path uses that same receiver after connection, so `session.take_events()` returns `None`. Events can be dropped if the queue fills. Closing the receiver does not request cancellation: use `options.session.cancel`. See the [offline browser and push tests](../../crates/vpn-client/tests/fortissl_offline.rs).

WireGuard profiles never prompt. OpenVPN can ask for a password. The experimental IPsec and Fortinet SSL VPN engines can ask for a password or one-time code; `ConnectConfig::needs_prompter()` says whether a configuration may prompt, and such a configuration is refused before any attempt when `SessionOptions::prompter` is unset. `prompt_channel` gives a `ChannelPrompter` and the receiving end. From [`prompter.rs`](../../crates/vpn-client/examples/prompter.rs), which uses the mock engine so it runs offline:

```rust
// A configuration that may prompt is refused before any attempt without a prompter.
assert!(config.needs_prompter());
let (prompter, mut answers) = prompt_channel(4);
tokio::spawn(async move {
    while let Some(pending) = answers.requests.recv().await {
        let answer = match pending.request {
            // A real application asks the user here.
            PromptRequest::Secret { label } => {
                println!("prompt: {label}");
                PromptAnswer::Text("correct horse".to_owned().into())
            }
            // Dismissing ends the attempt as cancelled.
            _ => PromptAnswer::Dismissed,
        };
        // False when the prompt was cancelled or answered meanwhile.
        answers.answer(pending.id, answer);
    }
});

let mut options = ConnectOptions::default();
options.session.prompter = Some(Arc::new(prompter));
// Time the user may take; it does not count against `connect_timeout`.
options.session.interactive_timeout = Duration::from_secs(120);
let session = VpnClient::new().connect(config, options).await?;
println!("connected {}", session.id());
session.disconnect().await?;
```

Run it: `cargo run -p vpn-client-rs --features mock --example prompter`. Each prompt is asked once per attempt; a retried attempt prompts again with a new id, and a prompt still open when its attempt ends is cancelled. Answers are `SecretString`s and are not logged. You can also implement the `Prompter` trait yourself.

## Many sessions

One `VpnClient` holds any number of sessions, each with its own tunnel and stack. From [`multi_session.rs`](../../crates/vpn-client/examples/multi_session.rs), where two sessions with the same tunnel address reach two different peers at the same remote address:

```rust
for session in &sessions {
    let mut stream = session.tcp_connect(peer).await?;
    let mut banner = [0u8; 1];
    stream.read_exact(&mut banner).await?;
    println!("{} -> {}", session.id(), char::from(banner[0]));
}
for session in sessions {
    session.disconnect().await?;
}
```

Run it: `cargo run -p vpn-client-rs --features mock --example multi_session`. Overlapping WireGuard sessions are verified live on Linux (`live_overlapping_cidrs`, [M1 interop](../reports/interop-wireguard-m1-2026-12.md)). `Session` is `Send + Sync`: share it across tasks with an `Arc`, as `tcp_proxy.rs` does.

## Legacy mechanisms

Every connection is strict by default. A server that needs an old mechanism is
refused until that connection's `SecurityPolicy` allows the mechanism by name.
In a [profile](profiles.md#legacy-compatibility) this is `allow_legacy`; in code:

```rust
use vpn_client::{LegacyMechanism, SecurityPolicy, SessionEvent};

config.security = SecurityPolicy::STRICT
    .allow(LegacyMechanism::OpenVpnTls12WithoutEms)
    .allow(LegacyMechanism::OpenVpnTls1PrfDataKeys);
```

`OpenVpnConfig` and `IpsecConfig` have the field; for `L2tpConfig` it is
`ipsec.security` and covers PPP too, and `SstpConfig::with_policy` takes it as an
argument. The policy belongs to one connection and
changes no other. Nothing falls back: allowing a mechanism only stops the
refusal. The session reports each mechanism when it is used, once per connect
attempt, on the first connect and on every reconnect:

```rust
if let SessionEvent::SecurityWarning(warning) = event {
    // `warning.mechanism` is an enum to match on or to remember a choice by;
    // the Display text is a sentence for the user.
    show_banner(warning.mechanism.name(), &warning.to_string());
}
```

The warning comes also when the attempt fails afterwards: by then the server may
have an MS-CHAPv2 response or a proof of the pre-shared key to guess against.
`session.legacy_mechanisms()` returns every mechanism used so far, for an
application that missed the event. A first connect that fails returns no session;
use `connect_with_events` to see its warnings, which are also in the log.

An error about a refused mechanism names the profile setting, so an
application can offer the choice to its user. Do not allow mechanisms in
advance "to be safe": a hostile server could then choose them.

### L2TP/IPsec

`ConnectConfig::L2tp` (feature `l2tp`) takes an `L2tpConfig`:

```rust
let mut ipsec = IpsecConfig::default();
ipsec.gateway = gateway;
ipsec.gateway_id = gateway_id;
ipsec.psk = Some(IkePresharedKey::new(key));
ipsec.security = SecurityPolicy::STRICT
    .allow(LegacyMechanism::IkeV1)
    .allow(LegacyMechanism::IkePresharedKey)
    .allow(LegacyMechanism::PppMschapv2);
let login = ChapCredentials::new("alice".into(), &password)?;
let mut l2tp = L2tpConfig::new(ipsec, login, vec!["10.0.1.0/24".parse()?]);
l2tp.ike_version = IkeVersion::V1;
let session = VpnClient::new().connect_rebinding(ConnectConfig::L2tp(l2tp), options).await?;
```

With IKEv2 and EAP-TLS, the default, no opt-in is needed.

## Other protocols

`ConnectConfig` also has `OpenVpn`, `Ipsec` and `FortiSsl` variants behind the non-default features of the same names. They are experimental and may change in any release. OpenVPN (UDP or TCP) and IKEv2/IPsec (EAP-MSCHAPv2 or EAP-TLS, UDP-encapsulated ESP) have [profile](profiles.md) and [CLI](cli.md) support and evidence against [stock Linux servers](../reports/interop-openvpn-ipsec-m7-2026-12.md) and [MikroTik RouterOS](../reports/interop-routeros-2026-12.md). The Fortinet SSL engine is library-only and has not been verified against a FortiGate. OpenVPN accepts a username and password (`UserAuth`, with or without a `ClientCert`) and tries up to eight remotes in turn. Password-only login, echo and token renewal without a client certificate passed against [stock OpenVPN 2.6.14 on Linux](../PROTOCOL_MATRIX.md#feature-matrix-openvpn). An OpenVPN configuration whose `UserAuth` has no password asks for it through `SessionOptions::prompter` on each connect attempt (`ConnectConfig::needs_prompter` says so). Read [PROTOCOL_MATRIX](../PROTOCOL_MATRIX.md) before you use them, and the rustdoc of `OpenVpnConfig`, `IpsecConfig` and `FortiSslConfig` for their fields. `vpn_client::protocols()` lists the capabilities of the compiled-in engines.

### Certificate revocation

Revocation is checked against the lists (CRLs) you supply with the CA; the library never fetches one. Append PEM `X509 CRL` blocks to `ca_pem` of `OpenVpnConfig`, `IpsecConfig` or `FortiSslConfig`. Where the API takes a DER CA, add DER lists with `with_crls`: on `SstpGateway`, `IpsecEapTlsServer` and `L2tpGateway`, and on `AnyConnectConfig`. The lists stay in use until you connect with a new configuration. [Profiles](profiles.md#certificate-revocation-lists) describes what is refused.

### Experimental library adapters

`VpnClient::connect` and `connect_with_events` make **one attempt only** for
these two adapters, even with a retry policy. Use `connect_rebinding` to
explicitly allow recovery under the session retry policy. Both require a numeric endpoint,
explicit trust anchors and an IPv4 route allowlist.

- `ConnectConfig::AnyConnect` (feature `anyconnect`): build `AnyConnectConfig`
  with an already-authorized, single-use cookie, server identity, DER CA and
  local routes. Only the intersection of local routes and server includes,
  minus all exclusions, is admitted. IPv4 is the default. For dual stack,
  call `config.with_ipv6_routes(allowed_ipv6_routes)?` **before** wrapping
  the config. Both address families must then negotiate usable routes;
  no silent IPv4 fallback. [CSTP limits](../../crates/vpn-anyconnect/README.md).
  No interactive login or DTLS. For managed recovery, configure
  `cfg.with_cookie_refresh(provider)` before wrapping `cfg`. The initial
  credential is consumed once; each further attempt calls the application's
  asynchronous, cancellation-safe provider for a newly authorized value at the
  same origin. Return `None` to stop. Do not cache or replay a previous cookie.
  Probe-based silent outage detection requires a nonzero negotiated DPD timer.
  [Synthetic client fixture](../../crates/vpn-client/tests/anyconnect_offline.rs).
- `ConnectConfig::Sstp` (feature `sstp`): build `SstpConfig` with `SstpGateway`
  and `SstpEapTls`, or use a [checked TOML profile](profiles.md#sstp).
  Validate the HTTPS server and inner EAP server separately;
  the latter requires a client certificate. MS-CHAPv2 is a
  [legacy opt-in](#legacy-mechanisms) for servers without EAP. IPCP does not supply routes.
  Managed recovery retains the validated signing configuration, not a TLS
  connection. Every attempt creates new HTTPS, EAP-TLS, binding and IPCP state.
  To rotate the key or trust anchors, disconnect and load a new configuration.
  [SSTP](../research/sstp-transport.md) is IPv4 only, including the path
  to its DNS servers. An AAAA result does not change that.
  [Synthetic client fixture](../../crates/vpn-client/tests/sstp.rs).

[PROTOCOL_MATRIX](../PROTOCOL_MATRIX.md) names the servers each adapter was tested with, and
[what is still missing](../PROTOCOL_MATRIX.md#scripted-adapters-and-protected-setup). The synthetic fixtures above do not show compatibility
with a real gateway.

## Errors

Every call returns `vpn_client::Error` ([`error.rs`](../../crates/vpn-client/src/error.rs)): `Vpn` (the tunnel or engine failed, timed out or was rejected), `Netstack`, `Dns`, `Profile` (a profile or key file is invalid; the message never contains file contents) and `Io`. `ConnectConfig`'s `Debug` output and errors never contain key material (`connect_config_debug_redacts`, `errors_never_contain_key_material` in [`profile.rs` tests](../../crates/vpn-client/tests/profile.rs)).

---

Checked on Linux at commit `ff62b37`: `wireguard_tcp`, `session_events` and the UDP half of `udp_dns` were run against the in-process loopback WireGuard test peer (`TestPeer`), which serves TCP and UDP echo but no DNS, so `udp_dns` was checked up to `Error: Dns(NoServers)` without a `dns` entry and `Dns(Timeout)` with one; `prompter` and `multi_session` ran offline. `config_in_code` ran against the same peer at commit `86a55d8`. The DNS timings above describe the resolver as changed in a separate pull request, not this commit.

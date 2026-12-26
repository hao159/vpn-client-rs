//! Live steps against the lab's stock OpenVPN 2.6 server, run by
//! `scripts/interop/run-m2.sh <case>`. Ignored by default; they read
//! `VPNRS_OVPN_REMOTE`, `VPNRS_OVPN_CA`, `VPNRS_OVPN_CERT`, `VPNRS_OVPN_KEY` (paths) and
//! `VPNRS_OVPN_EXPECTED_ADDR`. Variant tests also read `VPNRS_OVPN_AUTH_FILE` (username
//! and password lines), `VPNRS_OVPN_SERVER_NAME`, `VPNRS_OVPN_STATIC_KEY` and
//! `VPNRS_OVPN_DEAD_REMOTE`, which the fixture writes for its variant.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use secrecy::SecretString;
use tokio_util::sync::CancellationToken;
use vpn_core::{EngineContext, EstablishedTunnel, SessionEvent, VpnEngine, VpnError};
use vpn_openvpn::{
    ClientCert, ClientKey, ControlAuthConfig, DEFAULT_MTU, DEFAULT_RENEG_SEC, MAX_CREDENTIAL_LEN,
    OpenVpnConfig, OpenVpnEngine, StaticKey, TlsAuthDigest, UserAuth,
};

/// Longest silence between two echo replies a renegotiation may cause.
const MAX_ECHO_GAP: Duration = Duration::from_secs(1);
/// Interval of the echo stream.
const ECHO_EVERY: Duration = Duration::from_millis(100);

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

fn live_remote() -> SocketAddr {
    env("VPNRS_OVPN_REMOTE")
        .parse()
        .expect("VPNRS_OVPN_REMOTE is ip:port")
}

/// Records a leak-audit marker for `scripts/leak/audit.sh --live`, which traces the test
/// with strace and judges only what happens between `session-begin` and `session-end`;
/// `endpoint/<ip:port>` names the only outside destination allowed. The open fails
/// harmlessly; strace records its path.
fn audit(marker: &str) {
    eprintln!("AUDIT {marker}");
    let _ = std::fs::File::open(format!("/vpnrs-audit/{marker}"));
}

/// Debug logs of the engine, so the run log shows each renegotiation.
fn trace_engine() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("vpn_openvpn=debug")
        .with_ansi(false)
        .with_test_writer()
        .try_init();
}

/// The lab server's settings with the client certificate and the given remotes.
fn lab_config(remotes: &[SocketAddr]) -> OpenVpnConfig {
    OpenVpnConfig {
        security: vpn_core::SecurityPolicy::STRICT,
        remotes: remotes.iter().map(ToString::to_string).collect(),
        ca_pem: String::from_utf8(read(&env("VPNRS_OVPN_CA"))).unwrap(),
        client_cert: Some(ClientCert {
            cert_chain_pem: String::from_utf8(read(&env("VPNRS_OVPN_CERT"))).unwrap(),
            key: ClientKey::from_pem(read(&env("VPNRS_OVPN_KEY"))),
        }),
        user_auth: None,
        verify_x509_name: None,
        insecure_any_server_name: false,
        mtu: DEFAULT_MTU,
        reneg_sec: DEFAULT_RENEG_SEC,
        control_auth: ControlAuthConfig::None,
    }
}

/// Username and password of the run, from `VPNRS_OVPN_AUTH_FILE`.
fn lab_credentials() -> (String, String) {
    let text = String::from_utf8(read(&env("VPNRS_OVPN_AUTH_FILE"))).expect("utf-8 auth file");
    let mut lines = text.lines();
    let user = lines.next().expect("username line").to_owned();
    let pass = lines.next().expect("password line").to_owned();
    (user, pass)
}

/// [`lab_config`] for the live remote, authenticating with `password` as well and
/// pinning the server name, so the password only goes to the lab server.
fn auth_config(password: &str) -> OpenVpnConfig {
    let (username, _) = lab_credentials();
    OpenVpnConfig {
        user_auth: Some(UserAuth {
            username,
            password: Some(SecretString::from(password.to_owned())),
        }),
        verify_x509_name: Some(env("VPNRS_OVPN_SERVER_NAME")),
        ..lab_config(&[live_remote()])
    }
}

struct Connected {
    tunnel: EstablishedTunnel,
    cancel: CancellationToken,
    elapsed: Duration,
    /// Events sent before the connect returned, in order.
    events: Vec<SessionEvent>,
}

impl Connected {
    async fn disconnect(self) {
        self.cancel.cancel();
        self.tunnel.driver.await.unwrap().unwrap();
    }
}

async fn try_connect(config: OpenVpnConfig, timeout: Duration) -> Result<Connected, VpnError> {
    let engine = OpenVpnEngine::new(config)?;
    let cancel = CancellationToken::new();
    let (events, mut events_rx) = tokio::sync::mpsc::channel(64);
    let started = Instant::now();
    let tunnel = engine
        .connect(EngineContext {
            cancel: cancel.clone(),
            legacy: vpn_core::LegacyReporter::new(events.clone()),
            events,
            packet_capacity: 64,
            deadline: vpn_core::ConnectDeadline::new(timeout, Duration::ZERO),
            prompter: None,
        })
        .await?;
    let elapsed = started.elapsed();
    let mut seen = Vec::new();
    while let Ok(e) = events_rx.try_recv() {
        seen.push(e);
    }
    Ok(Connected {
        tunnel,
        cancel,
        elapsed,
        events: seen,
    })
}

/// Connects to the single live remote and checks the connect events.
async fn connect_config(config: OpenVpnConfig) -> Connected {
    let remote = live_remote();
    let c = try_connect(config, Duration::from_secs(15))
        .await
        .expect("connect to the lab server");
    assert_eq!(
        c.events[..2],
        [
            SessionEvent::RemoteSelected { remote },
            SessionEvent::HandshakeCompleted
        ]
    );
    c
}

async fn connect() -> (EstablishedTunnel, CancellationToken, Duration) {
    let c = connect_config(lab_config(&[live_remote()])).await;
    (c.tunnel, c.cancel, c.elapsed)
}

/// Reaches `Established` and checks the pushed configuration.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server (scripts/interop/run-m2.sh smoke)"]
async fn live_smoke() {
    let (tunnel, cancel, elapsed) = connect().await;
    let c = &tunnel.config;
    println!(
        "established in {} ms: addresses {:?}, dns {:?}, mtu {}, routes {:?}",
        elapsed.as_millis(),
        c.addresses,
        c.dns,
        c.mtu,
        c.routes
    );
    assert_eq!(
        c.addresses,
        vec![env("VPNRS_OVPN_EXPECTED_ADDR").parse().unwrap()]
    );
    assert!(!c.dns.is_empty(), "pushed DNS");
    cancel.cancel();
    tunnel.driver.await.unwrap().unwrap();
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]);
        sum += u32::from(word);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv4 ICMP echo request from `src` to `dst` carrying `payload`.
fn icmp_echo(src: [u8; 4], dst: [u8; 4], id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(payload);
    let c = checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let total = 20 + icmp.len();
    let mut p = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 1, 0, 0];
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    let c = checksum(&p);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(&icmp);
    p
}

/// Our tunnel address and the server's (`.1` of our subnet).
fn endpoints(tunnel: &EstablishedTunnel) -> ([u8; 4], [u8; 4]) {
    let me = match tunnel.config.addresses[0] {
        ipnet::IpNet::V4(n) => n.addr().octets(),
        ipnet::IpNet::V6(_) => panic!("ipv4 expected"),
    };
    (me, [me[0], me[1], me[2], 1])
}

/// One ICMP echo through the tunnel: the server decrypts it (its kernel answers) and
/// the reply decrypts here.
async fn echo_once(tunnel: &mut EstablishedTunnel) {
    let (me, gateway) = endpoints(tunnel);
    let marker = format!("vpnrs-m2-{}", std::process::id());
    tunnel
        .packets
        .tx
        .send(icmp_echo(me, gateway, 0x4d32, 1, marker.as_bytes()).into())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), tunnel.packets.rx.recv())
        .await
        .expect("echo reply within 5 s")
        .expect("packet channel open");
    assert_eq!(&reply[12..16], &gateway, "reply source");
    assert_eq!(&reply[16..20], &me, "reply destination");
    assert_eq!(reply[9], 1, "icmp");
    assert_eq!(reply[20], 0, "echo reply");
    assert!(reply.ends_with(marker.as_bytes()), "marker echoed");
    println!("icmp echo through the tunnel ok ({} bytes)", reply.len());
}

/// Result of an echo stream.
struct EchoStats {
    sent: u16,
    received: u16,
    /// Longest time without a reply, counted from the first request to the end.
    max_gap: Duration,
    /// Offsets from the start at which a gap over [`MAX_ECHO_GAP`] ended, with the gap.
    long_gaps: Vec<(Duration, Duration)>,
}

/// Sends an ICMP echo every [`ECHO_EVERY`] for `total` and measures the gaps between
/// replies. Fails if the driver stops.
async fn echo_stream(tunnel: &mut EstablishedTunnel, total: Duration) -> EchoStats {
    let (me, gateway) = endpoints(tunnel);
    let id = 0x5232;
    let started = Instant::now();
    let end = tokio::time::Instant::now() + total;
    let mut tick = tokio::time::interval(ECHO_EVERY);
    let mut stats = EchoStats {
        sent: 0,
        received: 0,
        max_gap: Duration::ZERO,
        long_gaps: Vec::new(),
    };
    let mut last_reply = Instant::now();
    let note_gap = |now: Instant, last: Instant, stats: &mut EchoStats| {
        let gap = now - last;
        stats.max_gap = stats.max_gap.max(gap);
        if gap > MAX_ECHO_GAP {
            stats.long_gaps.push((now - started, gap));
        }
    };
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(end) => break,
            _ = tick.tick() => {
                assert!(!tunnel.driver.is_finished(), "driver stopped during the echo stream");
                stats.sent = stats.sent.wrapping_add(1);
                let request = icmp_echo(me, gateway, id, stats.sent, b"vpnrs-m2-stream");
                tunnel.packets.tx.send(request.into()).await.expect("packet channel open");
            }
            p = tunnel.packets.rx.recv() => {
                let p = p.expect("packet channel open");
                let is_reply = p.len() >= 28
                    && p[9] == 1
                    && p[20] == 0
                    && p[12..16] == gateway
                    && u16::from_be_bytes([p[24], p[25]]) == id;
                if is_reply {
                    let now = Instant::now();
                    note_gap(now, last_reply, &mut stats);
                    last_reply = now;
                    stats.received = stats.received.wrapping_add(1);
                }
            }
        }
    }
    note_gap(Instant::now(), last_reply, &mut stats);
    println!(
        "echo stream {} s: sent {}, received {}, max gap {} ms, gaps over {} ms: {:?}",
        total.as_secs(),
        stats.sent,
        stats.received,
        stats.max_gap.as_millis(),
        MAX_ECHO_GAP.as_millis(),
        stats
            .long_gaps
            .iter()
            .map(|(at, gap)| format!("{} ms at {:.1} s", gap.as_millis(), at.as_secs_f64()))
            .collect::<Vec<_>>()
    );
    stats
}

fn assert_no_long_gap(stats: &EchoStats) {
    assert!(stats.received > 0, "no echo reply at all");
    assert!(
        stats.long_gaps.is_empty(),
        "echo gaps over {} ms: {} (max {} ms)",
        MAX_ECHO_GAP.as_millis(),
        stats.long_gaps.len(),
        stats.max_gap.as_millis()
    );
}

/// Seconds from `VPNRS_OVPN_SOAK_SECS`, or `default`.
fn soak_secs(default: u64) -> Duration {
    let secs = std::env::var("VPNRS_OVPN_SOAK_SECS")
        .map(|s| s.parse().expect("VPNRS_OVPN_SOAK_SECS is whole seconds"))
        .unwrap_or(default);
    Duration::from_secs(secs)
}

/// One ICMP echo through the tunnel; pings are sent by the driver while idle.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server (scripts/interop/run-m2.sh data)"]
async fn live_data() {
    let (mut tunnel, cancel, _) = connect().await;
    echo_once(&mut tunnel).await;
    // Stay idle past one ping interval so the server log shows a keepalive.
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(!tunnel.driver.is_finished());
    cancel.cancel();
    tunnel.driver.await.unwrap().unwrap();
}

/// Server-started renegotiations every ~10 s under a steady echo stream: the stream
/// never stalls for more than a second. The default 105 s covers at least eight of
/// them, so the key id wraps from 7 to 1; run-m2.sh counts them in the server log.
/// `run-m2.sh --leak-audit reneg` runs it under the leak audit, with every
/// renegotiation inside the audited window of one tunnel.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server, reneg variant (scripts/interop/run-m2.sh reneg)"]
async fn live_reneg_soak() {
    trace_engine();
    audit("session-begin");
    let mut c = connect_config(lab_config(&[live_remote()])).await;
    // The allowed endpoint is the server the engine reports it sends to.
    let Some(SessionEvent::RemoteSelected { remote }) = c.events.first() else {
        panic!("no RemoteSelected event: {:?}", c.events);
    };
    audit(&format!("endpoint/{remote}"));
    let stats = echo_stream(&mut c.tunnel, soak_secs(105)).await;
    c.disconnect().await;
    audit("session-end");
    assert_no_long_gap(&stats);
}

/// Client-started renegotiations every 15 s against a server that never starts one.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server, reneg-client variant (scripts/interop/run-m2.sh reneg-client)"]
async fn live_reneg_client() {
    trace_engine();
    let config = OpenVpnConfig {
        reneg_sec: Duration::from_secs(15),
        ..lab_config(&[live_remote()])
    };
    let mut c = connect_config(config).await;
    let stats = echo_stream(&mut c.tunnel, soak_secs(50)).await;
    assert_no_long_gap(&stats);
    c.disconnect().await;
}

/// The right password connects; a wrong one, and a wrong one of the longest length the
/// server accepts, are refused by the server's verify script with `AUTH_FAILED`.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server, auth variant (scripts/interop/run-m2.sh auth)"]
async fn live_auth() {
    trace_engine();
    let (_, password) = lab_credentials();
    let mut c = connect_config(auth_config(&password)).await;
    echo_once(&mut c.tunnel).await;
    c.disconnect().await;

    for (label, wrong) in [
        ("wrong password", format!("{password}-wrong")),
        ("longest wrong password", "w".repeat(MAX_CREDENTIAL_LEN)),
    ] {
        match try_connect(auth_config(&wrong), Duration::from_secs(15)).await {
            Err(VpnError::Rejected(reason)) => {
                assert!(reason.contains("AUTH_FAILED"), "{label}: {reason}");
                println!("{label}: refused ({reason})");
            }
            Err(e) => panic!("{label}: expected AUTH_FAILED, got {e}"),
            Ok(c) => {
                c.disconnect().await;
                panic!("{label}: the server accepted it");
            }
        }
    }
}

/// With `auth-gen-token` and `reneg-sec 60`, renegotiations authenticate with the
/// pushed token: over 150 s the verify script runs once (checked by run-m2.sh) and the
/// echo stream never stalls.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server, auth-token variant (scripts/interop/run-m2.sh auth-token)"]
async fn live_auth_token() {
    trace_engine();
    let (_, password) = lab_credentials();
    let mut c = connect_config(auth_config(&password)).await;
    let stats = echo_stream(&mut c.tunnel, soak_secs(150)).await;
    assert_no_long_gap(&stats);
    c.disconnect().await;
}

/// Password-only stock-server rekey. The fixture issues a token and requests
/// fresh keys twice. The runner also requires exactly one verifier invocation
/// and checks the token refreshes independently in the server's log.
#[tokio::test]
#[ignore = "needs disposable OpenVPN peer (scripts/interop/run-m2.sh auth-only-token)"]
async fn live_password_only_token() {
    trace_engine();
    assert_eq!(env("VPNRS_OVPN_VARIANT"), "auth-only-token");
    assert!(std::env::var_os("VPNRS_OVPN_CERT").is_none());
    assert!(std::env::var_os("VPNRS_OVPN_KEY").is_none());
    let remote = live_remote();
    let (username, password) = lab_credentials();
    let config = OpenVpnConfig {
        security: vpn_core::SecurityPolicy::STRICT,
        remotes: vec![remote.to_string()],
        ca_pem: String::from_utf8(read(&env("VPNRS_OVPN_CA"))).unwrap(),
        client_cert: None,
        user_auth: Some(UserAuth {
            username,
            password: Some(SecretString::from(password)),
        }),
        verify_x509_name: Some(env("VPNRS_OVPN_SERVER_NAME")),
        insecure_any_server_name: false,
        mtu: DEFAULT_MTU,
        reneg_sec: DEFAULT_RENEG_SEC,
        control_auth: ControlAuthConfig::None,
    };

    audit(&format!("endpoint/{remote}"));
    audit("session-begin");
    let mut c = connect_config(config).await;
    assert_eq!(
        c.tunnel.config.addresses,
        vec![env("VPNRS_OVPN_EXPECTED_ADDR").parse().unwrap()]
    );
    let stats = echo_stream(&mut c.tunnel, Duration::from_secs(36)).await;
    c.disconnect().await;
    audit("session-end");
    assert_no_long_gap(&stats);
}

fn static_key() -> StaticKey {
    StaticKey::from_pem(&read(&env("VPNRS_OVPN_STATIC_KEY"))).expect("static key file")
}

/// Connects with the given control-channel protection, then streams echoes across the
/// variant's renegotiations.
async fn control_auth_case(control_auth: ControlAuthConfig) {
    trace_engine();
    let config = OpenVpnConfig {
        control_auth,
        ..lab_config(&[live_remote()])
    };
    let mut c = connect_config(config).await;
    let stats = echo_stream(&mut c.tunnel, soak_secs(25)).await;
    assert_no_long_gap(&stats);
    c.disconnect().await;
}

/// tls-crypt v1 with a key from `openvpn --genkey`.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server, tls-crypt variant (scripts/interop/run-m2.sh tls-crypt)"]
async fn live_tls_crypt() {
    control_auth_case(ControlAuthConfig::TlsCrypt(static_key())).await;
}

/// tls-auth (key direction 1, openvpn's default SHA1 digest) with a key from
/// `openvpn --genkey`.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server, tls-auth variant (scripts/interop/run-m2.sh tls-auth)"]
async fn live_tls_auth() {
    control_auth_case(ControlAuthConfig::TlsAuth {
        key: static_key(),
        digest: TlsAuthDigest::Sha1,
    })
    .await;
}

/// Connects through `[dead, live]` and checks that the engine tried the dead remote
/// first, then used the live one. Returns the time the connect took.
async fn failover_case(timeout: Duration) -> Duration {
    trace_engine();
    let dead: SocketAddr = env("VPNRS_OVPN_DEAD_REMOTE")
        .parse()
        .expect("VPNRS_OVPN_DEAD_REMOTE is ip:port");
    let live = live_remote();
    let mut c = try_connect(lab_config(&[dead, live]), timeout)
        .await
        .expect("connect through the second remote");
    assert_eq!(
        c.events[..3],
        [
            SessionEvent::RemoteSelected { remote: dead },
            SessionEvent::RemoteSelected { remote: live },
            SessionEvent::HandshakeCompleted
        ]
    );
    println!(
        "failed over from {dead} to {live}; established in {} ms",
        c.elapsed.as_millis()
    );
    echo_once(&mut c.tunnel).await;
    let elapsed = c.elapsed;
    c.disconnect().await;
    elapsed
}

/// The first remote is a closed port: its ICMP port-unreachable errors move the engine
/// to the next remote at once instead of waiting out the remote's share of the deadline.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server, failover variant (scripts/interop/run-m2.sh failover)"]
async fn live_failover() {
    let timeout = Duration::from_secs(30);
    let elapsed = failover_case(timeout).await;
    assert!(
        elapsed < Duration::from_secs(5),
        "an unreachable remote must fail fast, took {} ms",
        elapsed.as_millis()
    );
}

/// The first remote drops every packet without a reply: the engine gives it its share
/// of the deadline, then reaches the second remote within the same attempt.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server, failover-blackhole variant (scripts/interop/run-m2.sh failover-blackhole)"]
async fn live_failover_blackhole() {
    let timeout = Duration::from_secs(30);
    let elapsed = failover_case(timeout).await;
    assert!(
        elapsed >= Duration::from_secs(3),
        "a silent remote gets at least its minimum share, took {} ms",
        elapsed.as_millis()
    );
    assert!(elapsed < timeout, "within the attempt's deadline");
}

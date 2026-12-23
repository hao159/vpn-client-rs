//! Live interop tests against a stock OpenVPN 2.6 server; run via
//! `scripts/interop/run-m2.sh echo`, `run-m2.sh auth-only` and `run-m2.sh dns`.
//!
//! Ignored by default. Reads `VPNRS_OVPN_REMOTE` (ip:port), `VPNRS_OVPN_CA`,
//! `VPNRS_OVPN_CERT`, `VPNRS_OVPN_KEY` (paths; the key file must be mode 0600 on Unix),
//! `VPNRS_OVPN_EXPECTED_ADDR` and optionally `VPNRS_OVPN_MARKER`. The auth-only case uses
//! `VPNRS_OVPN_AUTH_FILE` and `VPNRS_OVPN_SERVER_NAME` instead of a client certificate and key.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use vpn_client::{
    ClientCert, ClientKey, ConnectConfig, ConnectOptions, OpenVpnConfig, ReconnectPolicy,
    RecoveryPolicy, SessionEvent, SessionState, UserAuth, VpnClient,
};
use zeroize::Zeroizing;

#[path = "support/audit.rs"]
mod support;

use support::audit;

/// Echo service (TCP, and UDP in the dns variant) on the server's tunnel address.
const ECHO: &str = "10.208.0.1:7";
/// Name the dns variant's responder answers, with its A and AAAA records.
const DNS_NAME: &str = "service.m2.test";
const DNS_ANSWERS: [&str; 2] = ["10.208.0.11", "fd08::11"];

fn env(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} is not set; see scripts/interop/run-m2.sh"))
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

/// Both the client key and the run-owned password file are private.
fn read_secret(path: &str) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .expect("secret file")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "secret file must not be readable by others"
        );
    }
    read(path)
}

/// The lab server's remote and settings common to both forms of client authentication.
fn lab_server() -> (SocketAddr, OpenVpnConfig) {
    let remote: SocketAddr = env("VPNRS_OVPN_REMOTE")
        .parse()
        .expect("VPNRS_OVPN_REMOTE is ip:port");
    let config = OpenVpnConfig {
        security: vpn_core::SecurityPolicy::STRICT,
        remotes: vec![remote.to_string()],
        ca_pem: String::from_utf8(read(&env("VPNRS_OVPN_CA"))).unwrap(),
        client_cert: None,
        user_auth: None,
        verify_x509_name: None,
        insecure_any_server_name: false,
        // Used only when the server pushes no tun-mtu.
        mtu: 1400,
        // openvpn's reneg-sec default.
        reneg_sec: Duration::from_secs(3600),
        control_auth: Default::default(),
    };
    (remote, config)
}

fn lab_config() -> (SocketAddr, OpenVpnConfig) {
    let (remote, mut config) = lab_server();
    config.client_cert = Some(ClientCert {
        cert_chain_pem: String::from_utf8(read(&env("VPNRS_OVPN_CERT"))).unwrap(),
        key: ClientKey::from_pem(read_secret(&env("VPNRS_OVPN_KEY"))),
    });
    (remote, config)
}

fn lab_options() -> ConnectOptions {
    let mut options = ConnectOptions::default();
    options.session.reconnect = ReconnectPolicy {
        max_attempts: 1,
        ..ReconnectPolicy::default()
    };
    options.session.connect_timeout = Duration::from_secs(15);
    options
}

#[tokio::test]
#[ignore = "needs a stock OpenVPN server; see scripts/interop/run-m2.sh echo"]
async fn live_openvpn_echo() {
    let (remote, config) = lab_config();
    session_echo(remote, config).await;
}

/// The same server on TCP, at `VPNRS_OVPN_REMOTE`.
fn tcp_config() -> (SocketAddr, OpenVpnConfig) {
    let (remote, mut config) = lab_config();
    config.remotes = vec![format!("tcp://{remote}")];
    (remote, config)
}

#[tokio::test]
#[ignore = "needs a stock OpenVPN server on TCP; see scripts/interop/desktop-guest/run.py"]
async fn live_openvpn_tcp_echo() {
    let (remote, config) = tcp_config();
    session_echo(remote, config).await;
}

/// The harness restarts the server a few seconds after it sees the client. The session
/// reconnects by its recovery policy, says so, and carries traffic again.
#[tokio::test]
#[ignore = "needs a stock OpenVPN server on TCP that restarts; see scripts/interop/desktop-guest/run.py"]
async fn live_openvpn_tcp_recovery() {
    let (_, config) = tcp_config();
    let mut session = VpnClient::new()
        .connect_with_recovery(
            ConnectConfig::OpenVpn(config),
            lab_options(),
            RecoveryPolicy::default(),
        )
        .await
        .expect("connect to the stock OpenVPN server");
    let mut events = session.take_events().expect("events");
    assert!(tcp_echo_once(&session, "before the restart").await);
    let mut lost = false;
    let (attempts, downtime) = timeout(Duration::from_secs(90), async {
        loop {
            match events.recv().await.expect("event stream open") {
                SessionEvent::TunnelLost { reason } => {
                    println!("state lost: {reason}");
                    lost = true;
                }
                SessionEvent::Reconnected { attempts, downtime } => return (attempts, downtime),
                SessionEvent::ReconnectStopped { cause, reason } => {
                    panic!("gave up: {cause:?}: {reason}")
                }
                _ => {}
            }
        }
    })
    .await
    .expect("reconnected in time");
    assert!(lost, "no TunnelLost before Reconnected");
    println!("state reconnected after {attempts} attempt(s), {downtime:?}");
    let mut echoed = false;
    for _ in 0..10 {
        echoed = tcp_echo_once(&session, "after the restart").await;
        if echoed {
            break;
        }
    }
    assert!(echoed, "no echo on the new tunnel");
    session.disconnect().await.expect("clean disconnect");
}

/// No certificate or key files are generated for either client in this variant.
/// The CA and exact server name remain mandatory before sending any credentials.
#[tokio::test]
#[ignore = "needs a stock OpenVPN server; see scripts/interop/run-m2.sh auth-only"]
async fn live_openvpn_password_echo() {
    assert_eq!(env("VPNRS_OVPN_VARIANT"), "auth-only");
    let (remote, mut config) = lab_server();
    let raw = Zeroizing::new(read_secret(&env("VPNRS_OVPN_AUTH_FILE")));
    let mut lines = std::str::from_utf8(&raw).expect("UTF-8 auth file").lines();
    config.user_auth = Some(UserAuth {
        username: lines.next().expect("username line").into(),
        password: Some(lines.next().expect("password line").into()),
    });
    assert!(lines.next().is_none(), "unexpected extra auth file lines");
    drop(raw);
    config.verify_x509_name = Some(env("VPNRS_OVPN_SERVER_NAME"));
    assert!(config.client_cert.is_none());
    session_echo(remote, config).await;
}

async fn session_echo(remote: SocketAddr, config: OpenVpnConfig) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("vpn_openvpn=debug")
        .with_test_writer()
        .try_init();
    let options = lab_options();

    audit(&format!("endpoint/{remote}"));
    audit("session-begin");
    let client = VpnClient::new();
    let started = Instant::now();
    let session = client
        .connect(ConnectConfig::OpenVpn(config), options)
        .await
        .expect("connect to the stock OpenVPN server");
    let handshake = started.elapsed();
    assert_eq!(session.state(), SessionState::Connected);
    let tunnel = session.tunnel_config();
    assert_eq!(
        tunnel.addresses,
        vec![env("VPNRS_OVPN_EXPECTED_ADDR").parse().unwrap()]
    );
    assert!(!tunnel.dns.is_empty(), "pushed DNS server");
    println!(
        "handshake {} ms; addresses {:?}; dns {:?}; mtu {}",
        handshake.as_millis(),
        tunnel.addresses,
        tunnel.dns,
        tunnel.mtu
    );

    let marker = std::env::var("VPNRS_OVPN_MARKER")
        .unwrap_or_else(|_| format!("vpnrs-m2-echo-{}", std::process::id()));
    let echo: SocketAddr = ECHO.parse().unwrap();
    let mut stream = timeout(Duration::from_secs(10), session.tcp_connect(echo))
        .await
        .expect("tcp connect in time")
        .expect("tcp connect through the tunnel");
    let line = format!("{marker}\n");
    stream.write_all(line.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    while !got.ends_with(b"\n") {
        let n = timeout(Duration::from_secs(10), stream.read(&mut buf))
            .await
            .expect("echo in time")
            .unwrap();
        assert!(n > 0, "echo closed early");
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, line.as_bytes(), "byte-for-byte echo");
    println!("tcp echo ok: {} bytes", got.len());
    drop(stream);

    let state = session.watch_state();
    session.disconnect().await.expect("clean disconnect");
    audit("session-end");
    assert_eq!(*state.borrow(), SessionState::Disconnected);
}

/// One TCP echo of `marker` through the session's current tunnel, within 1 s.
async fn tcp_echo_once(session: &vpn_client::Session, marker: &str) -> bool {
    let echo: SocketAddr = ECHO.parse().unwrap();
    let line = format!("{marker}\n");
    timeout(Duration::from_secs(1), async {
        let mut stream = session.tcp_connect(echo).await.ok()?;
        stream.write_all(line.as_bytes()).await.ok()?;
        let mut got = Vec::new();
        let mut buf = [0u8; 256];
        while !got.ends_with(b"\n") {
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            got.extend_from_slice(&buf[..n]);
        }
        (got == line.as_bytes()).then_some(())
    })
    .await
    .ok()
    .flatten()
    .is_some()
}

/// The server's lame-duck key expires under a rebinding session.
///
/// In the tran-window variant, run-m2.sh drops the server's first renegotiation until
/// it fails, so the server keeps the old key as a lame duck for `tran-window` (30 s)
/// and then retires it. From then on the server ignores our data, so the client's
/// `ping-restart` ends the tunnel and the session reconnects on a fresh tunnel. The
/// test probes a TCP echo every 500 ms and asserts:
/// - the old key carried traffic past `hand-window` until it expired;
/// - the session went `Reconnecting`, then `Connected`;
/// - the echo works again afterwards.
/// It prints the length of the outage.
#[tokio::test]
#[ignore = "needs a stock OpenVPN server, tran-window variant; see scripts/interop/run-m2.sh tran-window"]
async fn live_openvpn_key_expiry_rebind() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("vpn_openvpn=debug,vpn_core=debug")
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let (_, config) = lab_config();
    let mut options = lab_options();
    options.session.reconnect = ReconnectPolicy {
        max_attempts: 3,
        ..ReconnectPolicy::default()
    };
    let mut session = VpnClient::new()
        .connect_rebinding(ConnectConfig::OpenVpn(config), options)
        .await
        .expect("connect to the stock OpenVPN server");
    let started = Instant::now();
    let mut events = session.take_events().expect("session events");
    let marker = format!("vpnrs-m2-rebind-{}", std::process::id());

    // Offsets from the connect: last echo before the outage, Reconnecting, Connected
    // after it, first echo after that.
    let mut last_ok_before: Option<Duration> = None;
    let mut reconnecting_at: Option<Duration> = None;
    let mut connected_at: Option<Duration> = None;
    let mut first_ok_after: Option<Duration> = None;
    let mut failures_before = 0u32;
    let limit = Duration::from_secs(240);
    while first_ok_after.is_none() && started.elapsed() < limit {
        while let Ok(event) = events.try_recv() {
            if let SessionEvent::StateChanged(state) = event {
                let at = started.elapsed();
                println!("state {state:?} at {:.1} s", at.as_secs_f64());
                match state {
                    SessionState::Reconnecting { .. } if reconnecting_at.is_none() => {
                        reconnecting_at = Some(at);
                    }
                    SessionState::Connected if reconnecting_at.is_some() => {
                        connected_at.get_or_insert(at);
                    }
                    SessionState::Failed | SessionState::Disconnected => {
                        panic!("session ended {state:?} at {:.1} s", at.as_secs_f64());
                    }
                    _ => {}
                }
            }
        }
        let ok = tcp_echo_once(&session, &marker).await;
        let at = started.elapsed();
        match (ok, connected_at) {
            (true, None) if reconnecting_at.is_none() => last_ok_before = Some(at),
            (true, Some(_)) => first_ok_after = Some(at),
            (false, None) => failures_before += 1,
            _ => {}
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let secs = |d: Option<Duration>| d.map(|d| format!("{:.1} s", d.as_secs_f64()));
    println!(
        "key expiry rebind: last echo on the old tunnel {:?}, Reconnecting {:?}, Connected {:?}, \
         first echo on the new tunnel {:?}, failed probes before reconnect {failures_before}",
        secs(last_ok_before),
        secs(reconnecting_at),
        secs(connected_at),
        secs(first_ok_after),
    );
    let last_ok_before = last_ok_before.expect("echo worked on the old tunnel");
    assert!(
        last_ok_before >= Duration::from_secs(30),
        "the old key must carry traffic past hand-window until it expires (last echo at {:.1} s)",
        last_ok_before.as_secs_f64()
    );
    assert!(
        reconnecting_at.is_some(),
        "the session never went Reconnecting"
    );
    assert!(connected_at.is_some(), "the session never reconnected");
    let first_ok_after = first_ok_after.expect("echo on the new tunnel");
    println!(
        "echo outage {:.1} s (last echo on the old key to first echo on the new tunnel)",
        (first_ok_after - last_ok_before).as_secs_f64()
    );

    session.disconnect().await.expect("clean disconnect");
}

/// UDP echo and A/AAAA resolution through the tunnel, against the dns variant's
/// responder on the pushed DNS server. run-m2.sh runs it under the leak audit, which
/// fails on any host DNS traffic or resolver file between the session markers.
#[tokio::test]
#[ignore = "needs a stock OpenVPN server, dns variant; see scripts/interop/run-m2.sh dns"]
async fn live_openvpn_udp_dns() {
    let (remote, config) = lab_config();
    audit(&format!("endpoint/{remote}"));
    audit("session-begin");
    let session = VpnClient::new()
        .connect(ConnectConfig::OpenVpn(config), lab_options())
        .await
        .expect("connect to the stock OpenVPN server");
    let echo: SocketAddr = ECHO.parse().unwrap();
    assert_eq!(
        session.tunnel_config().dns,
        vec![echo.ip()],
        "pushed DNS server"
    );

    let socket = session
        .udp_bind("0.0.0.0:0".parse().unwrap())
        .expect("udp bind in the tunnel");
    let payload = format!("vpnrs-m2-udp-{}", std::process::id());
    let mut buf = [0u8; 256];
    let mut echoed = false;
    for attempt in 1..=5 {
        socket
            .send_to(payload.as_bytes(), echo)
            .await
            .expect("udp send_to");
        if let Ok(r) = timeout(Duration::from_secs(1), socket.recv_from(&mut buf)).await {
            let (n, src) = r.expect("udp recv_from");
            assert_eq!(src, echo, "udp echo source");
            assert_eq!(&buf[..n], payload.as_bytes(), "udp echo payload");
            println!("udp echo ok on attempt {attempt}: {n} bytes from {src}");
            echoed = true;
            break;
        }
    }
    assert!(echoed, "no udp echo within 5 attempts");

    let answers = timeout(Duration::from_secs(10), session.resolve(DNS_NAME))
        .await
        .expect("resolve in time")
        .unwrap_or_else(|e| panic!("resolve {DNS_NAME}: {e}"));
    let expected: Vec<IpAddr> = DNS_ANSWERS.iter().map(|a| a.parse().unwrap()).collect();
    assert_eq!(answers, expected, "A and AAAA answers for {DNS_NAME}");
    println!("resolved {DNS_NAME} through the tunnel: {answers:?}");

    // Both UDP queries for this name return TC=1 without answers. The fixture
    // checks new UDP and TCP queries separately for A and AAAA. Only the
    // subsequent TCP A reply carries an address; AAAA is NOERROR/NODATA.
    let fallback = timeout(Duration::from_secs(10), session.resolve("tcp.m2.test"))
        .await
        .expect("truncated DNS reply fallback in time")
        .expect("DNS TCP fallback through OpenVPN");
    assert_eq!(fallback, ["10.208.0.12".parse::<IpAddr>().unwrap()]);
    println!("resolved tcp.m2.test after UDP truncation: {fallback:?}");

    session.disconnect().await.expect("clean disconnect");
    audit("session-end");
}

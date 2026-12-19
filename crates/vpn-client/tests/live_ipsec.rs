//! Live interop tests against the lab's strongSwan 6.0.1 gateway; run via
//! `scripts/interop/run-m3.sh echo|reauth|udp-dns`.
//!
//! Ignored by default. Reads `VPNRS_IPSEC_GATEWAY` (ip:port), `VPNRS_IPSEC_CA` (path),
//! `VPNRS_IPSEC_GATEWAY_ID`, `VPNRS_IPSEC_EAP_ID`, `VPNRS_IPSEC_PASSWORD_FILE` (path;
//! mode 0600 on Unix; the password is never printed), `VPNRS_IPSEC_EXPECTED_ADDR` and
//! `VPNRS_IPSEC_MARKER`; the UDP and DNS test also reads `VPNRS_IPSEC_UDP_ECHO`,
//! `VPNRS_IPSEC_DNS_NAME`, `VPNRS_IPSEC_DNS_A` and `VPNRS_IPSEC_DNS_AAAA`.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use vpn_client::{
    ConnectConfig, ConnectOptions, EapPassword, IpsecConfig, ReconnectPolicy, Session,
    SessionEvent, SessionState, VpnClient,
};

#[path = "support/audit.rs"]
mod support;

use support::audit;

/// TCP echo service on the gateway's inner address.
const ECHO: &str = "10.209.0.1:7";

fn env(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} is not set; see scripts/interop/run-m3.sh"))
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

/// Reads the EAP password, refusing a file readable by others.
fn read_password(path: &str) -> EapPassword {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .expect("password file")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "EAP password file must not be readable by others"
        );
    }
    EapPassword::new(read(path).trim_end().to_owned())
}

/// The lab gateway's configuration for the fixture's current user.
fn lab_config() -> IpsecConfig {
    IpsecConfig {
        gateway: env("VPNRS_IPSEC_GATEWAY"),
        ca_pem: read(&env("VPNRS_IPSEC_CA")),
        gateway_id: env("VPNRS_IPSEC_GATEWAY_ID"),
        eap_identity: env("VPNRS_IPSEC_EAP_ID"),
        eap_password: Some(read_password(&env("VPNRS_IPSEC_PASSWORD_FILE"))),
        // The engine's default MTU, which leaves room for ESP-in-UDP overhead.
        mtu: 1400,
        dpd_interval: Duration::from_secs(30),
        ..IpsecConfig::default()
    }
}

/// Sends `marker` and a newline to the TCP echo service through the tunnel and checks
/// that it comes back byte for byte.
async fn tcp_echo(session: &Session, marker: &str) {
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
}

/// Logs the engine's attempts, COOKIEs, KE retries and rekeys at debug level.
fn engine_log() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("vpn_ipsec=debug")
        .with_test_writer()
        .try_init();
}

// strace -yy can annotate a UDP fd with only its inode. On the native Linux
// NAT-T and NAT fixtures, sample the kernel's connected tuple on both sides of the echo.
// Match only sockets owned by this test. Never log the namespace's socket list.
#[cfg(target_os = "linux")]
fn connected_udp(gateway: SocketAddr) -> (SocketAddr, u64) {
    use std::fs;

    fn endpoint(raw: &str) -> Option<SocketAddr> {
        let (addr, port) = raw.split_once(':')?;
        let ip = u32::from_str_radix(addr, 16).ok()?.to_ne_bytes();
        Some(SocketAddr::from((ip, u16::from_str_radix(port, 16).ok()?)))
    }

    let owned: BTreeSet<_> = fs::read_dir("/proc/self/fd")
        .expect("read this test's file descriptors")
        .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
        .filter_map(|target| {
            target
                .to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?
                .parse::<u64>()
                .ok()
        })
        .collect();
    let table = fs::read_to_string("/proc/self/net/udp").expect("Linux UDP table");
    let mut matching = table.lines().skip(1).filter_map(|line| {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let inode = fields.get(9)?.parse::<u64>().ok()?;
        if !owned.contains(&inode) || fields[3] != "01" || endpoint(fields[2])? != gateway {
            return None;
        }
        Some((endpoint(fields[1])?, inode))
    });
    let socket = matching
        .next()
        .expect("no connected UDP socket for this peer");
    assert!(matching.next().is_none(), "ambiguous peer UDP sockets");
    socket
}

#[cfg(target_os = "linux")]
#[test]
fn natt_evidence_matches_own_connected_socket() {
    use std::net::UdpSocket;

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let local = UdpSocket::bind("127.0.0.1:0").unwrap();
    let gateway = peer.local_addr().unwrap();
    local.connect(gateway).unwrap();
    let (addr, inode) = connected_udp(gateway);
    assert_eq!(addr, local.local_addr().unwrap());
    assert_ne!(inode, 0);
}

#[cfg(target_os = "linux")]
fn record_natt_socket(phase: &str) {
    if matches!(
        std::env::var("VPNRS_M3_VARIANT").as_deref(),
        Ok("client-natt" | "nat")
    ) {
        let gateway = env("VPNRS_IPSEC_GATEWAY").parse().unwrap();
        let (addr, inode) = connected_udp(gateway);
        audit(&format!("ike-udp/{phase}/{addr}/{gateway}/{inode}"));
    }
}

#[tokio::test]
#[ignore = "needs the lab strongSwan gateway; see scripts/interop/run-m3.sh echo"]
async fn live_ipsec_echo() {
    engine_log();
    let config = lab_config();
    let mut options = ConnectOptions::default();
    options.session.reconnect = ReconnectPolicy {
        max_attempts: 1,
        ..ReconnectPolicy::default()
    };
    options.session.connect_timeout = Duration::from_secs(15);

    audit(&format!("endpoint/{}", config.gateway));
    audit("session-begin");
    let client = VpnClient::new();
    let started = Instant::now();
    let session = client
        .connect(ConnectConfig::Ipsec(config), options)
        .await
        .expect("connect to the lab gateway");
    let handshake = started.elapsed();
    assert_eq!(session.state(), SessionState::Connected);
    let tunnel = session.tunnel_config();
    assert_eq!(
        tunnel.addresses,
        vec![env("VPNRS_IPSEC_EXPECTED_ADDR").parse().unwrap()]
    );
    assert!(!tunnel.dns.is_empty(), "DNS from the configuration reply");
    println!(
        "handshake {} ms; addresses {:?}; dns {:?}; mtu {}; routes {:?}",
        handshake.as_millis(),
        tunnel.addresses,
        tunnel.dns,
        tunnel.mtu,
        tunnel.routes
    );

    #[cfg(target_os = "linux")]
    record_natt_socket("before");
    tcp_echo(&session, &env("VPNRS_IPSEC_MARKER")).await;
    #[cfg(target_os = "linux")]
    record_natt_socket("after");

    let state = session.watch_state();
    session.disconnect().await.expect("clean disconnect");
    audit("session-end");
    assert_eq!(*state.borrow(), SessionState::Disconnected);
    // The DELETE on exit is fire-and-forget; give the gateway a moment before the runner
    // checks that no SA is left.
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// Against `rw-reauth`, whose gateway sends `AUTH_LIFETIME` (70 s) in IKE_AUTH: the
/// engine ends the tunnel at 90 % of it, so a rebinding session goes `Reconnecting`, then
/// `Connected` again with a new IKE SA and the same address, and an echo works on the new
/// tunnel. The runner checks the `AUTH_LIFETIME` notify and both IKE SAs in the gateway log.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the lab strongSwan gateway; see scripts/interop/run-m3.sh reauth"]
async fn live_reauth_rebind() {
    engine_log();
    let mut options = ConnectOptions::default();
    options.session.connect_timeout = Duration::from_secs(15);
    let client = VpnClient::new();
    let started = Instant::now();
    let mut session = client
        .connect_rebinding(ConnectConfig::Ipsec(lab_config()), options)
        .await
        .expect("connect to the lab gateway");
    assert_eq!(session.state(), SessionState::Connected);
    let first = session.tunnel_config().clone();
    assert_eq!(
        first.addresses,
        vec![env("VPNRS_IPSEC_EXPECTED_ADDR").parse().unwrap()]
    );
    let marker = env("VPNRS_IPSEC_MARKER");
    tcp_echo(&session, &format!("{marker}:before")).await;

    // 90 % of 70 s is 63 s; the reconnect must start and finish well before the
    // gateway deletes the IKE SA at 100 s. The event channel keeps every transition,
    // where the state watch would coalesce Reconnecting and Connecting.
    let mut events = session.take_events().expect("events not taken yet");
    while events.try_recv().is_ok() {} // the first connect's events
    let mut seen = Vec::new();
    timeout(Duration::from_secs(90), async {
        loop {
            let event = events.recv().await.expect("the session publishes events");
            let SessionEvent::StateChanged(now) = event else {
                continue;
            };
            println!("{} s: {now:?}", started.elapsed().as_secs());
            seen.push(now);
            if now == SessionState::Connected {
                break;
            }
            assert!(
                matches!(
                    now,
                    SessionState::Reconnecting { .. } | SessionState::Connecting
                ),
                "unexpected state {now:?} during reauthentication"
            );
        }
    })
    .await
    .expect("the session reconnected within 90 s");
    let reconnected_after = started.elapsed();
    assert!(
        matches!(seen.first(), Some(SessionState::Reconnecting { .. })),
        "the first transition is Reconnecting: {seen:?}"
    );
    assert!(
        reconnected_after >= Duration::from_secs(55),
        "the tunnel ended before 90 % of the authentication lifetime ({} s)",
        reconnected_after.as_secs()
    );
    assert_eq!(
        *session.tunnel_config(),
        first,
        "same tunnel after the reconnect"
    );
    tcp_echo(&session, &format!("{marker}:after")).await;
    println!(
        "reauthentication: reconnected {} s after connect, states {seen:?}",
        reconnected_after.as_secs()
    );

    session.disconnect().await.expect("clean disconnect");
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// Against `rw-dns`: a UDP echo through the tunnel, then A and AAAA lookups of a name
/// unique to the run, answered only by the responder on the gateway's inner address (the
/// tunnel DNS server). The runner checks the responder saw both queries.
#[tokio::test]
#[ignore = "needs the lab strongSwan gateway; see scripts/interop/run-m3.sh udp-dns"]
async fn live_ipsec_udp_dns() {
    engine_log();
    let mut options = ConnectOptions::default();
    options.session.reconnect = ReconnectPolicy {
        max_attempts: 1,
        ..ReconnectPolicy::default()
    };
    options.session.connect_timeout = Duration::from_secs(15);
    let client = VpnClient::new();
    let session = client
        .connect(ConnectConfig::Ipsec(lab_config()), options)
        .await
        .expect("connect to the lab gateway");
    let tunnel = session.tunnel_config();
    let gateway_dns: IpAddr = "10.209.0.1".parse().unwrap();
    assert_eq!(
        tunnel.dns,
        vec![gateway_dns],
        "DNS from the configuration reply"
    );

    let udp_remote: SocketAddr = env("VPNRS_IPSEC_UDP_ECHO")
        .parse()
        .expect("VPNRS_IPSEC_UDP_ECHO is ip:port");
    let sock = session
        .udp_bind("0.0.0.0:0".parse().unwrap())
        .expect("udp bind on the tunnel stack");
    assert_eq!(
        sock.local_addr().ip(),
        env("VPNRS_IPSEC_EXPECTED_ADDR")
            .split('/')
            .next()
            .unwrap()
            .parse::<IpAddr>()
            .unwrap(),
        "a wildcard bind takes the tunnel address"
    );
    let payload = format!("{}:udp", env("VPNRS_IPSEC_MARKER"));
    let mut buf = [0u8; 512];
    let mut echoed = false;
    // A datagram may be lost on the lab's return path; retry a few times.
    for _ in 0..5 {
        sock.send_to(payload.as_bytes(), udp_remote)
            .await
            .expect("udp send");
        if let Ok(r) = timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await {
            let (n, src) = r.expect("udp recv");
            assert_eq!(src, udp_remote, "echo source");
            assert_eq!(&buf[..n], payload.as_bytes(), "echo payload");
            echoed = true;
            break;
        }
    }
    assert!(echoed, "no UDP echo within 5 attempts");
    println!("udp echo ok: {} bytes from {udp_remote}", payload.len());
    drop(sock);

    let name = env("VPNRS_IPSEC_DNS_NAME");
    let addrs: BTreeSet<IpAddr> = session
        .resolve(&name)
        .await
        .unwrap_or_else(|e| panic!("resolve {name}: {e}"))
        .into_iter()
        .collect();
    let expected: BTreeSet<IpAddr> = [env("VPNRS_IPSEC_DNS_A"), env("VPNRS_IPSEC_DNS_AAAA")]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
    assert_eq!(addrs, expected, "A and AAAA through the tunnel resolver");
    println!("dns ok: {name} -> {addrs:?} via {gateway_dns}");

    session.disconnect().await.expect("clean disconnect");
    tokio::time::sleep(Duration::from_millis(500)).await;
}

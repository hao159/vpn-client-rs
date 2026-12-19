//! Live interop tests against WireGuard peers, including the loopback netstack peer.
//!
//! Every test is ignored by default and needs `VPNRS_LIVE_PROFILE_DIR` and
//! `VPNRS_LIVE_PROFILE` pointing at the profiles written by `scripts/interop/up.sh`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Barrier, Notify};
use tokio::time::{sleep, sleep_until, timeout};
use vpn_client::{
    ConnectConfig, ConnectOptions, Direction, DnsError, Error, Profile, ReconnectPolicy, Session,
    SessionEvent, SessionState, TcpStream, VpnClient,
};

#[path = "support/audit.rs"]
mod support;

use support::audit;

/// Echo service inside the tunnel.
const REMOTE: &str = "10.99.0.1:7";
/// Size of one bulk write/compare chunk; a multiple of 8 so the pattern stays aligned.
const CHUNK: usize = 64 * 1024;
const MIB: usize = 1024 * 1024;

type Events = Arc<Mutex<Vec<(Instant, SessionEvent)>>>;

/// Profile directory and profile name from the environment.
fn live_profile() -> (PathBuf, String) {
    match (
        std::env::var_os("VPNRS_LIVE_PROFILE_DIR"),
        std::env::var("VPNRS_LIVE_PROFILE"),
    ) {
        (Some(dir), Ok(name)) => (PathBuf::from(dir), name),
        _ => panic!("set VPNRS_LIVE_PROFILE_DIR and VPNRS_LIVE_PROFILE; see scripts/interop/up.sh"),
    }
}

fn remote() -> SocketAddr {
    REMOTE.parse().expect("valid remote address")
}

fn env_u64(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(v) => v
            .parse()
            .unwrap_or_else(|_| panic!("{name} must be an integer")),
        Err(_) => default,
    }
}

/// Loads one profile from `dir` into a `ConnectConfig`.
fn load_live_config(dir: &Path, name: &str) -> ConnectConfig {
    Profile::load(dir, name)
        .and_then(Profile::into_connect_config)
        .unwrap_or_else(|e| panic!("load live profile {name:?} from {}: {e}", dir.display()))
}

/// Profile directory from `VPNRS_LIVE_PROFILE_DIR`.
fn live_profile_dir() -> PathBuf {
    std::env::var_os("VPNRS_LIVE_PROFILE_DIR")
        .map(PathBuf::from)
        .expect("set VPNRS_LIVE_PROFILE_DIR; see scripts/interop/up.sh or m1-fixture.sh")
}

/// Connects the named profile from the live profile directory.
async fn connect(name: &str) -> (VpnClient, Session) {
    let (dir, _) = live_profile();
    let config = load_live_config(&dir, name);
    let client = VpnClient::new();
    let session = client
        .connect(config, ConnectOptions::default())
        .await
        .expect("connect to the live peer");
    (client, session)
}

/// Sends one newline-terminated payload and reads one newline-terminated reply within 10 s.
async fn exchange_marked_line(stream: &mut TcpStream, payload: &str) -> String {
    assert!(
        !payload.contains('\n') && !payload.contains('\r'),
        "line payload must not contain CR/LF"
    );
    timeout(Duration::from_secs(10), async {
        let mut wire = Vec::with_capacity(payload.len() + 1);
        wire.extend_from_slice(payload.as_bytes());
        wire.push(b'\n');
        stream.write_all(&wire).await.expect("write line payload");

        let mut line = Vec::with_capacity(payload.len() + 64);
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await.expect("read line byte");
            assert!(n > 0, "unexpected EOF waiting for marked echo line");
            if byte[0] == b'\n' {
                break;
            }
            if byte[0] != b'\r' {
                line.push(byte[0]);
            }
            assert!(line.len() <= 4096, "marked echo line exceeded 4096 bytes");
        }
        String::from_utf8(line).expect("marked echo reply must be UTF-8")
    })
    .await
    .expect("marked line exchange timed out")
}

/// Asserts that `stream` echoes `payload` prefixed with `expected_marker|`.
async fn assert_marked_echo(stream: &mut TcpStream, expected_marker: &str, payload: &str) {
    let reply = exchange_marked_line(stream, payload).await;
    let expected = format!("{expected_marker}|{payload}");
    assert_eq!(reply, expected, "unexpected peer marker or echo payload");
}

/// Drains the session's events into a timestamped list.
fn collect_events(session: &mut Session) -> Events {
    let mut rx = session.take_events().expect("events not taken yet");
    let events: Events = Arc::default();
    let sink = Arc::clone(&events);
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            sink.lock()
                .expect("events lock")
                .push((Instant::now(), event));
        }
    });
    events
}

/// Offsets in seconds from `origin` of every event matching `pred`.
fn offsets(events: &Events, origin: Instant, pred: impl Fn(&SessionEvent) -> bool) -> Vec<f64> {
    events
        .lock()
        .expect("events lock")
        .iter()
        .filter(|(_, e)| pred(e))
        .map(|(at, _)| at.saturating_duration_since(origin).as_secs_f64())
        .collect()
}

/// Deterministic xorshift64 byte stream, generated chunk by chunk.
struct Pattern(u64);

impl Pattern {
    fn new(seed: u64) -> Self {
        // Mixing in a constant keeps the xorshift state non-zero for small seeds.
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    /// Fills `buf` (length a multiple of 8) with the next bytes.
    fn fill(&mut self, buf: &mut [u8]) {
        for word in buf.as_chunks_mut::<8>().0 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *word = self.0.to_le_bytes();
        }
    }
}

/// Writes `size` bytes of the `seed` pattern in chunks.
async fn write_pattern(writer: &mut (impl AsyncWrite + Unpin), seed: u64, size: usize) {
    let mut pattern = Pattern::new(seed);
    let mut buf = vec![0u8; CHUNK];
    for _ in 0..size / CHUNK {
        pattern.fill(&mut buf);
        writer.write_all(&buf).await.expect("write pattern");
    }
}

/// Reads `size` bytes and compares them chunk by chunk with the `seed` pattern.
async fn read_pattern(reader: &mut (impl AsyncRead + Unpin), seed: u64, size: usize) {
    let mut pattern = Pattern::new(seed);
    let mut expected = vec![0u8; CHUNK];
    let mut got = vec![0u8; CHUNK];
    for i in 0..size / CHUNK {
        pattern.fill(&mut expected);
        reader.read_exact(&mut got).await.expect("read echo");
        assert!(got == expected, "echo mismatch in chunk {i}");
    }
}

/// Sends `size` bytes through the echo service while verifying the echo; returns the elapsed time.
async fn bulk_echo(session: &Session, seed: u64, size: usize) -> Duration {
    let stream = session.tcp_connect(remote()).await.expect("tcp connect");
    let (mut reader, mut writer) = tokio::io::split(stream);
    let start = Instant::now();
    tokio::join!(
        write_pattern(&mut writer, seed, size),
        read_pattern(&mut reader, seed, size)
    );
    start.elapsed()
}

/// One echo round trip of `data` with a 5 s limit.
async fn echo_once(stream: &mut TcpStream, data: &[u8]) {
    timeout(Duration::from_secs(5), async {
        stream.write_all(data).await.expect("write");
        let mut got = vec![0u8; data.len()];
        stream.read_exact(&mut got).await.expect("read echo");
        assert_eq!(got, data, "echo mismatch");
    })
    .await
    .expect("echo round trip timed out");
}

/// Host-wide UDP receive-buffer drops (`/proc/net/snmp` Udp `RcvbufErrors`), when available.
fn udp_rcvbuf_errors() -> Option<u64> {
    let snmp = std::fs::read_to_string("/proc/net/snmp").ok()?;
    let mut udp = snmp.lines().filter(|l| l.starts_with("Udp: "));
    let header = udp.next()?;
    let values = udp.next()?;
    let idx = header
        .split_whitespace()
        .position(|h| h == "RcvbufErrors")?;
    values.split_whitespace().nth(idx)?.parse().ok()
}

fn print_rcvbuf_delta(before: Option<u64>) {
    match (before, udp_rcvbuf_errors()) {
        (Some(b), Some(a)) => println!("udp_rcvbuf_errors_delta={}", a.saturating_sub(b)),
        _ => println!("udp_rcvbuf_errors_delta=unavailable"),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the interop VM"]
async fn live_echo() {
    let (_, name) = live_profile();
    timeout(Duration::from_secs(60), async {
        let (_client, session) = connect(&name).await;
        let mut stream = session.tcp_connect(remote()).await.expect("tcp connect");
        echo_once(&mut stream, b"hello vpn-client-rs").await;
        drop(stream);
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the interop VM"]
async fn live_bulk_verified() {
    let (_, name) = live_profile();
    let size = usize::try_from(env_u64("VPNRS_BULK_MB", 100)).expect("size fits") * MIB;
    let limit = Duration::from_secs(env_u64("VPNRS_BULK_TIMEOUT_S", 600));
    timeout(limit, async {
        let (_client, session) = connect(&name).await;
        let rcvbuf_before = udp_rcvbuf_errors();
        let elapsed = bulk_echo(&session, 7, size).await;
        print_rcvbuf_delta(rcvbuf_before);
        let mib = (2 * size) as f64 / MIB as f64;
        println!(
            "bulk_mib={} elapsed_s={:.2} throughput_mib_s={:.2}",
            size / MIB,
            elapsed.as_secs_f64(),
            mib / elapsed.as_secs_f64()
        );
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the interop VM"]
async fn live_rekey_soak_200s() {
    let (_, name) = live_profile();
    timeout(Duration::from_secs(260), async {
        let (_client, mut session) = connect(&name).await;
        let t0 = Instant::now();
        let events = collect_events(&mut session);
        let mut stream = session.tcp_connect(remote()).await.expect("tcp connect");
        let mut pattern = Pattern::new(11);
        let mut buf = vec![0u8; 1024];
        let mut ticker = tokio::time::interval(Duration::from_millis(100));
        let mut round_trips = 0u32;
        while t0.elapsed() < Duration::from_secs(200) {
            ticker.tick().await;
            pattern.fill(&mut buf);
            echo_once(&mut stream, &buf).await;
            round_trips += 1;
        }
        drop(stream);

        let handshakes = offsets(&events, t0, |e| {
            matches!(e, SessionEvent::HandshakeCompleted)
        });
        let after_115 = handshakes.iter().filter(|&&s| s > 115.0).count();
        println!("round_trips={round_trips}");
        println!("handshakes_after_115s={after_115}");
        println!("handshake_offsets_s={handshakes:.1?}");
        assert!(
            after_115 >= 1,
            "no handshake after 115 s; offsets {handshakes:.1?}"
        );
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the interop VM"]
async fn live_idle_545s() {
    let name = std::env::var("VPNRS_LIVE_IDLE_PROFILE").unwrap_or_else(|_| "vm-idle".into());
    let _ = live_profile();
    timeout(Duration::from_secs(600), async {
        let t_start = Instant::now();
        let (_client, mut session) = connect(&name).await;
        let events = collect_events(&mut session);
        // No stream and no data before the idle period: any data packet makes boringtun
        // re-handshake 120 s later, which moves expiry past the window checked here.
        sleep_until((t_start + Duration::from_secs(560)).into()).await;

        let expired = offsets(&events, t_start, |e| {
            matches!(e, SessionEvent::ConnectionExpired)
        });
        let early_handshakes: Vec<f64> = offsets(&events, t_start, |e| {
            matches!(e, SessionEvent::HandshakeCompleted)
        })
        .into_iter()
        .filter(|&s| s > 10.0 && s < 540.0)
        .collect();
        let state = session.state();
        println!("expired_offsets_s={expired:.1?}");
        assert_eq!(
            expired.len(),
            1,
            "expected one ConnectionExpired: {expired:.1?}"
        );
        assert!(
            (540.0..=560.0).contains(&expired[0]),
            "expiry outside [540, 560] s: {expired:.1?}"
        );
        assert!(
            early_handshakes.is_empty(),
            "handshakes during the idle period: {early_handshakes:.1?}"
        );
        assert_eq!(state, SessionState::Connected, "state after idle");

        timeout(Duration::from_secs(15), async {
            let mut stream = session.tcp_connect(remote()).await.expect("tcp connect");
            echo_once(&mut stream, b"after-idle").await;
        })
        .await
        .expect("connect + echo after idle within 15 s");

        // The event drain task may still be pushing the handshake event.
        let deadline = Instant::now() + Duration::from_secs(2);
        let rehandshake = loop {
            let late = offsets(&events, t_start, |e| {
                matches!(e, SessionEvent::HandshakeCompleted)
            })
            .into_iter()
            .find(|&s| s > 540.0);
            if late.is_some() || Instant::now() >= deadline {
                break late;
            }
            sleep(Duration::from_millis(50)).await;
        };
        println!("expired_at_s={:.1}", expired[0]);
        match rehandshake {
            Some(s) => println!("rehandshake_at_s={s:.1}"),
            None => panic!("no handshake after the idle expiry"),
        }
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the interop VM"]
async fn live_dropped_packets_low() {
    let (_, name) = live_profile();
    timeout(Duration::from_secs(300), async {
        let (_client, mut session) = connect(&name).await;
        let events = collect_events(&mut session);
        let rcvbuf_before = udp_rcvbuf_errors();
        bulk_echo(&session, 5, 20 * MIB).await;
        print_rcvbuf_delta(rcvbuf_before);
        // Let the drain task catch up with events emitted during the transfer.
        sleep(Duration::from_millis(500)).await;
        let (mut inbound, mut outbound) = (0u64, 0u64);
        for (_, event) in events.lock().expect("events lock").iter() {
            if let SessionEvent::PacketsDropped { direction, count } = event {
                match direction {
                    Direction::Inbound => inbound += count,
                    Direction::Outbound => outbound += count,
                }
            }
        }
        let (ns_in, ns_out) = session.netstack_drops();
        println!(
            "event_drops_inbound={inbound} event_drops_outbound={outbound} netstack_drops_in={ns_in} netstack_drops_out={ns_out}"
        );
        assert!(inbound + outbound < 150, "too many event drops");
        assert!(ns_in + ns_out < 150, "too many netstack drops");
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the interop VM"]
async fn live_stalled_reader() {
    const SIZE: usize = 4 * MIB;
    let (_, name) = live_profile();
    timeout(Duration::from_secs(300), async {
        let (_client, session) = connect(&name).await;
        let stream_a = session.tcp_connect(remote()).await.expect("tcp connect A");
        let (mut reader_a, mut writer_a) = tokio::io::split(stream_a);
        let writer = tokio::spawn(async move {
            write_pattern(&mut writer_a, 3, SIZE).await;
            writer_a
        });

        let start = Instant::now();
        let mut stream_b = session.tcp_connect(remote()).await.expect("tcp connect B");
        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        let mut payload = vec![0u8; 64];
        let mut pattern = Pattern::new(9);
        for _ in 0..30 {
            ticker.tick().await;
            pattern.fill(&mut payload);
            echo_once(&mut stream_b, &payload).await;
        }
        sleep_until((start + Duration::from_secs(150)).into()).await;
        println!("b_round_trips=30");

        if writer.is_finished() {
            println!("a_write=finished");
        } else {
            println!("a_write=pending");
        }
        // A panicking writer (write error) surfaces here as a join error.
        let ((), written) = tokio::join!(read_pattern(&mut reader_a, 3, SIZE), writer);
        let _writer_a = written.expect("stream A write failed");
        drop(stream_b);
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

/// UDP echo and tunnel DNS through one peer. The defaults match the desktop netstack
/// peer (`scripts/interop/netstack-peer`); `VPNRS_LIVE_UDP_ECHO`, `VPNRS_LIVE_DNS_NAME`
/// and `VPNRS_LIVE_DNS_ADDR` point the test at another peer's services.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a live peer with UDP echo and tunnel DNS"]
async fn live_single_peer_udp_dns() {
    let (_, name) = live_profile();
    let env_or = |var: &str, default: &str| std::env::var(var).unwrap_or_else(|_| default.into());
    let udp_remote: SocketAddr = env_or("VPNRS_LIVE_UDP_ECHO", "10.99.0.1:7")
        .parse()
        .expect("VPNRS_LIVE_UDP_ECHO must be ip:port");
    let dns_name = env_or("VPNRS_LIVE_DNS_NAME", "desktop.test");
    let dns_addr: std::net::IpAddr = env_or("VPNRS_LIVE_DNS_ADDR", "10.99.0.7")
        .parse()
        .expect("VPNRS_LIVE_DNS_ADDR must be an IP address");

    timeout(Duration::from_secs(60), async {
        let (_client, session) = connect(&name).await;
        let sock = session
            .udp_bind("0.0.0.0:0".parse().expect("valid wildcard"))
            .expect("udp bind");
        let payload = b"vpn-client-rs udp echo";
        let mut rx_buf = [0u8; 2048];
        let mut echoed = false;
        // UDP may lose the first datagrams while the handshake completes.
        for _attempt in 0..5 {
            sock.send_to(payload, udp_remote)
                .await
                .expect("udp send_to");
            if let Ok(res) = timeout(Duration::from_secs(2), sock.recv_from(&mut rx_buf)).await {
                let (n, src) = res.expect("udp recv_from");
                assert_eq!(src, udp_remote, "udp echo source mismatch");
                assert_eq!(&rx_buf[..n], payload, "udp echo payload mismatch");
                echoed = true;
                break;
            }
        }
        assert!(echoed, "udp echo did not reply within 5 attempts");
        drop(sock);

        let addrs = session
            .resolve(&dns_name)
            .await
            .unwrap_or_else(|e| panic!("resolve {dns_name}: {e}"));
        assert_eq!(addrs, vec![dns_addr], "unexpected answer for {dns_name}");
        session.disconnect().await.expect("disconnect");
        println!("udp_remote={udp_remote} dns_name={dns_name} dns_answer={addrs:?} status=ok");
    })
    .await
    .expect("live_single_peer_udp_dns timed out");
}

/// Both inner address families on one session over an IPv4 loopback WireGuard
/// transport. An AAAA answer alone would not prove that IPv6 packets crossed the
/// tunnel: pin DNS to the IPv6 peer, and independently check TCP and UDP echo.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs scripts/interop/netstack-peer with dual-stack echo and DNS"]
async fn live_dual_stack() {
    let (dir, name) = live_profile();
    let ConnectConfig::WireGuard(mut config) = load_live_config(&dir, &name) else {
        panic!("expected a WireGuard profile");
    };
    config.dns = vec!["fd99::1".parse().unwrap()];
    let remote6: SocketAddr = "[fd99::1]:7".parse().unwrap();
    timeout(Duration::from_secs(60), async {
        let client = VpnClient::new();
        let session = client
            .connect(ConnectConfig::WireGuard(config), ConnectOptions::default())
            .await
            .expect("connect to the loopback peer");
        let mut tcp4 = session.tcp_connect(remote()).await.expect("IPv4 TCP");
        let mut tcp6 = session.tcp_connect(remote6).await.expect("IPv6 TCP");
        tokio::join!(
            echo_once(&mut tcp4, b"v4 stream"),
            echo_once(&mut tcp6, b"v6 stream"),
        );

        // The two sockets should coexist on the same numeric port.
        let udp6 = session
            .udp_bind("[::]:0".parse().unwrap())
            .expect("IPv6 UDP");
        let port = udp6.local_addr().port();
        assert_eq!(
            udp6.local_addr().ip(),
            "fd99::2".parse::<std::net::IpAddr>().unwrap()
        );
        let udp4 = session
            .udp_bind(SocketAddr::from(([0, 0, 0, 0], port)))
            .expect("IPv4 UDP");
        let payload6 = [0x6a; 1232]; // 1280 minus the IPv6 and UDP headers
        udp6.send_to(&payload6, remote6).await.expect("IPv6 send");
        udp4.send_to(b"v4 datagram", remote())
            .await
            .expect("IPv4 send");
        let mut buf = [0; 1500];
        let (n4, from4) = udp4.recv_from(&mut buf).await.expect("IPv4 receive");
        assert_eq!(from4, remote());
        assert_eq!(&buf[..n4], b"v4 datagram");
        let (n6, from6) = udp6.recv_from(&mut buf).await.expect("IPv6 receive");
        assert_eq!(from6, remote6);
        assert_eq!(&buf[..n6], &payload6);

        for (domain, ip) in [("desktop.test", "10.99.0.7"), ("v6.test", "fd99::7")] {
            assert_eq!(
                session.resolve(domain).await.expect("DNS over IPv6"),
                vec![ip.parse::<std::net::IpAddr>().unwrap()]
            );
        }
        echo_once(&mut tcp6, b"v6 still connected").await;
        drop((tcp4, tcp6, udp4, udp6));
        session.disconnect().await.expect("disconnect");
        assert!(client.sessions().is_empty());
    })
    .await
    .expect("live_dual_stack timed out");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the M1 interop VM fixture"]
async fn live_overlapping_cidrs() {
    let dir = live_profile_dir();
    let run_id = std::env::var("VPNRS_M1_RUN_ID").expect("set VPNRS_M1_RUN_ID");
    let marker_a = format!("PEER-A:{run_id}");
    let marker_b = format!("PEER-B:{run_id}");

    timeout(Duration::from_secs(120), async {
        let client = VpnClient::new();
        let session_a = client
            .connect(load_live_config(&dir, "peer-a"), ConnectOptions::default())
            .await
            .expect("connect peer-a");
        let session_b = client
            .connect(load_live_config(&dir, "peer-b"), ConnectOptions::default())
            .await
            .expect("connect peer-b");

        let id_a = session_a.id();
        let id_b = session_b.id();
        assert_ne!(id_a, id_b, "overlapping sessions must have distinct IDs");
        assert!(
            !session_a.tunnel_config().addresses.is_empty(),
            "tunnel addresses must be populated"
        );
        assert!(
            !session_a.tunnel_config().routes.is_empty(),
            "tunnel routes must be populated"
        );
        assert_eq!(
            session_a.tunnel_config().addresses,
            session_b.tunnel_config().addresses,
            "both sessions must share the same inner address"
        );
        assert_eq!(
            session_a.tunnel_config().routes,
            session_b.tunnel_config().routes,
            "both sessions must share the same inner route"
        );
        let mut expected_ids = vec![id_a, id_b];
        expected_ids.sort();
        assert_eq!(client.sessions(), expected_ids);

        let sent_a: Arc<Mutex<Vec<String>>> = Arc::default();
        let sent_b: Arc<Mutex<Vec<String>>> = Arc::default();

        // Synchronize two concurrent streams per session against the exact same inner endpoint.
        async fn open_and_exchange(
            session: &Session,
            marker: &str,
            run_id: &str,
            tag: &str,
            sink: Arc<Mutex<Vec<String>>>,
            barrier: Arc<Barrier>,
        ) -> TcpStream {
            let payload_0 = format!("m1-{run_id}-{tag}-r0");
            let payload_1 = format!("m1-{run_id}-{tag}-r1");
            let mut stream = session
                .tcp_connect(remote())
                .await
                .expect("tcp connect overlapping endpoint");
            barrier.wait().await;
            for payload in [payload_0, payload_1] {
                assert_marked_echo(&mut stream, marker, &payload).await;
                sink.lock().expect("sink lock").push(payload);
            }
            stream
        }

        let barrier = Arc::new(Barrier::new(4));
        let (stream_a0, stream_a1, mut stream_b0, mut stream_b1) = tokio::join!(
            open_and_exchange(
                &session_a,
                &marker_a,
                &run_id,
                "a-s0",
                Arc::clone(&sent_a),
                Arc::clone(&barrier)
            ),
            open_and_exchange(
                &session_a,
                &marker_a,
                &run_id,
                "a-s1",
                Arc::clone(&sent_a),
                Arc::clone(&barrier)
            ),
            open_and_exchange(
                &session_b,
                &marker_b,
                &run_id,
                "b-s0",
                Arc::clone(&sent_b),
                Arc::clone(&barrier)
            ),
            open_and_exchange(
                &session_b,
                &marker_b,
                &run_id,
                "b-s1",
                Arc::clone(&sent_b),
                Arc::clone(&barrier)
            ),
        );

        // Disconnect A while B actively carries traffic on stream_b0 and keeps stream_b1 open.
        let traffic_started = Arc::new(Notify::new());
        let traffic_started_tx = Arc::clone(&traffic_started);
        let marker_b_task = marker_b.clone();
        let run_id_task = run_id.clone();
        let sent_b_task = Arc::clone(&sent_b);
        let b_traffic = tokio::spawn(async move {
            for i in 0..8u32 {
                let payload = format!("m1-{run_id_task}-b-during-a-disconnect-{i}");
                assert_marked_echo(&mut stream_b0, &marker_b_task, &payload).await;
                sent_b_task.lock().expect("sink lock").push(payload);
                if i == 1 {
                    traffic_started_tx.notify_one();
                }
                sleep(Duration::from_millis(25)).await;
            }
            stream_b0
        });

        traffic_started.notified().await;
        drop(stream_a0);
        drop(stream_a1);
        session_a.disconnect().await.expect("disconnect peer-a");
        assert_eq!(
            client.sessions(),
            vec![id_b],
            "registry must contain only B after A disconnects"
        );

        let stream_b0 = b_traffic.await.expect("B traffic task panicked");

        // Verify B's surviving stream (opened before A disconnected).
        let surviving_payload = format!("m1-{run_id}-b-surviving");
        assert_marked_echo(&mut stream_b1, &marker_b, &surviving_payload).await;
        sent_b.lock().expect("sink lock").push(surviving_payload);

        // Verify a fresh connection on B after A disconnected.
        let mut stream_b_fresh = session_b
            .tcp_connect(remote())
            .await
            .expect("fresh tcp connect on B after A disconnect");
        let fresh_payload = format!("m1-{run_id}-b-fresh");
        assert_marked_echo(&mut stream_b_fresh, &marker_b, &fresh_payload).await;
        sent_b.lock().expect("sink lock").push(fresh_payload);

        drop(stream_b0);
        drop(stream_b1);
        drop(stream_b_fresh);
        session_b.disconnect().await.expect("disconnect peer-b");
        assert!(
            client.sessions().is_empty(),
            "registry must be empty after B disconnects"
        );

        let a_list = sent_a.lock().expect("sink lock").clone();
        let b_list = sent_b.lock().expect("sink lock").clone();
        if let Ok(path) = std::env::var("VPNRS_M1_EXPECTED_A_FILE") {
            std::fs::write(&path, format!("{}\n", a_list.join("\n")))
                .expect("write expected A payloads");
        }
        if let Ok(path) = std::env::var("VPNRS_M1_EXPECTED_B_FILE") {
            std::fs::write(&path, format!("{}\n", b_list.join("\n")))
                .expect("write expected B payloads");
        }
        println!(
            "peer_a_marker={marker_a} peer_b_marker={marker_b} a_payloads={} b_payloads={} independent_teardown=ok",
            a_list.len(),
            b_list.len()
        );
    })
    .await
    .expect("live_overlapping_cidrs timed out");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the M1 interop VM fixture"]
async fn live_udp_echo() {
    let dir = live_profile_dir();
    let run_id = std::env::var("VPNRS_M1_RUN_ID").expect("set VPNRS_M1_RUN_ID");
    let udp_remote: SocketAddr = "10.99.0.1:7007".parse().expect("valid udp remote");

    timeout(Duration::from_secs(60), async {
        let client = VpnClient::new();
        let session = client
            .connect(load_live_config(&dir, "peer-a"), ConnectOptions::default())
            .await
            .expect("connect peer-a");

        let sock = session
            .udp_bind("0.0.0.0:0".parse().expect("valid wildcard"))
            .expect("udp bind");
        assert_eq!(
            sock.local_addr().ip(),
            "10.99.0.2".parse::<std::net::IpAddr>().unwrap(),
            "wildcard bind must resolve to concrete tunnel IP"
        );
        assert_ne!(sock.local_addr().port(), 0);

        let tagged = format!("m1-udp-{run_id}-hello").into_bytes();
        let binary: Vec<u8> = (0..=255u8).cycle().take(512).collect();
        let cases: &[(&str, &[u8])] = &[("tagged", &tagged), ("empty", b""), ("binary", &binary)];

        let mut rx_buf = vec![0u8; 2048];
        for (label, payload) in cases {
            let mut echoed = false;
            for _attempt in 0..5 {
                let sent = sock
                    .send_to(payload, udp_remote)
                    .await
                    .expect("udp send_to");
                assert_eq!(sent, payload.len());
                if let Ok(res) = timeout(Duration::from_secs(2), sock.recv_from(&mut rx_buf)).await
                {
                    let (n, src) = res.expect("udp recv_from");
                    assert_eq!(src, udp_remote, "source endpoint mismatch for {label}");
                    assert_eq!(&rx_buf[..n], *payload, "payload mismatch for {label}");
                    echoed = true;
                    break;
                }
            }
            assert!(
                echoed,
                "udp echo did not reply within 5 attempts for {label}"
            );
        }

        let local = sock.local_addr();
        drop(sock);
        session.disconnect().await.expect("disconnect");
        println!(
            "udp_local={local} udp_remote={udp_remote} cases={} status=ok",
            cases.len()
        );
    })
    .await
    .expect("live_udp_echo timed out");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the M1 interop VM fixture"]
async fn live_tunnel_dns() {
    let dir = live_profile_dir();
    let _run_id = std::env::var("VPNRS_M1_RUN_ID").expect("set VPNRS_M1_RUN_ID");

    timeout(Duration::from_secs(60), async {
        let config_a = load_live_config(&dir, "peer-a");
        let config_b = load_live_config(&dir, "peer-b");
        for config in [&config_a, &config_b] {
            if let ConnectConfig::WireGuard(wg) = config {
                audit(&format!("endpoint/{}", wg.peer.endpoint));
            }
        }
        audit("session-begin");
        let client = VpnClient::new();
        let session_a = client
            .connect(config_a, ConnectOptions::default())
            .await
            .expect("connect peer-a");
        let session_b = client
            .connect(config_b, ConnectOptions::default())
            .await
            .expect("connect peer-b");

        // Distinct per-peer answers for the exact same `.test` name over UDP.
        let svc_a = session_a
            .resolve("service.m1.test")
            .await
            .expect("resolve service.m1.test on peer-a");
        let svc_b = session_b
            .resolve("service.m1.test")
            .await
            .expect("resolve service.m1.test on peer-b");
        assert_eq!(
            svc_a,
            vec![
                "10.99.0.11".parse::<std::net::IpAddr>().unwrap(),
                "fd99::11".parse::<std::net::IpAddr>().unwrap(),
            ]
        );
        assert_eq!(
            svc_b,
            vec![
                "10.99.0.12".parse::<std::net::IpAddr>().unwrap(),
                "fd99::12".parse::<std::net::IpAddr>().unwrap(),
            ]
        );

        // Forced UDP TC=1 -> TCP fallback on both overlapping peers.
        let tcp_a = session_a
            .resolve("tcp.m1.test")
            .await
            .expect("resolve tcp.m1.test via TCP fallback on peer-a");
        let tcp_b = session_b
            .resolve("tcp.m1.test")
            .await
            .expect("resolve tcp.m1.test via TCP fallback on peer-b");
        assert_eq!(
            tcp_a,
            vec![
                "10.99.0.21".parse::<std::net::IpAddr>().unwrap(),
                "fd99::21".parse::<std::net::IpAddr>().unwrap(),
            ]
        );
        assert_eq!(
            tcp_b,
            vec![
                "10.99.0.22".parse::<std::net::IpAddr>().unwrap(),
                "fd99::22".parse::<std::net::IpAddr>().unwrap(),
            ]
        );

        // Bounded no-reply timeout (single configured server -> ~1 s exchange cap).
        let started = Instant::now();
        let err = session_a
            .resolve("noreply.m1.test")
            .await
            .expect_err("noreply.m1.test must time out");
        let noreply_elapsed = started.elapsed();
        assert!(
            matches!(err, Error::Dns(DnsError::Timeout)),
            "expected DnsError::Timeout, got {err:?}"
        );
        assert!(
            noreply_elapsed < Duration::from_secs(4),
            "no-reply took too long: {noreply_elapsed:?}"
        );

        session_a.disconnect().await.expect("disconnect peer-a");
        session_b.disconnect().await.expect("disconnect peer-b");
        audit("session-end");
        println!(
            "svc_a={svc_a:?} svc_b={svc_b:?} tcp_a={tcp_a:?} tcp_b={tcp_b:?} noreply_s={:.2}",
            noreply_elapsed.as_secs_f64()
        );
    })
    .await
    .expect("live_tunnel_dns timed out");
}

#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log lock").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

async fn wait_for_file(path: &Path, limit: Duration) {
    let deadline = Instant::now() + limit;
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for barrier file {}",
            path.display()
        );
        sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the M1 interop VM fixture"]
async fn live_session_rebind() {
    let dir = live_profile_dir();
    let run_id = std::env::var("VPNRS_M1_RUN_ID").expect("set VPNRS_M1_RUN_ID");
    let barrier_dir = PathBuf::from(
        std::env::var("VPNRS_M1_REBIND_BARRIER_DIR").expect("set VPNRS_M1_REBIND_BARRIER_DIR"),
    );
    let marker_a = format!("PEER-A:{run_id}");
    let marker_b = format!("PEER-B:{run_id}");
    let udp_remote: SocketAddr = "10.99.0.1:7007".parse().unwrap();

    // Capture boringtun tracing output to verify the exact failed-rekey expiry branch.
    let log_capture = LogCapture::default();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .with_writer(log_capture.clone())
        .try_init();

    timeout(Duration::from_secs(300), async {
        let client = VpnClient::new();

        // Budget retries to cover the latch handoff + bounded VM wg0 restore.
        let mut rebind_opts = ConnectOptions::default();
        rebind_opts.session.connect_timeout = Duration::from_secs(10);
        rebind_opts.session.reconnect = ReconnectPolicy {
            max_attempts: 12,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(3),
        };

        let session_a = client
            .connect_rebinding(load_live_config(&dir, "peer-a"), rebind_opts)
            .await
            .expect("connect_rebinding peer-a");
        let session_b = client
            .connect(load_live_config(&dir, "peer-b"), ConnectOptions::default())
            .await
            .expect("connect peer-b");

        let id_a = session_a.id();
        let id_b = session_b.id();
        assert_ne!(id_a, id_b);
        let mut expected_ids = vec![id_a, id_b];
        expected_ids.sort();
        assert_eq!(client.sessions(), expected_ids);

        let mut watch_a = session_a.watch_state();

        // Establish initial TCP, UDP, and DNS traffic on A (Gen 1) and TCP on B.
        let mut old_tcp_a = session_a
            .tcp_connect(remote())
            .await
            .expect("gen1 tcp connect A");
        assert_marked_echo(&mut old_tcp_a, &marker_a, &format!("m1-{run_id}-gen1-tcp")).await;

        let old_udp_a = session_a
            .udp_bind("0.0.0.0:0".parse().unwrap())
            .expect("gen1 udp bind A");
        let mut rbuf = [0u8; 256];
        let mut gen1_udp_ok = false;
        for _ in 0..5 {
            old_udp_a
                .send_to(b"gen1-udp", udp_remote)
                .await
                .expect("gen1 udp send");
            if let Ok(Ok((n, src))) =
                timeout(Duration::from_secs(2), old_udp_a.recv_from(&mut rbuf)).await
            {
                assert_eq!(src, udp_remote);
                assert_eq!(&rbuf[..n], b"gen1-udp");
                gen1_udp_ok = true;
                break;
            }
        }
        assert!(gen1_udp_ok, "gen1 UDP echo failed");

        let dns_gen1 = session_a
            .resolve("service.m1.test")
            .await
            .expect("gen1 DNS resolve A");
        assert_eq!(
            dns_gen1,
            vec![
                "10.99.0.11".parse::<std::net::IpAddr>().unwrap(),
                "fd99::11".parse::<std::net::IpAddr>().unwrap(),
            ]
        );

        let mut stream_b = session_b
            .tcp_connect(remote())
            .await
            .expect("tcp connect B");
        assert_marked_echo(&mut stream_b, &marker_b, &format!("m1-{run_id}-b-init")).await;

        // Keep B carrying continuous traffic across the entire outage, latch, restore, and recovery.
        let stop_b = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_b_bg = Arc::clone(&stop_b);
        let marker_b_bg = marker_b.clone();
        let run_id_bg = run_id.clone();
        let b_task = tokio::spawn(async move {
            let mut count = 0u32;
            while !stop_b_bg.load(std::sync::atomic::Ordering::Relaxed) {
                let payload = format!("m1-{run_id_bg}-b-cont-{count}");
                assert_marked_echo(&mut stream_b, &marker_b_bg, &payload).await;
                count += 1;
                sleep(Duration::from_millis(500)).await;
            }
            (stream_b, count)
        });

        // Signal fixture controller that both peers have live traffic; wait for A's wg0 deletion.
        std::fs::write(barrier_dir.join("ready"), "ready\n").expect("write ready barrier");
        wait_for_file(&barrier_dir.join("down"), Duration::from_secs(30)).await;
        let outage_started = Instant::now();

        // Drive outbound traffic on A while peer A's wg0 is deleted to induce boringtun's
        // failed-rekey timeout branch (~15 s keepalive+rekey trigger + 90 s REKEY_ATTEMPT_TIME).
        let expiry_deadline = Instant::now() + Duration::from_secs(180);
        let mut probe_tick = tokio::time::interval(Duration::from_secs(2));
        let observed_post_loss_state = loop {
            assert!(
                Instant::now() < expiry_deadline,
                "failed-rekey expiry did not happen within 180 s (well below 540 s idle)"
            );
            tokio::select! {
                biased;
                changed = watch_a.changed() => {
                    changed.expect("state watch closed unexpectedly");
                    let st = *watch_a.borrow_and_update();
                    if matches!(st, SessionState::Reconnecting { .. } | SessionState::Connecting) {
                        break st;
                    }
                    assert_ne!(st, SessionState::Failed, "session failed before latch");
                }
                _ = probe_tick.tick() => {
                    let _ = old_udp_a.send_to(b"probe-outage", udp_remote).await;
                }
            }
        };
        let expiry_elapsed = outage_started.elapsed();
        assert!(
            expiry_elapsed < Duration::from_secs(180),
            "expiry elapsed {expiry_elapsed:?} exceeded 180 s bound"
        );

        // Verify boringtun took the failed-rekey timeout branch (not idle REJECT_AFTER_TIME * 3).
        let logs = String::from_utf8_lossy(&log_capture.0.lock().expect("log lock")).into_owned();
        assert!(
            logs.contains("CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)"),
            "expected boringtun failed-rekey branch CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME) in logs; saw:\n{logs}"
        );

        // While peer A is STILL down, verify admissions are fenced AND old Gen 1 handles fail closed.
        let fenced_err = session_a
            .udp_bind("0.0.0.0:0".parse().unwrap())
            .err()
            .expect("admissions must be fenced while peer A is down");
        assert!(
            matches!(fenced_err, Error::Net(_)),
            "expected closed netstack error during outage, got {fenced_err:?}"
        );
        assert!(
            old_udp_a.send_to(b"stale-udp", udp_remote).await.is_err(),
            "old Gen 1 UDP socket must fail closed"
        );
        assert!(
            old_tcp_a.write_all(b"stale-tcp\n").await.is_err(),
            "old Gen 1 TCP stream must fail closed"
        );
        drop(old_tcp_a);
        drop(old_udp_a);

        // Latch observed post-loss state + fenced admission -> release VM peer A wg0 restore!
        std::fs::write(
            barrier_dir.join("latched"),
            format!("state={observed_post_loss_state:?}\n"),
        )
        .expect("write latched barrier");
        wait_for_file(&barrier_dir.join("restored"), Duration::from_secs(30)).await;
        let restore_started = Instant::now();

        // Wait for recovery back to SessionState::Connected within bounded restore deadline.
        timeout(
            Duration::from_secs(60),
            watch_a.wait_for(|s| *s == SessionState::Connected),
        )
        .await
        .expect("rebind did not return to Connected within 60 s after restore")
        .expect("watch closed");
        let recovery_elapsed = restore_started.elapsed();

        // Verify same SessionId & unchanged registry entry.
        assert_eq!(session_a.id(), id_a);
        assert_eq!(client.sessions(), expected_ids);

        // Fresh TCP, UDP, and DNS on the SAME Session A after recovery!
        let mut fresh_tcp_a = session_a
            .tcp_connect(remote())
            .await
            .expect("post-rebind tcp connect A");
        assert_marked_echo(
            &mut fresh_tcp_a,
            &marker_a,
            &format!("m1-{run_id}-gen2-tcp"),
        )
        .await;
        drop(fresh_tcp_a);

        let fresh_udp_a = session_a
            .udp_bind("0.0.0.0:0".parse().unwrap())
            .expect("post-rebind udp bind A");
        let mut gen2_udp_ok = false;
        for _ in 0..5 {
            fresh_udp_a
                .send_to(b"gen2-udp-ok", udp_remote)
                .await
                .expect("post-rebind udp send");
            if let Ok(Ok((n, src))) =
                timeout(Duration::from_secs(2), fresh_udp_a.recv_from(&mut rbuf)).await
            {
                assert_eq!(src, udp_remote);
                assert_eq!(&rbuf[..n], b"gen2-udp-ok");
                gen2_udp_ok = true;
                break;
            }
        }
        assert!(gen2_udp_ok, "post-rebind UDP echo failed");
        drop(fresh_udp_a);

        let dns_gen2_udp = session_a
            .resolve("service.m1.test")
            .await
            .expect("post-rebind UDP DNS A");
        assert_eq!(
            dns_gen2_udp,
            vec![
                "10.99.0.11".parse::<std::net::IpAddr>().unwrap(),
                "fd99::11".parse::<std::net::IpAddr>().unwrap(),
            ]
        );
        let dns_gen2_tcp = session_a
            .resolve("tcp.m1.test")
            .await
            .expect("post-rebind TCP fallback DNS A");
        assert_eq!(
            dns_gen2_tcp,
            vec![
                "10.99.0.21".parse::<std::net::IpAddr>().unwrap(),
                "fd99::21".parse::<std::net::IpAddr>().unwrap(),
            ]
        );

        // Stop continuous B traffic and verify B completed uninterrupted with zero errors.
        stop_b.store(true, std::sync::atomic::Ordering::Relaxed);
        let (stream_b, b_round_trips) = b_task.await.expect("B background traffic panicked");
        assert!(
            b_round_trips >= 20,
            "expected continuous B traffic across outage, got only {b_round_trips} round trips"
        );
        drop(stream_b);

        session_a.disconnect().await.expect("disconnect A");
        assert_eq!(client.sessions(), vec![id_b]);
        session_b.disconnect().await.expect("disconnect B");
        assert!(client.sessions().is_empty());

        println!(
            "rebind_branch=CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME) latched_state={observed_post_loss_state:?} expiry_s={:.1} recovery_s={:.1} b_round_trips={b_round_trips} status=ok",
            expiry_elapsed.as_secs_f64(),
            recovery_elapsed.as_secs_f64(),
        );
    })
    .await
    .expect("live_session_rebind timed out");
}

/// Behind the NAT lab's router (`scripts/interop/run-nat-wireguard.sh`): one TCP stream
/// echoes, the router then moves the client's translated address and port, and the same
/// stream must echo again with no reconnect. The lab, not this test, checks the
/// translations and the peer's view through files in `VPNRS_NAT_BARRIER_DIR`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the NAT lab; see scripts/interop/run-nat-wireguard.sh"]
async fn live_nat_rebinding() {
    let (_, name) = live_profile();
    let barrier = PathBuf::from(
        std::env::var_os("VPNRS_NAT_BARRIER_DIR").expect("set VPNRS_NAT_BARRIER_DIR"),
    );
    timeout(Duration::from_secs(240), async {
        let (_client, mut session) = connect(&name).await;
        let events = collect_events(&mut session);
        let mut stream = session.tcp_connect(remote()).await.expect("tcp connect");
        echo_once(&mut stream, b"before the NAT rebinding").await;
        std::fs::write(barrier.join("ready"), "ready\n").expect("write ready barrier");

        wait_for_file(&barrier.join("rebound"), Duration::from_secs(120)).await;
        let rebound = Instant::now();
        // One datagram from the new mapping is enough for the peer to roam; TCP
        // retransmits until it does.
        timeout(Duration::from_secs(30), async {
            stream
                .write_all(b"after the NAT rebinding")
                .await
                .expect("write");
            let mut got = [0u8; 23];
            stream.read_exact(&mut got).await.expect("read echo");
            assert_eq!(&got, b"after the NAT rebinding", "echo mismatch");
        })
        .await
        .expect("the original stream did not echo after the rebinding");
        println!(
            "nat rebinding: original TCP stream echoed {:.1} ms after the mapping changed",
            rebound.elapsed().as_secs_f64() * 1000.0
        );
        let mut fresh = session
            .tcp_connect(remote())
            .await
            .expect("new tcp connect");
        echo_once(&mut fresh, b"new stream after the NAT rebinding").await;

        assert_eq!(session.state(), SessionState::Connected);
        let restarts = offsets(&events, rebound, |e| {
            matches!(
                e,
                SessionEvent::StateChanged(
                    SessionState::Reconnecting { .. } | SessionState::Connecting
                ) | SessionEvent::ConnectionExpired
            )
        });
        assert!(restarts.is_empty(), "the session restarted: {restarts:?}");
        println!("nat rebinding: no reconnect, no expiry, session still connected");

        std::fs::write(barrier.join("echoed"), "echoed\n").expect("write echoed barrier");
        wait_for_file(&barrier.join("release"), Duration::from_secs(60)).await;
        drop((stream, fresh));
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

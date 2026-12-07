//! Live interop tests against a kernel WireGuard peer; run via `scripts/interop/run-matrix.sh`.
//!
//! Every test is ignored by default and needs `VPNRS_LIVE_PROFILE_DIR` and
//! `VPNRS_LIVE_PROFILE` pointing at the profiles written by `scripts/interop/up.sh`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{sleep, sleep_until, timeout};
use vpn_client::{
    ConnectOptions, Direction, Profile, Session, SessionEvent, SessionState, TcpStream, VpnClient,
};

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

/// Connects the named profile from the live profile directory.
async fn connect(name: &str) -> (VpnClient, Session) {
    let (dir, _) = live_profile();
    let config = Profile::load(&dir, name)
        .and_then(Profile::into_connect_config)
        .expect("load live profile");
    let client = VpnClient::new();
    let session = client
        .connect(config, ConnectOptions::default())
        .await
        .expect("connect to the live peer");
    (client, session)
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

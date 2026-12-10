//! Heap cost per session and leak checks, under dhat's global allocator.
//!
//! dhat allows one profiler per process, so this target has its own `main` and runs
//! every scenario in sequence. It does nothing unless `VPNRS_MEMORY_PROFILE=1`, so the
//! generic `cargo test` run skips it. Only the leak checks (steady state and churn)
//! assert; absolute sizes depend on the allocator and are printed for the report
//! (`docs/reports/memory-profile-0.1.0.md`).
//!
//! The in-process `TestPeer`s share the heap with the client. An idle-peer control is
//! measured and subtracted; a peer's per-connection state (its TCP socket buffers,
//! `TCP_BUFFER` each way) stays in the per-session figures, which are upper bounds.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vpn_client::{
    ConnectConfig, ConnectOptions, MockBehavior, MockEngine, PeerConfig, PrivateKey, Session,
    TunnelConfig, VpnClient, WireGuardConfig,
};
use vpn_wireguard::testing::{PEER_ADDR, TestPeer};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// Round trips in the steady-state TCP loop.
const STEADY_ROUND_TRIPS: usize = 20_000;
/// Round trips before the first steady-state sample.
const STEADY_WARMUP: usize = 2_000;
/// Round trips between steady-state samples.
const STEADY_SAMPLE_EVERY: usize = 1_000;
/// UDP round trips, spread over the steady-state loop.
const STEADY_UDP_ROUND_TRIPS: usize = 2_000;
/// Allowed growth of the last steady-state sample over the first.
const STEADY_TOLERANCE: f64 = 0.10;
/// Sessions connected and disconnected in sequence.
const CHURN: usize = 200;
/// Allowed difference after churn.
const CHURN_TOLERANCE: usize = 64 * 1024;
/// Mock sessions in the netstack-only scenario.
const MOCK_SESSIONS: usize = 256;
/// Payload of each echo.
const PAYLOAD: usize = 1024;

fn heap() -> dhat::HeapStats {
    dhat::HeapStats::get()
}

/// Lets tasks that a disconnect or a stop left running finish before a measurement.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}

fn wireguard_config(peer: &TestPeer, private_key: PrivateKey) -> ConnectConfig {
    ConnectConfig::WireGuard(WireGuardConfig {
        private_key,
        addresses: vec!["10.99.0.2/32".parse().expect("address")],
        dns: Vec::new(),
        mtu: 1420,
        peer: PeerConfig {
            public_key: peer.public_key,
            preshared_key: None,
            endpoint: peer.addr.to_string(),
            allowed_ips: vec!["10.99.0.0/24".parse().expect("network")],
            persistent_keepalive: None,
        },
    })
}

/// A peer and the client key it accepts.
async fn peer() -> (TestPeer, PrivateKey) {
    let key = PrivateKey::generate();
    let peer = TestPeer::start(key.public_key()).await;
    (peer, key)
}

async fn connect(client: &VpnClient, config: ConnectConfig) -> Session {
    client
        .connect(config, ConnectOptions::default())
        .await
        .expect("connect")
}

fn echo_addr() -> SocketAddr {
    SocketAddr::new(PEER_ADDR.into(), 7)
}

async fn tcp_round_trip(stream: &mut vpn_client::TcpStream, payload: &[u8], buf: &mut [u8]) {
    stream.write_all(payload).await.expect("write");
    stream.read_exact(buf).await.expect("echo");
}

fn kib(bytes: f64) -> String {
    format!("{:.1} KiB", bytes / 1024.0)
}

/// Heap held by `n` idle peers.
async fn peer_control(n: usize) -> usize {
    let before = heap().curr_bytes;
    let mut peers = Vec::with_capacity(n);
    for _ in 0..n {
        peers.push(peer().await.0);
    }
    let held = heap().curr_bytes.saturating_sub(before);
    for p in peers {
        p.stop().await;
    }
    settle().await;
    held
}

/// Heap after connecting `n` sessions and after one 1 KiB echo on each, peers included.
async fn per_session(n: usize) -> (usize, usize, usize) {
    let client = VpnClient::new();
    let before = heap().curr_bytes;
    let mut peers = Vec::with_capacity(n);
    let mut sessions = Vec::with_capacity(n);
    for _ in 0..n {
        let (p, key) = peer().await;
        sessions.push(connect(&client, wireguard_config(&p, key)).await);
        peers.push(p);
    }
    let connected = heap().curr_bytes.saturating_sub(before);
    let payload = vec![0x5a; PAYLOAD];
    let mut buf = vec![0; PAYLOAD];
    let mut streams = Vec::with_capacity(n);
    for session in &sessions {
        let mut stream = session.tcp_connect(echo_addr()).await.expect("tcp connect");
        tcp_round_trip(&mut stream, &payload, &mut buf).await;
        streams.push(stream);
    }
    let stats = heap();
    let echoed = stats.curr_bytes.saturating_sub(before);
    drop(streams);
    for session in sessions {
        session.disconnect().await.expect("disconnect");
    }
    for p in peers {
        p.stop().await;
    }
    settle().await;
    (connected, echoed, stats.max_bytes)
}

/// One session under a long TCP echo loop with UDP round trips mixed in; returns the
/// samples of the current heap size after the warm-up.
async fn steady_state() -> Vec<usize> {
    let (p, key) = peer().await;
    let client = VpnClient::new();
    let session = connect(&client, wireguard_config(&p, key)).await;
    let mut stream = session.tcp_connect(echo_addr()).await.expect("tcp connect");
    let udp = session
        .udp_bind("0.0.0.0:0".parse().expect("address"))
        .expect("udp bind");
    let payload = vec![0x5a; PAYLOAD];
    let mut buf = vec![0; PAYLOAD];
    let mut datagram = vec![0; PAYLOAD];
    let udp_every = STEADY_ROUND_TRIPS / STEADY_UDP_ROUND_TRIPS;
    let mut samples = Vec::new();
    for i in 1..=STEADY_ROUND_TRIPS {
        tcp_round_trip(&mut stream, &payload, &mut buf).await;
        if i % udp_every == 0 {
            udp.send_to(&payload, echo_addr()).await.expect("udp send");
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(10), udp.recv_from(&mut datagram))
                    .await
                    .expect("udp echo timed out")
                    .expect("udp echo");
            assert_eq!(n, PAYLOAD);
        }
        if i >= STEADY_WARMUP && i % STEADY_SAMPLE_EVERY == 0 {
            samples.push(heap().curr_bytes);
        }
    }
    drop(stream);
    drop(udp);
    session.disconnect().await.expect("disconnect");
    p.stop().await;
    settle().await;
    samples
}

/// Connects and disconnects `CHURN` sessions to one peer; returns the heap before the
/// first and after the last (after one warm-up cycle, so lazily built statics are not
/// counted as growth).
async fn churn() -> (usize, usize) {
    use base64::Engine as _;

    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).expect("random key");
    let encoded = base64::engine::general_purpose::STANDARD.encode(secret);
    let key = || PrivateKey::from_base64(&encoded).expect("private key");
    let p = TestPeer::start(key().public_key()).await;
    let client = VpnClient::new();
    let warm = connect(&client, wireguard_config(&p, key())).await;
    warm.disconnect().await.expect("disconnect");
    settle().await;
    let before = heap().curr_bytes;
    for _ in 0..CHURN {
        let session = connect(&client, wireguard_config(&p, key())).await;
        session.disconnect().await.expect("disconnect");
    }
    settle().await;
    let after = heap().curr_bytes;
    p.stop().await;
    settle().await;
    (before, after)
}

fn mock_tunnel() -> TunnelConfig {
    TunnelConfig {
        addresses: vec!["10.0.0.2/24".parse().expect("network")],
        dns: Vec::new(),
        mtu: 1420,
        routes: Vec::new(),
    }
}

/// Heap per mock session (netstack and session machinery, no WireGuard).
async fn mock_sessions() -> f64 {
    let client = VpnClient::new();
    let before = heap().curr_bytes;
    let mut sessions = Vec::with_capacity(MOCK_SESSIONS);
    let mut far_ends = Vec::with_capacity(MOCK_SESSIONS);
    for _ in 0..MOCK_SESSIONS {
        let (engine, mut peers) = MockEngine::new(MockBehavior {
            fail_first: 0,
            connect_delay: Duration::ZERO,
            tunnel: mock_tunnel(),
            prompts: Vec::new(),
        });
        sessions.push(connect(&client, ConnectConfig::Mock(engine)).await);
        far_ends.push(peers.rx.recv().await.expect("mock far end"));
    }
    let held = heap().curr_bytes.saturating_sub(before);
    for session in sessions {
        session.disconnect().await.expect("disconnect");
    }
    drop(far_ends);
    settle().await;
    held as f64 / MOCK_SESSIONS as f64
}

fn main() {
    if std::env::var_os("VPNRS_MEMORY_PROFILE").is_none_or(|v| v != "1") {
        println!("memory_profile: skipped (set VPNRS_MEMORY_PROFILE=1 to run)");
        return;
    }
    let _profiler = dhat::Profiler::builder().testing().build();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async {
        println!("## Idle peer control");
        let control16 = peer_control(16).await;
        let control64 = peer_control(64).await;
        println!("peers=16 heap={}", kib(control16 as f64));
        println!("peers=64 heap={}", kib(control64 as f64));
        let control_slope = (control64 as f64 - control16 as f64) / 48.0;
        println!("per idle peer (16->64 slope) {}", kib(control_slope));

        println!("## Per session (peers included)");
        let mut rows = Vec::new();
        for n in [1, 16, 64] {
            let (connected, echoed, max) = per_session(n).await;
            println!(
                "sessions={n} after_connect={} after_echo={} max_bytes={}",
                kib(connected as f64),
                kib(echoed as f64),
                kib(max as f64)
            );
            rows.push((n, connected, echoed));
        }
        let slope = |pick: fn(&(usize, usize, usize)) -> usize| {
            (pick(&rows[2]) as f64 - pick(&rows[1]) as f64) / 48.0 - control_slope
        };
        println!(
            "per client session (16->64 slope minus idle peer): connected {} echoed {}",
            kib(slope(|r| r.1)),
            kib(slope(|r| r.2))
        );

        println!("## Steady state");
        let samples = steady_state().await;
        let first = samples[0];
        let last = *samples.last().expect("samples");
        for (i, s) in samples.iter().enumerate() {
            println!(
                "round_trips={} curr_bytes={}",
                STEADY_WARMUP + i * STEADY_SAMPLE_EVERY,
                kib(*s as f64)
            );
        }
        let growth = (last as f64 - first as f64) / first as f64;
        println!("growth first->last {:+.2}%", growth * 100.0);

        println!("## Churn");
        let (before, after) = churn().await;
        println!(
            "before={} after={} diff={:+} bytes over {CHURN} sessions",
            kib(before as f64),
            kib(after as f64),
            after as i64 - before as i64
        );

        println!("## Mock sessions (netstack and session machinery only)");
        let per_mock = mock_sessions().await;
        println!("per mock session {}", kib(per_mock));

        assert!(
            growth <= STEADY_TOLERANCE,
            "steady-state heap grew {:+.2}% (first {first}, last {last})",
            growth * 100.0
        );
        assert!(
            after.abs_diff(before) <= CHURN_TOLERANCE,
            "heap after {CHURN} connect/disconnect cycles differs by {} bytes",
            after as i64 - before as i64
        );
        println!("memory_profile: leak checks passed");
    });
}

//! End-to-end session cost through `VpnClient`: connect latency and bulk TCP through the
//! session netstack, over the in-process WireGuard peer (real boringtun on loopback UDP)
//! and over the mock engine (netstack only, no crypto).
//!
//! The WireGuard peer only echoes, so its bulk figure counts 64 MiB each way (payload
//! sent; the echo is read concurrently). The mock peer reads to the end and acknowledges
//! with one byte, so its figure is one direction.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use vpn_client::{
    ConnectConfig, ConnectOptions, MockBehavior, MockEngine, PeerConfig, PrivateKey, Session,
    TunnelConfig, VpnClient, WireGuardConfig,
};
use vpn_core::NetstackPackets;
use vpn_netstack::{NetStack, NetStackConfig};
use vpn_wireguard::testing::{PEER_ADDR, TestPeer};

const BULK: usize = 64 * 1024 * 1024;
const WRITE_CHUNK: usize = 64 * 1024;
const MOCK_PEER: &str = "10.0.0.1:5001";

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime")
}

/// Starts a loopback WireGuard peer and the matching client configuration.
async fn wireguard() -> (TestPeer, ConnectConfig) {
    let private_key = PrivateKey::generate();
    let peer = TestPeer::start(private_key.public_key()).await;
    let config = WireGuardConfig {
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
    };
    (peer, ConnectConfig::WireGuard(config))
}

fn tunnel(address: &str) -> TunnelConfig {
    TunnelConfig {
        addresses: vec![address.parse().expect("network")],
        dns: Vec::new(),
        mtu: 1420,
        routes: Vec::new(),
    }
}

/// A mock tunnel whose far end runs a netstack that reads each stream on port 5001 to
/// the end and answers with one byte.
fn mock() -> ConnectConfig {
    let (engine, mut peers) = MockEngine::new(MockBehavior {
        fail_first: 0,
        connect_delay: Duration::ZERO,
        tunnel: tunnel("10.0.0.2/24"),
        prompts: vec![],
    });
    tokio::spawn(async move {
        while let Some(ep) = peers.rx.recv().await {
            let packets = NetstackPackets {
                tx: ep.to_netstack,
                rx: ep.from_netstack,
            };
            let stack =
                NetStack::spawn(NetStackConfig::from_tunnel(&tunnel("10.0.0.1/24")), packets)
                    .expect("peer stack");
            tokio::spawn(async move {
                let mut listener = stack.tcp_listen(5001).await.expect("listen");
                while let Ok((mut stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; WRITE_CHUNK];
                        while stream.read(&mut buf).await.is_ok_and(|n| n > 0) {}
                        let _ = stream.write_all(&[1]).await;
                    });
                }
            });
        }
    });
    ConnectConfig::Mock(engine)
}

async fn connect(config: ConnectConfig) -> Session {
    VpnClient::new()
        .connect(config, ConnectOptions::default())
        .await
        .expect("connect")
}

/// Sends `BULK` bytes to the WireGuard peer's echo service and reads them back.
async fn bulk_echo(session: &Session) {
    let echo = SocketAddr::new(PEER_ADDR.into(), 7);
    let stream = session.tcp_connect(echo).await.expect("tcp connect");
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = async {
        let chunk = vec![0x5au8; WRITE_CHUNK];
        for _ in 0..BULK / WRITE_CHUNK {
            writer.write_all(&chunk).await.expect("write");
        }
    };
    let read = async {
        let mut buf = vec![0u8; WRITE_CHUNK];
        let mut got = 0;
        while got < BULK {
            got += reader.read(&mut buf).await.expect("read");
        }
    };
    tokio::join!(write, read);
}

/// Sends `BULK` bytes to the mock peer and waits for its acknowledgement.
async fn bulk_one_way(session: &Session) {
    let mut stream = session
        .tcp_connect(MOCK_PEER.parse().expect("address"))
        .await
        .expect("tcp connect");
    let chunk = vec![0x5au8; WRITE_CHUNK];
    for _ in 0..BULK / WRITE_CHUNK {
        stream.write_all(&chunk).await.expect("write");
    }
    stream.shutdown().await.expect("shutdown");
    let mut ack = [0u8; 1];
    stream.read_exact(&mut ack).await.expect("ack");
}

fn connect_latency(c: &mut Criterion) {
    let rt = runtime();
    let mut group = c.benchmark_group("session_connect");
    group.sample_size(20);
    group.bench_function("wireguard_loopback", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let (_peer, config) = wireguard().await;
                    let start = Instant::now();
                    let session = connect(config).await;
                    total += start.elapsed();
                    session.disconnect().await.expect("disconnect");
                }
                total
            })
        })
    });
    group.bench_function("mock", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let config = mock();
                    let start = Instant::now();
                    let session = connect(config).await;
                    total += start.elapsed();
                    session.disconnect().await.expect("disconnect");
                }
                total
            })
        })
    });
    group.finish();
}

fn bulk_tcp(c: &mut Criterion) {
    let rt = runtime();
    let mut group = c.benchmark_group("session_bulk_tcp_64mib");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(30));
    group.throughput(Throughput::Bytes(BULK as u64));

    let (_peer, session) = rt.block_on(async {
        let (peer, config) = wireguard().await;
        (peer, connect(config).await)
    });
    group.bench_function(BenchmarkId::new("wireguard_loopback", "echo"), |b| {
        b.iter(|| rt.block_on(bulk_echo(&session)))
    });
    rt.block_on(session.disconnect()).expect("disconnect");

    let session = rt.block_on(async { connect(mock()).await });
    group.bench_function(BenchmarkId::new("mock", "one_way"), |b| {
        b.iter(|| rt.block_on(bulk_one_way(&session)))
    });
    rt.block_on(session.disconnect()).expect("disconnect");
    group.finish();
}

criterion_group!(benches, connect_latency, bulk_tcp);
criterion_main!(benches);

//! Concurrent mock sessions on identical CIDRs reach their own peers.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::timeout;
use vpn_client::{
    ConnectConfig, ConnectOptions, MockBehavior, MockEngine, MockPeers, Session, TcpStream,
    TunnelConfig, VpnClient,
};
use vpn_core::NetstackPackets;
use vpn_netstack::{NetStack, NetStackConfig};

/// Upper bound for every test.
const LIMIT: Duration = Duration::from_secs(20);
const PEER: &str = "10.0.0.1:5432";

fn tunnel(address: &str) -> TunnelConfig {
    TunnelConfig {
        addresses: vec![address.parse().expect("valid network")],
        dns: Vec::new(),
        mtu: 1420,
        routes: Vec::new(),
    }
}

/// A mock connect configuration with tunnel 10.0.0.2/24 and MTU 1420.
fn mock() -> (ConnectConfig, MockPeers) {
    let (engine, peers) = MockEngine::new(MockBehavior {
        fail_first: 0,
        connect_delay: Duration::ZERO,
        tunnel: tunnel("10.0.0.2/24"),
        prompts: vec![],
    });
    (ConnectConfig::Mock(engine), peers)
}

/// Runs a peer stack at 10.0.0.1/24 on the far end of the mock tunnel; every stream
/// accepted on port 5432 receives `banner`, then an echo of what it sends.
fn spawn_peer(mut peers: MockPeers, banner: &'static [u8]) {
    tokio::spawn(async move {
        let Some(ep) = peers.rx.recv().await else {
            return;
        };
        let packets = NetstackPackets {
            tx: ep.to_netstack,
            rx: ep.from_netstack,
        };
        let stack = NetStack::spawn(NetStackConfig::from_tunnel(&tunnel("10.0.0.1/24")), packets)
            .expect("spawn peer stack");
        let mut listener = stack.tcp_listen(5432).await.expect("listen");
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(stream);
                if writer.write_all(banner).await.is_ok() {
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                }
            });
        }
    });
}

async fn connect(client: &VpnClient, banner: &'static [u8]) -> Session {
    let (config, peers) = mock();
    spawn_peer(peers, banner);
    client
        .connect(config, ConnectOptions::default())
        .await
        .expect("connect")
}

/// Opens a stream to the peer and returns it with the banner byte.
async fn open(session: &Session) -> (TcpStream, u8) {
    let remote: SocketAddr = PEER.parse().expect("valid address");
    let mut stream = session.tcp_connect(remote).await.expect("tcp connect");
    let mut banner = [0u8; 1];
    stream.read_exact(&mut banner).await.expect("read banner");
    (stream, banner[0])
}

/// Deterministic test bytes.
fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Writes `data` while reading the echo back; true when the echo matches.
async fn echo_matches(stream: TcpStream, data: &[u8]) -> bool {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = async { writer.write_all(data).await.expect("write") };
    let read = async {
        let mut echoed = vec![0u8; data.len()];
        reader.read_exact(&mut echoed).await.expect("read echo");
        echoed
    };
    let ((), echoed) = tokio::join!(write, read);
    echoed == data
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_destination_two_sessions() {
    timeout(LIMIT, async {
        let client = VpnClient::new();
        let a = connect(&client, b"A").await;
        let b = connect(&client, b"B").await;
        let (_stream_a, banner_a) = open(&a).await;
        let (_stream_b, banner_b) = open(&b).await;
        assert_eq!(banner_a, b'A');
        assert_eq!(banner_b, b'B');
        assert_eq!(client.sessions().len(), 2);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnect_one_keeps_other() {
    timeout(LIMIT, async {
        let client = VpnClient::new();
        let a = connect(&client, b"A").await;
        let b = connect(&client, b"B").await;
        let (_stream_a, banner_a) = open(&a).await;
        let (stream_b, banner_b) = open(&b).await;
        assert_eq!((banner_a, banner_b), (b'A', b'B'));

        a.disconnect().await.expect("disconnect A");
        assert!(echo_matches(stream_b, b"still-up").await);
        assert_eq!(client.sessions(), [b.id()]);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_streams_per_session() {
    timeout(LIMIT, async {
        let client = VpnClient::new();
        let sessions = [
            (connect(&client, b"A").await, b'A'),
            (connect(&client, b"B").await, b'B'),
        ];
        let mut echoes = JoinSet::new();
        for (session, expected) in &sessions {
            for seed in 0..8u8 {
                let (stream, banner) = open(session).await;
                assert_eq!(banner, *expected);
                let data = pattern(seed.wrapping_add(*expected), 32 * 1024);
                echoes.spawn(async move { echo_matches(stream, &data).await });
            }
        }
        let mut verified = 0;
        while let Some(result) = echoes.join_next().await {
            assert!(result.expect("echo task"), "echo mismatch");
            verified += 1;
        }
        assert_eq!(verified, 16);
    })
    .await
    .expect("test timed out");
}

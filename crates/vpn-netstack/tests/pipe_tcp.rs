//! TCP between netstacks joined by in-memory packet channels.

mod support;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use smoltcp::wire::{Ipv4Packet, TcpPacket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::timeout;
use vpn_core::{DEFAULT_PACKET_CAPACITY, NetstackPackets, TunnelConfig};
use vpn_netstack::{LISTEN_BACKLOG, NetStack, NetStackConfig, NetStackError, TcpStream};

use support::{echo_server, pattern, pipe, raw_syn};

/// Upper bound for every test.
const LIMIT: Duration = Duration::from_secs(20);
const B_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const ECHO: SocketAddr = SocketAddr::V4(SocketAddrV4::new(B_ADDR, 7));

fn config(address: &str) -> NetStackConfig {
    NetStackConfig::from_tunnel(&TunnelConfig {
        addresses: vec![address.parse().expect("valid network")],
        dns: Vec::new(),
        mtu: 1420,
        routes: Vec::new(),
    })
}

/// Spawns stack A and stack B over `packets`; B echoes on port 7.
async fn start(
    a: NetStackConfig,
    b: NetStackConfig,
    packets: (NetstackPackets, NetstackPackets),
) -> (NetStack, NetStack) {
    let (a_packets, b_packets) = packets;
    let a = NetStack::spawn(a, a_packets).expect("spawn A");
    let b = NetStack::spawn(b, b_packets).expect("spawn B");
    let listener = b.tcp_listen(7).await.expect("listen");
    tokio::spawn(echo_server(listener));
    (a, b)
}

/// A at 10.0.0.2/24, B at 10.0.0.1/24.
async fn default_pair() -> (NetStack, NetStack) {
    start(
        config("10.0.0.2/24"),
        config("10.0.0.1/24"),
        pipe(DEFAULT_PACKET_CAPACITY),
    )
    .await
}

async fn echo_hello(stream: &mut TcpStream) {
    stream.write_all(b"hello").await.expect("write");
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.expect("read");
    assert_eq!(&buf, b"hello");
}

/// Writes `data` while reading the echo back; true when the echo matches.
async fn echo_matches(stream: TcpStream, data: &[u8]) -> bool {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = async { writer.write_all(data).await.expect("write") };
    let read = async {
        let mut echoed = vec![0u8; data.len()];
        reader.read_exact(&mut echoed).await.expect("read");
        echoed
    };
    let ((), echoed) = tokio::join!(write, read);
    echoed == data
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_small() {
    timeout(LIMIT, async {
        let (a, _b) = default_pair().await;
        let mut stream = a.tcp_connect(ECHO).await.expect("connect");
        echo_hello(&mut stream).await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bulk_8mib_verified() {
    timeout(LIMIT, async {
        let (a, _b) = default_pair().await;
        let stream = a.tcp_connect(ECHO).await.expect("connect");
        let data = pattern(42, 8 * 1024 * 1024);
        assert!(echo_matches(stream, &data).await, "echoed bytes differ");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sixteen_concurrent_streams() {
    timeout(LIMIT, async {
        let (a, _b) = default_pair().await;
        let a = Arc::new(a);
        let mut tasks = JoinSet::new();
        for i in 0..LISTEN_BACKLOG {
            let a = Arc::clone(&a);
            tasks.spawn(async move {
                let stream = a.tcp_connect(ECHO).await.expect("connect");
                echo_matches(stream, &pattern(1000 + i as u64, 64 * 1024)).await
            });
        }
        while let Some(result) = tasks.join_next().await {
            assert!(result.expect("stream task panicked"), "echoed bytes differ");
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_port() {
    timeout(LIMIT, async {
        let (a, _b) = default_pair().await;
        let started = Instant::now();
        let error = a.tcp_connect(SocketAddr::from((B_ADDR, 9))).await.err();
        assert!(
            matches!(error, Some(NetStackError::ConnectionReset)),
            "{error:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_off_subnet() {
    timeout(LIMIT, async {
        let (a, _b) = start(
            config("10.0.0.2/32"),
            config("10.0.0.1/32"),
            pipe(DEFAULT_PACKET_CAPACITY),
        )
        .await;
        let mut stream = a.tcp_connect(ECHO).await.expect("connect");
        echo_hello(&mut stream).await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_inbound_ignored() {
    timeout(LIMIT, async {
        let (a_packets, b_packets) = pipe(DEFAULT_PACKET_CAPACITY);
        let inject = b_packets.tx.clone();
        let (a, _b) = start(
            config("10.0.0.2/24"),
            config("10.0.0.1/24"),
            (a_packets, b_packets),
        )
        .await;
        let lengths = pattern(7, 200);
        let (pairs, _) = lengths.as_chunks::<2>();
        for (i, pair) in pairs.iter().enumerate() {
            let len = 1 + usize::from(u16::from_le_bytes(*pair)) % 1999;
            inject
                .send(Bytes::from(pattern(i as u64, len)))
                .await
                .expect("inject");
        }
        inject
            .send(Bytes::from(pattern(100, 9000)))
            .await
            .expect("inject");

        let mut stream = a.tcp_connect(ECHO).await.expect("connect");
        echo_hello(&mut stream).await;
        assert!(a.dropped_inbound() >= 1);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socket_reuse() {
    timeout(LIMIT, async {
        let mut a_config = config("10.0.0.2/24");
        a_config.max_sockets = 8;
        let (a, _b) = start(
            a_config,
            config("10.0.0.1/24"),
            pipe(DEFAULT_PACKET_CAPACITY),
        )
        .await;
        for _ in 0..200 {
            let mut stream = a.tcp_connect(ECHO).await.expect("connect");
            echo_hello(&mut stream).await;
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_closes() {
    timeout(LIMIT, async {
        let (a, _b) = default_pair().await;
        let mut stream = a.tcp_connect(ECHO).await.expect("connect");
        echo_hello(&mut stream).await;
        timeout(Duration::from_secs(1), a.shutdown())
            .await
            .expect("shutdown hung");
        let mut buf = [0u8; 16];
        let read = timeout(Duration::from_secs(1), stream.read(&mut buf))
            .await
            .expect("read hung after shutdown");
        assert!(matches!(read, Err(_) | Ok(0)), "{read:?}");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn half_open_syn_does_not_block_listener() {
    timeout(LIMIT, async {
        let (a_packets, b_packets) = pipe(DEFAULT_PACKET_CAPACITY);
        let inject = a_packets.tx.clone();
        let (a, _b) = start(
            config("10.0.0.2/24"),
            config("10.0.0.1/24"),
            (a_packets, b_packets),
        )
        .await;
        inject
            .send(raw_syn(
                Ipv4Addr::new(10, 0, 0, 99),
                B_ADDR,
                40000,
                7,
                0x1000_0000,
            ))
            .await
            .expect("inject");
        timeout(Duration::from_secs(2), async {
            let mut stream = a.tcp_connect(ECHO).await.expect("connect");
            echo_hello(&mut stream).await;
        })
        .await
        .expect("listener blocked by a half-open SYN");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accept_returns_after_shutdown() {
    timeout(LIMIT, async {
        let (_raw, b_packets) = pipe(DEFAULT_PACKET_CAPACITY);
        let b = NetStack::spawn(config("10.0.0.1/24"), b_packets).expect("spawn B");
        let mut listener = b.tcp_listen(8).await.expect("listen");
        let accept = tokio::spawn(async move { listener.accept().await.map(|(_, peer)| peer) });
        tokio::time::sleep(Duration::from_millis(100)).await;
        b.shutdown().await;
        let result = timeout(Duration::from_secs(1), accept)
            .await
            .expect("accept hung after shutdown")
            .expect("accept task panicked");
        assert!(matches!(result, Err(NetStackError::Closed)), "{result:?}");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_stacks_use_different_isn() {
    timeout(LIMIT, async {
        let mut isns = Vec::new();
        for _ in 0..2 {
            let (packets, mut raw) = pipe(DEFAULT_PACKET_CAPACITY);
            let stack = NetStack::spawn(config("10.0.0.2/24"), packets).expect("spawn");
            tokio::spawn(async move {
                let _ = stack.tcp_connect(ECHO).await;
            });
            let packet = timeout(Duration::from_secs(1), raw.rx.recv())
                .await
                .expect("no SYN within 1 s")
                .expect("channel open");
            let ip = Ipv4Packet::new_checked(&packet[..]).expect("IPv4 packet");
            let tcp = TcpPacket::new_checked(ip.payload()).expect("TCP segment");
            assert!(tcp.syn() && !tcp.ack());
            isns.push(tcp.seq_number());
        }
        assert_ne!(isns[0], isns[1]);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backpressure_times_out() {
    timeout(LIMIT, async {
        let (packets, _raw) = pipe(4);
        let mut a_config = config("10.0.0.2/24");
        a_config.connect_timeout = Duration::from_secs(1);
        let a = NetStack::spawn(a_config, packets).expect("spawn A");
        let started = Instant::now();
        let error = a.tcp_connect(ECHO).await.err();
        assert!(
            matches!(error, Some(NetStackError::ConnectTimeout)),
            "{error:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn half_closed_stream_reports_peer_reset() {
    timeout(LIMIT, async {
        let (a, b) = default_pair().await;
        let mut listener = b.tcp_listen(9).await.expect("listen");
        let held = tokio::spawn(async move { listener.accept().await.expect("accept") });
        let mut stream = a
            .tcp_connect(SocketAddr::V4(SocketAddrV4::new(B_ADDR, 9)))
            .await
            .expect("connect");
        let _held = held.await.unwrap();
        stream.shutdown().await.expect("shutdown");
        // Stopping B aborts its sockets: the peer resets instead of sending FIN.
        timeout(Duration::from_secs(1), b.shutdown())
            .await
            .expect("shutdown hung");
        let mut buf = [0u8; 16];
        let read = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("read hung");
        assert!(
            matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "{read:?}"
        );
    })
    .await
    .expect("test timed out");
}

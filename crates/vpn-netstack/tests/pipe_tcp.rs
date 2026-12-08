//! TCP between netstacks joined by in-memory packet channels.

mod support;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, UdpPacket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::timeout;
use vpn_core::{DEFAULT_PACKET_CAPACITY, NetstackPackets, TunnelConfig};
use vpn_netstack::{LISTEN_BACKLOG, NetStack, NetStackConfig, NetStackError, TcpStream};

use support::{assert_pending, bridged_pipe, echo_server, pattern, pipe, raw_syn, raw_syn_ack};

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

#[tokio::test]
async fn cancelled_stop_can_be_joined_by_the_next_caller() {
    timeout(LIMIT, async {
        let (packets, mut raw) = pipe(1);
        let stack = NetStack::spawn(config("10.0.0.2/24"), packets).expect("spawn");
        // The stack task has not run yet. Cancel the first caller after it requests stop
        // and starts awaiting the stack task, but before the stack can exit.
        {
            let mut first = std::pin::pin!(stack.stop());
            assert_pending(first.as_mut());
        }
        stack.stop().await;
        assert!(matches!(
            raw.rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
        ));
    })
    .await
    .expect("stop did not join the stack task");
}

#[tokio::test]
async fn one_shot_drop_resets_without_flushing_udp_and_releases_slot() {
    timeout(LIMIT, async {
        let (packets, mut raw) = pipe(4);
        let a_addr = Ipv4Addr::new(10, 0, 0, 2);
        let mut cfg = config("10.0.0.2/24");
        cfg.max_sockets = 2;
        let stack = NetStack::spawn(cfg, packets).expect("spawn");
        let udp = stack.udp_bind(SocketAddr::from((a_addr, 0))).expect("bind");
        let (stream, client_port) = tokio::join!(stack.tcp_connect_oneshot(ECHO), async {
            let packet = raw.rx.recv().await.expect("SYN");
            let ip = Ipv4Packet::new_checked(packet.as_ref()).expect("IPv4 SYN");
            let syn = TcpPacket::new_checked(ip.payload()).expect("TCP SYN");
            assert!(syn.syn() && !syn.ack());
            raw.tx
                .send(raw_syn_ack(B_ADDR, a_addr, &syn))
                .await
                .expect("inject SYN-ACK");
            let ack = raw.rx.recv().await.expect("handshake ACK");
            let ip = Ipv4Packet::new_checked(ack.as_ref()).expect("IPv4 ACK");
            let ack = TcpPacket::new_checked(ip.payload()).expect("TCP ACK");
            assert!(ack.ack() && !ack.syn() && !ack.rst());
            syn.src_port()
        });
        let stream = stream.expect("connect");
        assert!(matches!(
            stack.udp_bind(SocketAddr::from((a_addr, 0))),
            Err(NetStackError::TooManySockets(2))
        ));

        let udp_payload = b"only the normal poll may emit this";
        udp.send_to(udp_payload, SocketAddr::from((B_ADDR, 8)))
            .await
            .expect("queue UDP");
        drop(stream);
        // No task can run between enqueue, drop and these observations.
        let _reuse = stack
            .udp_bind(SocketAddr::from((a_addr, 0)))
            .expect("one-shot slot must already be free");
        let packet = raw.rx.try_recv().expect("one-shot drop emitted no reset");
        let ip = Ipv4Packet::new_checked(packet.as_ref()).expect("IPv4 RST");
        assert_eq!(ip.next_header(), IpProtocol::Tcp);
        let rst = TcpPacket::new_checked(ip.payload()).expect("TCP RST");
        assert!(rst.rst());
        assert_eq!(rst.src_port(), client_port);
        assert_eq!(rst.dst_port(), ECHO.port());
        assert!(matches!(
            raw.rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));

        let packet = raw.rx.recv().await.expect("normal poll emits queued UDP");
        let ip = Ipv4Packet::new_checked(packet.as_ref()).expect("IPv4 UDP");
        assert_eq!(ip.next_header(), IpProtocol::Udp);
        let udp = UdpPacket::new_checked(ip.payload()).expect("UDP packet");
        assert_eq!(udp.payload(), udp_payload);
    })
    .await
    .expect("one-shot handshake or ordinary UDP dispatch timed out");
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
        let (a, b) = start(
            config("10.0.0.2/24"),
            config("10.0.0.1/24"),
            bridged_pipe(DEFAULT_PACKET_CAPACITY),
        )
        .await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_pool_enforces_mixed_tcp_udp_socket_cap_and_wakes() {
    timeout(LIMIT, async {
        // B has room for LISTEN_BACKLOG listening sockets plus 1 extra slot.
        let mut b_cfg = config("10.0.0.1/24");
        b_cfg.max_sockets = LISTEN_BACKLOG + 1;
        let (a_packets, b_packets) = bridged_pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(config("10.0.0.2/24"), a_packets).expect("spawn A");
        let b = NetStack::spawn(b_cfg, b_packets).expect("spawn B");

        let mut listener = b.tcp_listen(7).await.expect("listen");
        // UDP takes the single remaining slot (17/17 total sockets on B).
        let udp_holder = b
            .udp_bind("0.0.0.0:0".parse().expect("valid addr"))
            .expect("udp claims last slot");
        assert!(matches!(
            b.udp_bind("0.0.0.0:0".parse().expect("valid addr")),
            Err(NetStackError::TooManySockets(n)) if n == LISTEN_BACKLOG + 1
        ));

        // Drain all LISTEN_BACKLOG listening sockets into accepted streams without exceeding cap.
        let mut client_streams = Vec::with_capacity(LISTEN_BACKLOG);
        let mut server_streams = Vec::with_capacity(LISTEN_BACKLOG);
        for _ in 0..LISTEN_BACKLOG {
            let (c, s) = tokio::join!(a.tcp_connect(ECHO), listener.accept());
            client_streams.push(c.expect("client connect"));
            server_streams.push(s.expect("server accept").0);
        }
        // Pool is now empty and B is still at 17/17 sockets (16 TCP + 1 UDP).
        assert!(matches!(
            b.udp_bind("0.0.0.0:0".parse().expect("valid addr")),
            Err(NetStackError::TooManySockets(n)) if n == LISTEN_BACKLOG + 1
        ));

        // Park accept() on the cap-exhausted empty pool.
        let accept_task = tokio::spawn(async move {
            let (mut s, peer) = listener.accept().await.expect("accept after slot release");
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.expect("server read");
            s.write_all(&buf).await.expect("server write");
            (listener, peer)
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !accept_task.is_finished(),
            "accept must wait while cap full"
        );

        // Releasing the UDP socket frees 1 slot and wakes the listener to replenish.
        drop(udp_holder);
        // Yield briefly so the woken accept task replenishes a listening socket.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut extra_client = a
            .tcp_connect(ECHO)
            .await
            .expect("connect after UDP slot released");
        echo_hello(&mut extra_client).await;
        let (mut listener, _) = accept_task.await.expect("accept task");

        // Pool is empty again (17/17 TCP sockets); now release one TCP stream to wake replenishment.
        let accept_after_tcp = tokio::spawn(async move {
            let (mut s, _) = listener
                .accept()
                .await
                .expect("accept after TCP slot release");
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.expect("server read");
            s.write_all(&buf).await.expect("server write");
            listener
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!accept_after_tcp.is_finished());

        drop(client_streams.pop());
        drop(server_streams.pop());
        // Wait for the dropped TCP stream to finish closing and wake the listener.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut extra_client2 = a
            .tcp_connect(ECHO)
            .await
            .expect("connect after TCP slot released");
        echo_hello(&mut extra_client2).await;
        let _listener = accept_after_tcp.await.expect("accept task 2");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_pool_listener_wakes_with_closed_on_shutdown() {
    timeout(LIMIT, async {
        let mut b_cfg = config("10.0.0.1/24");
        b_cfg.max_sockets = LISTEN_BACKLOG;
        let (a_packets, b_packets) = bridged_pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(config("10.0.0.2/24"), a_packets).expect("spawn A");
        let b = NetStack::spawn(b_cfg, b_packets).expect("spawn B");

        let mut listener = b.tcp_listen(7).await.expect("listen");
        let mut _clients = Vec::with_capacity(LISTEN_BACKLOG);
        let mut _servers = Vec::with_capacity(LISTEN_BACKLOG);
        for _ in 0..LISTEN_BACKLOG {
            let (c, s) = tokio::join!(a.tcp_connect(ECHO), listener.accept());
            _clients.push(c.expect("connect"));
            _servers.push(s.expect("accept").0);
        }

        let accept_task = tokio::spawn(async move { listener.accept().await.map(|(_, p)| p) });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!accept_task.is_finished());

        b.shutdown().await;
        let res = timeout(Duration::from_secs(1), accept_task)
            .await
            .expect("accept hung on shutdown")
            .expect("accept task panicked");
        assert!(matches!(res, Err(NetStackError::Closed)), "{res:?}");
    })
    .await
    .expect("test timed out");
}

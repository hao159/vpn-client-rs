//! WireGuard engine against an in-process boringtun peer over loopback UDP.

mod support;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use vpn_core::{
    Direction, ReconnectPolicy, SessionEvent, SessionOptions, SessionState, TunnelSession, VpnError,
};
use vpn_netstack::{NetStack, NetStackConfig, TcpStream};
use vpn_wireguard::{PeerConfig, PrivateKey, PublicKey, WireGuardConfig, WireGuardEngine};

use support::{PEER_ADDR, PeerOptions, TCP_BUFFER, TestPeer};

/// Upper bound for every test unless it states otherwise.
const LIMIT: Duration = Duration::from_secs(20);
const ECHO: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(PEER_ADDR), 7);

type Events = Arc<Mutex<Vec<(Instant, SessionEvent)>>>;

async fn within<F: Future>(limit: Duration, f: F) -> F::Output {
    timeout(limit, f).await.expect("test timed out")
}

fn client_config(
    private_key: PrivateKey,
    peer_public: PublicKey,
    endpoint: SocketAddr,
    persistent_keepalive: Option<u16>,
) -> WireGuardConfig {
    WireGuardConfig {
        private_key,
        addresses: vec!["10.99.0.2/32".parse().unwrap()],
        dns: Vec::new(),
        mtu: 1420,
        peer: PeerConfig {
            public_key: peer_public,
            preshared_key: None,
            endpoint: endpoint.to_string(),
            allowed_ips: vec!["10.99.0.0/24".parse().unwrap()],
            persistent_keepalive,
        },
    }
}

async fn connect(
    config: WireGuardConfig,
    connect_timeout: Duration,
    cancel: CancellationToken,
) -> vpn_core::Result<TunnelSession> {
    let engine = Arc::new(WireGuardEngine::new(config).expect("valid config"));
    TunnelSession::connect(
        engine,
        SessionOptions {
            connect_timeout,
            reconnect: ReconnectPolicy {
                max_attempts: 1,
                ..ReconnectPolicy::default()
            },
            cancel,
            ..SessionOptions::default()
        },
    )
    .await
}

/// Drains the session's events into a shared vector until the channel closes.
fn collect_events(session: &mut TunnelSession) -> Events {
    let events: Events = Arc::default();
    let mut rx = session.take_events().unwrap();
    let sink = Arc::clone(&events);
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            sink.lock().unwrap().push((Instant::now(), event));
        }
    });
    events
}

/// Leak-audit marker. `scripts/leak/audit.sh` traces a test with strace and applies its
/// rules between the `session-begin` and `session-end` opens; `endpoint/<ip:port>` names
/// the only outside destination the session may send to. The opens fail harmlessly;
/// strace records their paths.
fn audit(marker: &str) {
    eprintln!("AUDIT {marker}");
    let _ = std::fs::File::open(format!("/vpnrs-audit/{marker}"));
}

/// Starts a default peer, connects a client to it and spawns the client netstack. Marks
/// the start of an audited session.
async fn connected(
    persistent_keepalive: Option<u16>,
) -> (TestPeer, PublicKey, TunnelSession, Events, NetStack) {
    let private_key = PrivateKey::generate();
    let client_public = private_key.public_key();
    let peer = TestPeer::start(client_public).await;
    audit(&format!("endpoint/{}", peer.addr));
    audit("session-begin");
    let config = client_config(
        private_key,
        peer.public_key,
        peer.addr,
        persistent_keepalive,
    );
    let mut session = connect(config, Duration::from_secs(5), CancellationToken::new())
        .await
        .expect("connect");
    let events = collect_events(&mut session);
    let mut netstack_config = NetStackConfig::from_tunnel(session.tunnel_config());
    netstack_config.tcp_rx_buffer = TCP_BUFFER;
    netstack_config.tcp_tx_buffer = TCP_BUFFER;
    let netstack =
        NetStack::spawn(netstack_config, session.take_packets().unwrap()).expect("spawn netstack");
    (peer, client_public, session, events, netstack)
}

async fn echo(stream: &mut TcpStream, msg: &[u8]) {
    stream.write_all(msg).await.expect("write");
    let mut buf = vec![0u8; msg.len()];
    stream.read_exact(&mut buf).await.expect("read");
    assert_eq!(buf, msg);
}

/// Deterministic xorshift64 bytes.
fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&state.to_le_bytes()[..take]);
    }
    out
}

fn count(events: &Events, pred: impl Fn(&SessionEvent) -> bool) -> usize {
    events
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, e)| pred(e))
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_completes() {
    within(LIMIT, async {
        let private_key = PrivateKey::generate();
        let peer = TestPeer::start(private_key.public_key()).await;
        let config = client_config(private_key, peer.public_key, peer.addr, None);
        let started = Instant::now();
        let mut session = connect(config, Duration::from_secs(5), CancellationToken::new())
            .await
            .expect("connect");
        assert!(started.elapsed() < Duration::from_secs(2));
        let events = collect_events(&mut session);
        let _netstack = NetStack::spawn(
            NetStackConfig::from_tunnel(session.tunnel_config()),
            session.take_packets().unwrap(),
        )
        .expect("spawn netstack");
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            count(&events, |e| *e == SessionEvent::HandshakeCompleted),
            1
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_echo_through_tunnel() {
    within(LIMIT, async {
        let (_peer, _, _session, _events, netstack) = connected(None).await;
        let mut stream = netstack.tcp_connect(ECHO).await.expect("tcp connect");
        echo(&mut stream, b"ping").await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bulk_4mib_through_tunnel() {
    within(LIMIT, async {
        let (_peer, _, _session, _events, netstack) = connected(None).await;
        let stream = netstack.tcp_connect(ECHO).await.expect("tcp connect");
        let data = pattern(42, 4 * 1024 * 1024);
        let (mut reader, mut writer) = tokio::io::split(stream);
        let sent = data.clone();
        let writer_task = tokio::spawn(async move {
            writer.write_all(&sent).await.expect("write");
            writer
        });
        let mut received = vec![0u8; data.len()];
        reader.read_exact(&mut received).await.expect("read");
        let _writer = writer_task.await.unwrap();
        assert!(received == data, "echoed data differs");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_peer_key_fails() {
    within(LIMIT, async {
        let private_key = PrivateKey::generate();
        let peer = TestPeer::start(private_key.public_key()).await;
        let wrong = PrivateKey::generate().public_key();
        let config = client_config(private_key, wrong, peer.addr, None);
        let result = connect(config, Duration::from_secs(1), CancellationToken::new()).await;
        assert!(
            matches!(result, Err(VpnError::Timeout { .. })),
            "expected timeout, got {:?}",
            result.err()
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_during_handshake() {
    within(LIMIT, async {
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let config = client_config(
            PrivateKey::generate(),
            PrivateKey::generate().public_key(),
            silent.local_addr().unwrap(),
            None,
        );
        let parent = CancellationToken::new();
        let canceller = parent.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            canceller.cancel();
        });
        let started = Instant::now();
        let result = connect(config, Duration::from_secs(5), parent).await;
        assert!(
            matches!(result, Err(VpnError::Cancelled)),
            "expected cancel, got {:?}",
            result.err()
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnect_is_clean() {
    within(LIMIT, async {
        let (_peer, _, session, _events, netstack) = connected(None).await;
        let mut stream = netstack.tcp_connect(ECHO).await.expect("tcp connect");
        echo(&mut stream, b"bye").await;
        timeout(Duration::from_secs(2), session.disconnect())
            .await
            .expect("disconnect within 2 s")
            .expect("disconnect ok");
        audit("session-end");
        timeout(Duration::from_secs(1), netstack.shutdown())
            .await
            .expect("netstack shutdown within 1 s");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timers_survive_inbound_flood() {
    within(LIMIT, async {
        let private_key = PrivateKey::generate();
        let client_public = private_key.public_key();
        let peer = TestPeer::start_with(
            client_public,
            PeerOptions {
                flood: true,
                ..Default::default()
            },
        )
        .await;
        let config = client_config(private_key, peer.public_key, peer.addr, Some(1));
        let mut session = connect(config, Duration::from_secs(5), CancellationToken::new())
            .await
            .expect("connect");
        let connected_at = Instant::now();
        let events = collect_events(&mut session);
        let _held = session.take_packets().unwrap();

        let before = peer.keepalives_received.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(3500)).await;
        let after = peer.keepalives_received.load(Ordering::Relaxed);
        assert!(
            after - before >= 2,
            "only {} keepalives during the flood",
            after - before
        );

        let first_drop = events
            .lock()
            .unwrap()
            .iter()
            .find(|(_, e)| {
                matches!(
                    e,
                    SessionEvent::PacketsDropped {
                        direction: Direction::Inbound,
                        ..
                    }
                )
            })
            .map(|(at, _)| *at)
            .expect("an inbound PacketsDropped event");
        let delay = first_drop.saturating_duration_since(connected_at);
        assert!(
            delay < Duration::from_millis(2500),
            "first inbound drop report after {delay:?}"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_restart_recovers() {
    within(Duration::from_secs(45), async {
        let (peer, client_public, session, _events, netstack) = connected(Some(1)).await;
        let mut stream = netstack.tcp_connect(ECHO).await.expect("tcp connect");
        echo(&mut stream, b"one").await;
        drop(stream);

        let (secret, port) = peer.stop().await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _peer = TestPeer::start_with(
            client_public,
            PeerOptions {
                port,
                secret: Some(secret),
                flood: false,
            },
        )
        .await;

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let attempt = timeout(Duration::from_secs(3), async {
                let mut stream = netstack.tcp_connect(ECHO).await.ok()?;
                echo(&mut stream, b"two").await;
                Some(())
            })
            .await;
            if matches!(attempt, Ok(Some(()))) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "echo did not recover within 30 s"
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(session.state(), SessionState::Connected);
    })
    .await;
}

#[tokio::test]
async fn peer_initiated_exchange_confirms_only_default_connect() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use boringtun::noise::{Packet, Tunn, TunnResult};

    within(LIMIT, async {
        for rebinding in [false, true] {
            let client_key = PrivateKey::generate();
            let client_pub_bytes: [u8; 32] = STANDARD
                .decode(client_key.public_key().to_base64())
                .unwrap()
                .try_into()
                .unwrap();
            let peer_secret = boringtun::x25519::StaticSecret::from([0x42u8; 32]);
            let peer_pub_x = boringtun::x25519::PublicKey::from(&peer_secret);
            let peer_pub = PublicKey::from_base64(&STANDARD.encode(peer_pub_x.as_bytes())).unwrap();
            let peer_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let cfg = client_config(client_key, peer_pub, peer_sock.local_addr().unwrap(), None);
            let engine = if rebinding {
                WireGuardEngine::new_rebinding(cfg)
            } else {
                WireGuardEngine::new(cfg)
            }
            .expect("valid config");
            let cancel = CancellationToken::new();
            let opts = SessionOptions {
                cancel: cancel.clone(),
                ..SessionOptions::default()
            };
            let peer_exchange = async {
                let mut peer_tunn = Tunn::new(
                    peer_secret,
                    boringtun::x25519::PublicKey::from(client_pub_bytes),
                    None,
                    None,
                    7,
                    None,
                );
                let mut inb = [0u8; 2048];
                let mut out = [0u8; 2048];
                // Learn the client's source port, but never answer its initiation.
                let (n, client_addr) = peer_sock.recv_from(&mut inb).await.unwrap();
                assert!(matches!(
                    Tunn::parse_incoming_packet(&inb[..n]),
                    Ok(Packet::HandshakeInit(_))
                ));
                let TunnResult::WriteToNetwork(init) =
                    peer_tunn.format_handshake_initiation(&mut out, false)
                else {
                    panic!("peer did not produce a handshake initiation");
                };
                peer_sock.send_to(init, client_addr).await.unwrap();
                let (n, _) = peer_sock.recv_from(&mut inb).await.unwrap();
                let TunnResult::WriteToNetwork(transport) =
                    peer_tunn.decapsulate(Some(client_addr.ip()), &inb[..n], &mut out)
                else {
                    panic!("client did not produce a verified handshake response");
                };
                assert!(matches!(
                    Tunn::parse_incoming_packet(transport),
                    Ok(Packet::PacketData(_))
                ));
                peer_sock.send_to(transport, client_addr).await.unwrap();

                if rebinding {
                    // Acknowledge a second initiation after the first exchange's
                    // authenticated transport, so cancellation cannot race its receipt.
                    let TunnResult::WriteToNetwork(init) =
                        peer_tunn.format_handshake_initiation(&mut out, false)
                    else {
                        panic!("peer did not produce a follow-up initiation");
                    };
                    peer_sock.send_to(init, client_addr).await.unwrap();
                    let (n, _) = peer_sock.recv_from(&mut inb).await.unwrap();
                    assert!(matches!(
                        Tunn::parse_incoming_packet(&inb[..n]),
                        Ok(Packet::HandshakeResponse(_))
                    ));
                    cancel.cancel();
                }
            };
            let (result, ()) = tokio::join!(
                TunnelSession::connect(Arc::new(engine), opts),
                peer_exchange,
            );
            if rebinding {
                assert!(
                    matches!(result, Err(VpnError::Cancelled)),
                    "authenticated responder exchange must not complete an opt-in connect"
                );
            } else {
                let session = result.expect("default connect should accept the responder exchange");
                assert_eq!(session.state(), SessionState::Connected);
                session.disconnect().await.unwrap();
            }
        }
    })
    .await;
}

/// Runs an audited session that does `leak` while it is up. Each `leak_control_*` test
/// breaks one rule family of `scripts/leak/check-trace.py`, so `audit.sh --self-check`
/// fails if the checker ever stops catching it.
async fn leaking_session(leak: impl Future<Output = ()>) {
    within(LIMIT, async {
        let (_peer, _, session, _events, netstack) = connected(None).await;
        let mut stream = netstack.tcp_connect(ECHO).await.expect("tcp connect");
        echo(&mut stream, b"leak").await;
        leak.await;
        session.disconnect().await.expect("disconnect ok");
        audit("session-end");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "negative control for scripts/leak/audit.sh --self-check"]
async fn leak_control_direct_udp_to_an_inner_address() {
    // A UDP connect names the destination without putting a packet on the host network.
    leaking_session(async {
        let socket = UdpSocket::bind("0.0.0.0:0").await.expect("bind");
        let _ = socket.connect((PEER_ADDR, 7)).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "negative control for scripts/leak/audit.sh --self-check"]
async fn leak_control_host_dns_lookup() {
    leaking_session(async {
        let _ = tokio::net::lookup_host("example.invalid:80").await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "negative control for scripts/leak/audit.sh --self-check"]
async fn leak_control_tun_device_open() {
    leaking_session(async {
        let _ = std::fs::File::open("/dev/net/tun");
    })
    .await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "negative control for scripts/leak/audit.sh --self-check"]
async fn leak_control_routing_socket() {
    use socket2::{Domain, Protocol, Socket, Type};

    // AF_NETLINK (16) with NETLINK_ROUTE (0): the socket route changes go through.
    leaking_session(async {
        let _ = Socket::new(Domain::from(16), Type::RAW, Some(Protocol::from(0)));
    })
    .await;
}

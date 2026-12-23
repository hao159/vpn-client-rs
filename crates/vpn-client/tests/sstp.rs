//! Public API via a local-only TCP listener and a second in-process IP stack.
#![cfg(feature = "sstp")]

#[path = "../../vpn-sstp/tests/common/mod.rs"]
mod peer;
#[path = "sstp/profile.rs"]
mod profile;
use hickory_proto::{
    op::{Message, MessageType, OpCode},
    rr::{
        RData, Record, RecordType,
        rdata::{A, AAAA},
    },
    serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder},
};
use peer::{Fixture, establish, fixture, frame, preface, read, send};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, split},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::server::TlsStream;
use vpn_client::{
    ConnectConfig, DnsError, Error, ProtocolKind, Session, SstpConfig, TunnelConfig, VpnClient,
};
use vpn_core::packet_channel;
use vpn_netstack::{NetStack, NetStackConfig, TcpListener as StackListener, UdpSocket};

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 9));
const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2));

async fn with_session(
    route: &str,
    peer_task: impl AsyncFnOnce(TlsStream<TcpStream>),
    user_task: impl AsyncFnOnce(&Session),
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let Fixture {
        gateway,
        auth,
        mut inner,
        tls,
        digest,
        ..
    } = fixture(true);
    let cfg = ConnectConfig::Sstp(
        SstpConfig::new(endpoint, gateway, auth, vec![route.parse().unwrap()]).unwrap(),
    );
    assert_eq!(format!("{cfg:?}"), "ConnectConfig::Sstp(<redacted>)");
    assert!(cfg.supports_rebinding());
    assert!(!cfg.needs_prompter());
    let peer = async {
        let (socket, addr) = listener.accept().await.unwrap();
        assert!(addr.ip().is_loopback());
        socket.set_nodelay(true).unwrap();
        let mut io = tls.accept(socket).await.unwrap();
        establish(&mut io, &mut inner, digest, endpoint.port()).await;
        peer_task(io).await;
    };
    let user = async {
        let client = VpnClient::new();
        let session = client.connect(cfg, Default::default()).await.unwrap();
        assert_eq!(session.capabilities().protocol, ProtocolKind::Sstp);
        let info = session.tunnel_config();
        assert_eq!(info.addresses[0].to_string(), "10.0.1.2/32");
        assert_eq!(info.mtu, 1400);
        user_task(&session).await;
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(10), async {
        tokio::join!(peer, user);
    })
    .await
    .unwrap();
}

// Relay the authenticated PPP data channel into the peer stack. No host sockets
// are opened for either service; the only real transport is the loopback TLS link.
async fn serve(
    io: impl peer::Socket,
    port: u16,
    first: Option<Vec<u8>>,
    service: impl AsyncFnOnce(UdpSocket, StackListener),
) {
    let (packets, mut engine) = packet_channel(64);
    let config = TunnelConfig {
        addresses: vec!["10.0.1.9/24".parse().unwrap()],
        mtu: 1400,
        routes: vec![],
        dns: vec![],
    };
    let stack = NetStack::spawn(NetStackConfig::from_tunnel(&config), packets).unwrap();
    let udp = stack.udp_bind(SocketAddr::new(PEER, port)).unwrap();
    let tcp = stack.tcp_listen(port).await.unwrap();
    if let Some(first) = first {
        engine.to_netstack.send(first.into()).await.unwrap();
    }
    let (mut r, mut w) = split(io);
    let receive = async {
        loop {
            let wire = frame(&mut r).await;
            if wire[1] == 1 {
                assert_eq!(&wire[4..6], &[0, 6]);
                break;
            }
            assert_eq!(&wire[4..8], &[255, 3, 0, 33]);
            engine
                .to_netstack
                .send(wire[8..].to_vec().into())
                .await
                .unwrap();
        }
    };
    let transmit = async {
        while let Some(p) = engine.from_netstack.recv().await {
            send(&mut w, 0x21, &p).await;
        }
    };
    tokio::select! {
        _ = receive => (),
        _ = transmit => panic!("early close"),
        _ = service(udp, tcp) => panic!("service stopped before disconnect"),
    }
    stack.shutdown().await;
}

#[tokio::test]
async fn public_sstp_session_moves_udp_and_tcp_while_reading_split_control() {
    let target = SocketAddr::new(PEER, 9000);
    with_session(
        "10.0.1.0/24",
        async |mut io| {
            // A partial inbound control frame must survive an outbound datagram.
            io.write_all(&[16, 1]).await.unwrap();
            io.flush().await.unwrap();
            let first = read(&mut io, 0x21).await;
            assert_eq!(&first[16..20], &[10, 0, 1, 9]);
            io.write_all(&[0, 8, 0, 8, 0, 0]).await.unwrap();
            io.flush().await.unwrap();
            assert_eq!(frame(&mut io).await, [16, 1, 0, 8, 0, 9, 0, 0]);
            serve(io, target.port(), Some(first), async |udp, mut tcp| {
                let mut buf = [0; 32];
                let (n, remote) = udp.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"udp");
                udp.send_to(b"reply", remote).await.unwrap();
                let (mut stream, _) = tcp.accept().await.unwrap();
                stream.read_exact(&mut buf[..3]).await.unwrap();
                assert_eq!(&buf[..3], b"tcp");
                stream.write_all(b"done").await.unwrap();
                std::future::pending::<()>().await;
            })
            .await;
        },
        async |session| {
            assert_eq!(session.tunnel_config().dns, [PEER]);
            let udp = session.udp_bind(SocketAddr::new(CLIENT, 9010)).unwrap();
            // UDP enqueue succeeds; the out-of-policy datagram must not hit the peer.
            udp.send_to(b"no", "192.0.2.1:9999".parse().unwrap())
                .await
                .unwrap();
            udp.send_to(b"udp", target).await.unwrap();
            let mut buf = [0; 32];
            assert_eq!(udp.recv_from(&mut buf).await.unwrap(), (5, target));
            assert_eq!(&buf[..5], b"reply");
            let mut tcp = session.tcp_connect(target).await.unwrap();
            tcp.write_all(b"tcp").await.unwrap();
            tcp.read_exact(&mut buf[..4]).await.unwrap();
            assert_eq!(&buf[..4], b"done");
        },
    )
    .await;
}

const A_RESULT: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 17);
const AAAA_RESULT: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 17);

// An AAAA answer is available only after TCP fallback. Both transports use
// the same IPv4 resolver; this is not an IPv6 data-plane test.
fn dns_reply(wire: &[u8], tcp: bool) -> (RecordType, Vec<u8>) {
    let request = Message::read(&mut BinDecoder::new(wire)).unwrap();
    assert_eq!(request.metadata.message_type, MessageType::Query);
    assert_eq!(request.queries.len(), 1);
    let query = &request.queries[0];
    assert_eq!(query.name().to_ascii(), "service.sstp.test.");
    let mut reply = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.add_query(query.clone());
    match (query.query_type(), tcp) {
        (RecordType::A, false) => {
            reply.add_answer(Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(A(A_RESULT)),
            ));
        }
        (RecordType::AAAA, false) => reply.metadata.truncation = true,
        (RecordType::AAAA, true) => {
            reply.add_answer(Record::from_rdata(
                query.name().clone(),
                60,
                RData::AAAA(AAAA(AAAA_RESULT)),
            ));
        }
        other => panic!("unexpected DNS exchange {other:?}"),
    }
    let mut out = Vec::new();
    reply.emit(&mut BinEncoder::new(&mut out)).unwrap();
    (query.query_type(), out)
}

#[tokio::test]
async fn negotiated_dns_resolves_a_and_retries_truncated_aaaa_over_tunneled_tcp() {
    with_session(
        "10.0.1.0/24",
        async |io| {
            serve(io, 53, None, async |udp, mut tcp| {
                let mut buf = [0; 512];
                // Session::resolve issues both questions concurrently in either order.
                let mut first = None;
                for _ in 0..2 {
                    let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                    assert_eq!(from.ip(), CLIENT);
                    let (kind, reply) = dns_reply(&buf[..n], false);
                    assert_ne!(
                        first.replace(kind),
                        Some(kind),
                        "expected one A and one AAAA"
                    );
                    udp.send_to(&reply, from).await.unwrap();
                }
                let (mut stream, from) = tcp.accept().await.unwrap();
                assert_eq!(from.ip(), CLIENT);
                let n = usize::from(stream.read_u16().await.unwrap());
                stream.read_exact(&mut buf[..n]).await.unwrap();
                let (_, reply) = dns_reply(&buf[..n], true);
                stream
                    .write_u16(u16::try_from(reply.len()).unwrap())
                    .await
                    .unwrap();
                stream.write_all(&reply).await.unwrap();
                // The resolver must finish based on the DNS length, not FIN.
                std::future::pending::<()>().await;
            })
            .await;
        },
        async |session| {
            assert_eq!(session.tunnel_config().dns, [PEER]);
            assert_eq!(
                session.resolve("service.sstp.test").await.unwrap(),
                [IpAddr::V4(A_RESULT), IpAddr::V6(AAAA_RESULT)]
            );
        },
    )
    .await;
}

#[tokio::test]
async fn negotiated_dns_outside_split_routes_returns_no_servers_without_sending_ip() {
    // The IPCP offer still contains 10.0.1.9, but this split network ends at .7.
    with_session(
        "10.0.1.0/29",
        async |mut io| {
            // The first frame after IPCP must be the disconnect, not a DNS packet.
            assert_eq!(&frame(&mut io).await[..6], &[16, 1, 0, 20, 0, 6]);
        },
        async |session| {
            assert!(session.tunnel_config().dns.is_empty());
            assert!(matches!(
                session.resolve("service.sstp.test").await,
                Err(Error::Dns(DnsError::NoServers))
            ));
        },
    )
    .await;
}

#[tokio::test]
async fn managed_sstp_renegotiates_eap_after_loss_but_honors_peer_disconnect() {
    use vpn_client::{ConnectOptions, SessionState};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let (
        Fixture {
            gateway,
            auth,
            tls,
            digest,
            ..
        },
        inner_config,
    ) = peer::repeatable(true);
    let cfg = ConnectConfig::Sstp(
        SstpConfig::new(
            endpoint,
            gateway,
            auth,
            vec!["10.0.1.0/24".parse().unwrap()],
        )
        .unwrap(),
    );
    let server = async {
        for generation in 0..3u8 {
            let (socket, _) = listener.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            let mut io = tls.accept(socket).await.unwrap();
            let mut inner = rustls::ServerConnection::new(inner_config.clone()).unwrap();
            establish(&mut io, &mut inner, digest, endpoint.port()).await;
            let ip = read(&mut io, 0x21).await;
            assert_eq!(&ip[28..], &[generation]);
            if generation == 2 {
                io.write_all(&[16, 1, 0, 8, 0, 6, 0, 0]).await.unwrap();
                io.flush().await.unwrap();
                assert_eq!(frame(&mut io).await, [16, 1, 0, 8, 0, 7, 0, 0]);
            }
            // Otherwise drop the TCP stream without an SSTP disconnect.
        }
    };
    let exercise = async {
        let client = VpnClient::new();
        let mut options = ConnectOptions::default();
        options.session.reconnect.initial_backoff = Duration::from_millis(40);
        let session = client.connect_rebinding(cfg, options).await.unwrap();
        let mut states = session.watch_state();
        for generation in 0..3u8 {
            let target = SocketAddr::new(PEER, 9000);
            let udp = session.udp_bind(SocketAddr::new(CLIENT, 9010)).unwrap();
            udp.send_to(&[generation], target).await.unwrap();
            assert!(udp.recv_from(&mut [0; 8]).await.is_err());
            if generation != 2 {
                states
                    .wait_for(|s| *s == SessionState::Connected)
                    .await
                    .unwrap();
                assert!(udp.send_to(b"stale", target).await.is_err());
                assert_eq!(session.tunnel_config().dns, [PEER]);
            }
        }
        states
            .wait_for(|s| *s == SessionState::Failed)
            .await
            .unwrap();
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(10), async {
        tokio::join!(server, exercise);
    })
    .await
    .unwrap();
}

/// A managed SSTP session against a fresh local gateway. `server` gets the
/// listener, the gateway's acceptor, inner EAP configuration and digest.
async fn with_managed_session(
    server: impl AsyncFnOnce(
        TcpListener,
        tokio_rustls::TlsAcceptor,
        std::sync::Arc<rustls::ServerConfig>,
        [u8; 32],
    ),
    exercise: impl AsyncFnOnce(&Session),
) {
    use vpn_client::ConnectOptions;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let (
        Fixture {
            gateway,
            auth,
            tls,
            digest,
            ..
        },
        inner_config,
    ) = peer::repeatable(true);
    let cfg = ConnectConfig::Sstp(
        SstpConfig::new(
            endpoint,
            gateway,
            auth,
            vec!["10.0.1.0/24".parse().unwrap()],
        )
        .unwrap(),
    );
    let user = async {
        let client = VpnClient::new();
        let mut options = ConnectOptions::default();
        options.session.reconnect.initial_backoff = Duration::from_millis(10);
        let session = client.connect_rebinding(cfg, options).await.unwrap();
        exercise(&session).await;
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(10), async {
        tokio::join!(server(listener, tls, inner_config, digest), user);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn managed_sstp_reconnects_after_an_injected_tls_record() {
    use vpn_client::SessionState;
    let reconnected = tokio::sync::Notify::new();
    with_managed_session(
        async |listener, tls, inner_config, digest| {
            let port = listener.local_addr().unwrap().port();
            let mut first = None;
            for generation in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                socket.set_nodelay(true).unwrap();
                let mut io = tls.accept(socket).await.unwrap();
                let mut inner = rustls::ServerConnection::new(inner_config.clone()).unwrap();
                establish(&mut io, &mut inner, digest, port).await;
                if generation == 0 {
                    // Traffic shows the client's tunnel is up. Then one
                    // application-data record that no key decrypts, written below
                    // TLS. The connection stays open: only the record ends it.
                    read(&mut io, 0x21).await;
                    let mut record = vec![0x17, 0x03, 0x03, 0x00, 0x20];
                    record.resize(5 + 32, 0xa5);
                    io.get_mut().0.write_all(&record).await.unwrap();
                    first = Some(io);
                } else {
                    reconnected.notify_one();
                    assert_eq!(&frame(&mut io).await[4..6], &[0, 6]);
                }
            }
            drop(first);
        },
        async |session| {
            let udp = session.udp_bind(SocketAddr::new(CLIENT, 9010)).unwrap();
            udp.send_to(b"up", SocketAddr::new(PEER, 9000))
                .await
                .unwrap();
            reconnected.notified().await;
            session
                .watch_state()
                .wait_for(|s| *s == SessionState::Connected)
                .await
                .unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn managed_sstp_retries_after_an_injected_tls_record_before_the_tunnel_is_up() {
    use vpn_client::SessionState;
    with_managed_session(
        async |listener, tls, inner_config, digest| {
            let port = listener.local_addr().unwrap().port();
            let mut held = Vec::new();
            for attempt in 0..3 {
                let (socket, _) = listener.accept().await.unwrap();
                socket.set_nodelay(true).unwrap();
                let mut io = tls.accept(socket).await.unwrap();
                if attempt == 2 {
                    let mut inner = rustls::ServerConnection::new(inner_config.clone()).unwrap();
                    establish(&mut io, &mut inner, digest, port).await;
                    // Serve until the client disconnects.
                    let mut sink = [0u8; 1024];
                    while matches!(io.read(&mut sink).await, Ok(n) if n > 0) {}
                    break;
                }
                // After the TLS handshake: before the HTTP response on the first
                // attempt, during PPP authentication on the second. One
                // application-data record that no key decrypts, written below TLS;
                // the connection stays open.
                if attempt == 1 {
                    preface(&mut io, port).await;
                }
                let mut record = vec![0x17, 0x03, 0x03, 0x00, 0x20];
                record.resize(5 + 32, 0xa5);
                io.get_mut().0.write_all(&record).await.unwrap();
                held.push(io);
            }
            drop(held);
        },
        async |session| {
            session
                .watch_state()
                .wait_for(|s| *s == SessionState::Connected)
                .await
                .unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn managed_sstp_stops_when_the_reconnect_presents_an_untrusted_certificate() {
    use vpn_client::SessionState;
    let untrusted = fixture(true).tls;
    with_managed_session(
        async |listener, tls, inner_config, digest| {
            let port = listener.local_addr().unwrap().port();
            let (socket, _) = listener.accept().await.unwrap();
            let mut io = tls.accept(socket).await.unwrap();
            let mut inner = rustls::ServerConnection::new(inner_config).unwrap();
            establish(&mut io, &mut inner, digest, port).await;
            // An abrupt loss, which is retryable.
            drop(io);
            let (socket, _) = listener.accept().await.unwrap();
            assert!(untrusted.accept(socket).await.is_err());
        },
        async |session| {
            session
                .watch_state()
                .wait_for(|s| *s == SessionState::Failed)
                .await
                .unwrap();
        },
    )
    .await;
}

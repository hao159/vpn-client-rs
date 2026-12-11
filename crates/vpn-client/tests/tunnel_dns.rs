//! In-process packet-pipe integration tests for tunnel DNS (`Session::resolve`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, NS, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::time::timeout;
use tokio_util::bytes::Bytes;
use vpn_client::{
    ConnectConfig, ConnectOptions, DnsError, Error, MockBehavior, MockEngine, MockPeers, Session,
    TunnelConfig, VpnClient,
};
use vpn_core::{DEFAULT_PACKET_CAPACITY, NetstackPackets};
use vpn_netstack::{NetStack, NetStackConfig};

const LIMIT: Duration = Duration::from_secs(30);
const CLIENT_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const PEER_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const DECOY_PORT: u16 = 5353;

fn encode_msg(msg: &Message) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    let mut enc = BinEncoder::new(&mut out);
    msg.emit(&mut enc).expect("encode DNS message");
    out
}

fn decode_query(wire: &[u8]) -> Message {
    let mut dec = BinDecoder::new(wire);
    Message::read(&mut dec).expect("decode DNS query")
}

fn fqdn(s: &str) -> Name {
    let mut n = Name::from_ascii(s).expect("valid name");
    n.set_fqdn(true);
    n
}

fn base_reply(req: &Message, rcode: ResponseCode) -> Message {
    let mut rep = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
    rep.metadata.recursion_desired = req.metadata.recursion_desired;
    rep.metadata.recursion_available = true;
    rep.metadata.response_code = rcode;
    for q in &req.queries {
        rep.add_query(q.clone());
    }
    rep
}

fn a_record(name: &str, ip: Ipv4Addr) -> Record {
    Record::from_rdata(fqdn(name), 60, RData::A(A(ip)))
}

fn aaaa_record(name: &str, ip: Ipv6Addr) -> Record {
    Record::from_rdata(fqdn(name), 60, RData::AAAA(AAAA(ip)))
}

fn cname_record(owner: &str, target: &str) -> Record {
    Record::from_rdata(fqdn(owner), 60, RData::CNAME(CNAME(fqdn(target))))
}

fn ns_record(owner: &str, ns: &str) -> Record {
    Record::from_rdata(fqdn(owner), 60, RData::NS(NS(fqdn(ns))))
}

fn soa_record(owner: &str) -> Record {
    Record::from_rdata(
        fqdn(owner),
        60,
        RData::SOA(SOA::new(
            fqdn("ns1.test."),
            fqdn("admin.test."),
            1,
            3600,
            600,
            86400,
            60,
        )),
    )
}

enum UdpAction {
    Reply(Vec<u8>),
    /// Send a wrong-source reply first, then the remaining replies from port 53.
    Burst {
        wrong_source: Vec<u8>,
        replies: Vec<Vec<u8>>,
    },
    Drop,
}

enum TcpAction {
    /// Reply in chunks; if `keep_open` is true, hold the server TcpStream open without FIN.
    ReplyChunks {
        chunks: Vec<Vec<u8>>,
        keep_open: bool,
    },
    /// Write partial bytes then drop stream immediately (premature EOF).
    PrematureEof(Vec<u8>),
}

type UdpHandler = Arc<dyn Fn(&Message) -> UdpAction + Send + Sync>;
type TcpHandler = Arc<dyn Fn(&Message) -> TcpAction + Send + Sync>;

struct PeerStats {
    udp_queries: AtomicUsize,
    tcp_connections: AtomicUsize,
    kept_open: Mutex<Vec<vpn_netstack::TcpStream>>,
}

impl Default for PeerStats {
    fn default() -> Self {
        Self {
            udp_queries: AtomicUsize::new(0),
            tcp_connections: AtomicUsize::new(0),
            kept_open: Mutex::new(Vec::new()),
        }
    }
}

fn is_decoy_packet(packet: &[u8]) -> bool {
    let Some(header) = packet.first() else {
        return false;
    };
    let header_len = usize::from(header & 0x0f) * 4;
    header >> 4 == 4
        && packet.get(9) == Some(&17) // IPv4 protocol UDP
        && packet.get(header_len..header_len + 2) == Some(&DECOY_PORT.to_be_bytes())
}

fn spawn_dns_peer(
    mut peers: MockPeers,
    peer_ip: Ipv4Addr,
    udp_handler: UdpHandler,
    tcp_handler: Option<TcpHandler>,
) -> Arc<PeerStats> {
    let stats = Arc::new(PeerStats::default());
    let stats_bg = Arc::clone(&stats);
    tokio::spawn(async move {
        let Some(ep) = peers.rx.recv().await else {
            return;
        };
        let alternate_sent = Arc::new(Notify::new());
        let sent = Arc::clone(&alternate_sent);
        let (tx, mut egress) = mpsc::channel::<Bytes>(DEFAULT_PACKET_CAPACITY);
        tokio::spawn(async move {
            while let Some(packet) = egress.recv().await {
                let alternate = is_decoy_packet(&packet);
                if ep.to_netstack.send(packet).await.is_err() {
                    break;
                }
                if alternate {
                    sent.notify_one();
                }
            }
        });
        let packets = NetstackPackets {
            tx,
            rx: ep.from_netstack,
        };
        let peer_cfg = TunnelConfig {
            addresses: vec![format!("{peer_ip}/24").parse().expect("valid cidr")],
            dns: Vec::new(),
            mtu: 1420,
            routes: Vec::new(),
        };
        let stack = Arc::new(
            NetStack::spawn(NetStackConfig::from_tunnel(&peer_cfg), packets)
                .expect("spawn peer stack"),
        );

        let udp53 = stack
            .udp_bind(SocketAddr::from((peer_ip, 53)))
            .expect("bind peer udp 53");
        let stack_udp = Arc::clone(&stack);
        let stats_udp = Arc::clone(&stats_bg);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp53.recv_from(&mut buf).await {
                stats_udp.udp_queries.fetch_add(1, Ordering::Relaxed);
                let req = decode_query(&buf[..n]);
                match udp_handler(&req) {
                    UdpAction::Reply(bytes) => {
                        let _ = udp53.send_to(&bytes, src).await;
                    }
                    UdpAction::Burst {
                        wrong_source,
                        replies,
                    } => {
                        let alt = stack_udp
                            .udp_bind(SocketAddr::from((peer_ip, DECOY_PORT)))
                            .expect("bind alternate DNS sender");
                        alt.send_to(&wrong_source, src).await.expect("queue decoy");
                        // Sending only enqueues the datagram. Keep the socket open and wait
                        // for egress before enqueueing the legitimate reply.
                        alternate_sent.notified().await;
                        for bytes in replies {
                            udp53.send_to(&bytes, src).await.expect("queue DNS reply");
                        }
                    }
                    UdpAction::Drop => {}
                }
            }
        });

        if let Some(tcp_handler) = tcp_handler {
            let mut listener = stack.tcp_listen(53).await.expect("listen peer tcp 53");
            let stats_tcp = Arc::clone(&stats_bg);
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    stats_tcp.tcp_connections.fetch_add(1, Ordering::Relaxed);
                    let handler = Arc::clone(&tcp_handler);
                    let stats_conn = Arc::clone(&stats_tcp);
                    tokio::spawn(async move {
                        let mut len_buf = [0u8; 2];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let len = usize::from(u16::from_be_bytes(len_buf));
                        let mut body = vec![0u8; len];
                        if stream.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let req = decode_query(&body);
                        match handler(&req) {
                            TcpAction::ReplyChunks { chunks, keep_open } => {
                                let last = chunks.len().saturating_sub(1);
                                for (idx, chunk) in chunks.into_iter().enumerate() {
                                    if stream.write_all(&chunk).await.is_err() {
                                        return;
                                    }
                                    if idx < last {
                                        tokio::time::sleep(Duration::from_millis(5)).await;
                                    }
                                }
                                if keep_open {
                                    stats_conn
                                        .kept_open
                                        .lock()
                                        .expect("kept_open lock")
                                        .push(stream);
                                }
                            }
                            TcpAction::PrematureEof(partial) => {
                                let _ = stream.write_all(&partial).await;
                                drop(stream);
                            }
                        }
                    });
                }
            });
        }

        // Keep stack alive until test drops session.
        std::future::pending::<()>().await;
    });
    stats
}

async fn connect_mock(tunnel: TunnelConfig) -> (VpnClient, Session, MockPeers) {
    let (engine, peers) = MockEngine::new(MockBehavior {
        fail_first: 0,
        connect_delay: Duration::ZERO,
        tunnel,
        prompts: vec![],
    });
    let client = VpnClient::new();
    let session = client
        .connect(ConnectConfig::Mock(engine), ConnectOptions::default())
        .await
        .expect("connect mock session");
    (client, session, peers)
}

fn default_tunnel(dns: Vec<IpAddr>) -> TunnelConfig {
    TunnelConfig {
        addresses: vec![format!("{CLIENT_V4}/24").parse().expect("valid cidr")],
        dns,
        mtu: 1420,
        routes: vec!["10.0.0.0/24".parse().expect("valid route")],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_and_aaaa_over_same_ipv4_resolver() {
    timeout(LIMIT, async {
        let (_client, session, peers) =
            connect_mock(default_tunnel(vec![IpAddr::V4(PEER_V4)])).await;
        let udp_handler: UdpHandler = Arc::new(|req| {
            let q = &req.queries[0];
            let mut rep = base_reply(req, ResponseCode::NoError);
            match q.query_type() {
                RecordType::A => {
                    rep.add_answer(a_record("dual.test.", Ipv4Addr::new(10, 99, 0, 10)));
                    rep.add_answer(a_record("dual.test.", Ipv4Addr::new(10, 99, 0, 10)));
                }
                RecordType::AAAA => {
                    rep.add_answer(aaaa_record(
                        "dual.test.",
                        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 10),
                    ));
                }
                _ => {}
            }
            UdpAction::Reply(encode_msg(&rep))
        });
        let _stats = spawn_dns_peer(peers, PEER_V4, udp_handler, None);

        let addrs = session.resolve("dual.test").await.expect("resolve");
        assert_eq!(
            addrs,
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 99, 0, 10)),
                IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 10)),
            ]
        );
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_reply_is_resent_and_both_families_answer() {
    timeout(LIMIT, async {
        let (_client, session, peers) =
            connect_mock(default_tunnel(vec![IpAddr::V4(PEER_V4)])).await;
        // Drop the first query of each family, as a lossy path would, and answer resends.
        let seen_a = Arc::new(AtomicUsize::new(0));
        let seen_aaaa = Arc::new(AtomicUsize::new(0));
        let udp_handler: UdpHandler = Arc::new(move |req| {
            let q = &req.queries[0];
            let mut rep = base_reply(req, ResponseCode::NoError);
            match q.query_type() {
                RecordType::A => {
                    if seen_a.fetch_add(1, Ordering::Relaxed) == 0 {
                        return UdpAction::Drop;
                    }
                    rep.add_answer(a_record("lossy.test.", Ipv4Addr::new(10, 99, 0, 11)));
                }
                _ => {
                    if seen_aaaa.fetch_add(1, Ordering::Relaxed) == 0 {
                        return UdpAction::Drop;
                    }
                    rep.add_answer(aaaa_record(
                        "lossy.test.",
                        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 11),
                    ));
                }
            }
            UdpAction::Reply(encode_msg(&rep))
        });
        let stats = spawn_dns_peer(peers, PEER_V4, udp_handler, None);

        let started = Instant::now();
        let addrs = session
            .resolve("lossy.test")
            .await
            .expect("resolve after a resend");
        let elapsed = started.elapsed();
        assert_eq!(
            addrs,
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 99, 0, 11)),
                IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 11)),
            ]
        );
        assert_eq!(stats.udp_queries.load(Ordering::Relaxed), 4);
        assert!(
            elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(3),
            "one 1 s exchange timeout, then the resend: took {elapsed:?}"
        );
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_server_is_asked_three_times_per_family_then_times_out() {
    timeout(LIMIT, async {
        let (_client, session, peers) =
            connect_mock(default_tunnel(vec![IpAddr::V4(PEER_V4)])).await;
        let udp_handler: UdpHandler = Arc::new(|_| UdpAction::Drop);
        let stats = spawn_dns_peer(peers, PEER_V4, udp_handler, None);

        let started = Instant::now();
        let result = session.resolve("silent.test").await;
        let elapsed = started.elapsed();
        assert!(
            matches!(result, Err(Error::Dns(DnsError::Timeout))),
            "{result:?}"
        );
        assert_eq!(stats.udp_queries.load(Ordering::Relaxed), 6);
        assert!(
            elapsed >= Duration::from_millis(2900) && elapsed < Duration::from_millis(4500),
            "three 1 s exchanges per family, in parallel: took {elapsed:?}"
        );
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ineligible_servers_and_invalid_names_rejected_before_sending() {
    timeout(LIMIT, async {
        let tunnel = TunnelConfig {
            addresses: vec!["10.0.0.2/24".parse().unwrap()],
            // None of these are routable unicast matching the IPv4 stack + 10.0.0.0/24 route.
            dns: vec![
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V4(Ipv4Addr::BROADCAST),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 255)),
                IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            ],
            mtu: 1420,
            routes: vec!["10.0.0.0/24".parse().unwrap()],
        };
        let (_client, session, mut peers) = connect_mock(tunnel).await;
        let ep = peers.rx.recv().await.expect("peer endpoint");

        assert!(matches!(
            session.resolve("example.test").await,
            Err(Error::Dns(DnsError::NoServers))
        ));
        assert!(matches!(
            session.resolve("").await,
            Err(Error::Dns(DnsError::InvalidName(_)))
        ));
        assert!(matches!(
            session.resolve(".").await,
            Err(Error::Dns(DnsError::InvalidName(_)))
        ));
        assert!(matches!(
            session.resolve("bad host.test").await,
            Err(Error::Dns(DnsError::InvalidName(_)))
        ));
        assert!(
            ep.from_netstack.is_empty(),
            "no packet may be sent when no server is eligible"
        );
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_wrong_source_id_question_trailing_bytes_and_local_truncation() {
    timeout(LIMIT, async {
        let (_client, session, peers) =
            connect_mock(default_tunnel(vec![IpAddr::V4(PEER_V4)])).await;
        let udp_handler: UdpHandler = Arc::new(|req| {
            let q = &req.queries[0];
            if q.query_type() == RecordType::AAAA {
                let mut rep = base_reply(req, ResponseCode::NoError);
                rep.add_authority(soa_record("test."));
                return UdpAction::Reply(encode_msg(&rep));
            }
            let reply = |last| {
                let mut msg = base_reply(req, ResponseCode::NoError);
                msg.add_answer(a_record("strict.test.", Ipv4Addr::new(10, 99, 0, last)));
                msg
            };

            let mut wrong_id = reply(91);
            wrong_id.metadata.id = req.metadata.id.wrapping_add(1);

            let mut wrong_q = reply(92);
            wrong_q.queries[0] = Query::query(fqdn("other.test."), RecordType::A);

            let mut trailing_no_tc = encode_msg(&reply(93));
            trailing_no_tc.push(0xFF);

            let mut tc_with_trailing = base_reply(req, ResponseCode::NoError);
            tc_with_trailing.metadata.truncation = true;
            let mut tc_with_trailing_wire = encode_msg(&tc_with_trailing);
            tc_with_trailing_wire.push(0xAA);

            // > 512 bytes triggers local NetStackError::DatagramTruncated; must NOT trigger TCP.
            let oversized = vec![0u8; 600];

            UdpAction::Burst {
                wrong_source: encode_msg(&reply(90)),
                replies: vec![
                    encode_msg(&wrong_id),
                    encode_msg(&wrong_q),
                    trailing_no_tc,
                    tc_with_trailing_wire,
                    oversized,
                    encode_msg(&reply(55)),
                ],
            }
        });
        let tcp_handler: TcpHandler = Arc::new(|_| TcpAction::PrematureEof(Vec::new()));
        let stats = spawn_dns_peer(peers, PEER_V4, udp_handler, Some(tcp_handler));

        let addrs = session
            .resolve("strict.test")
            .await
            .expect("resolve strict");
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 55))]);
        assert_eq!(
            stats.tcp_connections.load(Ordering::Relaxed),
            0,
            "trailing bytes with TC or local truncation must never trigger TCP"
        );
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_to_tcp_fallback_split_frames_and_eof() {
    timeout(LIMIT, async {
        let (_client, session, peers) =
            connect_mock(default_tunnel(vec![IpAddr::V4(PEER_V4)])).await;
        let udp_handler: UdpHandler = Arc::new(|req| {
            let mut rep = base_reply(req, ResponseCode::NoError);
            if req.queries[0].query_type() == RecordType::A {
                rep.metadata.truncation = true;
            } else {
                rep.add_authority(soa_record("test."));
            }
            UdpAction::Reply(encode_msg(&rep))
        });
        let tcp_handler: TcpHandler = Arc::new(|req| {
            let qname = req.queries[0].name().to_ascii();
            if qname == "eof.test." {
                return TcpAction::PrematureEof(vec![0, 40, 1, 2, 3]);
            }
            if qname == "tc-on-tcp.test." {
                let mut rep = base_reply(req, ResponseCode::NoError);
                rep.metadata.truncation = true;
                rep.add_answer(a_record("tc-on-tcp.test.", Ipv4Addr::new(10, 99, 0, 61)));
                let body = encode_msg(&rep);
                let mut frame = (body.len() as u16).to_be_bytes().to_vec();
                frame.extend_from_slice(&body);
                return TcpAction::ReplyChunks {
                    chunks: vec![frame],
                    keep_open: false,
                };
            }
            let mut rep = base_reply(req, ResponseCode::NoError);
            rep.add_answer(a_record("big.test.", Ipv4Addr::new(10, 99, 0, 60)));
            let body = encode_msg(&rep);
            let mut frame = (body.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(&body);
            // Split across 3 frames including inside the 2-byte length prefix.
            let c1 = frame[..1].to_vec();
            let c2 = frame[1..10].to_vec();
            let c3 = frame[10..].to_vec();
            TcpAction::ReplyChunks {
                chunks: vec![c1, c2, c3],
                keep_open: false,
            }
        });
        let stats = spawn_dns_peer(peers, PEER_V4, udp_handler, Some(tcp_handler));

        let addrs = session.resolve("big.test").await.expect("TCP fallback");
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 60))]);
        assert_eq!(stats.tcp_connections.load(Ordering::Relaxed), 1);

        assert!(matches!(
            session.resolve("eof.test").await,
            Err(Error::Dns(DnsError::Io(_)))
        ));
        assert!(matches!(
            session.resolve("tc-on-tcp.test").await,
            Err(Error::Dns(DnsError::Protocol(_)))
        ));
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cname_chains_followup_loops_conflicts_and_unrelated_records() {
    timeout(LIMIT, async {
        let (_client, session, peers) =
            connect_mock(default_tunnel(vec![IpAddr::V4(PEER_V4)])).await;
        let udp_handler: UdpHandler = Arc::new(|req| {
            let q = &req.queries[0];
            let mut rep = base_reply(req, ResponseCode::NoError);
            if q.query_type() == RecordType::AAAA {
                rep.add_authority(soa_record("test."));
                return UdpAction::Reply(encode_msg(&rep));
            }
            match q.name().to_ascii().as_str() {
                "inline.test." => {
                    rep.add_answer(a_record("unrelated.test.", Ipv4Addr::new(10, 99, 0, 250)));
                    rep.add_answer(cname_record("inline.test.", "mid.test."));
                    rep.add_answer(cname_record("mid.test.", "final.test."));
                    rep.add_answer(a_record("final.test.", Ipv4Addr::new(10, 99, 0, 42)));
                }
                "followup.test." => {
                    rep.add_answer(cname_record("followup.test.", "target.test."));
                }
                "target.test." => {
                    rep.add_answer(a_record("target.test.", Ipv4Addr::new(10, 99, 0, 43)));
                }
                "loop.test." => {
                    rep.add_answer(cname_record("loop.test.", "loop2.test."));
                    rep.add_answer(cname_record("loop2.test.", "loop.test."));
                }
                "conflict.test." => {
                    rep.add_answer(cname_record("conflict.test.", "other.test."));
                    rep.add_answer(a_record("conflict.test.", Ipv4Addr::new(10, 99, 0, 44)));
                }
                "opposite-family.test." => {
                    rep.add_answer(cname_record("opposite-family.test.", "target.test."));
                    rep.add_answer(aaaa_record("opposite-family.test.", Ipv6Addr::LOCALHOST));
                    rep.add_answer(a_record("target.test.", Ipv4Addr::new(10, 99, 0, 43)));
                }
                "double-cname.test." => {
                    rep.add_answer(cname_record("double-cname.test.", "a.test."));
                    rep.add_answer(cname_record("double-cname.test.", "b.test."));
                }
                _ => {
                    rep.metadata.response_code = ResponseCode::NXDomain;
                }
            }
            UdpAction::Reply(encode_msg(&rep))
        });
        let _stats = spawn_dns_peer(peers, PEER_V4, udp_handler, None);

        assert_eq!(
            session.resolve("inline.test").await.expect("inline cname"),
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 42))]
        );
        assert_eq!(
            session
                .resolve("followup.test")
                .await
                .expect("followup cname"),
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 43))]
        );
        assert!(matches!(
            session.resolve("loop.test").await,
            Err(Error::Dns(DnsError::Protocol(_)))
        ));
        assert!(matches!(
            session.resolve("conflict.test").await,
            Err(Error::Dns(DnsError::Protocol(_)))
        ));
        assert!(matches!(
            session.resolve("opposite-family.test").await,
            Err(Error::Dns(DnsError::Protocol(_)))
        ));
        assert!(matches!(
            session.resolve("double-cname.test").await,
            Err(Error::Dns(DnsError::Protocol(_)))
        ));
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_fallback_consumes_the_same_wire_question_budget_as_udp() {
    timeout(LIMIT, async {
        let (_client, session, peers) =
            connect_mock(default_tunnel(vec![IpAddr::V4(PEER_V4)])).await;
        let udp_handler: UdpHandler = Arc::new(|req| {
            let q = &req.queries[0];
            let mut rep = base_reply(req, ResponseCode::NoError);
            if q.query_type() == RecordType::AAAA {
                rep.add_authority(soa_record("test."));
            } else if q.name().to_ascii() == "0.budget.test." {
                rep.add_answer(cname_record("0.budget.test.", "1.budget.test."));
            } else {
                rep.metadata.truncation = true;
            }
            UdpAction::Reply(encode_msg(&rep))
        });
        let tcp_handler: TcpHandler = Arc::new(|req| {
            let name = req.queries[0].name().to_ascii();
            let step: u8 = name.strip_suffix(".budget.test.").unwrap().parse().unwrap();
            let mut rep = base_reply(req, ResponseCode::NoError);
            if step == 8 {
                rep.add_answer(a_record(&name, Ipv4Addr::new(10, 99, 0, 8)));
            } else {
                rep.add_answer(cname_record(&name, &format!("{}.budget.test.", step + 1)));
            }
            let body = encode_msg(&rep);
            let mut frame = (body.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(&body);
            TcpAction::ReplyChunks {
                chunks: vec![frame],
                keep_open: false,
            }
        });
        let stats = spawn_dns_peer(peers, PEER_V4, udp_handler, Some(tcp_handler));

        // One UDP-only hop plus seven UDP/TCP pairs costs 15 questions. The last
        // UDP query is allowed, but its TCP fallback would be the 17th A question.
        assert!(matches!(
            session.resolve("0.budget.test").await,
            Err(Error::Dns(DnsError::Protocol(message))) if message.contains("question attempt budget")
        ));
        assert_eq!(stats.udp_queries.load(Ordering::Relaxed), 10); // nine A, one AAAA
        assert_eq!(stats.tcp_connections.load(Ordering::Relaxed), 7);
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rcode_classification_referral_and_failover() {
    timeout(LIMIT, async {
        // Two DNS servers on the same subnet served by one multi-IP router in-process.
        let dns1 = Ipv4Addr::new(10, 0, 0, 1);
        let dns2 = Ipv4Addr::new(10, 0, 0, 3);
        let (_client, session, mut peers) =
            connect_mock(default_tunnel(vec![IpAddr::V4(dns1), IpAddr::V4(dns2)])).await;

        // Route packets between client and two separate peer stacks by destination IP.
        tokio::spawn(async move {
            let Some(mut ep) = peers.rx.recv().await else {
                return;
            };
            let (p1_tx, mut p1_rx) = tokio::sync::mpsc::channel(64);
            let (p1_in_tx, p1_in_rx) = tokio::sync::mpsc::channel(64);
            let (p2_tx, mut p2_rx) = tokio::sync::mpsc::channel(64);
            let (p2_in_tx, p2_in_rx) = tokio::sync::mpsc::channel(64);

            let s1 = NetStack::spawn(
                NetStackConfig::from_tunnel(&TunnelConfig {
                    addresses: vec!["10.0.0.1/24".parse().unwrap()],
                    dns: Vec::new(),
                    mtu: 1420,
                    routes: Vec::new(),
                }),
                NetstackPackets {
                    tx: p1_tx,
                    rx: p1_in_rx,
                },
            )
            .expect("spawn dns1");
            let s2 = NetStack::spawn(
                NetStackConfig::from_tunnel(&TunnelConfig {
                    addresses: vec!["10.0.0.3/24".parse().unwrap()],
                    dns: Vec::new(),
                    mtu: 1420,
                    routes: Vec::new(),
                }),
                NetstackPackets {
                    tx: p2_tx,
                    rx: p2_in_rx,
                },
            )
            .expect("spawn dns2");

            let u1 = s1.udp_bind(SocketAddr::from((dns1, 53))).expect("u1");
            let u2 = s2.udp_bind(SocketAddr::from((dns2, 53))).expect("u2");

            // Server 1: returns SERVFAIL-with-answer, referral, NXDOMAIN-with-answer, NODATA.
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, src)) = u1.recv_from(&mut buf).await {
                    let req = decode_query(&buf[..n]);
                    let q = &req.queries[0];
                    let mut rep = base_reply(&req, ResponseCode::NoError);
                    match q.name().to_ascii().as_str() {
                        "servfail-answer.test." => {
                            rep.metadata.response_code = ResponseCode::ServFail;
                            // Malicious/broken answer attached to SERVFAIL must be ignored!
                            rep.add_answer(a_record(
                                "servfail-answer.test.",
                                Ipv4Addr::new(10, 99, 0, 200),
                            ));
                        }
                        "referral.test." => {
                            rep.metadata.recursion_available = false;
                            rep.add_authority(ns_record("referral.test.", "ns1.other.test."));
                        }
                        "nxdomain-answer.test." => {
                            rep.metadata.response_code = ResponseCode::NXDomain;
                            // Answer attached to NXDOMAIN must be ignored!
                            rep.add_answer(a_record(
                                "nxdomain-answer.test.",
                                Ipv4Addr::new(10, 99, 0, 201),
                            ));
                        }
                        "nodata.test." => {
                            rep.add_authority(soa_record("test."));
                        }
                        _ => {}
                    }
                    let _ = u1.send_to(&encode_msg(&rep), src).await;
                }
            });

            // Server 2: succeeds for failover targets at the original name.
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, src)) = u2.recv_from(&mut buf).await {
                    let req = decode_query(&buf[..n]);
                    let q = &req.queries[0];
                    let mut rep = base_reply(&req, ResponseCode::NoError);
                    if q.query_type() == RecordType::A {
                        match q.name().to_ascii().as_str() {
                            "servfail-answer.test." => {
                                rep.add_answer(a_record(
                                    "servfail-answer.test.",
                                    Ipv4Addr::new(10, 99, 0, 81),
                                ));
                            }
                            "referral.test." => {
                                rep.add_answer(a_record(
                                    "referral.test.",
                                    Ipv4Addr::new(10, 99, 0, 82),
                                ));
                            }
                            _ => {
                                rep.add_authority(soa_record("test."));
                            }
                        }
                    } else {
                        rep.add_authority(soa_record("test."));
                    }
                    let _ = u2.send_to(&encode_msg(&rep), src).await;
                }
            });

            let to_client1 = ep.to_netstack.clone();
            tokio::spawn(async move {
                while let Some(pkt) = p1_rx.recv().await {
                    let _ = to_client1.send(pkt).await;
                }
            });
            let to_client2 = ep.to_netstack.clone();
            tokio::spawn(async move {
                while let Some(pkt) = p2_rx.recv().await {
                    let _ = to_client2.send(pkt).await;
                }
            });

            while let Some(pkt) = ep.from_netstack.recv().await {
                if pkt.len() >= 20 {
                    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                    if dst == dns1 {
                        let _ = p1_in_tx.send(pkt).await;
                    } else if dst == dns2 {
                        let _ = p2_in_tx.send(pkt).await;
                    }
                }
            }
            drop((s1, s2));
        });

        // SERVFAIL with answer fails over to dns2 (does NOT return 10.99.0.200).
        assert_eq!(
            session
                .resolve("servfail-answer.test")
                .await
                .expect("failover after servfail"),
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 81))]
        );
        // Referral fails over to dns2.
        assert_eq!(
            session
                .resolve("referral.test")
                .await
                .expect("failover after referral"),
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 82))]
        );
        // NXDOMAIN with answer returns NotFound (does NOT yield attached answer).
        assert!(matches!(
            session.resolve("nxdomain-answer.test").await,
            Err(Error::Dns(DnsError::NotFound(_)))
        ));
        // Terminal NODATA returns NoRecords.
        assert!(matches!(
            session.resolve("nodata.test").await,
            Err(Error::Dns(DnsError::NoRecords(_)))
        ));

        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserves_a_when_aaaa_burns_overall_deadline() {
    timeout(LIMIT, async {
        // 6 eligible servers: server 1 answers A immediately and drops AAAA; servers 2..6 drop all,
        // so AAAA burns the entire 5 s overall deadline while A's completed result must be preserved.
        let servers: Vec<IpAddr> = (1u8..=6)
            .map(|last| IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
            .filter(|ip| *ip != IpAddr::V4(CLIENT_V4))
            .collect();
        // Add one more so we have 6 servers * 1 s > 5 s overall deadline.
        let mut servers = servers;
        servers.push(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)));
        assert_eq!(servers.len(), 6);

        let (_client, session, peers) = connect_mock(default_tunnel(servers)).await;
        let udp_handler: UdpHandler = Arc::new(|req| {
            let q = &req.queries[0];
            if q.query_type() == RecordType::A {
                let mut rep = base_reply(req, ResponseCode::NoError);
                rep.add_answer(a_record("slow-v6.test.", Ipv4Addr::new(10, 99, 0, 77)));
                UdpAction::Reply(encode_msg(&rep))
            } else {
                UdpAction::Drop
            }
        });
        let _stats = spawn_dns_peer(peers, PEER_V4, udp_handler, None);

        let started = Instant::now();
        let addrs = session
            .resolve("slow-v6.test")
            .await
            .expect("must preserve completed A result at deadline");
        let elapsed = started.elapsed();
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 77))]);
        assert!(
            elapsed >= Duration::from_secs(4) && elapsed <= Duration::from_secs(7),
            "expected ~5 s overall deadline, took {elapsed:?}"
        );
        session.disconnect().await.expect("disconnect");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oneshot_tcp_releases_admission_on_keepopen_and_repeated_cancel() {
    timeout(LIMIT, async {
        // Part 1: Peer answers TCP DNS and leaves every TCP connection open (no FIN).
        // Verify repeated fallbacks release admission cleanly without exhausting sockets.
        let (_client, session, peers) =
            connect_mock(default_tunnel(vec![IpAddr::V4(PEER_V4)])).await;
        let udp_handler: UdpHandler = Arc::new(|req| {
            let mut rep = base_reply(req, ResponseCode::NoError);
            if req.queries[0].query_type() == RecordType::A {
                rep.metadata.truncation = true;
            } else {
                rep.add_authority(soa_record("test."));
            }
            UdpAction::Reply(encode_msg(&rep))
        });
        let tcp_handler: TcpHandler = Arc::new(|req| {
            let mut rep = base_reply(req, ResponseCode::NoError);
            rep.add_answer(a_record("keepopen.test.", Ipv4Addr::new(10, 99, 0, 91)));
            let body = encode_msg(&rep);
            let mut frame = (body.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(&body);
            TcpAction::ReplyChunks {
                chunks: vec![frame],
                keep_open: true,
            }
        });
        let stats = spawn_dns_peer(peers, PEER_V4, udp_handler, Some(tcp_handler));

        for _ in 0..12 {
            let addrs = session
                .resolve("keepopen.test")
                .await
                .expect("keepopen tcp fallback");
            assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 91))]);
        }
        assert_eq!(stats.tcp_connections.load(Ordering::Relaxed), 12);
        assert_eq!(stats.kept_open.lock().expect("lock").len(), 12);
        session.disconnect().await.expect("disconnect");

        // Part 2: Tight max_sockets = 2 on NetStack directly: 20 back-to-back cancelled
        // one-shot TCP handshakes + 10 successful keep-open exchanges never hit TooManySockets.
        let (a_tx, mut b_rx) = tokio::sync::mpsc::channel(DEFAULT_PACKET_CAPACITY);
        let (b_tx, a_rx) = tokio::sync::mpsc::channel(DEFAULT_PACKET_CAPACITY);
        let (b_out_tx, mut b_out_rx) = tokio::sync::mpsc::channel(DEFAULT_PACKET_CAPACITY);
        let (b_in_tx, b_in_rx) = tokio::sync::mpsc::channel(DEFAULT_PACKET_CAPACITY);

        let drop_syn = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let drop_syn_fwd = Arc::clone(&drop_syn);
        tokio::spawn(async move {
            while let Some(pkt) = b_rx.recv().await {
                if !drop_syn_fwd.load(Ordering::Relaxed) {
                    let _ = b_in_tx.send(pkt).await;
                }
            }
        });
        tokio::spawn(async move {
            while let Some(pkt) = b_out_rx.recv().await {
                let _ = b_tx.send(pkt).await;
            }
        });

        let mut client_cfg = NetStackConfig::from_tunnel(&default_tunnel(Vec::new()));
        client_cfg.max_sockets = 2;
        client_cfg.connect_timeout = Duration::from_secs(5);
        let client_stack = NetStack::spawn(client_cfg, NetstackPackets { tx: a_tx, rx: a_rx })
            .expect("spawn tight client stack");

        let peer_stack = NetStack::spawn(
            NetStackConfig::from_tunnel(&TunnelConfig {
                addresses: vec!["10.0.0.1/24".parse().unwrap()],
                dns: Vec::new(),
                mtu: 1420,
                routes: Vec::new(),
            }),
            NetstackPackets {
                tx: b_out_tx,
                rx: b_in_rx,
            },
        )
        .expect("spawn peer stack");
        let mut listener = peer_stack.tcp_listen(53).await.expect("listen 53");
        let kept_server_streams: Arc<Mutex<Vec<vpn_netstack::TcpStream>>> = Arc::default();
        let kept_bg = Arc::clone(&kept_server_streams);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let kept_bg = Arc::clone(&kept_bg);
                tokio::spawn(async move {
                    let mut b = [0u8; 4];
                    if s.read_exact(&mut b).await.is_ok() {
                        let _ = s.write_all(&b).await;
                        // Intentionally keep peer socket open (no FIN).
                        kept_bg.lock().expect("lock").push(s);
                    }
                });
            }
        });

        // 20 cancelled mid-handshake one-shot attempts with max_sockets = 2.
        let target = SocketAddr::from((PEER_V4, 53));
        for _ in 0..20 {
            let timed = timeout(
                Duration::from_millis(15),
                client_stack.tcp_connect_oneshot(target),
            )
            .await;
            assert!(timed.is_err(), "SYN should be dropped while blackholed");
        }

        // Now allow traffic through; 10 keep-open one-shot exchanges must all succeed on max_sockets=2.
        drop_syn.store(false, Ordering::Relaxed);
        let mut seen_ports = HashMap::<u16, usize>::new();
        for i in 0..10u32 {
            let mut stream = client_stack
                .tcp_connect_oneshot(target)
                .await
                .expect("oneshot connect must not hit TooManySockets");
            stream.write_all(&i.to_be_bytes()).await.expect("write");
            let mut reply = [0u8; 4];
            stream.read_exact(&mut reply).await.expect("read");
            assert_eq!(reply, i.to_be_bytes());
            *seen_ports.entry(stream.peer_addr().port()).or_default() += 1;
            drop(stream);
        }
        assert_eq!(seen_ports.get(&53), Some(&10));
        client_stack.shutdown().await;
        peer_stack.shutdown().await;
    })
    .await
    .expect("test timed out");
}

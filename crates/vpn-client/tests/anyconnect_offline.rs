//! Mode A through a local TLS peer and a second userspace IP stack.
//! The only OS socket is the loopback connection; all credentials are synthetic.
#![cfg(feature = "anyconnect")]

use hickory_proto::op::{Message, MessageType, OpCode};
use hickory_proto::rr::{
    RData, Record, RecordType,
    rdata::{A, AAAA},
};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::{ServerConfig, pki_types::PrivateKeyDer, version};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use vpn_client::{
    AnyConnectConfig, ConnectConfig, ConnectOptions, Direction, Error, ProtocolKind, SessionEvent,
    TunnelConfig, VpnClient,
};
use vpn_core::{EnginePackets, VpnError, packet_channel};
use vpn_netstack::{NetStack, NetStackConfig};

const HOST: &str = "cstp.test";
const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const EXCLUDED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 70);
const PEER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
const DUAL_REPLY: &[u8] = b"HTTP/1.1 200 CONNECTED\r\n\
    X-CSTP-Version: 1\r\nX-CSTP-Address: 192.0.2.14\r\n\
    X-CSTP-Netmask: 255.255.255.0\r\nX-CSTP-MTU: 1395\r\n\
    X-CSTP-Split-Include: 192.0.2.0/255.255.255.0\r\n\
    X-CSTP-Address-IP6: 2001:db8:1::e/64\r\n\
    X-CSTP-Split-Include-IP6: 2001:db8:1::/64\r\n\
    X-CSTP-Split-Exclude-IP6: 2001:db8:1::46/128\r\n\
    X-CSTP-DNS-IP6: 2001:db8:1::1\r\n\
    X-CSTP-DNS: 2001:db8:1::46\r\n\
    X-CSTP-DNS: 2001:db8:1::c8\r\n\r\n";
const REPLY: &[u8] = b"HTTP/1.1 200 CONNECTED\r\n\
    X-CSTP-Version: 1\r\nX-CSTP-Address: 192.0.2.14\r\n\
    X-CSTP-Netmask: 255.255.255.0\r\nX-CSTP-DNS: 192.0.2.1\r\n\
    X-CSTP-DNS: 198.51.100.53\r\nX-CSTP-MTU: 1395\r\n\
    X-CSTP-Split-Include: 192.0.2.0/255.255.255.0\r\n\
    X-CSTP-Split-Exclude: 192.0.2.70/255.255.255.255\r\n\r\n";
#[expect(deprecated, reason = "use the same ring provider as the client")]
fn fixture() -> (Vec<u8>, TlsAcceptor) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let signer = KeyPair::generate().unwrap();
    let root = ca.self_signed(&signer).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![HOST.to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &Issuer::new(ca, signer))
        .unwrap();
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
            )
            .unwrap();
    (root.der().to_vec(), TlsAcceptor::from(Arc::new(config)))
}

fn config(addr: SocketAddr, ca: Vec<u8>, route: &str) -> ConnectConfig {
    ConnectConfig::AnyConnect(
        AnyConnectConfig::new(
            addr,
            HOST,
            ca,
            b"synthetic-cookie".to_vec(),
            vec![route.parse().unwrap()],
        )
        .unwrap(),
    )
}

async fn accept(listener: TcpListener, acceptor: TlsAcceptor, dual: bool) -> TlsStream<TcpStream> {
    accept_cookie(
        &listener,
        &acceptor,
        dual,
        "synthetic-cookie",
        if dual { DUAL_REPLY } else { REPLY },
    )
    .await
}

async fn accept_cookie(
    listener: &TcpListener,
    acceptor: &TlsAcceptor,
    dual: bool,
    cookie: &str,
    reply: &[u8],
) -> TlsStream<TcpStream> {
    let (io, _) = listener.accept().await.unwrap();
    let mut tls = acceptor.accept(io).await.unwrap();
    assert_eq!(tls.get_ref().1.server_name(), Some(HOST));
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 8192);
        head.push(tls.read_u8().await.unwrap());
    }
    let request = std::str::from_utf8(&head).unwrap();
    assert!(request.starts_with("CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\n"));
    assert!(
        request
            .lines()
            .any(|s| s == format!("Cookie: webvpn={cookie}"))
    );
    assert!(request.lines().any(|s| s == "X-CSTP-Base-MTU: 1406"));
    let family = if dual { "IPv6,IPv4" } else { "IPv4" };
    assert!(
        request
            .lines()
            .any(|s| s == format!("X-CSTP-Address-Type: {family}"))
    );
    assert_eq!(
        request
            .lines()
            .any(|s| s == "X-CSTP-Full-IPv6-Capability: true"),
        dual
    );
    tls.write_all(reply).await.unwrap();
    tls.flush().await.unwrap();
    tls
}

async fn bridge(mut tls: TlsStream<TcpStream>, mut engine: EnginePackets) {
    tls.write_all(b"STF\x01\0\x02\x03\0ok").await.unwrap();
    tls.flush().await.unwrap();
    let (mut read, mut write) = tokio::io::split(tls);
    let ingress = async {
        let mut probed = false;
        loop {
            let mut head = [0; 8];
            read.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..4], b"STF\x01");
            assert_eq!(head[7], 0);
            let len = usize::from(u16::from_be_bytes([head[4], head[5]]));
            assert!(len <= 1395);
            let mut data = vec![0; len];
            read.read_exact(&mut data).await.unwrap();
            match head[6] {
                0 => {
                    // Check both endpoints on the decrypted wire independently of
                    // the client codec. Neither excluded nor out-of-policy packets
                    // may reach the peer.
                    match data[0] >> 4 {
                        4 => {
                            assert_eq!(&data[12..16], &[192, 0, 2, 14]);
                            assert_eq!(&data[16..20], &PEER.octets());
                        }
                        6 => {
                            let local = "2001:db8:1::e".parse::<Ipv6Addr>().unwrap();
                            assert_eq!(&data[8..24], &local.octets());
                            assert_eq!(&data[24..40], &PEER6.octets());
                        }
                        _ => panic!("unexpected family"),
                    }
                    engine.to_netstack.send(data.into()).await.unwrap();
                }
                4 => {
                    assert_eq!(data, b"ok");
                    probed = true;
                }
                5 => {
                    assert!(probed);
                    assert_eq!(data, [0xb0]);
                    break;
                }
                _ => panic!("unexpected CSTP record"),
            }
        }
    };
    let egress = async {
        while let Some(ip) = engine.from_netstack.recv().await {
            let len = u16::try_from(ip.len()).unwrap().to_be_bytes();
            write
                .write_all(&[b'S', b'T', b'F', 1, len[0], len[1], 0, 0])
                .await
                .unwrap();
            write.write_all(&ip).await.unwrap();
            write.flush().await.unwrap();
        }
    };
    tokio::select! {
        () = ingress => {},
        () = egress => panic!("peer stack closed before disconnect"),
    }
}

fn reply(query: &[u8], answer: IpAddr) -> Vec<u8> {
    let request = Message::read(&mut BinDecoder::new(query)).unwrap();
    let q = &request.queries[0];
    assert_eq!(q.name().to_ascii().to_lowercase(), "echo.test.");
    let mut response = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
    response.metadata.recursion_desired = true;
    response.metadata.recursion_available = true;
    response.add_query(q.clone());
    let data = match (q.query_type(), answer) {
        (RecordType::A, IpAddr::V4(ip)) => Some(RData::A(A(ip))),
        (RecordType::AAAA, IpAddr::V6(ip)) => Some(RData::AAAA(AAAA(ip))),
        _ => None,
    };
    if let Some(data) = data {
        response.add_answer(Record::from_rdata(q.name().clone(), 60, data));
    }
    let mut out = Vec::new();
    response.emit(&mut BinEncoder::new(&mut out)).unwrap();
    out
}

async fn peer(listener: TcpListener, acceptor: TlsAcceptor, answer: IpAddr) {
    let dual = answer.is_ipv6();
    let mut addresses = vec!["192.0.2.1/24".parse().unwrap()];
    if dual {
        addresses.push("2001:db8:1::1/64".parse().unwrap());
    }
    let (packets, engine) = packet_channel(64);
    let stack = NetStack::spawn(
        NetStackConfig::from_tunnel(&TunnelConfig {
            addresses,
            routes: vec![],
            dns: vec![],
            mtu: 1395,
        }),
        packets,
    )
    .unwrap();
    let mut tcp = stack.tcp_listen(7).await.unwrap();
    let udp = stack.udp_bind((PEER, 7).into()).unwrap();
    let dns_server = if dual {
        IpAddr::V6(PEER6)
    } else {
        IpAddr::V4(PEER)
    };
    let dns = stack.udp_bind((dns_server, 53).into()).unwrap();
    let tls = accept(listener, acceptor, dual).await;
    let echo_tcp = async {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let mut buf = [0; 4];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
        stream.flush().await.unwrap();
        std::future::pending::<()>().await;
    };
    let echo_udp = async {
        let mut buf = [0; 256];
        loop {
            let (n, source) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&buf[..n], source).await.unwrap();
        }
    };
    let echo_udp6 = async {
        if !dual {
            std::future::pending::<()>().await;
        }
        let udp6 = stack.udp_bind((PEER6, 7).into()).unwrap();
        let mut buf = [0; 256];
        loop {
            let (n, source) = udp6.recv_from(&mut buf).await.unwrap();
            udp6.send_to(&buf[..n], source).await.unwrap();
        }
    };
    let resolve = async {
        let mut buf = [0; 1024];
        loop {
            let (n, source) = dns.recv_from(&mut buf).await.unwrap();
            dns.send_to(&reply(&buf[..n], answer), source)
                .await
                .unwrap();
        }
    };
    tokio::select! {
        ()=bridge(tls,engine)=>{},
        ()=echo_tcp=>unreachable!(),
        ()=echo_udp=>unreachable!(),
        ()=echo_udp6=>unreachable!(),
        ()=resolve=>unreachable!(),
    }
}

#[tokio::test]
async fn userspace_tcp_udp_dns_and_route_filter_over_verified_tls() {
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = config(listener.local_addr().unwrap(), ca, "192.0.2.0/25");
    let client = VpnClient::new();
    assert!(!format!("{config:?}").contains("synthetic-cookie"));
    assert!(!config.supports_rebinding());
    assert!(!config.needs_prompter());
    let exercise = async {
        let mut session = client
            .connect(config, ConnectOptions::default())
            .await
            .unwrap();
        let cap = session.capabilities();
        assert_eq!(cap.protocol, ProtocolKind::AnyConnect);
        assert!(cap.ipv4 && cap.ipv6 && !cap.interactive_auth);
        let tunnel = session.tunnel_config();
        assert_eq!(tunnel.mtu, 1395);
        assert_eq!(tunnel.dns, [IpAddr::V4(PEER)]);
        assert_eq!(
            tunnel.addresses[0].addr(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 14))
        );
        let mut events = session.take_events().unwrap();
        assert_eq!(
            session.resolve("echo.test").await.unwrap(),
            [IpAddr::V4(PEER)]
        );
        let target = SocketAddr::from((PEER, 7));
        let mut tcp = session.tcp_connect(target).await.unwrap();
        tcp.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        tcp.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        let udp = session.udp_bind("0.0.0.0:0".parse().unwrap()).unwrap();
        udp.send_to(b"body", target).await.unwrap();
        assert_eq!(udp.recv_from(&mut buf).await.unwrap(), (4, target));
        assert_eq!(&buf, b"body");
        for blocked in [EXCLUDED, Ipv4Addr::new(192, 0, 2, 200)] {
            udp.send_to(b"no", (blocked, 7).into()).await.unwrap();
            loop {
                if matches!(
                    events.recv().await.unwrap(),
                    SessionEvent::PacketsDropped {
                        direction: Direction::Outbound,
                        count: 1
                    }
                ) {
                    break;
                }
            }
        }
        // A burst is one count, not one event for each packet.
        for _ in 0..200 {
            udp.send_to(b"no", (EXCLUDED, 7).into()).await.unwrap();
        }
        let (mut reports, mut total) = (0, 0);
        while total < 200 {
            if let SessionEvent::PacketsDropped { count, .. } = events.recv().await.unwrap() {
                (reports, total) = (reports + 1, total + count);
            }
        }
        assert!(reports <= 3, "{reports} events for {total} packets");
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(15), async {
        tokio::join!(exercise, peer(listener, acceptor, PEER.into()))
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn disjoint_routes_close_without_a_session_and_rebind_is_refused() {
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = VpnClient::new();
    let exercise = async {
        assert!(matches!(
            client
                .connect_rebinding(
                    config(addr, ca.clone(), "192.0.2.0/25"),
                    ConnectOptions::default()
                )
                .await,
            Err(Error::Vpn(VpnError::Unsupported(_)))
        ));
        assert!(matches!(
            client
                .connect(
                    config(addr, ca, "198.51.100.0/24"),
                    ConnectOptions::default()
                )
                .await,
            Err(Error::Vpn(VpnError::Rejected(_)))
        ));
        assert!(client.sessions().is_empty());
    };
    let peer = async {
        let mut tls = accept(listener, acceptor, false).await;
        let mut bye = [0; 9];
        tls.read_exact(&mut bye).await.unwrap();
        assert_eq!(&bye, b"STF\x01\0\x01\x05\0\xb0");
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(exercise, peer)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn overlapping_sessions_isolate_dns_and_udp_across_disconnect() {
    let (ca_a, tls_a) = fixture();
    let (ca_b, tls_b) = fixture();
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg_a = config(a.local_addr().unwrap(), ca_a, "192.0.2.0/25");
    let cfg_b = config(b.local_addr().unwrap(), ca_b, "192.0.2.0/25");
    let answer_a = Ipv4Addr::new(192, 0, 2, 11);
    let answer_b = Ipv4Addr::new(192, 0, 2, 12);
    let exercise = async {
        let client = VpnClient::new();
        let (left, right) = tokio::try_join!(
            client.connect(cfg_a, ConnectOptions::default()),
            client.connect(cfg_b, ConnectOptions::default())
        )
        .unwrap();
        assert_ne!(left.id(), right.id());
        assert_eq!(client.sessions().len(), 2);

        // Same inner address, DNS server, name and route; different private answers.
        let (one, two) =
            tokio::try_join!(left.resolve("echo.test"), right.resolve("echo.test")).unwrap();
        assert_eq!(one, [IpAddr::V4(answer_a)]);
        assert_eq!(two, [IpAddr::V4(answer_b)]);

        let local = "0.0.0.0:32768".parse().unwrap();
        let (first, second) = (
            left.udp_bind(local).unwrap(),
            right.udp_bind(local).unwrap(),
        );
        assert_eq!(first.local_addr(), second.local_addr());
        let target = SocketAddr::from((PEER, 7));
        tokio::try_join!(
            first.send_to(b"left", target),
            second.send_to(b"right", target)
        )
        .unwrap();
        let mut buf = [0; 32];
        assert_eq!(second.recv_from(&mut buf).await.unwrap(), (5, target));
        assert_eq!(&buf[..5], b"right");
        assert_eq!(first.recv_from(&mut buf).await.unwrap(), (4, target));
        assert_eq!(&buf[..4], b"left");

        left.disconnect().await.unwrap();
        assert_eq!(client.sessions(), [right.id()]);
        second.send_to(b"survives", target).await.unwrap();
        assert_eq!(second.recv_from(&mut buf).await.unwrap(), (8, target));
        assert_eq!(&buf[..8], b"survives");
        right.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(15), async {
        tokio::join!(
            exercise,
            peer(a, tls_a, answer_a.into()),
            peer(b, tls_b, answer_b.into())
        )
    })
    .await
    .unwrap();
}

fn dual_config(addr: SocketAddr, ca: Vec<u8>, route: &str) -> ConnectConfig {
    let ConnectConfig::AnyConnect(cfg) = config(addr, ca, "192.0.2.0/25") else {
        unreachable!()
    };
    ConnectConfig::AnyConnect(cfg.with_ipv6_routes(vec![route.parse().unwrap()]).unwrap())
}

#[tokio::test]
async fn dual_stack_ipv6_tcp_dns_and_same_port_udp_enforce_split_policy() {
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = dual_config(listener.local_addr().unwrap(), ca, "2001:db8:1::/121");
    let exercise = async {
        let client = VpnClient::new();
        let mut session = client
            .connect(config, ConnectOptions::default())
            .await
            .unwrap();
        let tunnel = session.tunnel_config();
        assert_eq!(tunnel.addresses.len(), 2);
        assert_eq!(tunnel.addresses[1].to_string(), "2001:db8:1::e/64");
        assert_eq!(tunnel.dns, [IpAddr::V6(PEER6)]);
        let mut events = session.take_events().unwrap();
        assert_eq!(
            session.resolve("echo.test").await.unwrap(),
            [IpAddr::V6(PEER6)]
        );

        let six = SocketAddr::from((PEER6, 7));
        let four = SocketAddr::from((PEER, 7));
        let mut tcp = session.tcp_connect(six).await.unwrap();
        tcp.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        tcp.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        let v4 = session.udp_bind("0.0.0.0:32768".parse().unwrap()).unwrap();
        let v6 = session.udp_bind("[::]:32768".parse().unwrap()).unwrap();
        tokio::try_join!(v4.send_to(b"four", four), v6.send_to(b"six!", six)).unwrap();
        assert_eq!(v6.recv_from(&mut buf).await.unwrap(), (4, six));
        assert_eq!(&buf, b"six!");
        assert_eq!(v4.recv_from(&mut buf).await.unwrap(), (4, four));
        assert_eq!(&buf, b"four");

        for blocked in ["[2001:db8:1::46]:7", "[2001:db8:1::c8]:7"] {
            v6.send_to(b"no", blocked.parse().unwrap()).await.unwrap();
            loop {
                if matches!(
                    events.recv().await.unwrap(),
                    SessionEvent::PacketsDropped {
                        direction: Direction::Outbound,
                        count: 1
                    }
                ) {
                    break;
                }
            }
        }
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(15), async {
        tokio::join!(exercise, peer(listener, acceptor, PEER6.into()))
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn disjoint_ipv6_policy_cannot_downgrade_to_ipv4_only() {
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = dual_config(listener.local_addr().unwrap(), ca, "2001:db8:2::/64");
    let exercise = async {
        let client = VpnClient::new();
        assert!(matches!(
            client.connect(config, ConnectOptions::default()).await,
            Err(Error::Vpn(VpnError::Rejected(_)))
        ));
        assert!(client.sessions().is_empty());
    };
    let server = async {
        let mut tls = accept(listener, acceptor, true).await;
        let mut bye = [0; 9];
        tls.read_exact(&mut bye).await.unwrap();
        assert_eq!(&bye, b"STF\x01\0\x01\x05\0\xb0");
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(exercise, server)
    })
    .await
    .unwrap();
}

#[cfg(unix)]
fn profile_dir(text: &str) -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.toml");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn profile_refuses_credentials_origin_changes_and_invalid_policy() {
    use std::os::unix::fs::PermissionsExt;
    let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let (ca, _) = fixture();
    let base = r#"protocol = "anyconnect"
[anyconnect]
endpoint = "127.0.0.1:8443"
server_name = "cstp.test"
allowed_routes = ["192.0.2.0/25"]
"#;
    let load = |dir: &std::path::Path, name: &str| {
        vpn_client::Profile::load_anyconnect(
            dir,
            name,
            addr,
            HOST,
            ca.clone(),
            b"ephemeral-marker".to_vec(),
        )
    };
    let dir = profile_dir(base);
    let config = load(dir.path(), "local").unwrap();
    assert!(!format!("{config:?}").contains("ephemeral-marker"));
    assert!(load(dir.path(), "../local").is_err());
    std::fs::set_permissions(
        dir.path().join("local.toml"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert!(load(dir.path(), "local").is_err());

    for refused in [
        base.replace("\"anyconnect\"", "\"unknown\""),
        base.replace("8443", "443"),
        base.replace("127.0.0.1", "127.0.0.2"),
        base.replace("cstp.test", "other.test"),
        base.replace("192.0.2.0/25", "0.0.0.0/0"),
        base.replace("192.0.2.0/25", "192.0.2.1/25"),
        format!("{base}allowed_ipv6_routes = []"),
        format!("{base}allowed_ipv6_routes = [\"::/0\"]"),
        format!("{base}cookie = \"inline-marker\""),
        format!("{base}cookie_file = \"inline-marker\""),
        format!("{base}ca_file = \"inline-marker\""),
        format!("password = \"inline-marker\"\n{base}"),
    ] {
        let dir = profile_dir(&refused);
        let error = load(dir.path(), "local").unwrap_err();
        let display = format!("{error:?} {error}");
        assert!(!display.contains("inline-marker") && !display.contains("ephemeral-marker"));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn nonsecret_profile_dual_stack_uses_authorized_origin_and_routes() {
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = profile_dir(&format!(
        r#"protocol = "anyconnect"
[anyconnect]
endpoint = "{addr}"
server_name = "{HOST}"
allowed_routes = ["192.0.2.1/32"]
allowed_ipv6_routes = ["2001:db8:1::1/128"]
"#
    ));
    let cfg = vpn_client::Profile::load_anyconnect(
        dir.path(),
        "local",
        addr,
        HOST,
        ca,
        b"synthetic-cookie".to_vec(),
    )
    .unwrap();
    let client = VpnClient::new();
    let exercise = async {
        let session = client
            .connect(cfg, ConnectOptions::default())
            .await
            .unwrap();
        let config = session.tunnel_config();
        assert_eq!(config.routes.len(), 2);
        assert!(config.routes.contains(&"192.0.2.1/32".parse().unwrap()));
        assert!(
            config
                .routes
                .contains(&"2001:db8:1::1/128".parse().unwrap())
        );
        assert_eq!(
            session.resolve("echo.test").await.unwrap(),
            [IpAddr::V6(PEER6)]
        );
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(15), async {
        tokio::join!(exercise, peer(listener, acceptor, PEER6.into()))
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn managed_dual_stack_refreshes_cookie_and_never_reuses_retired_udp_sockets() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vpn_client::SessionState;
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ConnectConfig::AnyConnect(cfg) =
        dual_config(listener.local_addr().unwrap(), ca, "2001:db8:1::/121")
    else {
        unreachable!()
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let cfg = ConnectConfig::AnyConnect(cfg.with_cookie_refresh(move || {
        assert_eq!(count.fetch_add(1, Ordering::SeqCst), 0);
        async { Some(b"second".to_vec()) }
    }));
    assert!(cfg.supports_rebinding());
    let server = async {
        for (generation, cookie) in ["synthetic-cookie", "second"].into_iter().enumerate() {
            let mut tls = accept_cookie(&listener, &acceptor, true, cookie, DUAL_REPLY).await;
            let mut wire = [0; 8 + 40 + 8 + 1];
            tls.read_exact(&mut wire).await.unwrap();
            assert_eq!(&wire[..8], b"STF\x01\0\x31\0\0");
            assert_eq!(&wire[32..48], &PEER6.octets());
            assert_eq!(usize::from(wire[56]), generation);
            if generation == 1 {
                tls.write_all(b"STF\x01\0\0\x09\0").await.unwrap();
                tls.flush().await.unwrap();
            }
        }
    };
    let exercise = async {
        let client = VpnClient::new();
        let mut options = ConnectOptions::default();
        options.session.reconnect.initial_backoff = Duration::from_millis(40);
        let session = client.connect_rebinding(cfg, options).await.unwrap();
        let mut states = session.watch_state();
        for generation in 0..2u8 {
            let target = SocketAddr::from((PEER6, 7));
            let udp = session.udp_bind("[::]:32768".parse().unwrap()).unwrap();
            udp.send_to(&[generation], target).await.unwrap();
            assert!(udp.recv_from(&mut [0; 8]).await.is_err());
            if generation == 0 {
                states
                    .wait_for(|s| *s == SessionState::Connected)
                    .await
                    .unwrap();
                assert!(udp.send_to(b"stale", target).await.is_err());
                assert_eq!(session.tunnel_config().dns, [IpAddr::V6(PEER6)]);
            }
        }
        states
            .wait_for(|s| *s == SessionState::Failed)
            .await
            .unwrap();
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    };
    timeout(Duration::from_secs(10), async {
        tokio::join!(exercise, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn managed_cstp_does_not_publish_a_changed_lease() {
    use vpn_client::SessionState;
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ConnectConfig::AnyConnect(cfg) = config(listener.local_addr().unwrap(), ca, "192.0.2.0/25")
    else {
        unreachable!()
    };
    let cfg =
        ConnectConfig::AnyConnect(cfg.with_cookie_refresh(|| async { Some(b"second".to_vec()) }));
    let server = async {
        let mut tls = accept_cookie(&listener, &acceptor, false, "synthetic-cookie", REPLY).await;
        let mut wire = [0; 8 + 20 + 8 + 1];
        tls.read_exact(&mut wire).await.unwrap();
        drop(tls);
        let changed = std::str::from_utf8(REPLY)
            .unwrap()
            .replace("192.0.2.14", "192.0.2.15");
        let mut tls =
            accept_cookie(&listener, &acceptor, false, "second", changed.as_bytes()).await;
        let mut bye = [0; 9];
        tls.read_exact(&mut bye).await.unwrap();
        assert_eq!(&bye, b"STF\x01\0\x01\x05\0\xb0");
    };
    let exercise = async {
        let client = VpnClient::new();
        let mut options = ConnectOptions::default();
        options.session.reconnect.initial_backoff = Duration::from_millis(40);
        let session = client.connect_rebinding(cfg, options).await.unwrap();
        let mut states = session.watch_state();
        let local = "0.0.0.0:32768".parse().unwrap();
        let udp = session.udp_bind(local).unwrap();
        udp.send_to(b"1", (PEER, 7).into()).await.unwrap();
        states
            .wait_for(|s| *s == SessionState::Failed)
            .await
            .unwrap();
        assert!(session.udp_bind(local).is_err());
        assert_eq!(
            session.tunnel_config().addresses[0].addr().to_string(),
            "192.0.2.14"
        );
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(10), async {
        tokio::join!(exercise, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn managed_cstp_probes_a_silent_peer_then_stops_when_login_is_declined() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vpn_client::SessionState;
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ConnectConfig::AnyConnect(cfg) = config(listener.local_addr().unwrap(), ca, "192.0.2.0/25")
    else {
        unreachable!()
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let cfg = ConnectConfig::AnyConnect(cfg.with_cookie_refresh(move || {
        count.fetch_add(1, Ordering::SeqCst);
        async { None }
    }));
    let server = async {
        let reply = std::str::from_utf8(REPLY)
            .unwrap()
            .replace("X-CSTP-Version", "X-CSTP-DPD: 1\r\nX-CSTP-Version");
        let mut tls = accept_cookie(
            &listener,
            &acceptor,
            false,
            "synthetic-cookie",
            reply.as_bytes(),
        )
        .await;
        let mut probe = [0; 8];
        tls.read_exact(&mut probe).await.unwrap();
        assert_eq!(&probe, b"STF\x01\0\0\x03\0");
        // Stay open without answering DPD; no more packets should be sent.
        assert!(!matches!(tls.read(&mut [0; 1]).await, Ok(1)));
    };
    let exercise = async {
        let client = VpnClient::new();
        let mut options = ConnectOptions::default();
        options.session.reconnect.initial_backoff = Duration::from_millis(10);
        let mut session = client.connect_rebinding(cfg, options).await.unwrap();
        let mut events = session.take_events().unwrap();
        let mut states = session.watch_state();
        while !matches!(
            events.recv().await.unwrap(),
            SessionEvent::ConnectionExpired
        ) {}
        states
            .wait_for(|s| *s == SessionState::Failed)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(10), async {
        tokio::join!(exercise, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn disconnect_cancels_pending_cookie_refresh_without_another_connection() {
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ConnectConfig::AnyConnect(cfg) = config(listener.local_addr().unwrap(), ca, "192.0.2.0/25")
    else {
        unreachable!()
    };
    let started = Arc::new(tokio::sync::Notify::new());
    let notifier = started.clone();
    let cfg = ConnectConfig::AnyConnect(cfg.with_cookie_refresh(move || {
        let notifier = notifier.clone();
        async move {
            notifier.notify_one();
            std::future::pending().await
        }
    }));
    let server = async {
        let mut tls = accept_cookie(&listener, &acceptor, false, "synthetic-cookie", REPLY).await;
        let mut wire = [0; 8 + 20 + 8 + 1];
        tls.read_exact(&mut wire).await.unwrap();
    };
    let exercise = async {
        let client = VpnClient::new();
        let mut options = ConnectOptions::default();
        options.session.reconnect.initial_backoff = Duration::from_millis(10);
        let session = client.connect_rebinding(cfg, options).await.unwrap();
        let udp = session.udp_bind("0.0.0.0:0".parse().unwrap()).unwrap();
        udp.send_to(b"1", (PEER, 7).into()).await.unwrap();
        started.notified().await;
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
        assert_eq!(Arc::strong_count(&started), 1);
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(exercise, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cstp_server_login_refusal_never_prompts_or_retries() {
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ConnectConfig::AnyConnect(cfg) = config(listener.local_addr().unwrap(), ca, "192.0.2.0/25")
    else {
        unreachable!()
    };
    let cfg = ConnectConfig::AnyConnect(
        cfg.with_cookie_refresh(|| async { panic!("unauthorized retry") }),
    );
    let server = async {
        let _ = accept_cookie(
            &listener,
            &acceptor,
            false,
            "synthetic-cookie",
            b"HTTP/1.1 401 Unauthorized\r\n\r\n",
        )
        .await;
    };
    let exercise = async {
        let client = VpnClient::new();
        assert!(matches!(
            client.connect_rebinding(cfg, Default::default()).await,
            Err(Error::Vpn(VpnError::Rejected(_)))
        ));
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(exercise, server);
    })
    .await
    .unwrap();
}

/// One TLS application-data record that no key decrypts, written below TLS as an
/// on-path attacker would inject it.
async fn inject_corrupt_record(tls: &mut TlsStream<TcpStream>) {
    let mut record = vec![0x17, 0x03, 0x03, 0x00, 0x20];
    record.resize(5 + 32, 0xa5);
    tls.get_mut().0.write_all(&record).await.unwrap();
}

#[tokio::test]
async fn managed_cstp_reconnects_with_a_fresh_cookie_after_an_injected_tls_record() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vpn_client::SessionState;
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ConnectConfig::AnyConnect(cfg) = config(listener.local_addr().unwrap(), ca, "192.0.2.0/25")
    else {
        unreachable!()
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let requested = Arc::new(tokio::sync::Notify::new());
    let cfg = ConnectConfig::AnyConnect(cfg.with_cookie_refresh({
        let (calls, requested) = (calls.clone(), requested.clone());
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            requested.notify_one();
            async { Some(b"second".to_vec()) }
        }
    }));
    let server = async {
        let mut first = accept_cookie(&listener, &acceptor, false, "synthetic-cookie", REPLY).await;
        // Traffic shows the client's tunnel is up before the record is injected.
        let mut wire = [0; 8 + 20 + 8 + 1];
        first.read_exact(&mut wire).await.unwrap();
        inject_corrupt_record(&mut first).await;
        // The first connection stays open: only the injected record ends it.
        let mut tls = accept_cookie(&listener, &acceptor, false, "second", REPLY).await;
        let mut bye = [0; 9];
        tls.read_exact(&mut bye).await.unwrap();
        assert_eq!(&bye, b"STF\x01\0\x01\x05\0\xb0");
        drop(first);
    };
    let exercise = async {
        let client = VpnClient::new();
        let mut options = ConnectOptions::default();
        options.session.reconnect.initial_backoff = Duration::from_millis(10);
        let session = client.connect_rebinding(cfg, options).await.unwrap();
        let mut states = session.watch_state();
        let udp = session.udp_bind("0.0.0.0:0".parse().unwrap()).unwrap();
        udp.send_to(b"1", (PEER, 7).into()).await.unwrap();
        requested.notified().await;
        states
            .wait_for(|s| *s == SessionState::Connected)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(10), async {
        tokio::join!(exercise, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn managed_cstp_stops_when_the_reconnect_presents_an_untrusted_certificate() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vpn_client::SessionState;
    let (ca, acceptor) = fixture();
    let (_, untrusted) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ConnectConfig::AnyConnect(cfg) = config(listener.local_addr().unwrap(), ca, "192.0.2.0/25")
    else {
        unreachable!()
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let cfg = ConnectConfig::AnyConnect(cfg.with_cookie_refresh(move || {
        count.fetch_add(1, Ordering::SeqCst);
        async { Some(b"second".to_vec()) }
    }));
    let server = async {
        // An abrupt loss, which is retryable.
        drop(accept_cookie(&listener, &acceptor, false, "synthetic-cookie", REPLY).await);
        let (io, _) = listener.accept().await.unwrap();
        assert!(untrusted.accept(io).await.is_err());
    };
    let exercise = async {
        let client = VpnClient::new();
        let mut options = ConnectOptions::default();
        options.session.reconnect.initial_backoff = Duration::from_millis(10);
        let session = client.connect_rebinding(cfg, options).await.unwrap();
        session
            .watch_state()
            .wait_for(|s| *s == SessionState::Failed)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(10), async {
        tokio::join!(exercise, server);
    })
    .await
    .unwrap();
}

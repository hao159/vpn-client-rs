//! Receiver-side fixture over a Tokio memory pipe. All credentials are created
//! in process. No host sockets, VM, trust store or production profiles.
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use ring::{
    digest::{SHA256, digest},
    hmac,
};
use rustls::{
    RootCertStore, ServerConfig, ServerConnection,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
};
use std::io::Write;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use vpn_sstp::{EapTls, Gateway, connect};
use zeroize::Zeroizing;

type Socket = TlsStream<DuplexStream>;
const LCP: u16 = 0xc021;
const EAP: u16 = 0xc227;
const IPCP: u16 = 0x8021;

fn certificate(
    issuer: &Issuer<'_, KeyPair>,
    name: &str,
    usage: ExtendedKeyUsagePurpose,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.into()]).unwrap();
    params.extended_key_usages = vec![usage];
    let leaf = params.signed_by(&key, issuer).unwrap();
    (
        leaf.der().clone(),
        PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
    )
}

struct Fixture {
    gateway: Gateway,
    auth: EapTls,
    tls: TlsAcceptor,
    digest: [u8; 32],
    inner: ServerConnection,
}

fn fixture(mutual: bool) -> Fixture {
    let key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let trust = ca.self_signed(&key).unwrap().der().clone();
    let issuer = Issuer::new(ca, key);
    let (outer, secret) = certificate(&issuer, "sstp.test", ExtendedKeyUsagePurpose::ServerAuth);
    let digest = digest(&SHA256, outer.as_ref()).as_ref().try_into().unwrap();
    let https = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![outer], secret)
        .unwrap();
    let (cert, secret) = certificate(&issuer, "auth.test", ExtendedKeyUsagePurpose::ServerAuth);
    let mut roots = RootCertStore::empty();
    roots.add(trust.clone()).unwrap();
    let server = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]);
    let server = if mutual {
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
        server.with_client_cert_verifier(verifier)
    } else {
        server.with_no_client_auth()
    };
    let mut cfg = server.with_single_cert(vec![cert], secret).unwrap();
    cfg.send_tls13_tickets = 0;
    let (cert, key) = certificate(&issuer, "client.test", ExtendedKeyUsagePurpose::ClientAuth);
    Fixture {
        gateway: Gateway {
            name: "sstp.test".into(),
            ca: trust.clone(),
        },
        auth: EapTls {
            identity: "anonymous".into(),
            server: Gateway {
                name: "auth.test".into(),
                ca: trust,
            },
            chain: vec![cert],
            private_key: key,
        },
        tls: TlsAcceptor::from(Arc::new(https)),
        digest,
        inner: ServerConnection::new(Arc::new(cfg)).unwrap(),
    }
}

async fn frame(io: &mut Socket) -> Vec<u8> {
    let mut wire = vec![0; 4];
    io.read_exact(&mut wire).await.unwrap();
    assert_eq!(wire[0], 16);
    let len = u16::from_be_bytes([wire[2], wire[3]]) as usize;
    assert!((4..=4095).contains(&len));
    wire.resize(len, 0);
    io.read_exact(&mut wire[4..]).await.unwrap();
    wire
}

async fn send(io: &mut Socket, proto: u16, payload: &[u8]) {
    let mut msg = vec![16, 0];
    msg.extend_from_slice(&((payload.len() + 8) as u16).to_be_bytes());
    msg.extend_from_slice(&[255, 3]);
    msg.extend_from_slice(&proto.to_be_bytes());
    msg.extend_from_slice(payload);
    io.write_all(&msg).await.unwrap();
    io.flush().await.unwrap();
}

async fn read(io: &mut Socket, proto: u16) -> Vec<u8> {
    let msg = frame(io).await;
    assert_eq!(msg[1], 0);
    assert_eq!(&msg[4..6], &[255, 3]);
    assert_eq!(&msg[6..8], &proto.to_be_bytes());
    msg[8..].to_vec()
}

async fn preface(io: &mut Socket) {
    let mut request = vec![];
    while !request.ends_with(b"\r\n\r\n") {
        request.push(io.read_u8().await.unwrap());
        assert!(request.len() < 8192);
    }
    assert!(request.starts_with(b"SSTP_DUPLEX_POST "));
    io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n")
        .await
        .unwrap();
    io.flush().await.unwrap();
    assert_eq!(frame(io).await, vpn_sstp::CONNECT_REQUEST);
    let mut ack = vec![16, 1, 0, 48, 0, 2, 0, 1, 0, 4, 0, 40, 0, 0, 0, 2];
    ack.extend_from_slice(&[0x91; 32]);
    io.write_all(&ack).await.unwrap();
    io.flush().await.unwrap();
    assert_eq!(read(io, LCP).await, [1, 1, 0, 4]);
    send(io, LCP, &[2, 1, 0, 4]).await;
    send(io, LCP, &[1, 9, 0, 12, 1, 4, 5, 120, 3, 4, 0xc2, 0x27]).await;
    assert_eq!(
        read(io, LCP).await,
        [2, 9, 0, 12, 1, 4, 5, 120, 3, 4, 0xc2, 0x27]
    );
    send(io, EAP, &[1, 1, 0, 5, 1]).await;
    assert_eq!(&read(io, EAP).await[5..], b"anonymous");
    send(io, EAP, &[1, 2, 0, 6, 13, 32]).await;
}

async fn deliver(io: &mut Socket, id: &mut u8, flight: &[u8]) {
    // Deliberately small fragments to exercise both length and ACK logic.
    for (n, chunk) in flight.chunks(113).enumerate() {
        *id += 1;
        let more = (n + 1) * 113 < flight.len();
        let mut req = vec![1, *id, 0, 0, 13, if more { 64 } else { 0 }];
        if n == 0 && more {
            req[5] |= 128;
            req.extend_from_slice(&(flight.len() as u32).to_be_bytes());
        }
        req.extend_from_slice(chunk);
        let bytes = (req.len() as u16).to_be_bytes();
        req[2..4].copy_from_slice(&bytes);
        send(io, EAP, &req).await;
        if more {
            assert_eq!(read(io, EAP).await, [2, *id, 0, 6, 13, 0]);
        }
    }
}

async fn run_eap(io: &mut Socket, tls: &mut ServerConnection) -> u8 {
    let mut id = 2;
    while tls.is_handshaking() {
        let mut client = vec![];
        let mut total = None;
        loop {
            let msg = read(io, EAP).await;
            assert_eq!(msg[0], 2);
            assert_eq!(msg[1], id);
            assert_eq!(msg[4], 13);
            let mut body = &msg[6..];
            if msg[5] & 128 != 0 {
                total = Some(u32::from_be_bytes(body[..4].try_into().unwrap()) as usize);
                body = &body[4..];
            }
            client.extend_from_slice(body);
            if msg[5] & 64 == 0 {
                break;
            }
            id += 1;
            send(io, EAP, &[1, id, 0, 6, 13, 0]).await;
        }
        if let Some(n) = total {
            assert_eq!(client.len(), n);
        }
        let mut bytes = &client[..];
        while !bytes.is_empty() {
            assert_ne!(tls.read_tls(&mut bytes).unwrap(), 0);
            tls.process_new_packets().unwrap();
        }
        if !tls.is_handshaking() {
            tls.writer().write_all(&[0]).unwrap();
        }
        let mut flight = vec![];
        while tls.wants_write() {
            tls.write_tls(&mut flight).unwrap();
        }
        deliver(io, &mut id, &flight).await;
    }
    id
}

async fn verify_binding(io: &mut Socket, tls: &ServerConnection, leaf: [u8; 32]) {
    let mut pkt = frame(io).await;
    assert_eq!(pkt.len(), 112);
    assert_eq!(&pkt[..8], &[16, 1, 0, 112, 0, 4, 0, 1]);
    assert_eq!(&pkt[16..48], &[0x91; 32]);
    assert_eq!(&pkt[48..80], &leaf);
    let mut exporter = Zeroizing::new([0; 128]);
    tls.export_keying_material(
        &mut exporter[..],
        b"EXPORTER_EAP_TLS_Key_Material",
        Some(&[13]),
    )
    .unwrap();
    let hlak = hmac::Key::new(hmac::HMAC_SHA256, &exporter[..32]);
    let cmk = hmac::sign(&hlak, b"SSTP inner method derived CMK\x20\x00\x01");
    let expected = hmac::Key::new(hmac::HMAC_SHA256, cmk.as_ref());
    let received = pkt[80..].to_vec();
    pkt[80..].fill(0);
    hmac::verify(&expected, &pkt, &received).unwrap();
}

async fn negotiate_ipcp(io: &mut Socket) {
    let zero = read(io, IPCP).await;
    assert_eq!(&zero[..6], &[1, 1, 0, 22, 3, 6]);
    send(io, IPCP, &[1, 7, 0, 10, 3, 6, 10, 0, 1, 1]).await;
    assert_eq!(read(io, IPCP).await, [2, 7, 0, 10, 3, 6, 10, 0, 1, 1]);
    send(io, IPCP, &[4, 1, 0, 10, 131, 6, 0, 0, 0, 0]).await;
    assert_eq!(
        read(io, IPCP).await,
        [1, 2, 0, 16, 3, 6, 0, 0, 0, 0, 129, 6, 0, 0, 0, 0]
    );
    send(
        io,
        IPCP,
        &[3, 2, 0, 16, 3, 6, 10, 0, 1, 2, 129, 6, 10, 0, 1, 9],
    )
    .await;
    assert_eq!(
        read(io, IPCP).await,
        [1, 3, 0, 16, 3, 6, 10, 0, 1, 2, 129, 6, 10, 0, 1, 9]
    );
    send(
        io,
        IPCP,
        &[2, 3, 0, 16, 3, 6, 10, 0, 1, 2, 129, 6, 10, 0, 1, 9],
    )
    .await;
}

#[tokio::test]
async fn authenticated_client_and_server_agree_on_binding_ipcp_echo_and_teardown() {
    let (client, server) = duplex(8192);
    let Fixture {
        gateway,
        auth,
        tls,
        mut inner,
        digest,
    } = fixture(true);
    // Empty UDP datagram, addresses swapped to form the server's reply.
    let mut packet = [
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 1, 2, 10, 0, 1, 1, 0, 7, 0, 7, 0, 8, 0, 0,
    ];
    let sum = packet[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_be_bytes(*b) as u32)
        .sum::<u32>();
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    let mut response = packet;
    response.swap(15, 19);
    let peer = async {
        let mut io = tls.accept(server).await.unwrap();
        preface(&mut io).await;
        let id = run_eap(&mut io, &mut inner).await;
        assert!(
            inner
                .peer_certificates()
                .is_some_and(|chain| !chain.is_empty())
        );
        assert_eq!(read(&mut io, EAP).await, [2, id, 0, 6, 13, 0]);
        send(&mut io, EAP, &[3, id, 0, 4]).await;
        verify_binding(&mut io, &inner, digest).await;
        negotiate_ipcp(&mut io).await;
        assert_eq!(read(&mut io, 0x21).await, packet);
        io.write_all(&[16, 1, 0, 8, 0, 8, 0, 0]).await.unwrap();
        io.flush().await.unwrap();
        assert_eq!(frame(&mut io).await, [16, 1, 0, 8, 0, 9, 0, 0]);
        send(&mut io, 0x21, &response).await;
        assert_eq!(&frame(&mut io).await[4..6], &[0, 6]);
        io.write_all(&[16, 1, 0, 8, 0, 7, 0, 0]).await.unwrap();
        io.flush().await.unwrap();
    };
    let user = async {
        let mut link = connect(client, gateway, auth).await.unwrap();
        assert_eq!(link.address(), Ipv4Addr::new(10, 0, 1, 2));
        assert_eq!(link.dns(), &[Ipv4Addr::new(10, 0, 1, 9)]);
        assert_eq!(link.mtu(), 1400);
        assert!(link.send_ipv4(&response).await.is_err());
        link.send_ipv4(&packet).await.unwrap();
        assert_eq!(&**link.recv_ipv4().await.unwrap(), &response);
        link.disconnect().await.unwrap();
    };
    timeout(Duration::from_secs(8), async {
        tokio::join!(peer, user);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn neither_unprotected_success_nor_server_only_tls_can_open_ipcp() {
    for mutual in [true, false] {
        let (client, server) = duplex(8192);
        let Fixture {
            gateway,
            auth,
            tls,
            mut inner,
            ..
        } = fixture(mutual);
        let peer = async {
            let mut io = tls.accept(server).await.unwrap();
            preface(&mut io).await;
            if mutual {
                let hello = read(&mut io, EAP).await;
                send(&mut io, EAP, &[3, hello[1], 0, 4]).await;
            } else {
                run_eap(&mut io, &mut inner).await;
            }
            assert!(io.read_u8().await.is_err());
        };
        timeout(Duration::from_secs(8), async {
            let (_, result) = tokio::join!(peer, connect(client, gateway, auth));
            assert!(result.is_err());
        })
        .await
        .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn silent_transport_cannot_hold_a_session_forever() {
    let (client, _server) = duplex(8192);
    let Fixture { gateway, auth, .. } = fixture(true);
    assert_eq!(
        connect(client, gateway, auth).await.err().unwrap().kind(),
        std::io::ErrorKind::TimedOut
    );
}

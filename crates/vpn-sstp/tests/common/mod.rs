//! Receiver-side fixture. All credentials are created in process.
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
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;
use vpn_sstp::{EapTls, Gateway};
use zeroize::Zeroizing;

pub(super) trait Socket: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> Socket for T {}
pub(super) const LCP: u16 = 0xc021;
pub(super) const EAP: u16 = 0xc227;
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

pub(super) struct Fixture {
    pub(super) gateway: Gateway,
    pub(super) auth: EapTls,
    pub(super) tls: TlsAcceptor,
    pub(super) digest: [u8; 32],
    pub(super) inner: ServerConnection,
    /// The CAs of the HTTPS and of the EAP server, for revocation lists.
    #[allow(dead_code)]
    pub(super) issuers: [Issuer<'static, KeyPair>; 2],
    /// The certificates of the HTTPS and of the EAP server.
    #[allow(dead_code)]
    pub(super) servers: [CertificateDer<'static>; 2],
}

fn authority() -> (CertificateDer<'static>, Issuer<'static, KeyPair>) {
    let key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let trust = ca.self_signed(&key).unwrap().der().clone();
    (trust, Issuer::new(ca, key))
}

pub(super) fn fixture(mutual: bool) -> Fixture {
    repeatable(mutual).0
}

/// The provider the client uses, so that no test depends on a process-wide default.
#[expect(deprecated, reason = "use the same ring provider as the client")]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Every handshake gets the same identities, never the same connection.
pub(super) fn repeatable(mutual: bool) -> (Fixture, Arc<ServerConfig>) {
    // Separate issuers catch accidental reuse of the HTTPS trust root for EAP.
    let (https_ca, https_issuer) = authority();
    let (trust, issuer) = authority();
    let (outer, secret) = certificate(
        &https_issuer,
        "sstp.test",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let digest = digest(&SHA256, outer.as_ref()).as_ref().try_into().unwrap();
    let https = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![outer.clone()], secret)
        .unwrap();
    let (cert, secret) = certificate(&issuer, "auth.test", ExtendedKeyUsagePurpose::ServerAuth);
    let servers = [outer, cert.clone()];
    let mut roots = RootCertStore::empty();
    roots.add(trust.clone()).unwrap();
    let server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap();
    let server = if mutual {
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
        server.with_client_cert_verifier(verifier)
    } else {
        server.with_no_client_auth()
    };
    let mut cfg = server.with_single_cert(vec![cert], secret).unwrap();
    cfg.send_tls13_tickets = 0;
    let (cert, key) = certificate(&issuer, "client.test", ExtendedKeyUsagePurpose::ClientAuth);
    let cfg = Arc::new(cfg);
    (
        Fixture {
            gateway: Gateway {
                name: "sstp.test".into(),
                ca: https_ca,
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
            inner: ServerConnection::new(cfg.clone()).unwrap(),
            issuers: [https_issuer, issuer],
            servers,
        },
        cfg,
    )
}

pub(super) async fn frame(io: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut wire = vec![0; 4];
    io.read_exact(&mut wire).await.unwrap();
    assert_eq!(wire[0], 16);
    let len = u16::from_be_bytes([wire[2], wire[3]]) as usize;
    assert!((4..=4095).contains(&len));
    wire.resize(len, 0);
    io.read_exact(&mut wire[4..]).await.unwrap();
    wire
}

pub(super) async fn send(io: &mut (impl AsyncWrite + Unpin), proto: u16, payload: &[u8]) {
    let mut msg = vec![16, 0];
    msg.extend_from_slice(&((payload.len() + 8) as u16).to_be_bytes());
    msg.extend_from_slice(&[255, 3]);
    msg.extend_from_slice(&proto.to_be_bytes());
    msg.extend_from_slice(payload);
    io.write_all(&msg).await.unwrap();
    io.flush().await.unwrap();
}

pub(super) async fn read(io: &mut impl Socket, proto: u16) -> Vec<u8> {
    let msg = frame(io).await;
    assert_eq!(msg[1], 0);
    assert_eq!(&msg[4..6], &[255, 3]);
    assert_eq!(&msg[6..8], &proto.to_be_bytes());
    msg[8..].to_vec()
}

pub(super) async fn preface(io: &mut impl Socket, port: u16) {
    open_call(io, port).await;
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

/// The HTTPS request and the SSTP call connect exchange, up to LCP.
pub(super) async fn open_call(io: &mut impl Socket, port: u16) {
    let mut request = vec![];
    while !request.ends_with(b"\r\n\r\n") {
        request.push(io.read_u8().await.unwrap());
        assert!(request.len() < 8192);
    }
    assert!(request.starts_with(b"SSTP_DUPLEX_POST "));
    let host = if port == 443 {
        "sstp.test".into()
    } else {
        format!("sstp.test:{port}")
    };
    assert!(
        std::str::from_utf8(&request)
            .unwrap()
            .lines()
            .any(|line| line == format!("Host: {host}"))
    );
    io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n")
        .await
        .unwrap();
    io.flush().await.unwrap();
    assert_eq!(frame(io).await, vpn_sstp::CONNECT_REQUEST);
    let mut ack = vec![16, 1, 0, 48, 0, 2, 0, 1, 0, 4, 0, 40, 0, 0, 0, 2];
    ack.extend_from_slice(&[0x91; 32]);
    io.write_all(&ack).await.unwrap();
    io.flush().await.unwrap();
}

async fn deliver(io: &mut impl Socket, id: &mut u8, flight: &[u8], retry: bool) {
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
        if retry && !more {
            assert_eq!(read(io, EAP).await, [2, *id, 0, 6, 13, 0]);
            send(io, EAP, &req).await;
        }
        if more {
            assert_eq!(read(io, EAP).await, [2, *id, 0, 6, 13, 0]);
        }
    }
}

pub(super) async fn run_eap(io: &mut impl Socket, tls: &mut ServerConnection) -> u8 {
    eap(io, tls, false).await
}

pub(super) async fn eap(io: &mut impl Socket, tls: &mut ServerConnection, retry: bool) -> u8 {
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
        deliver(io, &mut id, &flight, retry && !tls.is_handshaking()).await;
    }
    id
}

pub(super) async fn verify_binding(io: &mut impl Socket, tls: &ServerConnection, leaf: [u8; 32]) {
    let mut exporter = Zeroizing::new([0; 128]);
    tls.export_keying_material(
        &mut exporter[..],
        b"EXPORTER_EAP_TLS_Key_Material",
        Some(&[13]),
    )
    .unwrap();
    assert_binding(frame(io).await, &exporter[..32], leaf);
}

/// `pkt` is the Call Connected message keyed with the higher-layer key `hlak`.
pub(super) fn assert_binding(mut pkt: Vec<u8>, hlak: &[u8], leaf: [u8; 32]) {
    assert_eq!(pkt.len(), 112);
    assert_eq!(&pkt[..8], &[16, 1, 0, 112, 0, 4, 0, 1]);
    assert_eq!(&pkt[16..48], &[0x91; 32]);
    assert_eq!(&pkt[48..80], &leaf);
    let hlak = hmac::Key::new(hmac::HMAC_SHA256, hlak);
    let cmk = hmac::sign(&hlak, b"SSTP inner method derived CMK\x20\x00\x01");
    let expected = hmac::Key::new(hmac::HMAC_SHA256, cmk.as_ref());
    let received = pkt[80..].to_vec();
    pkt[80..].fill(0);
    hmac::verify(&expected, &pkt, &received).unwrap();
}

pub(super) async fn negotiate_ipcp(io: &mut impl Socket) {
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

pub(super) async fn establish(
    io: &mut impl Socket,
    inner: &mut ServerConnection,
    digest: [u8; 32],
    port: u16,
) {
    preface(io, port).await;
    let id = run_eap(io, inner).await;
    assert!(
        inner
            .peer_certificates()
            .is_some_and(|chain| !chain.is_empty())
    );
    assert_eq!(read(io, EAP).await, [2, id, 0, 6, 13, 0]);
    send(io, EAP, &[3, id, 0, 4]).await;
    verify_binding(io, inner, digest).await;
    negotiate_ipcp(io).await;
}

//! A TLS server over tokio duplex. No real credentials, DNS or socket operations.

use std::{sync::Arc, time::Duration};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::{ServerConfig, SupportedProtocolVersion, pki_types::PrivateKeyDer, version};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use vpn_anyconnect::{Connect, Error, Event, Outbound, TransportError};

const HOST: &str = "cstp.test";
const VALUE: &[u8] = b"synthetic@fixture-123=";
const REPLY: &[u8] = b"HTTP/1.1 200 CONNECTED\r\n\
    X-CSTP-Version: 1\r\nX-CSTP-Address: 192.0.2.14\r\n\
    X-CSTP-Netmask: 255.255.255.0\r\nX-CSTP-DNS: 192.0.2.1\r\n\
    X-CSTP-MTU: 1395\r\n\r\n";
const SECOND: Duration = Duration::from_secs(1);

#[expect(deprecated, reason = "use the same ring provider as the client")]
fn fixture(version: &'static SupportedProtocolVersion) -> (Vec<u8>, TlsAcceptor) {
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
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
            )
            .unwrap();
    (root.der().to_vec(), TlsAcceptor::from(Arc::new(config)))
}

async fn request(acceptor: TlsAcceptor, io: DuplexStream) -> TlsStream<DuplexStream> {
    let mut tls = acceptor.accept(io).await.unwrap();
    assert_eq!(tls.get_ref().1.server_name(), Some(HOST));
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        assert!(header.len() < 8192);
        header.push(tls.read_u8().await.unwrap());
    }
    let request = std::str::from_utf8(&header).unwrap();
    assert!(request.starts_with("CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\n"));
    assert!(request.lines().any(|s| s == "Host: cstp.test:4443"));
    assert!(request.lines().any(|s| s == "X-CSTP-Address-Type: IPv4"));
    assert!(request.lines().any(|s| s == "X-CSTP-Version: 1"));
    for name in ["X-CSTP-Base-MTU", "X-CSTP-MTU"] {
        let prefix = format!("{name}: ");
        let mut values = request.lines().filter_map(|s| s.strip_prefix(&prefix));
        assert_eq!(values.next(), Some("1406"));
        assert_eq!(values.next(), None);
    }
    assert!(!request.contains("X-DTLS"));
    let mut cookies = request.lines().filter_map(|s| s.strip_prefix("Cookie: "));
    assert!(cookies.next() == Some("webvpn=synthetic@fixture-123="));
    assert!(cookies.next().is_none());
    tls
}

fn authorized() -> Connect {
    Connect::new(HOST, 4443, VALUE.to_vec()).unwrap()
}

async fn roundtrip(version: &'static SupportedProtocolVersion) {
    let (root, acceptor) = fixture(version);
    let (client, server) = duplex(8192);
    let packet: [u8; 28] = [
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 14, 198, 51, 100, 1, 0x1f, 0x90, 0x1f,
        0x91, 0, 8, 0, 0,
    ];
    let peer = async {
        let mut tls = request(acceptor, server).await;
        // The first probe shares a TLS write with the metadata terminator.
        tls.write_all(&[REPLY, b"STF\x01\0\x02\x03\0ok"].concat())
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let mut pong = [0; 10];
        tls.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"STF\x01\0\x02\x04\0ok");
        let mut frame = [0; 36];
        tls.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame[..8], b"STF\x01\0\x1c\0\0");
        assert_eq!(&frame[8..], packet);
        for chunk in frame.chunks(5) {
            tls.write_all(chunk).await.unwrap();
            tls.flush().await.unwrap();
        }
        let mut close = [0; 9];
        tls.read_exact(&mut close).await.unwrap();
        assert_eq!(&close, b"STF\x01\0\x01\x05\0\xb0");
        assert_eq!(tls.read(&mut [0]).await.unwrap(), 0);
    };
    let consumer = async {
        let (params, mut channel) = authorized().establish(client, &root).await.unwrap();
        assert_eq!(params.address.to_string(), "192.0.2.14/24");
        assert_eq!(params.mtu, 1395);
        let Event::Probe(value) = channel.receive(SECOND).await.unwrap() else {
            panic!("expected probe")
        };
        channel.send(Outbound::Reply(&value)).await.unwrap();
        channel.send(Outbound::Ipv4(&packet)).await.unwrap();
        assert!(matches!(channel.receive(SECOND).await, Ok(Event::Ipv4(p)) if p == packet));
        channel.send(Outbound::Disconnect).await.unwrap();
        assert_eq!(
            channel.send(Outbound::Keepalive).await,
            Err(TransportError::Protocol(Error::Closed))
        );
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(peer, consumer);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls12_connect_probe_ipv4_and_shutdown() {
    roundtrip(&version::TLS12).await;
}

#[tokio::test]
async fn tls13_connect_probe_ipv4_and_shutdown() {
    roundtrip(&version::TLS13).await;
}

#[tokio::test]
async fn hostname_and_trust_root_must_both_match_before_connect() {
    for wrong_name in [true, false] {
        let (trusted, peer) = fixture(&version::TLS13);
        let (root, name) = if wrong_name {
            (trusted, "other.test")
        } else {
            (fixture(&version::TLS13).0, HOST)
        };
        let (client, server) = duplex(8192);
        let request = Connect::new(name, 443, VALUE.to_vec()).unwrap();
        let (result, handshake) =
            tokio::join!(request.establish(client, &root), peer.accept(server));
        assert!(matches!(result, Err(TransportError::Tls)));
        assert!(handshake.is_err());
    }
}

#[tokio::test]
async fn a_refusal_is_terminal_and_sanitized() {
    let (root, peer) = fixture(&version::TLS13);
    let (client, server) = duplex(8192);
    let (result, ()) = tokio::join!(authorized().establish(client, &root), async {
        let mut tls = request(peer, server).await;
        tls.write_all(b"HTTP/1.1 401 Unauthorized\r\nX-CSTP-Reason: private detail\r\n\r\n")
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let _ = tls.read(&mut [0]).await;
    });
    let error = result.err().unwrap();
    assert_eq!(error, TransportError::Protocol(Error::Refused));
    assert_eq!(error.to_string(), "CONNECT refused");
}

#[tokio::test(start_paused = true)]
async fn handshake_timeout_cannot_yield_a_channel() {
    let (root, _) = fixture(&version::TLS13);
    let (client, _quiet_peer) = duplex(8192);
    assert!(matches!(
        authorized().establish(client, &root).await,
        Err(TransportError::Timeout)
    ));
}

#[tokio::test(start_paused = true)]
async fn idle_deadline_closes_channel() {
    let (root, peer) = fixture(&version::TLS13);
    let (client, server) = duplex(8192);
    let (result, _tls) = tokio::join!(authorized().establish(client, &root), async {
        let mut tls = request(peer, server).await;
        tls.write_all(REPLY).await.unwrap();
        tls.flush().await.unwrap();
        tls
    });
    let (_, mut channel) = result.unwrap();
    assert!(matches!(
        channel.receive(SECOND).await,
        Err(TransportError::Timeout)
    ));
    assert_eq!(
        channel.send(Outbound::Keepalive).await,
        Err(TransportError::Protocol(Error::Closed))
    );
}

#[test]
fn cookie_values_are_nonempty_single_and_bounded() {
    for value in [
        vec![],
        b"not a cookie".to_vec(),
        b"one; two".to_vec(),
        vec![b'a'; 4097],
    ] {
        assert!(matches!(
            Connect::new(HOST, 443, value),
            Err(TransportError::Configuration)
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_backpressured_write_drops_the_transport() {
    let (root, peer) = fixture(&version::TLS13);
    let (client, server) = duplex(512);
    let (result, _stalled) = tokio::join!(authorized().establish(client, &root), async {
        let mut tls = request(peer, server).await;
        tls.write_all(REPLY).await.unwrap();
        tls.flush().await.unwrap();
        tls
    });
    let (_, mut channel) = result.unwrap();
    let write = channel.send(Outbound::Probe(&[0; 1380]));
    assert!(tokio::time::timeout(SECOND, write).await.is_err());
    assert_eq!(
        channel.send(Outbound::Keepalive).await,
        Err(TransportError::Protocol(Error::Closed))
    );
}

#[tokio::test]
async fn the_gateway_cannot_raise_the_offered_mtu() {
    let (root, peer) = fixture(&version::TLS13);
    let (client, server) = duplex(8192);
    let (result, _tls) = tokio::join!(authorized().establish(client, &root), async {
        let mut tls = request(peer, server).await;
        let reply = std::str::from_utf8(REPLY).unwrap().replace("1395", "1500");
        tls.write_all(reply.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        tls
    });
    assert!(matches!(
        result,
        Err(TransportError::Protocol(Error::Limit))
    ));
}

#[tokio::test]
async fn link_hint_never_relaxes_the_inner_mtu_ceiling() {
    let (root, peer) = fixture(&version::TLS13);
    let (client, server) = duplex(8192);
    let (result, ()) = tokio::join!(authorized().establish(client, &root), async {
        let mut tls = request(peer, server).await;
        let response = std::str::from_utf8(REPLY).unwrap().replace(
            "X-CSTP-MTU: 1395",
            "X-CSTP-Base-MTU: 1460\r\nX-CSTP-MTU: 1432",
        );
        tls.write_all(response.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
    });
    assert!(matches!(
        result,
        Err(TransportError::Protocol(Error::Limit))
    ));
}

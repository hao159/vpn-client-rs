//! The production engine on loopback with a synthetic TLS peer. Only timers are
//! advanced by hand; the peer and credentials are created in process.

use std::{sync::Arc, time::Duration};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::{ServerConfig, pki_types::PrivateKeyDer, version};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::{advance, pause, resume, timeout},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use vpn_anyconnect::{AnyConnectConfig, AnyConnectEngine};
use vpn_core::{
    ConnectDeadline, EngineContext, EstablishedTunnel, SessionEvent, VpnEngine, VpnError,
};

const HOST: &str = "cstp.test";
const LIMIT: Duration = Duration::from_secs(10);
const PROBE: &[u8] = b"STF\x01\0\0\x03\0";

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

/// Connects the engine to a peer that answers CONNECT with `dpd_header` added.
async fn connect(
    dpd_header: &str,
) -> (
    TlsStream<TcpStream>,
    EstablishedTunnel,
    mpsc::Receiver<SessionEvent>,
) {
    let (ca, acceptor) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = AnyConnectConfig::new(
        listener.local_addr().unwrap(),
        HOST,
        ca,
        b"synthetic-cookie".to_vec(),
        vec!["192.0.2.0/24".parse().unwrap()],
    )
    .unwrap();
    let engine = AnyConnectEngine::new(config);
    let (events, rx) = mpsc::channel(16);
    let ctx = EngineContext {
        cancel: Default::default(),
        legacy: vpn_core::LegacyReporter::new(events.clone()),
        events,
        packet_capacity: 16,
        deadline: ConnectDeadline::new(LIMIT, Duration::ZERO),
        prompter: None,
    };
    let peer = async {
        let (io, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(io).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 8192);
            head.push(tls.read_u8().await.unwrap());
        }
        let reply = format!(
            "HTTP/1.1 200 CONNECTED\r\n{dpd_header}\
            X-CSTP-Version: 1\r\nX-CSTP-Address: 192.0.2.14\r\n\
            X-CSTP-Netmask: 255.255.255.0\r\nX-CSTP-MTU: 1395\r\n\
            X-CSTP-Split-Include: 192.0.2.0/255.255.255.0\r\n\r\n"
        );
        tls.write_all(reply.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        tls
    };
    let (tls, tunnel) = timeout(LIMIT, async { tokio::join!(peer, engine.connect(ctx)) })
        .await
        .unwrap();
    (tls, tunnel.unwrap(), rx)
}

// Only advance the driver's timer. Never wait on real OS I/O with the clock
// paused, since Tokio can otherwise skip ahead while a loopback write is in flight.
async fn skip(seconds: u64) {
    pause();
    advance(Duration::from_secs(seconds)).await;
    resume();
}

#[tokio::test]
async fn a_silent_peer_is_probed_within_a_minute_even_without_or_with_long_dpd() {
    for dpd_header in ["", "X-CSTP-DPD: 0\r\n", "X-CSTP-DPD: 300\r\n"] {
        let (mut tls, tunnel, mut events) = connect(dpd_header).await;
        // A reply confirms that the driver is polling the established link.
        tls.write_all(PROBE).await.unwrap();
        tls.flush().await.unwrap();
        let mut reply = [0; 8];
        timeout(LIMIT, tls.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"STF\x01\0\0\x04\0");
        skip(61).await;
        let mut probe = [0; 8];
        timeout(LIMIT, tls.read_exact(&mut probe))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&probe, PROBE, "{dpd_header:?}");
        // Leave the probe unanswered. The connection itself stays open.
        assert!(!tunnel.driver.is_finished());
        skip(61).await;
        assert!(
            matches!(
                timeout(LIMIT, tunnel.driver).await.unwrap().unwrap(),
                Err(VpnError::TunnelLost(_))
            ),
            "{dpd_header:?}"
        );
        let mut expired = false;
        while let Ok(event) = events.try_recv() {
            expired |= matches!(event, SessionEvent::ConnectionExpired);
        }
        assert!(expired, "{dpd_header:?}");
    }
}

/// A Linux gateway announces itself on its tunnel device with an IPv6 multicast listener
/// report as soon as the device is up, also when the tunnel has no IPv6.
#[tokio::test]
async fn an_ipv6_packet_in_an_ipv4_tunnel_is_dropped_and_the_session_goes_on() {
    let (mut tls, mut tunnel, mut events) = connect("").await;
    let mut report = vec![0; 76];
    report[0] = 0x60;
    report[5] = 36;
    report[7] = 1;
    report[8..10].copy_from_slice(&[0xfe, 0x80]);
    report[23] = 1;
    report[24..26].copy_from_slice(&[0xff, 0x02]);
    report[39] = 0x16;
    let wire = [b"STF\x01\0\x4c\0\0", report.as_slice(), PROBE].concat();
    tls.write_all(&wire).await.unwrap();
    tls.flush().await.unwrap();
    let mut reply = [0; 8];
    timeout(LIMIT, tls.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"STF\x01\0\0\x04\0");
    assert!(!tunnel.driver.is_finished());
    assert!(tunnel.packets.rx.try_recv().is_err());
    let dropped = async {
        loop {
            if let SessionEvent::PacketsDropped { direction, count } = events.recv().await.unwrap()
            {
                return (direction, count);
            }
        }
    };
    let dropped = timeout(LIMIT, dropped).await.unwrap();
    assert_eq!(dropped, (vpn_core::Direction::Inbound, 1));
}

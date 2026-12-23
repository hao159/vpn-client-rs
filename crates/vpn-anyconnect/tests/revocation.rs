//! Revocation lists and CA validity, on the transport and through the engine on loopback.

use std::{sync::Arc, time::Duration};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{ServerConfig, pki_types::PrivateKeyDer};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex},
    net::TcpListener,
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use vpn_anyconnect::{AnyConnectConfig, AnyConnectEngine, Connect, Error, TransportError};
use vpn_core::{ConnectDeadline, EngineContext, VpnEngine, VpnError};
use vpn_trust::testing::{crl, expired_ca};

const HOST: &str = "cstp.test";
const LIMIT: Duration = Duration::from_secs(10);

struct Pki {
    ca: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
    leaf: Vec<u8>,
    acceptor: TlsAcceptor,
}

#[expect(deprecated, reason = "use the same ring provider as the client")]
fn pki() -> Pki {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&key).unwrap().der().to_vec();
    let issuer = Issuer::new(params, key);
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![HOST.to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
    Pki {
        ca,
        issuer,
        leaf: leaf.der().to_vec(),
        acceptor: TlsAcceptor::from(Arc::new(config)),
    }
}

/// Refuses the CONNECT request, if the client gets that far; returns whether it did.
async fn refuse(acceptor: &TlsAcceptor, io: impl AsyncRead + AsyncWrite + Unpin) -> bool {
    let Ok(mut tls) = acceptor.accept(io).await else {
        return false;
    };
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match tls.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => return false,
        }
    }
    tls.write_all(b"HTTP/1.1 401 Unauthorized\r\n\r\n")
        .await
        .unwrap();
    tls.flush().await.unwrap();
    true
}

#[tokio::test]
async fn the_cookie_is_sent_only_to_a_peer_that_is_not_revoked() {
    let pki = pki();
    let list = |revoked: &[&[u8]], days| crl(&pki.issuer, revoked, days).der().to_vec();
    let fresh = [&pki.ca[..], &list(&[], 5)].concat();
    let cases = [
        (pki.ca.clone(), HOST, true),
        (fresh.clone(), HOST, true),
        (fresh, "other.test", false),
        ([&pki.ca[..], &list(&[&pki.leaf], 5)].concat(), HOST, false),
        ([&pki.ca[..], &list(&[], -1)].concat(), HOST, false),
        (expired_ca().der().to_vec(), HOST, false),
    ];
    for (n, (trust, host, accepted)) in cases.into_iter().enumerate() {
        let (client, server) = duplex(8192);
        let request = Connect::new(host, 443, b"synthetic-cookie".to_vec()).unwrap();
        let (result, asked) = tokio::join!(
            request.establish(client, &trust),
            refuse(&pki.acceptor, server)
        );
        assert_eq!(asked, accepted, "case {n}");
        let expected = if accepted {
            TransportError::Protocol(Error::Refused)
        } else {
            TransportError::Tls
        };
        assert_eq!(result.err(), Some(expected), "case {n}");
    }
}

#[tokio::test]
async fn the_engine_enforces_lists_and_names_an_expired_ca() {
    let pki = pki();
    let list = |revoked: &[&[u8]]| crl(&pki.issuer, revoked, 5).der().to_vec();
    for (ca, crls, refusal, connects) in [
        (pki.ca.clone(), vec![list(&[])], "CONNECT refused", true),
        (
            pki.ca.clone(),
            vec![list(&[&pki.leaf])],
            "TLS handshake failed",
            true,
        ),
        (
            expired_ca().der().to_vec(),
            vec![],
            "CA certificate has expired",
            false,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = AnyConnectConfig::new(
            listener.local_addr().unwrap(),
            HOST,
            ca,
            b"synthetic-cookie".to_vec(),
            vec!["192.0.2.0/24".parse().unwrap()],
        )
        .unwrap()
        .with_crls(crls)
        .unwrap();
        let (events, _rx) = mpsc::channel(16);
        let ctx = EngineContext {
            cancel: Default::default(),
            legacy: vpn_core::LegacyReporter::new(events.clone()),
            events,
            packet_capacity: 16,
            deadline: ConnectDeadline::new(LIMIT, Duration::ZERO),
            prompter: None,
        };
        let engine = AnyConnectEngine::new(config);
        let peer = async {
            if connects {
                let (io, _) = listener.accept().await.unwrap();
                refuse(&pki.acceptor, io).await;
            }
        };
        let (result, ()) = timeout(LIMIT, async { tokio::join!(engine.connect(ctx), peer) })
            .await
            .unwrap();
        match result.err() {
            Some(VpnError::Rejected(why)) => assert!(why.contains(refusal), "{why}"),
            other => panic!("{other:?}, expected {refusal}"),
        }
    }
}

#[test]
fn an_unusable_list_is_a_configuration_error() {
    let pki = pki();
    let good = crl(&pki.issuer, &[], 5).der().to_vec();
    for bad in [vec![], b"text".to_vec(), good[..good.len() - 1].to_vec()] {
        let config = AnyConnectConfig::new(
            "192.0.2.1:443".parse().unwrap(),
            HOST,
            pki.ca.clone(),
            b"synthetic-cookie".to_vec(),
            vec!["192.0.2.0/24".parse().unwrap()],
        )
        .unwrap();
        assert!(matches!(
            config.with_crls(vec![good.clone(), bad]),
            Err(VpnError::Config(why)) if why.contains("revocation list")
        ));
    }
}

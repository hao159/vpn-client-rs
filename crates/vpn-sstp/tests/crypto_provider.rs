//! Its own test binary, so no other test installs a process-wide rustls provider
//! first. A library must not install one: in an application that also enables
//! rustls's aws-lc-rs provider, relying on the default panics.

use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{crypto::CryptoProvider, pki_types::PrivateKeyDer};
use tokio::{net::TcpListener, sync::mpsc};
use vpn_core::{ConnectDeadline, EngineContext, VpnEngine};
use vpn_sstp::{EapTls, Gateway, SstpConfig, SstpEngine};

#[tokio::test]
async fn configuring_and_connecting_never_installs_a_process_wide_provider() {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = params.self_signed(&key).unwrap().der().clone();
    let issuer = Issuer::new(params, key);
    let client_key = KeyPair::generate().unwrap();
    let client = CertificateParams::new(vec!["client.test".into()])
        .unwrap()
        .signed_by(&client_key, &issuer)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = SstpConfig::new(
        listener.local_addr().unwrap(),
        Gateway {
            name: "sstp.test".into(),
            ca: ca.clone(),
        },
        EapTls {
            identity: "anonymous".into(),
            server: Gateway {
                name: "auth.test".into(),
                ca,
            },
            chain: vec![client.der().clone()],
            private_key: PrivateKeyDer::try_from(client_key.serialize_der()).unwrap(),
        },
        vec!["10.0.1.0/24".parse().unwrap()],
    )
    .unwrap();
    // The gateway accepts TCP and closes it, so the client builds its HTTPS
    // configuration and starts the handshake.
    let gateway = async {
        drop(listener.accept().await.unwrap());
    };
    let (events, _rx) = mpsc::channel(16);
    let ctx = EngineContext {
        cancel: Default::default(),
        legacy: vpn_core::LegacyReporter::new(events.clone()),
        events,
        packet_capacity: 16,
        deadline: ConnectDeadline::new(Duration::from_secs(10), Duration::ZERO),
        prompter: None,
    };
    let engine = SstpEngine::new(config);
    let ((), result) = tokio::join!(gateway, engine.connect(ctx));
    assert!(result.is_err());
    assert!(CryptoProvider::get_default().is_none());
}

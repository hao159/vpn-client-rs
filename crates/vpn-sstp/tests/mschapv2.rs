//! The MS-CHAPv2 opt-in of the engine, against an in-process gateway on loopback.
#[allow(dead_code)]
mod common;
use common::*;
use std::time::Duration;
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::server::TlsStream;
use vpn_core::{
    ConnectDeadline, EngineContext, EstablishedTunnel, LegacyMechanism, SecurityPolicy,
    SessionEvent, VpnEngine, VpnError,
};
use vpn_ppp_eap::testing::ChapServer;
use vpn_sstp::{ChapCredentials, SstpConfig, SstpEngine};

const CHAP: u16 = 0xc223;
const ALLOWED: SecurityPolicy = SecurityPolicy::STRICT.allow(LegacyMechanism::PppMschapv2);

fn credentials() -> ChapCredentials {
    ChapCredentials::new("LAB\\user".into(), &"secret".to_owned().into()).unwrap()
}

/// Runs one connect attempt against `gateway`, which gets the TLS stream after the SSTP
/// call was opened and the client's LCP request was acknowledged.
async fn attempt<F>(
    gateway: impl FnOnce(TlsStream<TcpStream>, [u8; 32]) -> F,
) -> (Result<EstablishedTunnel, VpnError>, Vec<SessionEvent>)
where
    F: Future<Output = ()>,
{
    let fixture = fixture(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let config = SstpConfig::with_policy(
        endpoint,
        fixture.gateway,
        credentials(),
        vec!["10.0.0.0/16".parse().unwrap()],
        ALLOWED,
    )
    .unwrap();
    let (events, mut seen) = tokio::sync::mpsc::channel(16);
    let ctx = EngineContext {
        cancel: Default::default(),
        legacy: vpn_core::LegacyReporter::new(events.clone()),
        events,
        deadline: ConnectDeadline::new(Duration::from_secs(8), Duration::ZERO),
        packet_capacity: 8,
        prompter: None,
    };
    let engine = SstpEngine::new(config);
    let server = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut io = fixture.tls.accept(tcp).await.unwrap();
        open_call(&mut io, endpoint.port()).await;
        assert_eq!(read(&mut io, LCP).await, [1, 1, 0, 4]);
        send(&mut io, LCP, &[2, 1, 0, 4]).await;
        gateway(io, fixture.digest).await;
    };
    let (result, ()) = timeout(Duration::from_secs(10), async {
        tokio::join!(engine.connect(ctx), server)
    })
    .await
    .unwrap();
    let mut events = Vec::new();
    while let Ok(event) = seen.try_recv() {
        events.push(event);
    }
    (result, events)
}

/// Asks for PAP, MS-CHAPv1 and EAP, which are all answered with MS-CHAPv2, then for that.
async fn negotiate(io: &mut TlsStream<TcpStream>) {
    let others: [&[u8]; 3] = [
        &[3, 4, 0xc0, 0x23],
        &[3, 5, 0xc2, 0x23, 0x80],
        &[3, 4, 0xc2, 0x27],
    ];
    for other in others {
        let request = [&[1, 2, 0, 4 + other.len() as u8], other].concat();
        send(io, LCP, &request).await;
        assert_eq!(read(io, LCP).await, [3, 2, 0, 9, 3, 5, 0xc2, 0x23, 0x81]);
    }
    send(io, LCP, &[1, 3, 0, 9, 3, 5, 0xc2, 0x23, 0x81]).await;
    assert_eq!(read(io, LCP).await, [2, 3, 0, 9, 3, 5, 0xc2, 0x23, 0x81]);
}

fn warned(events: &[SessionEvent]) -> bool {
    events.iter().any(|e| {
        matches!(e, SessionEvent::SecurityWarning(w) if w.mechanism == LegacyMechanism::PppMschapv2)
    })
}

#[tokio::test]
async fn mschapv2_keys_bind_the_call_and_the_use_is_reported() {
    let (result, events) = attempt(|mut io, digest| async move {
        negotiate(&mut io).await;
        let mut chap = ChapServer::new("LAB\\user", "secret");
        send(&mut io, CHAP, &chap.challenge(4)).await;
        let response = read(&mut io, CHAP).await;
        send(&mut io, CHAP, &chap.verdict(&response)).await;
        let keys = chap.keys.expect("the client knows the password");
        assert_binding(frame(&mut io).await, &keys[..], digest);
        negotiate_ipcp(&mut io).await;
        io.shutdown().await.unwrap();
    })
    .await;
    let tunnel = result.unwrap();
    assert_eq!(tunnel.config.addresses, ["10.0.1.2/32".parse().unwrap()]);
    assert!(warned(&events), "{events:?}");
}

#[tokio::test]
async fn a_gateway_that_does_not_know_the_password_gets_no_binding() {
    let (result, events) = attempt(|mut io, _| async move {
        negotiate(&mut io).await;
        let mut chap = ChapServer::new("LAB\\user", "other");
        send(&mut io, CHAP, &chap.challenge(4)).await;
        let response = read(&mut io, CHAP).await;
        chap.verdict(&response);
        let mut forged = b"\x03\x04\x00\x2eS=".to_vec();
        forged.extend_from_slice(&[b'0'; 40]);
        send(&mut io, CHAP, &forged).await;
        // The client hangs up instead of sending Call Connected.
        assert!(tokio::io::AsyncReadExt::read_u8(&mut io).await.is_err());
    })
    .await;
    let Err(VpnError::Rejected(why)) = result else {
        panic!("not rejected")
    };
    assert!(why.contains("did not prove"), "{why}");
    // It has our response, and with it something to work on the password with.
    assert!(warned(&events));
}

#[tokio::test]
async fn nothing_is_reported_before_a_challenge_is_answered() {
    let (result, events) = attempt(|mut io, _| async move {
        negotiate(&mut io).await;
        io.shutdown().await.unwrap();
    })
    .await;
    assert!(result.is_err());
    assert!(!warned(&events), "{events:?}");
}

#[tokio::test]
async fn refused_credentials_carry_the_gateways_reason() {
    let (result, _) = attempt(|mut io, _| async move {
        negotiate(&mut io).await;
        send(&mut io, CHAP, &ChapServer::new("x", "y").challenge(4)).await;
        read(&mut io, CHAP).await;
        send(&mut io, CHAP, b"\x04\x04\x00\x09E=691").await;
    })
    .await;
    let Err(VpnError::Rejected(why)) = result else {
        panic!("not rejected")
    };
    assert!(why.contains("E=691"), "{why}");
}

#[test]
fn mschapv2_needs_its_opt_in_and_sstp_takes_no_other() {
    let config = |policy| {
        let gateway = fixture(true).gateway;
        let routes = vec!["10.0.0.0/16".parse().unwrap()];
        let endpoint = "192.0.2.1:443".parse().unwrap();
        SstpConfig::with_policy(endpoint, gateway, credentials(), routes, policy)
            .map(drop)
            .map_err(|e| e.to_string())
    };
    config(ALLOWED).unwrap();
    assert!(
        config(SecurityPolicy::STRICT)
            .unwrap_err()
            .contains("ppp-mschapv2")
    );
    assert!(config(ALLOWED.allow(LegacyMechanism::IkeV1)).is_err());
}

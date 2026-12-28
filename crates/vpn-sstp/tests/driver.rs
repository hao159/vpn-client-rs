//! Exercise the production SSTP engine on loopback with a synthetic TLS peer.
mod common;

use common::{Fixture, establish, fixture, frame};
use std::time::Duration;
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::{advance, pause, resume, timeout},
};
use tokio_rustls::server::TlsStream;
use vpn_core::{
    ConnectDeadline, EngineContext, EstablishedTunnel, SessionEvent, VpnEngine, VpnError,
};
use vpn_sstp::{SstpConfig, SstpEngine};

const LIMIT: Duration = Duration::from_secs(10);
const PROBE: [u8; 8] = [16, 1, 0, 8, 0, 8, 0, 0];
const REPLY: [u8; 8] = [16, 1, 0, 8, 0, 9, 0, 0];

async fn connect() -> (
    TlsStream<TcpStream>,
    EstablishedTunnel,
    mpsc::Receiver<SessionEvent>,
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
    let config = SstpConfig::new(
        endpoint,
        gateway,
        auth,
        vec!["10.0.1.0/24".parse().unwrap()],
    )
    .unwrap();
    let engine = SstpEngine::new(config);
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
        let (socket, addr) = listener.accept().await.unwrap();
        assert!(addr.ip().is_loopback());
        socket.set_nodelay(true).unwrap();
        let mut io = tls.accept(socket).await.unwrap();
        establish(&mut io, &mut inner, digest, endpoint.port()).await;
        io
    };
    let (io, tunnel) = timeout(LIMIT, async { tokio::join!(peer, engine.connect(ctx)) })
        .await
        .unwrap();
    (io, tunnel.unwrap(), rx)
}

// Only advance the driver's timer. Never wait on real OS I/O with the clock
// paused, since Tokio can otherwise skip ahead while a loopback write is in flight.
async fn skip(seconds: u64) {
    pause();
    advance(Duration::from_secs(seconds)).await;
    resume();
}

async fn ping(io: &mut TlsStream<TcpStream>) {
    io.write_all(&PROBE).await.unwrap();
    io.flush().await.unwrap();
    assert_eq!(timeout(LIMIT, frame(io)).await.unwrap(), REPLY);
}

#[tokio::test]
async fn valid_inbound_frames_reset_idle_and_a_silent_probe_expires_once() {
    let (mut io, tunnel, mut events) = connect().await;
    // A successful reply confirms that the driver is polling the established link.
    ping(&mut io).await;
    // More than one minute overall, but no single idle period reaches a minute.
    for _ in 0..2 {
        skip(40).await;
        ping(&mut io).await;
    }

    skip(61).await;
    assert_eq!(timeout(LIMIT, frame(&mut io)).await.unwrap(), PROBE);
    io.write_all(&REPLY).await.unwrap();
    // The next reply also confirms processing of the preceding Echo Response.
    ping(&mut io).await;
    skip(61).await;
    assert_eq!(timeout(LIMIT, frame(&mut io)).await.unwrap(), PROBE);

    // Leave the second probe unanswered. The socket and packet channels remain open.
    skip(40).await;
    assert!(!tunnel.driver.is_finished());
    skip(21).await;
    assert!(matches!(
        timeout(LIMIT, tunnel.driver).await.unwrap().unwrap(),
        Err(VpnError::TunnelLost(_))
    ));
    let mut expirations = 0;
    while let Ok(event) = events.try_recv() {
        if matches!(event, SessionEvent::ConnectionExpired) {
            expirations += 1;
        }
    }
    assert_eq!(expirations, 1);
}

#[tokio::test]
async fn gateway_disconnect_is_acknowledged_and_not_reported_as_idle_expiry() {
    let (mut io, tunnel, mut events) = connect().await;
    io.write_all(&[16, 1, 0, 8, 0, 6, 0, 0]).await.unwrap();
    io.flush().await.unwrap();
    assert_eq!(
        timeout(LIMIT, frame(&mut io)).await.unwrap(),
        [16, 1, 0, 8, 0, 7, 0, 0]
    );
    assert!(matches!(
        timeout(LIMIT, tunnel.driver).await.unwrap().unwrap(),
        Err(VpnError::ServerClosed(_))
    ));
    while let Ok(event) = events.try_recv() {
        assert!(!matches!(event, SessionEvent::ConnectionExpired));
    }
}

#[tokio::test]
async fn a_ppp_terminate_request_is_acknowledged_and_closes_the_session() {
    for proto in [[0xc0, 0x21], [0x80, 0x21]] {
        let (mut io, tunnel, _events) = connect().await;
        // Terminate-Request 7 with four bytes of data, as Windows sends it.
        let mut request = vec![16, 0, 0, 16, 0xff, 3, proto[0], proto[1]];
        request.extend_from_slice(&[5, 7, 0, 8, 1, 2, 3, 4]);
        io.write_all(&request).await.unwrap();
        io.flush().await.unwrap();
        assert_eq!(
            timeout(LIMIT, frame(&mut io)).await.unwrap(),
            [16, 0, 0, 12, 0xff, 3, proto[0], proto[1], 6, 7, 0, 4]
        );
        assert!(matches!(
            timeout(LIMIT, tunnel.driver).await.unwrap().unwrap(),
            Err(VpnError::ServerClosed(_))
        ));
    }
}

#[tokio::test]
async fn any_other_ppp_control_packet_on_an_open_link_is_a_refusal() {
    // A new Configure-Request, and a Terminate-Request longer than its frame.
    for packet in [[1, 7, 0, 4], [5, 7, 0, 9]] {
        let (mut io, tunnel, _events) = connect().await;
        let mut request = vec![16, 0, 0, 12, 0xff, 3, 0xc0, 0x21];
        request.extend_from_slice(&packet);
        io.write_all(&request).await.unwrap();
        io.flush().await.unwrap();
        assert!(matches!(
            timeout(LIMIT, tunnel.driver).await.unwrap().unwrap(),
            Err(VpnError::Rejected(_))
        ));
    }
}

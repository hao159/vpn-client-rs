//! Ephemeral clients on one isolated stock SoftEther virtual hub.
#![cfg(all(feature = "sstp", target_os = "linux"))]

use std::{
    env,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::timeout;
use vpn_client::{
    ConnectOptions, Profile, ProfileSection, Session, SessionEvent, SessionState, VpnClient,
};

/// Loopback relay the fixture runs in front of the stock listener.
const RELAY: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 5556);

async fn join(client: &VpnClient, label: &str) -> Session {
    let dir = env::current_dir().unwrap();
    let profile = Profile::load(&dir, label).unwrap();
    let ProfileSection::Sstp(section) = profile.section() else {
        panic!("wrong protocol");
    };
    assert_eq!(section.endpoint, SocketAddr::from(([127, 0, 0, 1], 5555)));
    let config = profile.into_connect_config().unwrap();
    eprintln!("phase: profile");
    let session = client.connect(config, Default::default()).await.unwrap();
    let info = session.tunnel_config();
    assert_eq!(info.addresses.len(), 1);
    let IpAddr::V4(lease) = info.addresses[0].addr() else {
        panic!("expected an IPv4 lease");
    };
    assert_eq!(&lease.octets()[..3], &[192, 168, 30]);
    assert_eq!(info.routes[0].to_string(), "192.168.30.0/24");
    assert_eq!(session.state(), SessionState::Connected);
    eprintln!("phase: negotiated");
    session
}

#[tokio::test]
#[ignore = "only in the disposable stock SSTP namespace"]
async fn softether_client_pair() {
    assert_eq!(env::var("VPNRS_STOCK_SSTP").as_deref(), Ok("1"));
    timeout(Duration::from_secs(75), async {
        let client = VpnClient::new();
        let first = join(&client, "one").await;
        let second = join(&client, "two").await;
        let a = SocketAddr::new(first.tunnel_config().addresses[0].addr(), 9021);
        let b = SocketAddr::new(second.tunnel_config().addresses[0].addr(), 9022);
        assert_ne!(a.ip(), b.ip());
        let from = first.udp_bind(a).unwrap();
        let to = second.udp_bind(b).unwrap();
        let mut message = [0; 128];
        getrandom::fill(&mut message).unwrap();
        let mut buf = [0; 256];
        from.send_to(&message, b).await.unwrap();
        let (n, peer) = timeout(Duration::from_secs(8), to.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(peer == a && buf[..n] == message);
        eprintln!("phase: forward");
        to.send_to(&buf[..n], a).await.unwrap();
        let (n, peer) = timeout(Duration::from_secs(8), from.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(peer == b && buf[..n] == message);
        eprintln!("phase: return");
        for session in [first, second] {
            assert_eq!(session.state(), SessionState::Connected);
            let watch = session.watch_state();
            session.disconnect().await.unwrap();
            assert_eq!(*watch.borrow(), SessionState::Disconnected);
        }
        assert!(client.sessions().is_empty());
        eprintln!("phase: disconnected");
    })
    .await
    .unwrap();
}

/// How the fixture's relay breaks the managed session's connection.
#[derive(Clone, Copy, PartialEq)]
enum Cut {
    /// The client side gets a TCP reset.
    Reset,
    /// Nothing crosses in either direction and nothing is closed.
    Silence,
}

#[tokio::test]
#[ignore = "only in the disposable stock SSTP namespace with the reset relay"]
async fn softether_managed_recovery() {
    recovery(Cut::Reset).await;
}

#[tokio::test]
#[ignore = "only in the disposable stock SSTP namespace with the silent relay"]
async fn softether_blackhole_recovery() {
    recovery(Cut::Silence).await;
}

/// Sends a fresh datagram to the echo peer and checks the reply.
async fn echo(socket: &vpn_client::UdpSocket, peer: SocketAddr) -> bool {
    let mut message = [0; 128];
    getrandom::fill(&mut message).unwrap();
    let mut buf = [0; 256];
    if socket.send_to(&message, peer).await.is_err() {
        return false;
    }
    match timeout(Duration::from_secs(8), socket.recv_from(&mut buf)).await {
        Ok(Ok((n, from))) => from == peer && buf[..n] == message,
        _ => false,
    }
}

/// Before teardown, one lost transport and one reconnect, nothing else except
/// inbound packets the client's own filter dropped (the hub may send traffic
/// outside the route; the fixture reports the count). A silent path must be
/// detected by the idle probe alone, a reset never by it. Teardown must be the
/// plain two-step one.
fn clean_recovery_events(cut: Cut, before: &[SessionEvent], after: &[SessionEvent]) -> bool {
    use SessionEvent::{
        ConnectionExpired, HandshakeCompleted, PacketsDropped, RemoteSelected, StateChanged,
        Warning,
    };
    use SessionState::{Connected, Connecting, Disconnected, Disconnecting, Reconnecting};
    use vpn_client::Direction::Inbound;
    let (mut reconnects, mut warnings, mut expired) = (0, 0, 0);
    let allowed = before.iter().all(|event| match event {
        StateChanged(Connecting | Connected)
        | HandshakeCompleted
        | RemoteSelected { .. }
        | PacketsDropped {
            direction: Inbound, ..
        } => true,
        StateChanged(Reconnecting { .. }) => {
            reconnects += 1;
            true
        }
        ConnectionExpired => {
            expired += 1;
            true
        }
        Warning(reason) => {
            warnings += 1;
            reason.ends_with("tunnel connection lost: SSTP transport interrupted")
        }
        _ => false,
    });
    let detected = match cut {
        Cut::Reset => expired == 0,
        Cut::Silence => expired == 1,
    };
    allowed
        && detected
        && reconnects == 1
        && warnings <= 1
        && after == [StateChanged(Disconnecting), StateChanged(Disconnected)]
}

#[test]
fn a_recovery_allows_one_lost_transport_and_one_reconnect_only() {
    use SessionEvent::{ConnectionExpired, StateChanged, Warning};
    use SessionState::{Connected, Disconnected, Disconnecting, Reconnecting};
    let lost =
        Warning("tunnel driver stopped: tunnel connection lost: SSTP transport interrupted".into());
    let teardown = [StateChanged(Disconnecting), StateChanged(Disconnected)];
    let reset = [
        StateChanged(Connected),
        lost.clone(),
        StateChanged(Reconnecting { attempt: 1 }),
        StateChanged(Connected),
    ];
    assert!(clean_recovery_events(Cut::Reset, &reset, &teardown));
    let mut filtered = reset.to_vec();
    filtered.insert(
        1,
        SessionEvent::PacketsDropped {
            direction: vpn_client::Direction::Inbound,
            count: 1,
        },
    );
    assert!(clean_recovery_events(Cut::Reset, &filtered, &teardown));
    filtered[1] = SessionEvent::PacketsDropped {
        direction: vpn_client::Direction::Outbound,
        count: 1,
    };
    assert!(!clean_recovery_events(Cut::Reset, &filtered, &teardown));
    assert!(!clean_recovery_events(Cut::Silence, &reset, &teardown));
    let mut silent = reset.to_vec();
    silent.insert(1, ConnectionExpired);
    assert!(clean_recovery_events(Cut::Silence, &silent, &teardown));
    assert!(!clean_recovery_events(Cut::Reset, &silent, &teardown));
    let mut twice = reset.to_vec();
    twice.extend([
        StateChanged(Reconnecting { attempt: 1 }),
        StateChanged(Connected),
    ]);
    assert!(!clean_recovery_events(Cut::Reset, &twice, &teardown));
    let refused = Warning(
        "tunnel driver stopped: the server closed the tunnel: SSTP peer disconnected".into(),
    );
    assert!(!clean_recovery_events(
        Cut::Reset,
        &[StateChanged(Connected), refused],
        &teardown
    ));
    assert!(!clean_recovery_events(Cut::Reset, &reset, &teardown[..1]));
}

/// A one-shot session echoes datagrams for a managed session that reaches the
/// gateway through the fixture's relay. After the first echo the relay breaks
/// the managed connection. The session must reconnect with fresh EAP-TLS, keep
/// the same lease and routes, refuse the old socket and echo again.
async fn recovery(cut: Cut) {
    assert_eq!(env::var("VPNRS_STOCK_SSTP").as_deref(), Ok("1"));
    // The idle probe fires after 60 s and gives up 60 s later.
    let outage = match cut {
        Cut::Reset => Duration::from_secs(25),
        Cut::Silence => Duration::from_secs(150),
    };
    timeout(outage + Duration::from_secs(50), async {
        let client = VpnClient::new();
        let responder = join(&client, "two").await;
        let echo_at = SocketAddr::new(responder.tunnel_config().addresses[0].addr(), 9022);
        let echo_socket = responder.udp_bind(echo_at).unwrap();
        let echoer = tokio::spawn(async move {
            let mut buf = [0; 2048];
            while let Ok((n, from)) = echo_socket.recv_from(&mut buf).await {
                if echo_socket.send_to(&buf[..n], from).await.is_err() {
                    break;
                }
            }
        });

        let dir = env::current_dir().unwrap();
        let profile = Profile::load(&dir, "managed").unwrap();
        let ProfileSection::Sstp(section) = profile.section() else {
            panic!("wrong protocol");
        };
        assert_eq!(section.endpoint, RELAY);
        let config = profile.into_connect_config().unwrap();
        assert!(config.supports_rebinding());
        let mut options = ConnectOptions::default();
        options.session.reconnect.initial_backoff = Duration::from_millis(200);
        let mut session = client.connect_rebinding(config, options).await.unwrap();
        let mut events = session.take_events().unwrap();
        let tunnel = session.tunnel_config();
        let IpAddr::V4(lease) = tunnel.addresses[0].addr() else {
            panic!("expected an IPv4 lease");
        };
        assert_eq!(&lease.octets()[..3], &[192, 168, 30]);
        assert_ne!(tunnel.addresses[0].addr(), echo_at.ip());
        eprintln!("phase: managed");

        let stale = session
            .udp_bind(SocketAddr::new(lease.into(), 9021))
            .unwrap();
        let mut ok = echo(&stale, echo_at).await;
        if ok {
            eprintln!("phase: echo");
        }
        let mut states = session.watch_state();
        assert_eq!(*states.borrow_and_update(), SessionState::Connected);
        eprintln!("lab-break-transport");
        let reconnected = timeout(outage, async {
            // A tunnel up longer than the backoff may skip a visible
            // `Reconnecting`; the event check requires exactly one.
            states.changed().await.is_ok()
                && states
                    .wait_for(|s| *s == SessionState::Connected)
                    .await
                    .is_ok()
        })
        .await
        .unwrap_or(false);
        ok &= reconnected;
        if reconnected {
            eprintln!("phase: reconnected");
            if session.tunnel_config() == tunnel {
                eprintln!("phase: same policy");
            } else {
                ok = false;
            }
            if stale.send_to(b"stale", echo_at).await.is_err() {
                eprintln!("phase: old socket closed");
            } else {
                ok = false;
            }
            let fresh = session
                .udp_bind(SocketAddr::new(lease.into(), 9023))
                .unwrap();
            if echo(&fresh, echo_at).await {
                eprintln!("phase: echo");
            } else {
                ok = false;
            }
        }
        let before: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        let connected = session.state() == SessionState::Connected;
        let watch = session.watch_state();
        session.disconnect().await.unwrap();
        assert_eq!(*watch.borrow(), SessionState::Disconnected);
        let after: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        let events_ok = clean_recovery_events(cut, &before, &after);
        let drops: u64 = before
            .iter()
            .map(|event| match event {
                SessionEvent::PacketsDropped {
                    direction: vpn_client::Direction::Inbound,
                    count,
                } => *count,
                _ => 0,
            })
            .sum();
        eprintln!("lab-inbound-drops: {drops}");
        if !events_ok {
            for event in before.iter().chain(&after) {
                eprintln!("event: {}", describe(event));
            }
        }
        responder.disconnect().await.unwrap();
        echoer.abort();
        assert!(client.sessions().is_empty());
        assert!(ok && connected && events_ok, "unexpected recovery outcome");
        eprintln!("phase: disconnected");
    })
    .await
    .unwrap();
}

/// Event kinds only: warnings name a fixed reason, never data or keys.
fn describe(event: &SessionEvent) -> String {
    match event {
        SessionEvent::StateChanged(state) => format!("state {state:?}"),
        SessionEvent::Warning(reason) => format!("warning {reason}"),
        SessionEvent::ConnectionExpired => "expired".into(),
        SessionEvent::HandshakeCompleted => "handshake".into(),
        SessionEvent::RemoteSelected { .. } => "remote selected".into(),
        SessionEvent::PacketsDropped { direction, count } => {
            format!("dropped {direction:?} {count}")
        }
        _ => "other".into(),
    }
}

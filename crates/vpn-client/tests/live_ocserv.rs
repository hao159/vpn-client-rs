//! Stock ocserv fixture. Only the disposable, network-isolated Linux job
//! supplies this test's one-use cookie, via stdin, never an environment value.
#![cfg(all(target_os = "linux", feature = "anyconnect"))]

use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use vpn_client::{
    AnyConnectConfig, ConnectConfig, ConnectOptions, DnsError, Error, Session, SessionEvent,
    SessionState, VpnClient,
};
use vpn_netstack::NetStackError;
use zeroize::Zeroizing;

const SERVICE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
const GATEWAY: Ipv4Addr = Ipv4Addr::LOCALHOST;

// Keep diagnostics finite: never interpolate an error or packet.
fn net_error(error: NetStackError) {
    let category = match error {
        NetStackError::Closed => "stack closed",
        NetStackError::ConnectionReset => "stack refused or reset",
        NetStackError::ConnectTimeout => "stack connect timeout",
        NetStackError::AddressFamily(_) => "address family",
        NetStackError::AddressInUse(_) => "address in use",
        NetStackError::DatagramTruncated { .. } => "datagram truncated",
        _ => "other stack error",
    };
    eprintln!("fixture error: {category}");
}

fn client_error(error: Error) {
    match error {
        Error::Net(error) | Error::Dns(DnsError::Net(error)) => net_error(error),
        Error::Io(error) | Error::Dns(DnsError::Io(error)) => io_error(error),
        Error::Dns(DnsError::Timeout) => eprintln!("fixture error: DNS timeout"),
        Error::Dns(DnsError::NoRecords(_)) => eprintln!("fixture error: DNS no records"),
        Error::Dns(_) => eprintln!("fixture error: DNS failure"),
        _ => eprintln!("fixture error: session unavailable"),
    }
}

// The session monitor reports an asynchronous exit through its event queue.
// Never forward arbitrary warning strings to the test harness.
fn driver_warning(message: &str) {
    let category = match message
        .strip_prefix("tunnel driver stopped: ")
        .unwrap_or_default()
    {
        "driver panicked" => "driver panic",
        "driver exited" => "driver exited",
        "tunnel connection lost: invalid CSTP record" => "invalid record",
        "tunnel connection lost: unsupported CSTP option or message" => "unsupported record",
        "tunnel connection lost: CSTP limit exceeded" => "record limit",
        "tunnel connection lost: CSTP transport interrupted" => "transport interrupted",
        "tunnel connection lost: CSTP peer closed" => "peer closed",
        _ => "other warning",
    };
    eprintln!("fixture error: {category}");
}

// During Session::disconnect the userspace stack retires first. The raw
// monitor can observe Ok(Ok(())) from its driver before cancellation reaches
// the tunnel. No warning is acceptable before we explicitly start teardown.
fn clean_events(before: &[SessionEvent], after: &[SessionEvent]) -> bool {
    use SessionEvent::{HandshakeCompleted, RemoteSelected, StateChanged, Warning};
    use SessionState::{Connected, Connecting, Disconnected, Disconnecting, Failed};
    if !before.iter().all(|event| {
        matches!(
            event,
            StateChanged(Connecting | Connected) | HandshakeCompleted | RemoteSelected { .. }
        )
    }) {
        return false;
    }
    match after {
        [StateChanged(Disconnecting), StateChanged(Disconnected)] => true,
        [
            StateChanged(Failed),
            Warning(reason),
            StateChanged(Disconnected),
        ] => reason == "tunnel driver stopped: driver exited",
        _ => false,
    }
}

#[test]
fn explicit_teardown_does_not_excuse_early_or_failed_driver_exits() {
    use SessionEvent::{StateChanged, Warning};
    use SessionState::{Connected, Disconnected, Disconnecting, Failed};
    let exit = Warning("tunnel driver stopped: driver exited".into());
    let ordinary = [StateChanged(Disconnecting), StateChanged(Disconnected)];
    let retired = [
        StateChanged(Failed),
        exit.clone(),
        StateChanged(Disconnected),
    ];
    assert!(clean_events(&[StateChanged(Connected)], &ordinary));
    assert!(clean_events(&[StateChanged(Connected)], &retired));
    assert!(!clean_events(std::slice::from_ref(&exit), &ordinary));
    assert!(!clean_events(&[StateChanged(Failed)], &retired));
    assert!(!clean_events(&[], &retired[..2]));
    assert!(!clean_events(&[], &retired[1..]));
    assert!(!clean_events(&[], &[retired.to_vec(), vec![exit]].concat()));
    for warning in [
        "driver panicked",
        "driver exited later",
        "tunnel connection lost: invalid CSTP record",
    ] {
        let mut failed = retired.clone();
        failed[1] = Warning(format!("tunnel driver stopped: {warning}"));
        assert!(!clean_events(&[], &failed));
    }
}

fn io_error(error: std::io::Error) {
    use std::io::ErrorKind;
    let category = match error.kind() {
        ErrorKind::ConnectionReset => "connection reset",
        ErrorKind::NotConnected => "not connected",
        ErrorKind::BrokenPipe => "broken pipe",
        ErrorKind::UnexpectedEof => "short read",
        _ => "other I/O error",
    };
    eprintln!("fixture error: {category}");
}

fn challenge() -> Result<[u8; 32], ()> {
    let mut msg = [0; 32];
    getrandom::fill(&mut msg).map_err(|_| eprintln!("fixture error: RNG"))?;
    Ok(msg)
}

async fn tcp_echo(session: &Session, service: SocketAddr) -> Result<(), ()> {
    let mut tcp = session.tcp_connect(service).await.map_err(client_error)?;
    eprintln!("fixture: tcp connected");
    let msg = challenge()?;
    tcp.write_all(&msg).await.map_err(io_error)?;
    eprintln!("fixture: tcp written");
    let mut received = [0; 32];
    tcp.read_exact(&mut received).await.map_err(io_error)?;
    eprintln!("fixture: tcp read");
    if received != msg {
        eprintln!("fixture error: TCP payload mismatch");
        return Err(());
    }
    eprintln!("fixture: tcp");
    Ok(())
}

async fn udp_echo(session: &Session, service: SocketAddr) -> Result<(), ()> {
    let udp = session
        .udp_bind("0.0.0.0:0".parse().unwrap())
        .map_err(client_error)?;
    eprintln!("fixture: udp bound");
    let msg = challenge()?;
    if udp.send_to(&msg, service).await.map_err(net_error)? != msg.len() {
        eprintln!("fixture error: short UDP send");
        return Err(());
    }
    eprintln!("fixture: udp sent");
    let mut received = [0; 32];
    let reply = udp.recv_from(&mut received).await.map_err(net_error)?;
    if reply != (32, service) || received != msg {
        eprintln!("fixture error: UDP reply mismatch");
        return Err(());
    }
    eprintln!("fixture: udp");
    Ok(())
}

#[tokio::test]
#[ignore = "only the isolated ci/ocserv-peer-lab runner can supply the fixture"]
async fn stock_ocserv_ipv4_echo() {
    assert_eq!(std::env::var("VPNRS_OCSERV_FIXTURE").as_deref(), Ok("1"));
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    assert!(
        status
            .lines()
            .any(|line| line == "CapEff:\t0000000000000000")
    );
    let user = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .unwrap();
    assert!(user.split_whitespace().skip(1).all(|v| v == "33"));
    let mut cookie = Zeroizing::new(Vec::with_capacity(4097));
    std::io::stdin()
        .take(4097)
        .read_to_end(&mut cookie)
        .unwrap();
    assert!((1..=4096).contains(&cookie.len()));
    let cfg = AnyConnectConfig::new(
        SocketAddr::from((GATEWAY, 8443)),
        "ocserv.test",
        std::fs::read("/run/lab/ca.der").unwrap(),
        std::mem::take(&mut *cookie),
        vec!["192.0.2.7/32".parse().unwrap()],
    )
    .unwrap();
    eprintln!("fixture: configured");
    let client = VpnClient::new();
    timeout(Duration::from_secs(20), async {
        let mut session = client
            .connect(ConnectConfig::AnyConnect(cfg), ConnectOptions::default())
            .await
            .unwrap();
        eprintln!("fixture: connected");
        let mut events = session.take_events().unwrap();
        let tunnel = session.tunnel_config();
        assert_eq!(tunnel.addresses.len(), 1);
        let IpAddr::V4(local) = tunnel.addresses[0].addr() else {
            panic!("expected IPv4 lease")
        };
        assert_eq!(&local.octets()[..3], &[10, 217, 0]);
        assert!((576..=1406).contains(&tunnel.mtu));
        assert_eq!(tunnel.routes.len(), 1);
        assert_eq!(tunnel.routes[0].to_string(), "192.0.2.7/32");
        assert_eq!(tunnel.dns, [IpAddr::V4(SERVICE)]);
        eprintln!("fixture: policy");
        let dns_ok = match session.resolve("echo.test").await {
            Ok(addresses) if addresses == [IpAddr::V4(SERVICE)] => {
                eprintln!("fixture: dns");
                true
            }
            Ok(_) => {
                eprintln!("fixture error: DNS mismatch");
                false
            }
            Err(error) => {
                client_error(error);
                false
            }
        };
        let service = SocketAddr::from((SERVICE, 18080));
        // Do not stop at the first socket error: keep the independent UDP
        // and teardown evidence. Both exact payloads are still mandatory.
        let tcp = timeout(Duration::from_secs(8), tcp_echo(&session, service)).await;
        if tcp.is_err() {
            eprintln!("fixture error: TCP timeout");
        }
        let udp = timeout(Duration::from_secs(4), udp_echo(&session, service)).await;
        if udp.is_err() {
            eprintln!("fixture error: UDP timeout");
        }
        let before: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        let state = session.watch_state();
        let connected = session.state() == SessionState::Connected;
        if !connected {
            eprintln!("fixture error: session ended");
        }
        session.disconnect().await.unwrap();
        assert_eq!(*state.borrow(), SessionState::Disconnected);
        assert!(client.sessions().is_empty());
        let after: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        let data_ok = connected && dns_ok && matches!(tcp, Ok(Ok(()))) && matches!(udp, Ok(Ok(())));
        if !data_ok || !clean_events(&before, &after) {
            for event in before.iter().chain(&after) {
                if let SessionEvent::Warning(message) = event {
                    driver_warning(message);
                }
            }
            panic!("unexpected data or disconnect outcome");
        }
        eprintln!("fixture: disconnected");
    })
    .await
    .unwrap();
}

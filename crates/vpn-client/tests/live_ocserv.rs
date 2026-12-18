//! Stock ocserv fixture. Only the disposable, network-isolated Linux lab
//! supplies this test's one-use cookie, via stdin, never an environment value.
#![cfg(all(target_os = "linux", feature = "anyconnect"))]

use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use vpn_client::{
    AnyConnectConfig, ConnectConfig, ConnectOptions, Direction, DnsError, Error, Session,
    SessionEvent, SessionState, VpnClient,
};
use vpn_netstack::NetStackError;
use zeroize::Zeroizing;

const SERVICE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
const SERVICE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 7, 0, 0, 0, 0, 7);
const GATEWAY: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// The fixture's relay in front of ocserv; it resets the client's connection on request.
const RELAY_PORT: u16 = 8444;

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
    let bind = if service.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let udp = session
        .udp_bind(bind.parse().unwrap())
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
#[ignore = "requires the isolated local scripts/interop/ocserv/run.sh fixture"]
async fn stock_ocserv_ipv4_echo() {
    run(Mode::Ipv4).await;
}

#[tokio::test]
#[ignore = "requires the isolated dual-stack scripts/interop/ocserv/run.sh fixture"]
async fn stock_ocserv_dual_stack_echo() {
    run(Mode::Dual).await;
}

#[tokio::test]
#[ignore = "requires the isolated dual-stack scripts/interop/ocserv/run.sh refusal fixture"]
async fn stock_ocserv_disjoint_ipv6() {
    run(Mode::Disjoint).await;
}

#[tokio::test]
#[ignore = "requires the isolated scripts/interop/ocserv/run.sh recovery fixture"]
async fn stock_ocserv_managed_recovery() {
    run_recovery().await;
}

enum Mode {
    Ipv4,
    Dual,
    Disjoint,
}

/// Runs only as UID 33 with no capabilities, inside the isolated fixture.
fn require_fixture_context() {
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
}

/// One cookie from the supervisor: a 2-byte big-endian length, then 1–4096 bytes.
/// The supervisor writes one after each fresh stock login, never a reused one.
fn read_cookie() -> Option<Zeroizing<Vec<u8>>> {
    let mut stdin = std::io::stdin().lock();
    let mut len = [0; 2];
    stdin.read_exact(&mut len).ok()?;
    let len = usize::from(u16::from_be_bytes(len));
    if !(1..=4096).contains(&len) {
        return None;
    }
    let mut cookie = Zeroizing::new(vec![0; len]);
    stdin.read_exact(&mut cookie).ok()?;
    Some(cookie)
}

async fn dns_ok(session: &Session) -> bool {
    match session.resolve("echo.test").await {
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
    }
}

/// Before teardown, a recovery may show one lost-transport warning and one
/// reconnect; nothing else. Teardown itself must be clean, as in [`clean_events`].
fn clean_recovery_events(before: &[SessionEvent], after: &[SessionEvent]) -> bool {
    use SessionEvent::{HandshakeCompleted, RemoteSelected, StateChanged, Warning};
    use SessionState::{Connected, Connecting, Reconnecting};
    let mut reconnects = 0;
    let mut warnings = 0;
    let allowed = before.iter().all(|event| match event {
        StateChanged(Connecting | Connected) | HandshakeCompleted | RemoteSelected { .. } => true,
        StateChanged(Reconnecting { .. }) => {
            reconnects += 1;
            true
        }
        Warning(reason) => {
            warnings += 1;
            reason.ends_with("tunnel connection lost: CSTP transport interrupted")
                || reason.ends_with("tunnel connection lost: CSTP peer closed")
        }
        _ => false,
    });
    allowed && reconnects == 1 && warnings <= 1 && clean_events(&[], after)
}

#[test]
fn a_recovery_allows_one_lost_transport_and_one_reconnect_only() {
    use SessionEvent::{StateChanged, Warning};
    use SessionState::{Connected, Disconnected, Disconnecting, Reconnecting};
    let lost =
        Warning("tunnel driver stopped: tunnel connection lost: CSTP transport interrupted".into());
    let teardown = [StateChanged(Disconnecting), StateChanged(Disconnected)];
    let recovered = [
        StateChanged(Connected),
        lost.clone(),
        StateChanged(Reconnecting { attempt: 1 }),
        StateChanged(Connected),
    ];
    assert!(clean_recovery_events(&recovered, &teardown));
    assert!(clean_recovery_events(
        &recovered[..1]
            .iter()
            .chain(&recovered[2..])
            .cloned()
            .collect::<Vec<_>>(),
        &teardown
    ));
    assert!(!clean_recovery_events(&recovered[..1], &teardown));
    let twice = [recovered.to_vec(), recovered[2..].to_vec()].concat();
    assert!(!clean_recovery_events(&twice, &teardown));
    let mut other = recovered.clone();
    other[1] = Warning("tunnel driver stopped: tunnel connection lost: invalid CSTP record".into());
    assert!(!clean_recovery_events(&other, &teardown));
    assert!(!clean_recovery_events(&recovered, &teardown[..1]));
}

/// Managed recovery against stock ocserv. The relay resets the client's TCP
/// connection after the first data checks; the session must reconnect with a fresh
/// cookie from a new stock login, keep the same policy, fence the old socket, and
/// pass the same DNS and echo checks again before a clean teardown.
async fn run_recovery() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    require_fixture_context();
    let mut first = read_cookie().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let cfg = AnyConnectConfig::new(
        SocketAddr::from((GATEWAY, RELAY_PORT)),
        "ocserv.test",
        std::fs::read("/run/lab/ca.der").unwrap(),
        std::mem::take(&mut *first),
        vec!["192.0.2.7/32".parse().unwrap()],
    )
    .unwrap()
    .with_cookie_refresh(move || {
        count.fetch_add(1, Ordering::SeqCst);
        eprintln!("lab-cookie-request");
        async {
            let mut cookie = tokio::task::spawn_blocking(read_cookie)
                .await
                .ok()
                .flatten()?;
            Some(std::mem::take(&mut *cookie))
        }
    });
    eprintln!("fixture: configured");
    let client = VpnClient::new();
    timeout(Duration::from_secs(60), async {
        let mut options = ConnectOptions::default();
        options.session.reconnect.initial_backoff = Duration::from_millis(200);
        let mut session = client
            .connect_rebinding(ConnectConfig::AnyConnect(cfg), options)
            .await
            .inspect_err(|_| eprintln!("fixture error: session unavailable"))
            .unwrap();
        eprintln!("fixture: connected");
        let mut events = session.take_events().unwrap();
        let tunnel = session.tunnel_config();
        let IpAddr::V4(local) = tunnel.addresses[0].addr() else {
            panic!("expected IPv4 lease")
        };
        assert_eq!(tunnel.addresses.len(), 1);
        assert_eq!(&local.octets()[..3], &[10, 217, 0]);
        assert_eq!(tunnel.routes.len(), 1);
        assert_eq!(tunnel.routes[0].to_string(), "192.0.2.7/32");
        assert_eq!(tunnel.dns, [IpAddr::V4(SERVICE)]);
        eprintln!("lab-lease: {local}");
        eprintln!("fixture: policy");
        let service = SocketAddr::from((SERVICE, 18080));
        let mut data_ok = dns_ok(&session).await && echoes(&session, service).await;
        let stale = session
            .udp_bind("0.0.0.0:0".parse().unwrap())
            .map_err(client_error)
            .unwrap();
        let mut states = session.watch_state();
        // The supervisor resets the relayed connection now.
        eprintln!("lab-break-transport");
        let reconnected = timeout(Duration::from_secs(25), async {
            states
                .wait_for(|s| matches!(s, SessionState::Reconnecting { .. }))
                .await
                .is_ok()
                && {
                    eprintln!("fixture: reconnecting");
                    states
                        .wait_for(|s| *s == SessionState::Connected)
                        .await
                        .is_ok()
                }
        })
        .await
        .unwrap_or(false);
        if reconnected {
            eprintln!("fixture: reconnected");
        } else {
            eprintln!("fixture error: session ended");
        }
        data_ok &= reconnected;
        if reconnected {
            if session.tunnel_config() == tunnel {
                eprintln!("fixture: same policy");
            } else {
                eprintln!("fixture error: policy changed");
                data_ok = false;
            }
            if stale
                .send_to(b"stale", SocketAddr::from((SERVICE, 18080)))
                .await
                .is_err()
            {
                eprintln!("fixture: old socket closed");
            } else {
                eprintln!("fixture error: old socket open");
                data_ok = false;
            }
            data_ok &= dns_ok(&session).await;
            data_ok &= echoes(&session, service).await;
        }
        let fresh_cookies = calls.load(Ordering::SeqCst);
        let before: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        let connected = session.state() == SessionState::Connected;
        let state = session.watch_state();
        session.disconnect().await.unwrap();
        assert_eq!(*state.borrow(), SessionState::Disconnected);
        assert!(client.sessions().is_empty());
        let after: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        if !(data_ok && connected && fresh_cookies == 1) || !clean_recovery_events(&before, &after)
        {
            for event in before.iter().chain(&after) {
                if let SessionEvent::Warning(message) = event {
                    driver_warning(message);
                }
            }
            panic!("unexpected recovery, data or disconnect outcome");
        }
        eprintln!("fixture: disconnected");
    })
    .await
    .unwrap();
}

async fn echoes(session: &Session, service: SocketAddr) -> bool {
    // Continue after ordinary socket errors to preserve both outcomes.
    let tcp = timeout(Duration::from_secs(8), tcp_echo(session, service)).await;
    if tcp.is_err() {
        eprintln!("fixture error: TCP timeout");
    }
    let udp = timeout(Duration::from_secs(4), udp_echo(session, service)).await;
    if udp.is_err() {
        eprintln!("fixture error: UDP timeout");
    }
    matches!(tcp, Ok(Ok(()))) && matches!(udp, Ok(Ok(())))
}

// A dual-stack TUN may originate multicast. Count inbound policy drops
// separately from payload checks; the supervisor cross-checks the bound
// against the isolated namespace's multicast delta. Never hide a warning,
// expiration, outbound drop, or drop on the IPv4 control.
fn separate_drops(events: &mut Vec<SessionEvent>, dual: bool) {
    if dual {
        events.retain(|event| {
            if matches!(
                event,
                SessionEvent::PacketsDropped {
                    direction: Direction::Inbound,
                    count: 1
                }
            ) {
                eprintln!("lab-inbound-drop");
                false
            } else {
                true
            }
        });
    }
}

#[test]
fn only_individual_dual_inbound_drops_are_counted_separately() {
    use Direction::{Inbound, Outbound};
    let drop_event = |direction, count| SessionEvent::PacketsDropped { direction, count };
    let mut events = vec![
        drop_event(Inbound, 1),
        drop_event(Outbound, 1),
        drop_event(Inbound, 2),
        SessionEvent::ConnectionExpired,
    ];
    let all = events.clone();
    separate_drops(&mut events, false);
    assert_eq!(events, all);
    separate_drops(&mut events, true);
    assert_eq!(events, all[1..]);
}

async fn run(mode: Mode) {
    let dual = !matches!(mode, Mode::Ipv4);
    let disjoint = matches!(mode, Mode::Disjoint);
    require_fixture_context();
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
    let cfg = if dual {
        let route = if disjoint {
            "2001:db8:8::7/128"
        } else {
            "2001:db8:7::7/128"
        };
        cfg.with_ipv6_routes(vec![route.parse().unwrap()]).unwrap()
    } else {
        cfg
    };
    eprintln!("fixture: configured");
    let client = VpnClient::new();
    timeout(Duration::from_secs(if dual { 48 } else { 20 }), async {
        let result = client
            .connect(ConnectConfig::AnyConnect(cfg), ConnectOptions::default())
            .await;
        if disjoint {
            assert!(matches!(result,
                Err(Error::Vpn(vpn_core::VpnError::Rejected(reason)))
                if reason == "no usable CSTP split policy within the local route limits"));
            assert!(client.sessions().is_empty());
            eprintln!("fixture: disjoint ipv6 refused");
            return;
        }
        let mut session = result
            .inspect_err(|e| {
                let label = match e {
                    Error::Vpn(vpn_core::VpnError::Rejected(reason)) => match reason.as_str() {
                        "invalid CSTP CONNECT metadata" => "metadata",
                        "unsupported CSTP option or message" => "unsupported record",
                        "no usable CSTP split policy within the local route limits" => {
                            "split policy"
                        }
                        "CONNECT refused" => "CONNECT refused",
                        "CSTP limit exceeded" => "record limit",
                        "CSTP transport interrupted" => "transport interrupted",
                        "CSTP TLS handshake failed" => "TLS handshake",
                        "CSTP stream ended unexpectedly" => "peer closed",
                        _ => "session unavailable",
                    },
                    Error::Net(_) => "other stack error",
                    _ => "session unavailable",
                };
                eprintln!("fixture error: {label}");
            })
            .unwrap();
        eprintln!("fixture: connected");
        let mut events = session.take_events().unwrap();
        let tunnel = session.tunnel_config();
        let families = if dual { 2 } else { 1 };
        assert_eq!(tunnel.addresses.len(), families);
        let IpAddr::V4(local) = tunnel.addresses[0].addr() else {
            panic!("expected IPv4 lease")
        };
        assert_eq!(&local.octets()[..3], &[10, 217, 0]);
        assert!((576..=1406).contains(&tunnel.mtu));
        assert_eq!(tunnel.routes.len(), families);
        assert_eq!(tunnel.routes[0].to_string(), "192.0.2.7/32");
        // Test addresses only. The supervisor consumes these privately to
        // compare every server-side source to the negotiated lease.
        eprintln!("lab-lease: {local}");
        let mut answers = vec![IpAddr::V4(SERVICE)];
        if dual {
            let IpAddr::V6(local6) = tunnel.addresses[1].addr() else {
                panic!("expected IPv6 lease")
            };
            assert_eq!(&local6.segments()[..3], &[0xfd6e, 0x217, 0x50]);
            assert_eq!(tunnel.addresses[1].prefix_len(), 128);
            assert!(tunnel.mtu >= 1280);
            assert_eq!(tunnel.routes[1].to_string(), "2001:db8:7::7/128");
            assert_eq!(tunnel.dns, [IpAddr::V6(SERVICE6)]);
            eprintln!("lab-lease: {local6}");
            answers.push(IpAddr::V6(SERVICE6));
        } else {
            assert_eq!(tunnel.dns, [IpAddr::V4(SERVICE)]);
        }
        eprintln!("fixture: policy");
        let dns_ok = match session.resolve("echo.test").await {
            Ok(addresses) if addresses == answers => {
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
        let mut echoed = echoes(&session, SocketAddr::from((SERVICE, 18080))).await;
        if dual {
            let service = SocketAddr::from((SERVICE6, 18080));
            eprintln!("fixture: ipv6");
            echoed &= echoes(&session, service).await;
            // A fresh IPv6 datagram after more than two configured DPD periods.
            // This proves session continuity, not the exact control frame count.
            if echoed && dns_ok {
                tokio::time::sleep(Duration::from_secs(12)).await;
                eprintln!("fixture: after idle");
                echoed &= matches!(
                    timeout(Duration::from_secs(4), udp_echo(&session, service)).await,
                    Ok(Ok(()))
                );
            }
        }
        let mut before: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        separate_drops(&mut before, dual);
        let state = session.watch_state();
        let connected = session.state() == SessionState::Connected;
        if !connected {
            eprintln!("fixture error: session ended");
        }
        session.disconnect().await.unwrap();
        assert_eq!(*state.borrow(), SessionState::Disconnected);
        assert!(client.sessions().is_empty());
        let mut after: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        separate_drops(&mut after, dual);
        let data_ok = connected && dns_ok && echoed;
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

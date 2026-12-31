//! Engine and driver tests against the in-test server over localhost.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::version::TLS13;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use vpn_core::{EngineContext, SessionEvent, VpnEngine, VpnError};

use super::*;
use crate::config::ClientKey;
use crate::data::{DataChannel, DataKeys, Inbound, OCC_EXIT};
use crate::testing::{PUSH_REPLY, Pki, ServerWrap, ServerWrapMode, TestServer};

/// What the server saw and how it behaves.
#[derive(Default)]
struct Observed {
    data_packets: Vec<Vec<u8>>,
    /// Key id of each client data packet carrying an IP packet.
    data_key_ids: Vec<u8>,
    pings: u32,
    exit_notifications: u32,
    client_datagrams: u32,
    /// Key id, username and password of each client key method 2.
    credentials: Vec<(u8, String, String)>,
}

#[derive(Clone, Copy, Default)]
struct Behavior {
    /// Drop every n-th client control datagram (0 = none).
    drop_every: u32,
    /// Stop answering anything once the push was sent.
    silent_after_push: bool,
    /// Never answer at all.
    mute: bool,
    /// Before each echo, send it with a destination that is not the client's address.
    misaddress: bool,
    /// Send a second PUSH_REPLY after the first data packet.
    repeat_push: bool,
    /// Start a renegotiation after the first data packet, and send on its key as soon
    /// as it is ready.
    renegotiate: bool,
    /// Send on a renegotiated key only this long after it is ready (or once a client
    /// packet arrives on it), instead of at once.
    server_switch_delay: Option<Duration>,
}

fn swap_addresses(p: &mut [u8]) {
    let (at, len) = if p[0] >> 4 == 6 { (8, 16) } else { (12, 4) };
    let (src, dst) = p[at..at + 2 * len].split_at_mut(len);
    src.swap_with_slice(dst);
}

async fn spawn_server(
    pki: &Pki,
    push: String,
    behavior: Behavior,
) -> (SocketAddr, Arc<Mutex<Observed>>) {
    spawn_wrapped_server(pki, push, behavior, None).await
}

/// [`spawn_server`] with tls-auth or tls-crypt on the control channel.
async fn spawn_wrapped_server(
    pki: &Pki,
    push: String,
    behavior: Behavior,
    wrap: Option<ServerWrap>,
) -> (SocketAddr, Arc<Mutex<Observed>>) {
    let mut server = TestServer::new(pki.server_config(&[&TLS13], None));
    server.push_reply = push;
    server.wrap = wrap;
    spawn_test_server(server, behavior).await
}

/// Runs `server` on a localhost UDP socket with `behavior`.
async fn spawn_test_server(
    server: TestServer,
    behavior: Behavior,
) -> (SocketAddr, Arc<Mutex<Observed>>) {
    spawn_test_server_at(server, behavior, "127.0.0.1:0".parse().unwrap()).await
}

/// [`spawn_test_server`] on the UDP address `bind`.
async fn spawn_test_server_at(
    mut server: TestServer,
    behavior: Behavior,
    bind: SocketAddr,
) -> (SocketAddr, Arc<Mutex<Observed>>) {
    let socket = tokio::net::UdpSocket::bind(bind).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let observed = Arc::new(Mutex::new(Observed::default()));
    let obs = observed.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 70_000];
        let mut data: Option<DataKeys> = None;
        let mut repeated = false;
        let mut renegotiated = false;
        let mut installed = 0;
        let mut switch_due: Option<(u8, std::time::Instant)> = None;
        let mut out = Vec::new();
        let mut peer: Option<SocketAddr> = None;
        loop {
            let tick = tokio::time::sleep(Duration::from_millis(50));
            let (n, from) = tokio::select! {
                r = socket.recv_from(&mut buf) => r.unwrap(),
                _ = tick => {
                    if let Some(to) = peer
                        && !(behavior.mute || (behavior.silent_after_push && server.keys.is_some()))
                    {
                        while let Some(d) = server.poll_transmit(std::time::Instant::now()) {
                            let _ = socket.send_to(&d, to).await;
                        }
                    }
                    continue;
                }
            };
            peer = Some(from);
            if let (Some(dc), Some((key_id, at))) = (data.as_mut(), switch_due)
                && at <= std::time::Instant::now()
            {
                switch_due = None;
                dc.switch_to(key_id);
            }
            let d = &buf[..n];
            let count = {
                let mut o = obs.lock().unwrap();
                o.client_datagrams += 1;
                o.client_datagrams
            };
            if behavior.mute || (behavior.silent_after_push && server.keys.is_some()) {
                continue;
            }
            if crate::wire::is_data(crate::wire::opcode(d).unwrap()) {
                let Some(dc) = data.as_mut() else { continue };
                match dc.open(d, std::time::Instant::now()) {
                    Ok(Inbound::Packet(mut p)) => {
                        {
                            let mut o = obs.lock().unwrap();
                            o.data_packets.push(p.clone());
                            o.data_key_ids.push(crate::wire::split_header(d[0]).1);
                        }
                        swap_addresses(&mut p);
                        if behavior.misaddress {
                            let mut other = p.clone();
                            other[19] ^= 5;
                            dc.seal(&other, &mut out).unwrap();
                            socket.send_to(&out, from).await.unwrap();
                        }
                        dc.seal(&p, &mut out).unwrap();
                        socket.send_to(&out, from).await.unwrap();
                        if behavior.repeat_push && !repeated {
                            repeated = true;
                            server.send_text(PUSH_REPLY);
                        }
                        if behavior.renegotiate && !renegotiated {
                            renegotiated = true;
                            server.start_renegotiation();
                        }
                    }
                    Ok(Inbound::Ping) => obs.lock().unwrap().pings += 1,
                    Ok(Inbound::Occ(Some(OCC_EXIT))) => obs.lock().unwrap().exit_notifications += 1,
                    _ => {}
                }
            } else {
                if behavior.drop_every != 0 && count.is_multiple_of(behavior.drop_every) {
                    continue;
                }
                server.handle(d).unwrap();
                obs.lock().unwrap().credentials = server.credentials_seen.clone();
                if data.is_none()
                    && let Some(k) = &server.keys
                {
                    data = Some(DataKeys::new(k, Some(3), false));
                }
                if let (Some(dc), Some((key_id, keys))) =
                    (data.as_mut(), server.renegotiated.last())
                    && installed < server.renegotiated.len()
                {
                    installed = server.renegotiated.len();
                    dc.install(*key_id, keys);
                    match behavior.server_switch_delay {
                        Some(delay) => {
                            switch_due = Some((*key_id, std::time::Instant::now() + delay));
                        }
                        None => dc.switch_to(*key_id),
                    }
                }
            }
            while let Some(d) = server.poll_transmit(std::time::Instant::now()) {
                socket.send_to(&d, from).await.unwrap();
            }
        }
    });
    (addr, observed)
}

fn engine(pki: &Pki, remote: SocketAddr) -> OpenVpnEngine {
    engine_with(pki, remote, crate::ControlAuthConfig::None)
}

fn engine_with(
    pki: &Pki,
    remote: SocketAddr,
    control_auth: crate::ControlAuthConfig,
) -> OpenVpnEngine {
    let mut config = config(pki, vec![remote.to_string()]);
    config.control_auth = control_auth;
    OpenVpnEngine::new(config).unwrap()
}

/// Certificate authentication against `remotes`, pinned to the test server's name.
fn config(pki: &Pki, remotes: Vec<String>) -> OpenVpnConfig {
    let mut config = OpenVpnConfig::new(remotes, &pki.ca.pem);
    config.client_cert = Some(crate::ClientCert {
        cert_chain_pem: pki.client.pem.clone(),
        key: ClientKey::from_pem(pki.client.key.serialize_pem().into_bytes()),
    });
    config.verify_x509_name = Some("server".into());
    config
}

fn ctx(
    timeout: Duration,
) -> (
    EngineContext,
    CancellationToken,
    mpsc::Receiver<SessionEvent>,
) {
    let cancel = CancellationToken::new();
    let (events, rx) = mpsc::channel(64);
    (
        EngineContext {
            cancel: cancel.clone(),
            legacy: vpn_core::LegacyReporter::new(events.clone()),
            events,
            packet_capacity: 8,
            deadline: vpn_core::ConnectDeadline::new(timeout, Duration::ZERO),
            prompter: None,
        },
        cancel,
        rx,
    )
}

fn ip(src: [u8; 4], dst: [u8; 4], len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p
}

/// Pushed options that give [`ME6`] a tunnel address beside the IPv4 one.
const PUSH_IPV6: &str = ",ifconfig-ipv6 fd00:8::2/64 fd00:8::1,route-ipv6 fd00:9::/64";
const ME6: &str = "fd00:8::2";

/// An IPv6 packet of `len` bytes with next header 59 (none).
fn ip6(src: &str, dst: &str, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(len as u16 - 40).to_be_bytes());
    p[6] = 59;
    p[8..24].copy_from_slice(&src.parse::<Ipv6Addr>().unwrap().octets());
    p[24..40].copy_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
    p
}

/// Sends an IPv6 packet to `server` and expects it back.
async fn echo6(packets: &mut vpn_core::NetstackPackets, server: &str, len: usize) {
    packets.tx.send(ip6(ME6, server, len).into()).await.unwrap();
    let back = tokio::time::timeout(Duration::from_secs(5), packets.rx.recv())
        .await
        .expect("no IPv6 answer")
        .expect("tunnel up");
    assert_eq!(back, ip6(server, ME6, len));
}

/// Leak-audit marker. `scripts/leak/audit.sh` traces this test with strace and applies
/// its rules between the `session-begin` and `session-end` opens; `endpoint/<ip:port>`
/// names the only outside destination the session may send to. The opens fail
/// harmlessly; strace records their paths.
fn audit(marker: &str) {
    eprintln!("AUDIT {marker}");
    let _ = std::fs::File::open(format!("/vpnrs-audit/{marker}"));
}

const ME: [u8; 4] = [10, 208, 0, 2];
const SERVER: [u8; 4] = [10, 208, 0, 1];

#[tokio::test]
async fn ip_packet_is_echoed_through_the_engine() {
    let pki = Pki::new();
    let (addr, obs) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let (ctx, cancel, mut events) = ctx(Duration::from_secs(10));
    audit(&format!("endpoint/{addr}"));
    audit("session-begin");
    let mut t = engine(&pki, addr).connect(ctx).await.unwrap();
    assert_eq!(
        t.config.addresses,
        vec!["10.208.0.2/24".parse::<IpNet>().unwrap()]
    );
    assert_eq!(
        t.config.dns,
        vec!["10.208.0.1".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(t.config.mtu, 1500);
    assert_eq!(
        t.config.routes,
        vec!["10.208.0.0/24".parse::<IpNet>().unwrap()]
    );
    assert_eq!(
        events.recv().await,
        Some(SessionEvent::RemoteSelected { remote: addr })
    );
    assert_eq!(events.recv().await, Some(SessionEvent::HandshakeCompleted));

    // Not routed: never encrypted. Routed: echoed back with addresses swapped.
    t.packets
        .tx
        .send(ip(ME, [8, 8, 8, 8], 40).into())
        .await
        .unwrap();
    let p = ip(ME, SERVER, 60);
    t.packets.tx.send(p.clone().into()).await.unwrap();
    let back = tokio::time::timeout(Duration::from_secs(5), t.packets.rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back[12..16], SERVER);
    assert_eq!(&back[16..20], ME);
    assert_eq!(obs.lock().unwrap().data_packets, vec![p]);

    cancel.cancel();
    t.driver.await.unwrap().unwrap();
    audit("session-end");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(obs.lock().unwrap().exit_notifications, 1);
}

#[tokio::test]
async fn connect_survives_lost_control_datagrams() {
    let pki = Pki::new();
    let behavior = Behavior {
        drop_every: 3,
        ..Behavior::default()
    };
    let (addr, _) = spawn_server(&pki, PUSH_REPLY.into(), behavior).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(14));
    let t = engine(&pki, addr).connect(ctx).await.unwrap();
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

#[tokio::test]
async fn repeated_push_reply_keeps_the_tunnel_up() {
    let pki = Pki::new();
    let behavior = Behavior {
        repeat_push: true,
        ..Behavior::default()
    };
    let (addr, obs) = spawn_server(&pki, PUSH_REPLY.into(), behavior).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let mut t = engine(&pki, addr).connect(ctx).await.unwrap();
    for _ in 0..2 {
        t.packets.tx.send(ip(ME, SERVER, 40).into()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), t.packets.rx.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(obs.lock().unwrap().data_packets.len(), 2);
    assert!(!t.driver.is_finished());
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

#[tokio::test]
async fn idle_tunnel_sends_pings() {
    let pki = Pki::new();
    let push = PUSH_REPLY.replace("ping 10,ping-restart 60", "ping 1,ping-restart 30");
    let (addr, obs) = spawn_server(&pki, push, Behavior::default()).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let t = engine(&pki, addr).connect(ctx).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(
        obs.lock().unwrap().pings >= 2,
        "pings: {}",
        obs.lock().unwrap().pings
    );
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// A silent server ends the tunnel at ping-restart even while the outbound arm is busy.
#[tokio::test]
async fn ping_restart_fires_under_busy_outbound_traffic() {
    let pki = Pki::new();
    let push = PUSH_REPLY.replace("ping 10,ping-restart 60", "ping 1,ping-restart 2");
    let behavior = Behavior {
        silent_after_push: true,
        ..Behavior::default()
    };
    let (addr, _) = spawn_server(&pki, push, behavior).await;
    let (ctx, _cancel, _events) = ctx(Duration::from_secs(10));
    let t = engine(&pki, addr).connect(ctx).await.unwrap();
    let tx = t.packets.tx.clone();
    let flood = tokio::spawn(async move {
        let p = bytes::Bytes::from(ip(ME, SERVER, 1000));
        while tx.send(p.clone()).await.is_ok() {}
    });
    let started = std::time::Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(6), t.driver)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(&r, Err(VpnError::TunnelLost(m)) if m.contains("ping-restart")),
        "{r:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(4));
    flood.abort();
}

#[tokio::test]
async fn unanswered_connect_fails_inside_the_budget() {
    let pki = Pki::new();
    let behavior = Behavior {
        mute: true,
        ..Behavior::default()
    };
    let (addr, obs) = spawn_server(&pki, PUSH_REPLY.into(), behavior).await;
    let (ctx, _cancel, _events) = ctx(Duration::from_millis(2500));
    let started = std::time::Instant::now();
    let r = engine(&pki, addr).connect(ctx).await;
    let elapsed = started.elapsed();
    assert!(matches!(
        r,
        Err(VpnError::Timeout {
            operation: "openvpn handshake",
            ..
        })
    ));
    assert!(
        elapsed >= Duration::from_millis(1900) && elapsed < Duration::from_millis(2400),
        "{elapsed:?}"
    );
    assert!(
        obs.lock().unwrap().client_datagrams >= 2,
        "hard reset retransmitted"
    );
}

#[tokio::test]
async fn pushed_compression_is_rejected() {
    let pki = Pki::new();
    let push = format!("{PUSH_REPLY},comp-lzo no");
    let (addr, _) = spawn_server(&pki, push, Behavior::default()).await;
    let (ctx, _cancel, _events) = ctx(Duration::from_secs(10));
    let r = engine(&pki, addr).connect(ctx).await;
    assert!(matches!(r, Err(VpnError::Rejected(m)) if m.contains("comp-lzo")));
}

#[test]
fn tunnel_config_uses_pushed_values_and_default_mtu() {
    let mut push = crate::push::parse(PUSH_REPLY).unwrap();
    push.tun_mtu = None;
    let mut client = OpenVpnConfig::new(Vec::new(), "");
    client.mtu = 1400;
    push.routes = vec![
        "192.168.9.0/24".parse().unwrap(),
        "10.208.0.0/24".parse().unwrap(),
    ];
    let (c, warnings) = tunnel_config(&push, &client).unwrap();
    assert!(warnings.is_empty());
    assert_eq!(c.mtu, 1400);
    assert_eq!(
        c.routes,
        vec![
            "10.208.0.0/24".parse::<IpNet>().unwrap(),
            "192.168.9.0/24".parse().unwrap()
        ]
    );
}

/// The default route is in the configuration once, whoever asked for it.
#[test]
fn redirect_gateway_adds_the_default_route_once() {
    let default_route = "0.0.0.0/0".parse::<IpNet>().unwrap();
    for (pushed, local, expected) in [
        ("", false, 0),
        ("", true, 1),
        (",redirect-gateway def1", false, 1),
        (",redirect-gateway def1", true, 1),
        (",redirect-gateway ipv6 !ipv4", true, 1),
    ] {
        let push = crate::push::parse(&format!("{PUSH_REPLY}{pushed}")).unwrap();
        let mut client = OpenVpnConfig::new(Vec::new(), "");
        client.redirect_gateway = local;
        let (c, _) = tunnel_config(&push, &client).unwrap();
        let n = c.routes.iter().filter(|r| **r == default_route).count();
        assert_eq!(n, expected, "{pushed:?} {local}");
    }
}

/// With `redirect-gateway`, pushed or in the client's configuration, a destination that no
/// route names is reached; without it, its packets never leave the client.
#[tokio::test]
async fn a_full_tunnel_carries_packets_to_any_ipv4_destination() {
    let packet = |last: u8| {
        let mut p = vec![0u8; 24];
        p[0] = 0x45;
        p[3] = 24;
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 208, 0, 2]);
        p[16..20].copy_from_slice(&[198, 51, 100, last]);
        p
    };
    for (pushed, local) in [(true, false), (false, true), (false, false)] {
        let full = pushed || local;
        let pki = Pki::new();
        let extra = if pushed { ",redirect-gateway def1" } else { "" };
        let (addr, obs) =
            spawn_server(&pki, format!("{PUSH_REPLY}{extra}"), Behavior::default()).await;
        let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
        let mut config = config(&pki, vec![addr.to_string()]);
        config.redirect_gateway = local;
        let engine = OpenVpnEngine::new(config).unwrap();
        let mut t = engine.connect(ctx).await.unwrap();
        t.packets.tx.send(packet(9).into()).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_millis(700), t.packets.rx.recv());
        // The server swaps the addresses, so the answer comes from the destination.
        match answer.await {
            Ok(Some(p)) => {
                assert!(full, "a packet outside the routes was sent");
                assert_eq!(p[12..16], [198, 51, 100, 9]);
            }
            Ok(None) => panic!("the tunnel ended"),
            Err(_) => assert!(!full, "no answer through the full tunnel"),
        }
        assert_eq!(obs.lock().unwrap().data_packets.len(), usize::from(full));
        cancel.cancel();
        t.driver.await.unwrap().unwrap();
    }
}

/// Sessions retire the netstack before cancelling the tunnel: a closed packet channel
/// also sends the exit notification.
#[tokio::test]
async fn closed_packet_channel_notifies_the_server() {
    let pki = Pki::new();
    let (addr, obs) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let (ctx, _cancel, _events) = ctx(Duration::from_secs(10));
    let t = engine(&pki, addr).connect(ctx).await.unwrap();
    drop(t.packets);
    t.driver.await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(obs.lock().unwrap().exit_notifications, 1);
}

/// So does a tunnel the client gives up: the server may still hold it, and would keep its
/// address from the next connection.
#[tokio::test]
async fn a_lost_tunnel_notifies_the_server() {
    let pki = Pki::new();
    let push = PUSH_REPLY.replace("ping 10,ping-restart 60", "ping-restart 1");
    let (addr, obs) = spawn_server(&pki, push, Behavior::default()).await;
    let (ctx, _cancel, _events) = ctx(Duration::from_secs(10));
    let t = engine(&pki, addr).connect(ctx).await.unwrap();
    let r = tokio::time::timeout(Duration::from_secs(10), t.driver)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(r, Err(VpnError::TunnelLost(_))), "{r:?}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(obs.lock().unwrap().exit_notifications, 1);
}

/// Inbound packets need a routed source and our address as destination; outbound
/// packets need a routed destination and our address as source. Others are dropped, never
/// delivered or sent.
#[tokio::test]
async fn inbound_and_outbound_filters() {
    let pki = Pki::new();
    let behavior = Behavior {
        misaddress: true,
        ..Behavior::default()
    };
    let (addr, obs) = spawn_server(&pki, PUSH_REPLY.into(), behavior).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let mut t = engine(&pki, addr).connect(ctx).await.unwrap();
    // A source that is not ours never leaves. ME -> .9 comes back twice: from .9 to .7
    // (dropped) and from .9 to ME (accepted).
    t.packets
        .tx
        .send(ip([10, 208, 0, 7], SERVER, 40).into())
        .await
        .unwrap();
    t.packets
        .tx
        .send(ip(ME, [10, 208, 0, 9], 40).into())
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), t.packets.rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&first[16..20], ME);
    assert!(
        tokio::time::timeout(Duration::from_millis(500), t.packets.rx.recv())
            .await
            .is_err(),
        "packet not addressed to us was delivered"
    );
    assert_eq!(
        obs.lock().unwrap().data_packets,
        [ip(ME, [10, 208, 0, 9], 40)]
    );
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// One client connection of [`spawn_reconnecting_server`].
struct Connection {
    server: TestServer,
    data: Option<DataChannel>,
}

/// A server that accepts a new connection from each client address, pushing `pushes[n]`
/// to the n-th one (the last entry to any later one), and echoes data packets. Each
/// notification of the returned `Notify` sends the exit notification to the newest
/// connection, which ends that tunnel.
async fn spawn_reconnecting_server(
    pki: &Pki,
    pushes: Vec<String>,
) -> (SocketAddr, Arc<tokio::sync::Notify>, Arc<Mutex<u32>>) {
    spawn_reconnecting_server_with(pki, pushes, |_| {}).await
}

/// [`spawn_reconnecting_server`] with `configure` applied to each new connection.
async fn spawn_reconnecting_server_with(
    pki: &Pki,
    pushes: Vec<String>,
    configure: fn(&mut TestServer),
) -> (SocketAddr, Arc<tokio::sync::Notify>, Arc<Mutex<u32>>) {
    let (addr, exit, accepted, _) = spawn_logging_reconnecting_server(pki, pushes, configure).await;
    (addr, exit, accepted)
}

/// Key id, username and password of each client key method 2, per connection.
type CredentialLog = Arc<Mutex<Vec<Vec<(u8, String, String)>>>>;

/// [`spawn_reconnecting_server_with`] that also logs the credentials of each connection.
async fn spawn_logging_reconnecting_server(
    pki: &Pki,
    pushes: Vec<String>,
    configure: fn(&mut TestServer),
) -> (
    SocketAddr,
    Arc<tokio::sync::Notify>,
    Arc<Mutex<u32>>,
    CredentialLog,
) {
    let log = CredentialLog::default();
    let log_tx = log.clone();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let config = pki.server_config(&[&TLS13], None);
    let exit = Arc::new(tokio::sync::Notify::new());
    let accepted = Arc::new(Mutex::new(0u32));
    let (exit_rx, count) = (exit.clone(), accepted.clone());
    tokio::spawn(async move {
        let mut connections: Vec<(SocketAddr, Connection)> = Vec::new();
        let mut buf = vec![0u8; 70_000];
        let mut out = Vec::new();
        loop {
            let (n, from) = tokio::select! {
                r = socket.recv_from(&mut buf) => r.unwrap(),
                () = exit_rx.notified() => {
                    if let Some((to, conn)) = connections.last_mut()
                        && let Some(dc) = conn.data.as_mut()
                    {
                        let mut occ = crate::data::OCC_MAGIC.to_vec();
                        occ.push(OCC_EXIT);
                        dc.seal(&occ, &mut out).unwrap();
                        socket.send_to(&out, *to).await.unwrap();
                    }
                    continue;
                }
                () = tokio::time::sleep(Duration::from_millis(50)) => {
                    for (to, conn) in &mut connections {
                        while let Some(d) = conn.server.poll_transmit(std::time::Instant::now()) {
                            let _ = socket.send_to(&d, *to).await;
                        }
                    }
                    continue;
                }
            };
            let index = match connections.iter().position(|(a, _)| *a == from) {
                Some(i) => i,
                None => {
                    let mut server = TestServer::new(config.clone());
                    configure(&mut server);
                    server.push_reply = pushes[connections.len().min(pushes.len() - 1)].clone();
                    connections.push((from, Connection { server, data: None }));
                    *count.lock().unwrap() += 1;
                    connections.len() - 1
                }
            };
            let conn = &mut connections[index].1;
            let d = &buf[..n];
            if crate::wire::is_data(crate::wire::opcode(d).unwrap()) {
                let Some(dc) = conn.data.as_mut() else {
                    continue;
                };
                if let Ok(Inbound::Packet(mut p)) = dc.open(d, std::time::Instant::now()) {
                    swap_addresses(&mut p);
                    dc.seal(&p, &mut out).unwrap();
                    socket.send_to(&out, from).await.unwrap();
                }
            } else {
                conn.server.handle(d).unwrap();
                {
                    let mut log = log_tx.lock().unwrap();
                    let len = log.len().max(index + 1);
                    log.resize(len, Vec::new());
                    log[index] = conn.server.credentials_seen.clone();
                }
                if conn.data.is_none()
                    && let Some(k) = &conn.server.keys
                {
                    conn.data = Some(DataChannel::new(k, Some(3), false));
                }
            }
            while let Some(d) = conn.server.poll_transmit(std::time::Instant::now()) {
                socket.send_to(&d, from).await.unwrap();
            }
        }
    });
    (addr, exit, accepted, log)
}

/// Hands each installed tunnel generation's packet channel to the test, as a session
/// installs each generation's stack.
struct Generations(mpsc::UnboundedSender<vpn_core::NetstackPackets>);

#[async_trait::async_trait]
impl vpn_core::GenerationHandler for Generations {
    async fn install(
        &self,
        _config: &TunnelConfig,
        packets: vpn_core::NetstackPackets,
    ) -> vpn_core::Result<()> {
        self.0
            .send(packets)
            .map_err(|_| VpnError::Engine("test stopped".into()))
    }

    async fn retire(&self) {}
}

async fn connect_managed(
    pki: &Pki,
    addr: SocketAddr,
) -> (
    vpn_core::TunnelSession,
    mpsc::UnboundedReceiver<vpn_core::NetstackPackets>,
) {
    manage(engine(pki, addr)).await
}

async fn manage(
    engine: OpenVpnEngine,
) -> (
    vpn_core::TunnelSession,
    mpsc::UnboundedReceiver<vpn_core::NetstackPackets>,
) {
    let (tx, generations) = mpsc::unbounded_channel();
    let session = vpn_core::TunnelSession::connect_managed(
        Arc::new(engine),
        vpn_core::SessionOptions::default(),
        Arc::new(Generations(tx)),
    )
    .await
    .unwrap();
    (session, generations)
}

async fn echo(packets: &mut vpn_core::NetstackPackets, me: [u8; 4]) {
    let p = ip(me, SERVER, 60);
    packets.tx.send(p.into()).await.unwrap();
    let back = tokio::time::timeout(Duration::from_secs(5), packets.rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back[12..16], SERVER);
    assert_eq!(&back[16..20], me);
}

fn drain_events(rx: &mut mpsc::Receiver<SessionEvent>) -> Vec<SessionEvent> {
    let mut seen = Vec::new();
    while let Ok(e) = rx.try_recv() {
        seen.push(e);
    }
    seen
}

#[tokio::test]
async fn a_lost_tunnel_rebinds_with_a_new_generation() {
    let pki = Pki::new();
    let (addr, exit, accepted) = spawn_reconnecting_server(&pki, vec![PUSH_REPLY.into()]).await;
    let (mut session, mut generations) = connect_managed(&pki, addr).await;
    let mut events = session.take_events().unwrap();
    let mut first = generations.recv().await.unwrap();
    echo(&mut first, ME).await;

    // The server's exit notification ends the first tunnel; the session reconnects.
    exit.notify_one();
    let mut second = tokio::time::timeout(Duration::from_secs(10), generations.recv())
        .await
        .expect("no second generation")
        .unwrap();
    let mut state = session.watch_state();
    tokio::time::timeout(
        Duration::from_secs(10),
        state.wait_for(|s| *s == vpn_core::SessionState::Connected),
    )
    .await
    .unwrap()
    .unwrap();
    let seen = drain_events(&mut events);
    assert!(
        seen.contains(&SessionEvent::StateChanged(
            vpn_core::SessionState::Reconnecting { attempt: 0 }
        )),
        "{seen:?}"
    );
    // The first generation's channel is closed in both directions.
    assert!(first.tx.send(ip(ME, SERVER, 40).into()).await.is_err());
    assert!(first.rx.recv().await.is_none());
    echo(&mut second, ME).await;
    assert_eq!(
        *accepted.lock().unwrap(),
        2,
        "one connection per generation"
    );
    session.disconnect().await.unwrap();
}

#[tokio::test]
async fn a_rebind_with_another_address_fails_the_session() {
    let both = format!("{PUSH_REPLY}{PUSH_IPV6}");
    for (first, second) in [
        (
            PUSH_REPLY.to_owned(),
            PUSH_REPLY.replace("ifconfig 10.208.0.2", "ifconfig 10.208.0.3"),
        ),
        (both.clone(), both.replace("fd00:8::2/64", "fd00:8::3/64")),
        (both, PUSH_REPLY.to_owned()),
    ] {
        rebind_fails(first, second).await;
    }
}

async fn rebind_fails(first: String, second: String) {
    let pki = Pki::new();
    let (addr, exit, accepted) = spawn_reconnecting_server(&pki, vec![first, second]).await;
    let (mut session, mut generations) = connect_managed(&pki, addr).await;
    let mut events = session.take_events().unwrap();
    let _first = generations.recv().await.unwrap();

    exit.notify_one();
    let mut state = session.watch_state();
    tokio::time::timeout(
        Duration::from_secs(10),
        state.wait_for(|s| *s == vpn_core::SessionState::Failed),
    )
    .await
    .expect("the session did not fail")
    .unwrap();
    let seen = drain_events(&mut events);
    assert!(
        seen.iter().any(|e| matches!(
            e,
            SessionEvent::Warning(w) if w.contains("negotiated tunnel configuration changed")
        )),
        "{seen:?}"
    );
    assert!(
        generations.try_recv().is_err(),
        "the mismatched tunnel was installed"
    );
    assert_eq!(*accepted.lock().unwrap(), 2);
    session.disconnect().await.unwrap();
}

/// The server renegotiates after the first packet: the client keeps sending on the old
/// key, which the server still opens, until the first packet on the new key arrives.
#[tokio::test]
async fn server_renegotiation_moves_traffic_to_the_new_key() {
    let pki = Pki::new();
    let behavior = Behavior {
        renegotiate: true,
        ..Behavior::default()
    };
    let (addr, obs) = spawn_server(&pki, PUSH_REPLY.into(), behavior).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let mut t = engine(&pki, addr).connect(ctx).await.unwrap();
    for _ in 0..3 {
        t.packets.tx.send(ip(ME, SERVER, 40).into()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), t.packets.rx.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let ids = obs.lock().unwrap().data_key_ids.clone();
    assert_eq!(ids, [0, 0, 1]);
    assert!(!t.driver.is_finished());
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// A server that never answers a renegotiation: the first key carries traffic until its
/// tran-window ends, then the tunnel is lost and the session rebinds.
#[tokio::test]
async fn an_unanswered_renegotiation_expires_the_key_and_the_session_rebinds() {
    failed_renegotiation_expires_the_key_and_rebinds(|s| s.ignore_renegotiation = true).await;
}

/// A server that resets its session when the renegotiation fails, refusing the old
/// session's control packets while the old data key lives on: the same outcome.
#[tokio::test]
async fn a_server_session_reset_expires_the_key_and_the_session_rebinds() {
    failed_renegotiation_expires_the_key_and_rebinds(|s| s.reset_on_renegotiation = true).await;
}

/// The client keeps data on the old key while it works, and the session rebinds once
/// the key expires.
async fn failed_renegotiation_expires_the_key_and_rebinds(configure: fn(&mut TestServer)) {
    let pki = Pki::new();
    let (addr, _exit, accepted) =
        spawn_reconnecting_server_with(&pki, vec![PUSH_REPLY.into()], configure).await;
    let timers = RekeyTimers {
        reneg: Some(Duration::from_secs(1)),
        hand_window: Duration::from_millis(500),
        tran_window: Duration::from_secs(2),
    };
    let (tx, mut generations) = mpsc::unbounded_channel();
    let mut session = vpn_core::TunnelSession::connect_managed(
        Arc::new(engine(&pki, addr).with_rekey_timers(timers)),
        vpn_core::SessionOptions::default(),
        Arc::new(Generations(tx)),
    )
    .await
    .unwrap();
    let connected = std::time::Instant::now();
    let mut events = session.take_events().unwrap();
    let mut first = generations.recv().await.unwrap();
    // The first attempt starts 1 s after connect and fails 0.5 s later; the old key
    // still works.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    echo(&mut first, ME).await;
    // Its end of life is tran-window (2 s) after the first attempt.
    let mut second = tokio::time::timeout(Duration::from_secs(10), generations.recv())
        .await
        .expect("no second generation")
        .unwrap();
    assert!(
        connected.elapsed() >= Duration::from_millis(2900),
        "{:?}",
        connected.elapsed()
    );
    let mut state = session.watch_state();
    tokio::time::timeout(
        Duration::from_secs(10),
        state.wait_for(|s| *s == vpn_core::SessionState::Connected),
    )
    .await
    .unwrap()
    .unwrap();
    let seen = drain_events(&mut events);
    assert!(
        seen.contains(&SessionEvent::StateChanged(
            vpn_core::SessionState::Reconnecting { attempt: 0 }
        )),
        "{seen:?}"
    );
    echo(&mut second, ME).await;
    assert!(*accepted.lock().unwrap() >= 2);
    session.disconnect().await.unwrap();
}

/// The server holds its send switch back, so nothing arrives on the new key: the client
/// moves sending to it on its own timer, hand-window after the start, and echoes keep
/// flowing throughout.
#[tokio::test]
async fn client_switches_to_the_new_key_on_its_timer() {
    let pki = Pki::new();
    let behavior = Behavior {
        renegotiate: true,
        server_switch_delay: Some(Duration::from_secs(10)),
        ..Behavior::default()
    };
    let (addr, obs) = spawn_server(&pki, PUSH_REPLY.into(), behavior).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    // No client timer: the switch delay is the whole hand-window.
    let timers = RekeyTimers {
        reneg: None,
        hand_window: Duration::from_secs(1),
        tran_window: Duration::from_secs(30),
    };
    let mut t = engine(&pki, addr)
        .with_rekey_timers(timers)
        .connect(ctx)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let mut switched_after = None;
    for _ in 0..12 {
        t.packets.tx.send(ip(ME, SERVER, 40).into()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), t.packets.rx.recv())
            .await
            .unwrap()
            .unwrap();
        if switched_after.is_none() && obs.lock().unwrap().data_key_ids.last() == Some(&1) {
            switched_after = Some(started.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let ids = obs.lock().unwrap().data_key_ids.clone();
    assert_eq!(ids.len(), 12);
    // The renegotiation starts after the first echo; the switch comes a hand-window later.
    let switched_after = switched_after.expect("the client never switched");
    assert!(
        switched_after >= Duration::from_millis(900) && switched_after < Duration::from_secs(3),
        "{switched_after:?} {ids:?}"
    );
    let first_new = ids.iter().position(|id| *id == 1).unwrap();
    assert!(ids[..first_new].iter().all(|id| *id == 0), "{ids:?}");
    assert!(ids[first_new..].iter().all(|id| *id == 1), "{ids:?}");
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// Static key material for the wrapped-control tests.
fn static_key() -> ([u8; 256], crate::StaticKey) {
    let mut bytes = [0u8; 256];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13).wrapping_add(5);
    }
    let pem = crate::static_key::tests::pem_of(&bytes);
    (bytes, crate::StaticKey::from_pem(pem.as_bytes()).unwrap())
}

#[tokio::test]
async fn tls_crypt_and_tls_auth_tunnels_carry_traffic() {
    for tls_crypt in [true, false] {
        let pki = Pki::new();
        let (bytes, key) = static_key();
        let (wrap, control_auth) = if tls_crypt {
            (
                ServerWrap::new(ServerWrapMode::TlsCrypt, bytes),
                crate::ControlAuthConfig::TlsCrypt(key),
            )
        } else {
            (
                ServerWrap::new(
                    ServerWrapMode::TlsAuth(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
                    bytes,
                ),
                crate::ControlAuthConfig::TlsAuth {
                    key,
                    digest: crate::TlsAuthDigest::Sha1,
                },
            )
        };
        let (addr, obs) =
            spawn_wrapped_server(&pki, PUSH_REPLY.into(), Behavior::default(), Some(wrap)).await;
        let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
        let mut t = engine_with(&pki, addr, control_auth)
            .connect(ctx)
            .await
            .unwrap();
        let p = ip(ME, SERVER, 60);
        t.packets.tx.send(p.clone().into()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), t.packets.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            obs.lock().unwrap().data_packets,
            vec![p],
            "tls-crypt {tls_crypt}"
        );
        cancel.cancel();
        t.driver.await.unwrap().unwrap();
    }
}

/// A server whose tls-auth key direction is the same as the client's: every packet
/// fails authentication, nothing reaches TLS, and the connect ends with the retryable
/// handshake timeout rather than a terminal refusal.
#[tokio::test]
async fn wrong_tls_auth_key_direction_times_out_the_connect() {
    let pki = Pki::new();
    let (bytes, key) = static_key();
    let wrap = ServerWrap::new(
        ServerWrapMode::TlsAuth(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
        bytes,
    )
    .reversed();
    let (addr, obs) =
        spawn_wrapped_server(&pki, PUSH_REPLY.into(), Behavior::default(), Some(wrap)).await;
    let (ctx, _cancel, _events) = ctx(Duration::from_millis(2500));
    let control_auth = crate::ControlAuthConfig::TlsAuth {
        key,
        digest: crate::TlsAuthDigest::Sha1,
    };
    let r = engine_with(&pki, addr, control_auth).connect(ctx).await;
    assert!(
        matches!(
            r,
            Err(VpnError::Timeout {
                operation: "openvpn handshake",
                ..
            })
        ),
        "{:?}",
        r.err()
    );
    assert!(
        obs.lock().unwrap().client_datagrams >= 2,
        "reset retransmitted"
    );
}

mod failover;
mod ipv6;
mod revocation;
mod tcp;
mod user_auth;

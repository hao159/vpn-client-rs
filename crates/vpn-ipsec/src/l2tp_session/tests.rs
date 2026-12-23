//! The session against the transport review's scripted LNS: over an in-memory driver
//! channel, where the test stands in for the driver, and over the real driver with the
//! transport rig. Most tests run on a paused clock; the LNS's blocking setup holds it, so
//! no session timer fires while the script waits on the authenticator.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, UdpPacket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use vpn_core::packet_channel;
use vpn_l2tp::{EapTls, Gateway};
use vpn_netstack::{NetStack, NetStackConfig};

use super::*;
use crate::driver::Lifetimes;
use crate::driver::transport_tests::{Answered, IDLE, Peer, Rig, Sent, ike_lifetime, rig};

// The disposable authenticator is shared by path; with the lab features the handshake
// tests load the same file under another name, which is private to them.
#[allow(clippy::duplicate_mod)]
#[path = "../../../vpn-l2tp/tests/common/eap_tls.rs"]
mod eap_tls;
#[path = "../handshake/tests/transport_review/lns.rs"]
pub(crate) mod lns;

use crate::esp::l2tp::{ICRP, SCCRP, ack};
use lns::{
    Behaviour, CLIENT_HEADER, DNS, LOCAL, Lns, MRU, REMOTE, SERVER_HEADER, Stage, SuccessId,
    control_type, ipcp_ack, ipcp_nak, ipcp_request, message,
};

/// Outside the routes.
const OTHER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

fn routes() -> Vec<IpNet> {
    vec!["198.51.100.0/24".parse().unwrap()]
}

/// A running session and its netstack side.
struct Session {
    netstack: NetstackPackets,
    cancel: CancellationToken,
    established: oneshot::Receiver<TunnelConfig>,
    task: JoinHandle<vpn_core::Result<()>>,
}

impl Session {
    async fn established(&mut self) -> TunnelConfig {
        (&mut self.established).await.expect("tunnel config")
    }

    async fn finished(self) -> vpn_core::Result<()> {
        tokio::time::timeout(Duration::from_secs(30), self.task)
            .await
            .expect("session stopped")
            .unwrap()
    }
}

fn start(driver: NetstackPackets, auth: EapTls) -> Session {
    let (netstack, engine) = packet_channel(256);
    let cancel = CancellationToken::new();
    let (tx, established) = oneshot::channel();
    let task = tokio::spawn(run(
        driver,
        engine,
        SessionConfig {
            ids: lns::CLIENT_IDS,
            auth: auth.into(),
            routes: routes(),
        },
        SessionContext {
            cancel: cancel.clone(),
            established: tx,
            legacy: LegacyReporter::new(tokio::sync::mpsc::channel(8).0),
        },
    ));
    Session {
        netstack,
        cancel,
        established,
        task,
    }
}

/// A session and the scripted LNS on an in-memory driver channel.
fn pair(behaviour: Behaviour) -> (Session, Lns) {
    let (session_side, lns_side) = packet_channel(256);
    let (lns, auth) = Lns::new(lns_side, behaviour);
    (start(session_side, auth), lns)
}

/// A UDP datagram with valid checksums.
fn udp(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let len = 28 + payload.len();
    let mut ip = Ipv4Packet::new_unchecked(vec![0; len]);
    ip.set_version(4);
    ip.set_header_len(20);
    ip.set_total_len(u16::try_from(len).unwrap());
    ip.set_hop_limit(64);
    ip.set_next_header(IpProtocol::Udp);
    ip.set_src_addr(src);
    ip.set_dst_addr(dst);
    ip.fill_checksum();
    let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
    udp.set_src_port(9100);
    udp.set_dst_port(9000);
    udp.set_len(u16::try_from(len - 20).unwrap());
    udp.payload_mut().copy_from_slice(payload);
    udp.fill_checksum(&IpAddress::Ipv4(src), &IpAddress::Ipv4(dst));
    ip.into_inner()
}

/// `ip` with its addresses and UDP ports swapped; both checksums stay valid.
fn swapped(ip: &[u8]) -> Vec<u8> {
    let mut back = ip.to_vec();
    back[12..16].copy_from_slice(&ip[16..20]);
    back[16..20].copy_from_slice(&ip[12..16]);
    back[20..22].copy_from_slice(&ip[22..24]);
    back[22..24].copy_from_slice(&ip[20..22]);
    back
}

/// The far side of the LNS: sends every packet back to where it came from.
async fn reflect(mut remote: NetstackPackets) {
    while let Some(ip) = remote.rx.recv().await {
        if remote.tx.send(swapped(&ip).into()).await.is_err() {
            break;
        }
    }
}

/// Sends `ip` from the netstack and returns what comes back within a second.
async fn round_trip(s: &mut Session, ip: &[u8]) -> Bytes {
    s.netstack.tx.send(ip.to_vec().into()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), s.netstack.rx.recv())
        .await
        .expect("echo in time")
        .expect("netstack channel open")
}

pub(crate) fn netstack(config: &TunnelConfig, packets: NetstackPackets) -> NetStack {
    NetStack::spawn(NetStackConfig::from_tunnel(config), packets).unwrap()
}

fn expected_config() -> TunnelConfig {
    TunnelConfig {
        addresses: vec![IpNet::from(IpAddr::V4(LOCAL))],
        dns: DNS.iter().copied().map(IpAddr::V4).collect(),
        mtu: u16::try_from(MRU).unwrap(),
        routes: routes(),
    }
}

/// Real UDP and TCP through two userspace stacks, against every stock pppd behaviour.
#[tokio::test]
async fn session_reaches_ipcp_and_echoes_udp_and_tcp() {
    let (mut s, lns) = pair(Behaviour::stock_pppd(SuccessId::Next));
    let lns = lns.set_up().await;
    let config = s.established().await;
    // A /32 lease, MTU = min(MRU 1024, 1400), DNS from IPCP, the caller's routes.
    assert_eq!(config, expected_config());

    let (server_side, net) = packet_channel(64);
    let server_config = TunnelConfig {
        addresses: vec![IpNet::from(IpAddr::V4(REMOTE))],
        routes: vec![],
        dns: vec![],
        ..config.clone()
    };
    let server = netstack(&server_config, server_side);
    let client = netstack(&config, s.netstack);
    let serve = tokio::spawn(lns.serve(net));
    let endpoint = SocketAddr::new(REMOTE.into(), 9000);
    let source = SocketAddr::new(LOCAL.into(), 9100);
    let listener = async {
        let udp = server.udp_bind(endpoint).unwrap();
        let mut tcp = server.tcp_listen(endpoint.port()).await.unwrap();
        let mut buf = [0; 4096];
        let (n, from) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!((n, from), (996, source));
        udp.send_to(&buf[..n], from).await.unwrap();
        let (mut stream, _) = tcp.accept().await.unwrap();
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 42);
    };
    let app = async {
        let udp = client.udp_bind(source).unwrap();
        let bytes = [0x65; 996];
        udp.send_to(&bytes, endpoint).await.unwrap();
        let mut received = [0; 996];
        assert_eq!(udp.recv_from(&mut received).await.unwrap(), (996, endpoint));
        assert_eq!(received, bytes);
        let mut stream = client.tcp_connect(endpoint).await.unwrap();
        let payload: [u8; 4096] = std::array::from_fn(|i| (i % 239) as u8);
        stream.write_all(&payload).await.unwrap();
        let mut echo = [0; 4096];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, payload);
        stream.write_u8(42).await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(listener, app)
    })
    .await
    .expect("UDP and TCP echoed");

    s.cancel.cancel();
    let log = serve.await.unwrap();
    assert_eq!(log.control, [message::CDN, message::STOP_CCN]);
    assert!(log.ipv4 > 3, "{log:?}");
    assert!(
        tokio::time::timeout(Duration::from_secs(5), s.task)
            .await
            .unwrap()
            .unwrap()
            .is_ok()
    );
    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn session_carries_2000_packets_over_ten_paused_minutes() {
    let (mut s, lns) = pair(Behaviour::stock_pppd(SuccessId::Next));
    let lns = lns.set_up().await;
    s.established().await;
    let (remote, net) = packet_channel(64);
    let serve = tokio::spawn(lns.serve(net));
    tokio::spawn(reflect(remote));
    let start = Instant::now();
    for i in 0..2000_u32 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let out = udp(LOCAL, REMOTE, &i.to_be_bytes());
        assert_eq!(round_trip(&mut s, &out).await, swapped(&out), "packet {i}");
    }
    assert!(start.elapsed() >= Duration::from_secs(600));
    assert!(!s.task.is_finished(), "no deadline and no packet cap");

    s.cancel.cancel();
    let log = serve.await.unwrap();
    assert_eq!(log.ipv4, 2000);
    // An LCP echo every 20 s, all answered; the link was never idle, so no Hello.
    assert!(log.echo_requests >= 29, "{log:?}");
    assert_eq!(log.control, [message::CDN, message::STOP_CCN]);
    assert!(s.finished().await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn hello_is_sent_after_idle_and_answered() {
    let (mut s, lns) = pair(Behaviour::default());
    let mut lns = lns.set_up().await;
    s.established().await;
    let start = Instant::now();

    // The LNS stays silent: the Echo-Requests go unanswered until the Hello.
    let mut echoes = Vec::new();
    let hello = loop {
        let p = lns.recv().await.unwrap();
        if control_type(&p).is_some() {
            break p;
        }
        let lcp = p
            .strip_prefix(&SERVER_HEADER)
            .and_then(|ppp| ppp.strip_prefix(&lns::LCP))
            .expect("an LCP echo");
        echoes.push(lcp.to_vec());
    };
    assert_eq!(control_type(&hello), Some(message::HELLO));
    assert_eq!(start.elapsed(), HELLO_IDLE);
    assert_eq!(echoes.len(), 3, "at 20, 40 and 60 s");
    // Acknowledge the Hello and answer the last echo: the link stays up.
    let zlb = lns.take_control(&hello).unwrap();
    lns.send(&zlb).await;
    let reply = Lns::echo_reply(echoes.last().unwrap()).unwrap();
    lns.send(&[CLIENT_HEADER.as_slice(), &reply].concat()).await;

    // The session acknowledges the LNS's Hello.
    let ours = lns.hello();
    lns.send(&ours).await;
    let ack = lns.recv().await.unwrap();
    assert_eq!(ack.len(), 12, "a ZLB: {ack:?}");
    assert_eq!(u16::from_be_bytes([ack[10], ack[11]]), lns.next_ns());
    assert_eq!(start.elapsed(), HELLO_IDLE, "at once");

    // The acknowledged Hello is not repeated, and the session stays up.
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(
        lns.recv_now().is_none(),
        "nothing more before the next echo"
    );
    assert!(!s.task.is_finished());
    s.cancel.cancel();
    let (_remote, net) = packet_channel(1);
    let log = lns.serve(net).await;
    assert_eq!(
        log.control,
        [message::HELLO, message::CDN, message::STOP_CCN]
    );
    assert!(s.finished().await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn control_retransmit_gives_up_after_four_tries() {
    let (driver, mut peer) = packet_channel(16);
    let (auth, _) = eap_tls::identities(true);
    let s = start(driver, auth);
    let start = Instant::now();
    let mut sent = Vec::new();
    for at in [0, 1, 3, 7] {
        let p = peer.from_netstack.recv().await.unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(at));
        assert_eq!(control_type(&p), Some(message::SCCRQ));
        sent.push(p);
    }
    assert!(sent.iter().all(|p| *p == sent[0]), "the same Ns every time");
    let result = s.task.await.unwrap();
    assert_eq!(
        start.elapsed(),
        Duration::from_secs(15),
        "after the last wait of 8 s"
    );
    assert!(
        matches!(&result, Err(VpnError::TunnelLost(why)) if why.contains("acknowledge")),
        "{result:?}"
    );
    assert!(peer.from_netstack.recv().await.is_none(), "no fifth try");
}

#[tokio::test(start_paused = true)]
async fn cancel_sends_cdn_and_stopccn() {
    // The Success id wraps from 255 to 0 here, as pppd sent it in one spike run.
    for answered in [true, false] {
        let (mut s, lns) = pair(Behaviour::stock_pppd(SuccessId::Wraps));
        let mut lns = lns.set_up().await;
        s.established().await;
        s.cancel.cancel();
        let start = Instant::now();
        if answered {
            let (_remote, net) = packet_channel(1);
            let log = lns.serve(net).await;
            assert_eq!(log.control, [message::CDN, message::STOP_CCN], "in order");
            assert!(s.finished().await.is_ok());
            assert_eq!(start.elapsed(), Duration::ZERO);
        } else {
            // A silent LNS: the CDN is retried once, StopCCN never goes out before its
            // ACK, and the session returns after 2 s.
            let mut sent = Vec::new();
            while let Some(p) = lns.recv().await {
                sent.push(control_type(&p));
            }
            assert_eq!(start.elapsed(), TEARDOWN);
            assert_eq!(sent, [Some(message::CDN); 2]);
            assert!(s.finished().await.is_ok());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn packets_outside_the_routes_or_lease_are_dropped_both_ways() {
    let (mut s, lns) = pair(Behaviour::default());
    let mut lns = lns.set_up().await;
    s.established().await;
    // Outbound: an unrouted destination, another source, then a good packet.
    for bad in [udp(LOCAL, OTHER, b"out"), udp(REMOTE, REMOTE, b"out")] {
        s.netstack.tx.send(bad.into()).await.unwrap();
    }
    let good = udp(LOCAL, REMOTE, b"out");
    s.netstack.tx.send(good.clone().into()).await.unwrap();
    let p = lns.recv().await.unwrap();
    assert_eq!(p, Lns::ipv4_from_client(&good), "only the routed packet");
    // Inbound: an unrouted source, another destination, then a good packet.
    for bad in [udp(OTHER, LOCAL, b"in"), udp(REMOTE, REMOTE, b"in")] {
        lns.send(&Lns::ipv4(&bad)).await;
    }
    let good = udp(REMOTE, LOCAL, b"in");
    lns.send(&Lns::ipv4(&good)).await;
    let got = s.netstack.rx.recv().await.unwrap();
    assert_eq!(got, good, "only the routed packet");
    assert!(s.netstack.rx.try_recv().is_err());
    s.cancel.cancel();
    let (_remote, net) = packet_channel(1);
    lns.serve(net).await;
    assert!(s.finished().await.is_ok());
}

/// Bridges the LNS and the rig's gateway: L2TP payloads both ways as transport-mode
/// ESP, and every request of the client answered. Returns the answers once the client
/// deletes its current IKE SA.
async fn gateway(mut peer: Peer, mut lns: NetstackPackets) -> Vec<Answered> {
    let mut answered = Vec::new();
    let mut lns_open = true;
    loop {
        tokio::select! {
            p = lns.rx.recv(), if lns_open => match p {
                Some(p) => peer.send_udp(&p).await,
                None => lns_open = false,
            },
            sent = peer.next() => match sent {
                Sent::Esp(p) => {
                    let _ = lns.tx.send(p.into()).await;
                }
                Sent::Ike { header, payloads, .. } if !header.is_response() => {
                    let a = peer.answer_request(&header, &payloads).await;
                    answered.push(a);
                    if a == (Answered::DeleteIke { current: true }) {
                        return answered;
                    }
                }
                Sent::Ike { .. } | Sent::Keepalive => {}
            },
        }
    }
}

#[tokio::test(start_paused = true)]
async fn session_keeps_echoing_across_child_and_ike_rekey() {
    let lifetimes = Lifetimes {
        child: Duration::from_secs(40),
        ..ike_lifetime(Duration::from_secs(100))
    };
    let Rig {
        peer,
        tx,
        rx,
        events: _events,
        cancel: _driver_cancel,
        driver,
    } = rig(IDLE, lifetimes).await;
    let (gateway_side, lns_side) = packet_channel(256);
    let (lns, auth) = Lns::new(lns_side, Behaviour::stock_pppd(SuccessId::Next));
    let mut s = start(
        NetstackPackets {
            tx: tx.unwrap(),
            rx,
        },
        auth,
    );
    let scenario = async {
        let lns = lns.set_up().await;
        let lease = s.established().await;
        assert_eq!(lease, expected_config());
        let (remote, net) = packet_channel(64);
        let serve = tokio::spawn(lns.serve(net));
        tokio::spawn(reflect(remote));
        // One echo every 5 s for 150 s: across CHILD SA rekeys at 40, 80 and 120 s and an
        // IKE SA rekey at 100 s, on the same lease.
        for i in 0..30_u32 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let out = udp(LOCAL, REMOTE, &i.to_be_bytes());
            assert_eq!(round_trip(&mut s, &out).await, swapped(&out), "echo {i}");
        }
        assert!(!s.task.is_finished());
        s.cancel.cancel();
        // The serve loop checked that every payload of the client named the same LNS
        // tunnel and session, and the client accepted every payload sent to its own.
        let log = serve.await.unwrap();
        assert_eq!(log.ipv4, 30);
        assert_eq!(log.control, [message::CDN, message::STOP_CCN]);
        s.finished().await
    };
    let (answered, result) = tokio::join!(gateway(peer, gateway_side), scenario);
    assert!(result.is_ok(), "{result:?}");
    let count = |a: Answered| answered.iter().filter(|x| **x == a).count();
    assert_eq!(count(Answered::ChildRekey), 3, "{answered:?}");
    assert_eq!(count(Answered::IkeRekey), 1, "{answered:?}");
    assert_eq!(count(Answered::DeleteIke { current: false }), 1);
    // The session's return closed the driver channel, and the driver deleted the IKE SA.
    assert_eq!(
        answered.last(),
        Some(&Answered::DeleteIke { current: true })
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(5), driver)
            .await
            .unwrap()
            .unwrap()
            .is_ok()
    );
}

/// The plan's success criterion in one run: over the real driver, more than 1,024 echoes
/// across ten virtual minutes, every one answered, across CHILD SA and IKE SA rekeys,
/// on one lease and one L2TP tunnel and call.
#[tokio::test(start_paused = true)]
async fn session_carries_over_1024_echoes_for_ten_minutes_across_child_and_ike_rekeys() {
    const ECHOES: u32 = 1200;
    const EVERY: Duration = Duration::from_millis(500);
    let lifetimes = Lifetimes {
        child: Duration::from_secs(90),
        ..ike_lifetime(Duration::from_secs(250))
    };
    let Rig {
        peer,
        tx,
        rx,
        events: _events,
        cancel: _driver_cancel,
        driver,
    } = rig(IDLE, lifetimes).await;
    let (gateway_side, lns_side) = packet_channel(256);
    let (lns, auth) = Lns::new(lns_side, Behaviour::stock_pppd(SuccessId::Next));
    let mut s = start(
        NetstackPackets {
            tx: tx.unwrap(),
            rx,
        },
        auth,
    );
    let scenario = async {
        let lns = lns.set_up().await;
        assert_eq!(s.established().await, expected_config(), "the lease");
        let (remote, net) = packet_channel(64);
        // The serve loop panics on any payload of the client that does not name the
        // LNS's tunnel 5 and session 7, and the client drops any that does not name its
        // own tunnel and session: every answered echo crossed the same tunnel and call.
        let serve = tokio::spawn(lns.serve(net));
        tokio::spawn(reflect(remote));
        let start = Instant::now();
        let mut unanswered = Vec::new();
        for i in 0..ECHOES {
            tokio::time::sleep(EVERY).await;
            // The lease's address, both ways: the session admits nothing else.
            let out = udp(LOCAL, REMOTE, &i.to_be_bytes());
            s.netstack.tx.send(out.clone().into()).await.unwrap();
            match tokio::time::timeout(EVERY, s.netstack.rx.recv()).await {
                Ok(Some(back)) => assert_eq!(back, swapped(&out), "echo {i}"),
                Ok(None) => panic!("the session closed its netstack channel at echo {i}"),
                Err(_) => unanswered.push(i),
            }
        }
        let elapsed = start.elapsed();
        assert!(!s.task.is_finished(), "still up after {elapsed:?}");
        s.cancel.cancel();
        let log = serve.await.unwrap();
        (elapsed, unanswered, log, s.finished().await)
    };
    let (answered, (elapsed, unanswered, log, result)) =
        tokio::join!(gateway(peer, gateway_side), scenario);
    assert!(elapsed >= Duration::from_secs(600), "{elapsed:?}");
    assert_eq!(unanswered, Vec::<u32>::new(), "every echo answered");
    assert_eq!(log.ipv4, ECHOES as usize);
    // A clean cancel: CDN then StopCCN, the only control messages of the whole run
    // apart from Hellos, and the session returns Ok.
    let teardown: Vec<_> = log
        .control
        .iter()
        .copied()
        .filter(|kind| *kind != message::HELLO)
        .collect();
    assert_eq!(teardown, [message::CDN, message::STOP_CCN], "{log:?}");
    assert!(result.is_ok(), "{result:?}");
    let count = |a: Answered| answered.iter().filter(|x| **x == a).count();
    assert!(count(Answered::ChildRekey) >= 1, "{answered:?}");
    assert!(count(Answered::IkeRekey) >= 1, "{answered:?}");
    assert_eq!(
        answered.last(),
        Some(&Answered::DeleteIke { current: true }),
        "the driver deleted the IKE SA after the session returned"
    );
    let driver_result = tokio::time::timeout(Duration::from_secs(5), driver)
        .await
        .expect("the driver stopped")
        .unwrap();
    assert!(driver_result.is_ok(), "{driver_result:?}");
}

/// A stock pppd requests no MRU and may send 1500 bytes; ours asks for 1400 instead.
#[tokio::test(start_paused = true)]
async fn session_requests_mru_1400_so_a_peer_without_one_gets_mtu_1400() {
    let behaviour = Behaviour {
        omit_mru: true,
        ..Behaviour::stock_pppd(SuccessId::Next)
    };
    let (mut s, lns) = pair(behaviour);
    // The script checks that our request carries MRU 1400 and acknowledges it.
    let lns = lns.set_up().await;
    let config = s.established().await;
    assert_eq!(usize::from(config.mtu), MAX_MTU);
    assert_eq!(config.mtu, 1400);
    s.cancel.cancel();
    assert!(torn_down(s, lns).await.is_ok());
}

/// The MRU the peer agreed to send us bounds the tunnel MTU as well as its own MRU.
#[tokio::test(start_paused = true)]
async fn a_nak_lowers_the_mru_and_the_tunnel_mtu_with_it() {
    let behaviour = Behaviour {
        omit_mru: true,
        nak_mru: Some(1200),
        ..Behaviour::default()
    };
    let (mut s, lns) = pair(behaviour);
    let lns = lns.set_up().await;
    assert_eq!(s.established().await.mtu, 1200);
    s.cancel.cancel();
    assert!(torn_down(s, lns).await.is_ok());
}

/// A full-size inner packet, both ways, over the real driver and transport child.
#[tokio::test(start_paused = true)]
async fn a_1400_byte_inner_packet_is_echoed_both_ways_over_the_driver() {
    assert_eq!(DRIVER_MTU, 1400 + 4 + 6 + 28);
    let Rig {
        peer,
        tx,
        rx,
        events: _events,
        cancel: _driver_cancel,
        driver,
    } = rig(IDLE, ike_lifetime(Duration::from_secs(3600))).await;
    let (gateway_side, lns_side) = packet_channel(256);
    let behaviour = Behaviour {
        omit_mru: true,
        ..Behaviour::default()
    };
    let (lns, auth) = Lns::new(lns_side, behaviour);
    let mut s = start(
        NetstackPackets {
            tx: tx.unwrap(),
            rx,
        },
        auth,
    );
    let scenario = async {
        let lns = lns.set_up().await;
        assert_eq!(s.established().await.mtu, 1400);
        let (remote, net) = packet_channel(64);
        let serve = tokio::spawn(lns.serve(net));
        tokio::spawn(reflect(remote));
        let out = udp(LOCAL, REMOTE, &[0x5a; 1400 - 28]);
        assert_eq!(out.len(), 1400);
        assert_eq!(round_trip(&mut s, &out).await, swapped(&out));
        // One byte more never leaves the session.
        let over = udp(LOCAL, REMOTE, &[0x5a; 1401 - 28]);
        s.netstack.tx.send(over.into()).await.unwrap();
        let next = udp(LOCAL, REMOTE, b"after");
        assert_eq!(round_trip(&mut s, &next).await, swapped(&next));
        s.cancel.cancel();
        let log = serve.await.unwrap();
        assert_eq!(log.ipv4, 2, "the oversized packet was dropped");
        s.finished().await
    };
    let (answered, result) = tokio::join!(gateway(peer, gateway_side), scenario);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        answered.last(),
        Some(&Answered::DeleteIke { current: true })
    );
    let driver_result = tokio::time::timeout(Duration::from_secs(5), driver)
        .await
        .expect("the driver stopped")
        .unwrap();
    assert!(driver_result.is_ok(), "{driver_result:?}");
}

/// The next control message of the client, checked against `kind`.
async fn expect_control(peer: &mut EnginePackets, kind: u16) -> Vec<u8> {
    let p = peer.from_netstack.recv().await.expect("a control message");
    assert_eq!(control_type(&p), Some(kind), "{p:?}");
    p.to_vec()
}

async fn answer(peer: &EnginePackets, frame: &[u8]) {
    peer.to_netstack
        .send(Bytes::copy_from_slice(frame))
        .await
        .unwrap();
}

/// The next payload of the client, as PPP.
async fn ppp_from(lns: &mut Lns) -> Vec<u8> {
    let p = lns.recv().await.expect("a payload");
    p.strip_prefix(&SERVER_HEADER)
        .unwrap_or_else(|| panic!("PPP for the call: {p:?}"))
        .to_vec()
}

/// Serves the LNS to the end of the client's teardown, which must be CDN then StopCCN,
/// and returns the session's result.
async fn torn_down(s: Session, lns: Lns) -> vpn_core::Result<()> {
    let (_remote, net) = packet_channel(1);
    let log = lns.serve(net).await;
    assert_eq!(log.control, [message::CDN, message::STOP_CCN], "in order");
    s.finished().await
}

/// After a reconnect from the same address, the peer may still send to the tunnel of the
/// connection before. That is no answer to this one and must not end it.
#[tokio::test(start_paused = true)]
async fn messages_for_an_earlier_tunnel_do_not_disturb_the_setup() {
    // For tunnel 0x7777, session 0x0001: a Hello, a StopCCN and an LCP frame.
    let hello: &[u8] = &[
        0xc8, 2, 0, 20, 0x77, 0x77, 0, 0, 0, 9, 0, 9, 0x80, 8, 0, 0, 0, 0, 0, 6,
    ];
    let stop: &[u8] = &[
        0xc8, 2, 0, 38, 0x77, 0x77, 0, 0, 0, 9, 0, 9, 0x80, 8, 0, 0, 0, 0, 0, 4, 0x80, 8, 0, 0, 0,
        9, 0, 5, 0x80, 10, 0, 0, 0, 1, 0, 1, 0, 0,
    ];
    let lcp: &[u8] = &[
        0, 2, 0x77, 0x77, 0, 1, 0xff, 3, 0xc0, 0x21, 9, 1, 0, 8, 0, 0, 0, 0,
    ];
    let (driver, mut peer) = packet_channel(16);
    let _session = start(driver, eap_tls::identities(true).0);
    // Before the tunnel, with the tunnel and with the call requested.
    for (request, reply) in [
        (message::SCCRQ, SCCRP.to_vec()),
        (3, ack(1, 2).to_vec()),
        (10, ICRP.to_vec()),
    ] {
        expect_control(&mut peer, request).await;
        for stale in [hello, stop, lcp] {
            answer(&peer, stale).await;
        }
        answer(&peer, &reply).await;
    }
    expect_control(&mut peer, 12).await;
}

#[tokio::test(start_paused = true)]
async fn setup_waiting_after_a_zlb_sends_hello_and_gives_up() {
    // The LNS acknowledges the ICRQ with a ZLB and never answers it.
    let (driver, mut peer) = packet_channel(16);
    let s = start(driver, eap_tls::identities(true).0);
    expect_control(&mut peer, message::SCCRQ).await;
    answer(&peer, SCCRP).await;
    expect_control(&mut peer, 3).await;
    answer(&peer, &ack(1, 2)).await;
    expect_control(&mut peer, 10).await;
    answer(&peer, &ack(1, 3)).await;
    let since = Instant::now();
    let mut sent = Vec::new();
    for at in [60, 61, 63, 67] {
        sent.push(expect_control(&mut peer, message::HELLO).await);
        assert_eq!(since.elapsed(), Duration::from_secs(at));
    }
    assert!(
        sent.iter().all(|p| *p == sent[0]),
        "one Hello, retransmitted"
    );
    let result = s.task.await.unwrap();
    assert_eq!(since.elapsed(), Duration::from_secs(75));
    assert!(
        matches!(&result, Err(VpnError::TunnelLost(why)) if why.contains("acknowledge")),
        "{result:?}"
    );
    // The call never opened, and the lost peer gets no StopCCN.
    assert!(peer.from_netstack.recv().await.is_none());

    // A ZLB for the SCCRQ: without the peer's tunnel id no Hello can be addressed, so
    // the session gives up at the same idle limit.
    let (driver, mut peer) = packet_channel(16);
    let s = start(driver, eap_tls::identities(true).0);
    expect_control(&mut peer, message::SCCRQ).await;
    answer(&peer, &ack(0, 1)).await;
    let since = Instant::now();
    let result = s.task.await.unwrap();
    assert_eq!(since.elapsed(), HELLO_IDLE);
    assert!(matches!(result, Err(VpnError::TunnelLost(_))), "{result:?}");
    assert!(peer.from_netstack.recv().await.is_none(), "nothing more");
}

#[tokio::test(start_paused = true)]
async fn our_lost_ipcp_request_is_resent_while_the_peer_keeps_retransmitting() {
    let (mut s, lns) = pair(Behaviour::default());
    // The LNS read the client's first IPCP request and lost it.
    let mut lns = lns.set_up_until(Stage::Success).await;
    let lost = Instant::now();
    // The LNS repeats its own request every second, faster than the restart timer.
    let resent = 'resent: loop {
        assert!(
            lost.elapsed() < PPP_RESTART * 3,
            "our IPCP request was never resent"
        );
        lns.send(&[CLIENT_HEADER.as_slice(), &ipcp_request(1)].concat())
            .await;
        let window = Instant::now() + Duration::from_secs(1);
        while let Ok(p) = tokio::time::timeout_at(window, ppp_from(&mut lns)).await {
            if p == ipcp_ack(1) {
                continue;
            }
            assert_eq!(p, vpn_l2tp::Ipcp::with_dns(1).1, "our request, resent");
            break 'resent lost.elapsed();
        }
    };
    assert_eq!(resent, PPP_RESTART, "the timer ran from our request");
    lns.send(&[CLIENT_HEADER.as_slice(), &ipcp_nak()].concat())
        .await;
    let mut request = ppp_from(&mut lns).await;
    while request == ipcp_ack(1) {
        request = ppp_from(&mut lns).await;
    }
    assert_eq!(&request[..6], &[255, 3, 0x80, 0x21, 1, 2]);
    request[4] = 2;
    lns.send(&[CLIENT_HEADER.as_slice(), &request[2..]].concat())
        .await;
    assert_eq!(s.established().await, expected_config());
    s.cancel.cancel();
    assert!(torn_down(s, lns).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn cancel_during_eap_sends_cdn_and_stopccn() {
    let (s, lns) = pair(Behaviour::default());
    let lns = lns.set_up_until(Stage::Identity).await;
    s.cancel.cancel();
    let result = torn_down(s, lns).await;
    assert!(matches!(result, Err(VpnError::Cancelled)), "{result:?}");
}

#[tokio::test(start_paused = true)]
async fn cancel_before_the_call_is_open_sends_only_stopccn() {
    // Cancelled before SCCRP: the peer knows no tunnel, so nothing is sent.
    let (driver, mut peer) = packet_channel(16);
    let s = start(driver, eap_tls::identities(true).0);
    expect_control(&mut peer, message::SCCRQ).await;
    s.cancel.cancel();
    assert!(matches!(s.finished().await, Err(VpnError::Cancelled)));
    assert!(peer.from_netstack.recv().await.is_none(), "nothing sent");

    // Cancelled with the ICRQ in flight: StopCCN once it is acknowledged, never ICCN.
    let (driver, mut peer) = packet_channel(16);
    let s = start(driver, eap_tls::identities(true).0);
    expect_control(&mut peer, message::SCCRQ).await;
    answer(&peer, SCCRP).await;
    expect_control(&mut peer, 3).await;
    answer(&peer, &ack(1, 2)).await;
    expect_control(&mut peer, 10).await;
    s.cancel.cancel();
    tokio::task::yield_now().await;
    answer(&peer, ICRP).await;
    expect_control(&mut peer, message::STOP_CCN).await;
    answer(&peer, &ack(2, 4)).await;
    assert!(matches!(s.finished().await, Err(VpnError::Cancelled)));
    assert!(peer.from_netstack.recv().await.is_none(), "nothing more");
}

#[tokio::test(start_paused = true)]
async fn ppp_failure_after_iccn_sends_cdn_and_stopccn() {
    let (s, lns) = pair(Behaviour::default());
    let mut lns = lns.set_up_until(Stage::Call).await;
    assert_eq!(ppp_from(&mut lns).await, lns::CLIENT_LCP);
    // PAP instead of EAP: this profile refuses the link.
    let pap = [0xc0, 0x21, 1, 8, 0, 8, 3, 4, 0xc0, 0x23];
    lns.send(&[CLIENT_HEADER.as_slice(), &pap].concat()).await;
    let result = torn_down(s, lns).await;
    assert!(matches!(result, Err(VpnError::Rejected(_))), "{result:?}");
}

#[tokio::test(start_paused = true)]
async fn peer_terminate_request_is_acked_then_the_call_is_torn_down() {
    let (mut s, lns) = pair(Behaviour::default());
    let mut lns = lns.set_up().await;
    s.established().await;
    let terminate = [0xc0, 0x21, 5, 7, 0, 4];
    lns.send(&[CLIENT_HEADER.as_slice(), &terminate].concat())
        .await;
    assert_eq!(ppp_from(&mut lns).await, [255, 3, 0xc0, 0x21, 6, 7, 0, 4]);
    let result = torn_down(s, lns).await;
    assert!(
        matches!(&result, Err(VpnError::TunnelLost(why)) if why.contains("terminated")),
        "{result:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn unknown_lcp_code_gets_code_reject_and_the_link_stays() {
    let (mut s, lns) = pair(Behaviour::default());
    let mut lns = lns.set_up().await;
    s.established().await;
    for unknown in [
        &[0xc0, 0x21, 12, 3, 0, 10, 0, 0, 0, 0, b'h', b'i'][..],
        &[0xc0, 0x21, 13, 4, 0, 4],
    ] {
        lns.send(&[CLIENT_HEADER.as_slice(), unknown].concat())
            .await;
        let reject = ppp_from(&mut lns).await;
        assert_eq!(&reject[..5], &[255, 3, 0xc0, 0x21, 7], "{reject:?}");
        assert_eq!(&reject[8..], &unknown[2..], "the whole packet comes back");
    }
    let good = udp(REMOTE, LOCAL, b"in");
    lns.send(&Lns::ipv4(&good)).await;
    assert_eq!(s.netstack.rx.recv().await.unwrap(), good, "the link stays");
    assert!(!s.task.is_finished());
    s.cancel.cancel();
    assert!(torn_down(s, lns).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn peer_cdn_is_followed_by_our_stopccn() {
    let (mut s, lns) = pair(Behaviour::default());
    let mut lns = lns.set_up().await;
    s.established().await;
    let cdn = lns.cdn();
    lns.send(&cdn).await;
    let (_remote, net) = packet_channel(1);
    let log = lns.serve(net).await;
    assert_eq!(
        log.control,
        [message::STOP_CCN],
        "StopCCN, and no CDN of ours"
    );
    let result = s.finished().await;
    assert!(
        matches!(&result, Err(VpnError::TunnelLost(why)) if why.contains("closed the call")),
        "{result:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_unsupported_control_message_loses_the_tunnel() {
    let (mut s, lns) = pair(Behaviour::default());
    let mut lns = lns.set_up().await;
    s.established().await;
    let message = lns.unsupported();
    lns.send(&message).await;
    let (_remote, net) = packet_channel(1);
    lns.serve(net).await;
    let result = s.finished().await;
    assert!(
        matches!(&result, Err(VpnError::TunnelLost(why)) if why.contains("Unsupported")),
        "{result:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn peer_stopccn_is_reacked_through_a_bounded_drain() {
    let (mut s, lns) = pair(Behaviour::default());
    let mut lns = lns.set_up().await;
    s.established().await;
    let stop = lns.stop_ccn();
    let start = Instant::now();
    for _ in 0..2 {
        // The first ZLB is lost; the retransmission is acknowledged again.
        lns.send(&stop).await;
        let zlb = lns.recv().await.unwrap();
        assert_eq!(zlb.len(), 12, "a ZLB: {zlb:?}");
        assert_eq!(u16::from_be_bytes([zlb[10], zlb[11]]), lns.next_ns());
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let result = s.finished().await;
    assert_eq!(start.elapsed(), TEARDOWN, "the drain is bounded");
    assert!(matches!(result, Err(VpnError::TunnelLost(_))), "{result:?}");
    assert!(lns.recv().await.is_none(), "no StopCCN of ours");
}

#[tokio::test(start_paused = true)]
async fn teardown_is_bounded_when_the_driver_channel_is_full() {
    let (mut s, lns) = pair(Behaviour::default());
    let _lns = lns.set_up().await;
    s.established().await;
    // The LNS stops reading: more packets than the driver channel holds.
    for i in 0..300_u32 {
        let out = udp(LOCAL, REMOTE, &i.to_be_bytes());
        s.netstack.tx.send(out.into()).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!s.task.is_finished(), "a full channel drops packets");
    s.cancel.cancel();
    let start = Instant::now();
    assert!(s.finished().await.is_ok());
    assert_eq!(start.elapsed(), TEARDOWN, "the CDN never fit");
}

#[test]
fn only_our_own_chap_response_is_reported() {
    let used = |head: [u8; 6], ppp: &[u8]| {
        let legacy = LegacyReporter::new(tokio::sync::mpsc::channel(1).0);
        report_chap(&[&head[..], ppp].concat(), &legacy);
        legacy.used()
    };
    let data = [0x00, 0x02, 0, 1, 0, 2];
    let response = [255, 3, 0xc2, 0x23, 2, 7, 0, 4];
    assert_eq!(used(data, &response), [LegacyMechanism::PppMschapv2]);
    // A control message; EAP; IPCP; a frame cut short.
    let control = [0xc8, 0x02, 0, 1, 0, 2];
    assert_eq!(used(control, &response), []);
    assert_eq!(used(data, &[255, 3, 0xc2, 0x27, 2, 7, 0, 4]), []);
    assert_eq!(used(data, &[255, 3, 0x80, 0x21, 2, 7, 0, 4]), []);
    assert_eq!(used(data, &response[..4]), []);
}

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
mod lns;

use lns::{
    Behaviour, CLIENT_HEADER, DNS, LOCAL, Lns, MRU, REMOTE, SERVER_HEADER, SuccessId, control_type,
    message,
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
            auth,
            routes: routes(),
        },
        SessionContext {
            cancel: cancel.clone(),
            established: tx,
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

fn netstack(config: &TunnelConfig, packets: NetstackPackets) -> NetStack {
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

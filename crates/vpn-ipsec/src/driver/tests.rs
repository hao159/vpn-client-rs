//! Driver tests against a scripted gateway peer on loopback that holds the mirror image of
//! a synthetic IKE SA and ESP SA. Time is paused, so liveness intervals and retransmits
//! run in virtual time.

use std::net::Ipv4Addr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::*;
use crate::handshake::{ChildSa, HandshakeStats, TunnelParams};
use crate::keys::{ChildKeys, Prf};

const CLIENT_SPI: [u8; 4] = [0xc0, 0, 0, 1];
const GATEWAY_SPI: [u8; 4] = [0xc1, 0xc2, 0xc3, 0xc4];
const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 209, 0, 2);
const GATEWAY_INNER: Ipv4Addr = Ipv4Addr::new(10, 209, 0, 1);
const SPI_I: [u8; 8] = [1; 8];
const SPI_R: [u8; 8] = [2; 8];
/// The handshake used message ids 0..=4.
const FIRST_DRIVER_ID: u32 = 5;

fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p
}

fn child(inbound: [u8; 4], outbound: [u8; 4], seal: u8, open: u8) -> ChildSa {
    ChildSa {
        inbound_spi: inbound,
        outbound_spi: outbound,
        cipher: crate::proposal::Cipher::Gcm { key_len: 32 },
        keys: ChildKeys {
            encr_i: Zeroizing::new(vec![seal; 36]),
            integ_i: Zeroizing::new(Vec::new()),
            encr_r: Zeroizing::new(vec![open; 36]),
            integ_r: Zeroizing::new(Vec::new()),
        },
    }
}

/// What the client sent.
#[derive(Debug)]
enum Sent {
    Keepalive,
    Ike {
        header: Header,
        payloads: Vec<Payload>,
        raw: Vec<u8>,
    },
    Esp(Vec<u8>),
}

/// The gateway side.
struct Peer {
    socket: Arc<UdpSocket>,
    crypto: IkeSaCrypto,
    esp: EspSa,
    next_id: u32,
}

impl Peer {
    async fn recv(&mut self, wait: Duration) -> Option<Sent> {
        let mut buf = vec![0u8; BUF_SIZE];
        let n = tokio::time::timeout(wait, self.socket.recv(&mut buf))
            .await
            .ok()?
            .unwrap();
        let d = &buf[..n];
        Some(if d == KEEPALIVE {
            Sent::Keepalive
        } else if d[..4] == NON_ESP_MARKER {
            let (header, payloads) = self
                .crypto
                .open(&d[4..])
                .expect("client IKE message authenticates");
            Sent::Ike {
                header,
                payloads,
                raw: d[4..].to_vec(),
            }
        } else {
            match self
                .esp
                .open(d, std::time::Instant::now())
                .expect("client ESP authenticates")
            {
                EspInbound::Packet(p) => Sent::Esp(p),
                EspInbound::Dummy => panic!("dummy ESP from the client"),
            }
        })
    }

    /// The next IKE message, skipping keepalives and ESP.
    async fn recv_ike(&mut self, wait: Duration) -> Option<(Header, Vec<Payload>, Vec<u8>)> {
        let until = Instant::now() + wait;
        loop {
            match self
                .recv(until.saturating_duration_since(Instant::now()))
                .await?
            {
                Sent::Ike {
                    header,
                    payloads,
                    raw,
                } => return Some((header, payloads, raw)),
                _ => continue,
            }
        }
    }

    async fn send_ike(&self, msg: &[u8]) {
        self.socket
            .send(&[&NON_ESP_MARKER[..], msg].concat())
            .await
            .unwrap();
    }

    /// A gateway request (responder, so neither I nor R is set).
    fn request(&mut self, exchange: u8, payloads: &[Payload]) -> Vec<u8> {
        let header = Header {
            spi_i: SPI_I,
            spi_r: SPI_R,
            exchange,
            flags: 0,
            message_id: self.next_id,
        };
        self.next_id += 1;
        self.crypto.seal(&header, payloads).unwrap()
    }

    /// The gateway's response to the client request `to`.
    fn response(&mut self, to: &Header) -> Vec<u8> {
        let header = Header {
            flags: flags::RESPONSE,
            ..*to
        };
        self.crypto.seal(&header, &[]).unwrap()
    }

    async fn send_esp(&mut self, inner: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.esp.seal(inner, &mut out).unwrap();
        self.socket.send(&out).await.unwrap();
        out
    }
}

struct Rig {
    peer: Peer,
    tx: Option<mpsc::Sender<Bytes>>,
    rx: mpsc::Receiver<Bytes>,
    events: mpsc::Receiver<SessionEvent>,
    cancel: CancellationToken,
    driver: JoinHandle<vpn_core::Result<()>>,
}

async fn rig(dpd_interval: Duration) -> Rig {
    let peer_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ex = Exchanger::connect(
        peer_socket.local_addr().unwrap(),
        vpn_core::ConnectDeadline::new(Duration::ZERO, Duration::ZERO),
    )
    .await
    .unwrap();
    peer_socket.connect(ex.local_addr().unwrap()).await.unwrap();
    let (sk_ei, sk_er) = ([3u8; 36], [4u8; 36]);
    let ike = IkeSa {
        spi_i: SPI_I,
        spi_r: SPI_R,
        crypto: IkeSaCrypto::new(&sk_ei, &sk_er).unwrap(),
        next_request_id: FIRST_DRIVER_ID,
        next_peer_request_id: 0,
        prf: Prf::HmacSha256,
        sk_d: Zeroizing::new(vec![5; 32]),
        child: child(CLIENT_SPI, GATEWAY_SPI, 1, 2),
        tunnel: TunnelParams {
            address: LOCAL,
            dns: vec![],
            routes: vec![],
            subnets: vec![],
        },
        stats: HandshakeStats::default(),
    };
    let esp = EspSa::new(&ike.child).unwrap();
    let peer = Peer {
        socket: Arc::new(peer_socket),
        crypto: IkeSaCrypto::new(&sk_er, &sk_ei).unwrap(),
        esp: EspSa::new(&child(GATEWAY_SPI, CLIENT_SPI, 2, 1)).unwrap(),
        next_id: 0,
    };
    let (netstack, engine) = vpn_core::packet_channel(64);
    let (events_tx, events) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let driver = tokio::spawn(run(DriverParams {
        exchanger: ex,
        ike,
        esp,
        packets: engine,
        routes: vec![IpNet::from(IpAddr::V4(GATEWAY_INNER))],
        local: IpAddr::V4(LOCAL),
        mtu: 1400,
        dpd_interval,
        events: events_tx,
        cancel: cancel.clone(),
    }));
    Rig {
        peer,
        tx: Some(netstack.tx),
        rx: netstack.rx,
        events,
        cancel,
        driver,
    }
}

const IDLE: Duration = Duration::from_secs(3600);

async fn finished(driver: JoinHandle<vpn_core::Result<()>>) -> vpn_core::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), driver)
        .await
        .expect("driver stopped")
        .unwrap()
}

fn lost_with(r: vpn_core::Result<()>, needle: &str) {
    match r {
        Err(VpnError::TunnelLost(why)) => assert!(why.contains(needle), "{why:?} lacks {needle:?}"),
        other => panic!("expected TunnelLost({needle}), got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn packets_cross_in_both_directions_and_filters_hold() {
    let mut r = rig(IDLE).await;
    let tx = r.tx.as_ref().unwrap();
    let out = ipv4(LOCAL, GATEWAY_INNER, 60);
    tx.send(Bytes::from(out.clone())).await.unwrap();
    assert!(matches!(r.peer.recv(Duration::from_secs(1)).await, Some(Sent::Esp(p)) if p == out));

    let back = ipv4(GATEWAY_INNER, LOCAL, 40);
    let datagram = r.peer.send_esp(&back).await;
    assert_eq!(r.rx.recv().await.unwrap().as_ref(), back.as_slice());

    // A replayed packet, an unrouted source and an unrouted destination are dropped.
    r.peer.socket.send(&datagram).await.unwrap();
    r.peer
        .send_esp(&ipv4(Ipv4Addr::new(10, 209, 0, 9), LOCAL, 40))
        .await;
    tx.send(Bytes::from(ipv4(LOCAL, Ipv4Addr::new(8, 8, 8, 8), 40)))
        .await
        .unwrap();
    assert!(
        r.peer.recv(Duration::from_millis(1500)).await.is_none(),
        "an unrouted packet was encrypted"
    );
    let mut dropped = (0, 0);
    while let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(100), r.events.recv()).await
    {
        if let SessionEvent::PacketsDropped { direction, count } = e {
            match direction {
                Direction::Inbound => dropped.0 += count,
                Direction::Outbound => dropped.1 += count,
            }
        }
    }
    assert_eq!(dropped, (2, 1));
    assert!(r.rx.try_recv().is_err());
    r.cancel.cancel();
    assert!(finished(r.driver).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn gateway_liveness_checks_are_answered_and_retransmits_get_the_cached_response() {
    let mut r = rig(IDLE).await;
    for _ in 0..2 {
        let request = r.peer.request(exchange::INFORMATIONAL, &[]);
        r.peer.send_ike(&request).await;
        let (h, payloads, raw) = r.peer.recv_ike(Duration::from_secs(1)).await.unwrap();
        assert!(h.is_response());
        assert_eq!(h.flags, flags::INITIATOR | flags::RESPONSE);
        assert_eq!(h.message_id, r.peer.next_id - 1);
        assert!(payloads.is_empty());
        r.peer.send_ike(&request).await;
        let (_, _, again) = r.peer.recv_ike(Duration::from_secs(1)).await.unwrap();
        assert_eq!(
            again, raw,
            "a retransmitted request gets the identical response"
        );
    }
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn liveness_check_runs_at_the_configured_interval_and_a_healthy_peer_keeps_the_tunnel() {
    let dpd = Duration::from_secs(10);
    let mut r = rig(dpd).await;
    let start = Instant::now();
    for round in 1..=3u32 {
        let (h, payloads) = loop {
            let (h, payloads, _) = r
                .peer
                .recv_ike(Duration::from_secs(15))
                .await
                .expect("liveness check");
            // On a slow runner the driver can retransmit the previous check before our
            // response reaches it; that is not a new round.
            if round > 1 && h.message_id == FIRST_DRIVER_ID + round - 2 {
                continue;
            }
            break (h, payloads);
        };
        // Received by the peer, so a slow runner can observe it late (paused time
        // auto-advances during real socket I/O); never early, and never a round late.
        let at = Instant::now() - start;
        assert!(
            at >= dpd * round && at < dpd * (round + 1),
            "round {round}: {at:?}"
        );
        assert_eq!(h.exchange, exchange::INFORMATIONAL);
        assert!(!h.is_response());
        assert_eq!(h.message_id, FIRST_DRIVER_ID + round - 1);
        assert!(payloads.is_empty());
        let response = r.peer.response(&h);
        r.peer.send_ike(&response).await;
    }
    assert!(
        !r.driver.is_finished(),
        "an answered liveness check keeps the tunnel"
    );
}

#[tokio::test(start_paused = true)]
async fn a_replayed_gateway_request_does_not_postpone_the_liveness_check() {
    let dpd = Duration::from_secs(10);
    let mut r = rig(dpd).await;
    let request = r.peer.request(exchange::INFORMATIONAL, &[]);
    r.peer.send_ike(&request).await;
    let (h, _, _) = r.peer.recv_ike(Duration::from_secs(1)).await.unwrap();
    assert!(h.is_response());
    // An on-path attacker replays the authentic request faster than the interval
    // while everything else from the gateway is dropped.
    let mut checked = false;
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        r.peer.send_ike(&request).await;
        while let Some((h, _, _)) = r.peer.recv_ike(Duration::from_millis(100)).await {
            checked |= !h.is_response();
        }
    }
    assert!(checked, "the replays kept the liveness check from running");
}

#[tokio::test(start_paused = true)]
async fn silent_gateway_is_declared_lost_after_the_retransmits() {
    let dpd = Duration::from_secs(10);
    let mut r = rig(dpd).await;
    let start = Instant::now();
    let mut requests = Vec::new();
    while let Some((_, _, raw)) = r.peer.recv_ike(Duration::from_secs(40)).await {
        requests.push(raw);
    }
    assert_eq!(requests.len(), LIVENESS_WAITS.len());
    assert!(
        requests.windows(2).all(|w| w[0] == w[1]),
        "retransmits are byte-identical"
    );
    lost_with(finished(r.driver).await, "liveness check");
    let waited: Duration = LIVENESS_WAITS.iter().sum();
    assert!(Instant::now() - start >= dpd + waited);
}

#[tokio::test(start_paused = true)]
async fn gateway_delete_and_rekey_end_the_tunnel() {
    let cases: [(u8, Vec<Payload>, &str); 3] = [
        (
            exchange::INFORMATIONAL,
            vec![Payload::Delete(Delete {
                protocol: protocol::IKE,
                spis: vec![],
            })],
            "deleted the IKE SA",
        ),
        (
            exchange::INFORMATIONAL,
            vec![Payload::Delete(Delete {
                protocol: protocol::ESP,
                spis: vec![GATEWAY_SPI.to_vec()],
            })],
            "deleted the child SA",
        ),
        (
            exchange::CREATE_CHILD_SA,
            vec![Payload::Nonce(vec![7; 32])],
            "rekey",
        ),
    ];
    for (kind, payloads, needle) in cases {
        let mut r = rig(IDLE).await;
        let request = r.peer.request(kind, &payloads);
        r.peer.send_ike(&request).await;
        let (h, reply, _) = r.peer.recv_ike(Duration::from_secs(1)).await.unwrap();
        assert!(h.is_response(), "{needle}");
        match needle {
            "deleted the child SA" => assert!(matches!(
                reply.as_slice(),
                [Payload::Delete(Delete { protocol: protocol::ESP, spis })] if spis == &[CLIENT_SPI.to_vec()]
            )),
            "rekey" => assert!(matches!(
                reply.as_slice(),
                [Payload::Notify(n)] if n.kind == notify::NO_ADDITIONAL_SAS
            )),
            _ => assert!(reply.is_empty()),
        }
        lost_with(finished(r.driver).await, needle);
        let after = r.peer.recv_ike(Duration::from_secs(1)).await;
        if needle == "deleted the IKE SA" {
            assert!(
                after.is_none(),
                "no DELETE for an IKE SA the gateway already deleted"
            );
        } else {
            let (h, payloads, _) = after.expect("the IKE SA is deleted on this exit");
            assert!(!h.is_response());
            assert!(matches!(
                payloads.as_slice(),
                [Payload::Delete(Delete {
                    protocol: protocol::IKE,
                    ..
                })]
            ));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn keepalive_after_idle_outbound() {
    let mut r = rig(IDLE).await;
    let start = Instant::now();
    assert!(matches!(
        r.peer.recv(Duration::from_secs(30)).await,
        Some(Sent::Keepalive)
    ));
    // Observed by the peer: never early, and the first keepalive, not a later one.
    let at = Instant::now() - start;
    assert!(
        at >= KEEPALIVE_INTERVAL && at < KEEPALIVE_INTERVAL * 2,
        "{at:?}"
    );
}

/// Real time: under paused time an idle runtime would advance the clock and fire the
/// timer however the loop is written. A peer flooding replayed ESP keeps the socket arm
/// ready without counting as authenticated traffic, and the liveness check must still go
/// out on time.
#[tokio::test]
async fn a_busy_socket_does_not_starve_the_liveness_timer() {
    let dpd = Duration::from_millis(300);
    let mut r = rig(dpd).await;
    let replay = r.peer.send_esp(&ipv4(GATEWAY_INNER, LOCAL, 40)).await;
    let socket = Arc::clone(&r.peer.socket);
    let flood = tokio::spawn(async move {
        loop {
            let _ = socket.send(&replay).await;
            tokio::task::yield_now().await;
        }
    });
    let start = Instant::now();
    let (h, _, _) = r
        .peer
        .recv_ike(Duration::from_secs(5))
        .await
        .expect("liveness check under load");
    assert!(!h.is_response());
    assert!(
        Instant::now() - start < dpd + Duration::from_secs(2),
        "{:?}",
        Instant::now() - start
    );
    flood.abort();
    r.cancel.cancel();
}

#[tokio::test(start_paused = true)]
async fn forged_and_unexpected_gateway_messages_do_not_end_the_tunnel() {
    let mut r = rig(IDLE).await;
    // A request with the expected message id but the wrong keys is dropped, and the id
    // does not advance.
    let mut forger = IkeSaCrypto::new(&[9u8; 36], &[9u8; 36]).unwrap();
    let header = Header {
        spi_i: SPI_I,
        spi_r: SPI_R,
        exchange: exchange::INFORMATIONAL,
        flags: 0,
        message_id: 0,
    };
    r.peer
        .send_ike(
            &forger
                .seal(
                    &header,
                    &[Payload::Delete(Delete {
                        protocol: protocol::IKE,
                        spis: vec![],
                    })],
                )
                .unwrap(),
        )
        .await;
    assert!(r.peer.recv_ike(Duration::from_secs(1)).await.is_none());
    // Deleting a child SA that is not ours is answered and changes nothing.
    let foreign = r.peer.request(
        exchange::INFORMATIONAL,
        &[Payload::Delete(Delete {
            protocol: protocol::ESP,
            spis: vec![vec![9, 9, 9, 9]],
        })],
    );
    r.peer.send_ike(&foreign).await;
    let (h, reply, _) = r.peer.recv_ike(Duration::from_secs(1)).await.unwrap();
    assert_eq!(
        h.message_id, 0,
        "the forged request did not take message id 0"
    );
    assert!(reply.is_empty());
    // An exchange this client does not know gets INVALID_SYNTAX.
    let unknown = r.peer.request(40, &[]);
    r.peer.send_ike(&unknown).await;
    let (_, reply, _) = r.peer.recv_ike(Duration::from_secs(1)).await.unwrap();
    assert!(matches!(reply.as_slice(), [Payload::Notify(n)] if n.kind == notify::INVALID_SYNTAX));
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_mismatched_response_does_not_answer_the_liveness_check() {
    let mut r = rig(Duration::from_secs(10)).await;
    let (h, _, first) = r.peer.recv_ike(Duration::from_secs(15)).await.unwrap();
    let stale = r.peer.response(&Header {
        message_id: h.message_id - 1,
        ..h
    });
    r.peer.send_ike(&stale).await;
    let (_, _, again) = r
        .peer
        .recv_ike(Duration::from_secs(2))
        .await
        .expect("still retransmitting");
    assert_eq!(again, first);
    let response = r.peer.response(&h);
    r.peer.send_ike(&response).await;
    assert!(
        r.peer.recv_ike(Duration::from_secs(5)).await.is_none(),
        "answered: no more retransmits"
    );
    assert!(!r.driver.is_finished());
}

#[test]
fn icmp_errors_on_the_socket_are_counted_not_fatal() {
    let mut n = 0;
    let refused: io::Result<()> = Err(io::ErrorKind::ConnectionRefused.into());
    assert!(matches!(check_io(refused, &mut n), Ok(None)));
    #[cfg(unix)]
    {
        let unreachable: io::Result<()> = Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT));
        assert!(matches!(check_io(unreachable, &mut n), Ok(None)));
    }
    let fatal: io::Result<()> = Err(io::ErrorKind::InvalidInput.into());
    assert!(matches!(check_io(fatal, &mut n), Err(VpnError::Io(_))));
}

#[tokio::test(start_paused = true)]
async fn exit_sends_exactly_one_delete_on_both_paths() {
    for cancel in [false, true] {
        let mut r = rig(IDLE).await;
        if cancel {
            r.cancel.cancel();
        } else {
            r.tx = None;
        }
        assert!(finished(r.driver).await.is_ok());
        let (h, payloads, _) = r
            .peer
            .recv_ike(Duration::from_secs(1))
            .await
            .expect("DELETE on exit");
        assert_eq!(h.exchange, exchange::INFORMATIONAL);
        assert_eq!(h.message_id, FIRST_DRIVER_ID);
        assert!(matches!(
            payloads.as_slice(),
            [Payload::Delete(Delete {
                protocol: protocol::IKE,
                ..
            })]
        ));
        assert!(
            r.peer.recv(Duration::from_secs(5)).await.is_none(),
            "exactly one DELETE (cancel: {cancel})"
        );
    }
}

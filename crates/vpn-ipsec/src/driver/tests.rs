//! Driver tests against a scripted gateway peer on loopback that holds the mirror image of
//! a synthetic IKE SA and ESP SA, and can rekey either as the gateway would. Time is
//! paused, so liveness intervals, retransmits and retired SAs run in virtual time.

use std::net::Ipv4Addr;
use std::sync::Arc;

use ring::rand::SystemRandom;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::*;
use crate::handshake::{ChildSa, HandshakeStats, TunnelParams};
use crate::keys::{self, ChildKeys, DhGroup, KeyShare, Prf};
use crate::testing::{any_ipv4, child_rekey_request, ike_rekey_request};
use crate::wire::{Notify, Proposal};

const CLIENT_SPI: [u8; 4] = [0xc0, 0, 0, 1];
const GATEWAY_SPI: [u8; 4] = [0xc1, 0xc2, 0xc3, 0xc4];
const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 209, 0, 2);
const GATEWAY_INNER: Ipv4Addr = Ipv4Addr::new(10, 209, 0, 1);
const SPI_I: [u8; 8] = [1; 8];
const SPI_R: [u8; 8] = [2; 8];
/// The handshake used message ids 0..=4.
const FIRST_DRIVER_ID: u32 = 5;
/// The IKE SA's algorithms and `SK_d`.
const SUITE: IkeSuite = IkeSuite {
    cipher: Cipher::Gcm { key_len: 32 },
    prf: Prf::HmacSha256,
    group: DhGroup::Ecp256,
};
const SK_D: [u8; 32] = [5; 32];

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
        cipher: Cipher::Gcm { key_len: 32 },
        keys: ChildKeys {
            encr_i: Zeroizing::new(vec![seal; 36]),
            integ_i: Zeroizing::new(Vec::new()),
            encr_r: Zeroizing::new(vec![open; 36]),
            integ_r: Zeroizing::new(Vec::new()),
        },
        role: Role::Initiator,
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

/// The gateway's view of an IKE SA it no longer uses for new requests.
struct OldIke {
    spis: IkeSpis,
    crypto: IkeSaCrypto,
    initiator: bool,
    next_id: u32,
    sk_d: Vec<u8>,
}

/// The client's response to a gateway request.
struct Answer {
    header: Header,
    payloads: Vec<Payload>,
    raw: Vec<u8>,
    /// The request, for a retransmission.
    request: Vec<u8>,
}

/// The gateway side.
struct Peer {
    socket: Arc<UdpSocket>,
    /// The current IKE SA: SPIs, keys, whether the gateway is its original initiator,
    /// the next request id and `SK_d`.
    spis: IkeSpis,
    crypto: IkeSaCrypto,
    initiator: bool,
    next_id: u32,
    sk_d: Vec<u8>,
    old_ike: Option<OldIke>,
    /// The CHILD SA the gateway sends on, and the one it replaced.
    esp: EspSa,
    old_esp: Option<EspSa>,
    /// The SPI of the last ESP packet from the client: the gateway's inbound SPI.
    last_esp_spi: [u8; 4],
    /// Distinguishes the gateway's new SPIs.
    rekeys: u8,
}

fn flags_for(initiator: bool, response: bool) -> u8 {
    let mut f = if response { flags::RESPONSE } else { 0 };
    if initiator {
        f |= flags::INITIATOR;
    }
    f
}

fn find_notify(payloads: &[Payload]) -> Option<&Notify> {
    payloads.iter().find_map(|p| match p {
        Payload::Notify(n) => Some(n),
        _ => None,
    })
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
            let (h, _) = Header::decode(&d[4..]).unwrap();
            let crypto = match &self.old_ike {
                Some(old) if old.spis == (h.spi_i, h.spi_r) => &old.crypto,
                _ => &self.crypto,
            };
            let (header, payloads) = crypto
                .open(&d[4..])
                .expect("client IKE message authenticates");
            Sent::Ike {
                header,
                payloads,
                raw: d[4..].to_vec(),
            }
        } else {
            let spi: [u8; 4] = d[..4].try_into().unwrap();
            self.last_esp_spi = spi;
            let sa = match &mut self.old_esp {
                Some(old) if old.inbound_spi() == spi => old,
                _ => &mut self.esp,
            };
            match sa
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

    /// The client's response with `message_id` on the IKE SA `spis`, skipping its own
    /// requests (a liveness check and its retransmits).
    async fn recv_response(&mut self, spis: IkeSpis, message_id: u32) -> Answer {
        loop {
            let (header, payloads, raw) = self
                .recv_ike(Duration::from_secs(1))
                .await
                .expect("a response");
            if header.is_response()
                && (header.spi_i, header.spi_r) == spis
                && header.message_id == message_id
            {
                return Answer {
                    header,
                    payloads,
                    raw,
                    request: Vec::new(),
                };
            }
        }
    }

    async fn send_ike(&self, msg: &[u8]) {
        self.socket
            .send(&[&NON_ESP_MARKER[..], msg].concat())
            .await
            .unwrap();
    }

    /// A gateway request on the current IKE SA.
    fn request(&mut self, exchange: u8, payloads: &[Payload]) -> Vec<u8> {
        let header = Header {
            spi_i: self.spis.0,
            spi_r: self.spis.1,
            exchange,
            flags: flags_for(self.initiator, false),
            message_id: self.next_id,
        };
        self.next_id += 1;
        self.crypto.seal(&header, payloads).unwrap()
    }

    /// A gateway request on the IKE SA a rekey replaced.
    fn old_request(&mut self, exchange: u8, payloads: &[Payload]) -> Vec<u8> {
        let old = self.old_ike.as_mut().expect("an old IKE SA");
        let header = Header {
            spi_i: old.spis.0,
            spi_r: old.spis.1,
            exchange,
            flags: flags_for(old.initiator, false),
            message_id: old.next_id,
        };
        old.next_id += 1;
        old.crypto.seal(&header, payloads).unwrap()
    }

    /// Sends a request on the current IKE SA and returns the client's response.
    async fn ask(&mut self, exchange: u8, payloads: &[Payload]) -> Answer {
        let id = self.next_id;
        let request = self.request(exchange, payloads);
        self.send_ike(&request).await;
        let answer = self.recv_response(self.spis, id).await;
        Answer { request, ..answer }
    }

    /// Sends a request on the old IKE SA and returns the client's response.
    async fn ask_old(&mut self, exchange: u8, payloads: &[Payload]) -> Answer {
        let old = self.old_ike.as_ref().expect("an old IKE SA");
        let (spis, id) = (old.spis, old.next_id);
        let request = self.old_request(exchange, payloads);
        self.send_ike(&request).await;
        let answer = self.recv_response(spis, id).await;
        Answer { request, ..answer }
    }

    /// The gateway's response to the client request `to`, on the IKE SA it came on.
    fn response(&mut self, to: &Header) -> Vec<u8> {
        let (crypto, initiator) = match &mut self.old_ike {
            Some(old) if old.spis == (to.spi_i, to.spi_r) => (&mut old.crypto, old.initiator),
            _ => (&mut self.crypto, self.initiator),
        };
        let header = Header {
            flags: flags_for(initiator, true),
            ..*to
        };
        crypto.seal(&header, &[]).unwrap()
    }

    async fn send_esp(&mut self, inner: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.esp.seal(inner, &mut out).unwrap();
        self.socket.send(&out).await.unwrap();
        out
    }

    /// Sends on the CHILD SA a rekey replaced.
    async fn send_esp_old(&mut self, inner: &[u8]) {
        let mut out = Vec::new();
        let old = self.old_esp.as_mut().expect("an old CHILD SA");
        old.seal(inner, &mut out).unwrap();
        self.socket.send(&out).await.unwrap();
    }

    /// Rekeys the CHILD SA as the gateway: the request, with a key exchange in `group`
    /// if any, and the new SA from the client's response, keyed with the RFC 7296 §2.17
    /// formula as the exchange initiator. The new SA becomes the one the gateway sends
    /// on; the old one stays until the test deletes it.
    async fn rekey_child(&mut self, group: Option<DhGroup>) -> Answer {
        let rng = SystemRandom::new();
        self.rekeys += 1;
        let new_spi = [0xd0, 0, 0, self.rekeys];
        let ni = [0x60 + self.rekeys; 32];
        let share = group.map(|g| KeyShare::generate(g, &rng).unwrap());
        let ke = share.as_ref().map(|s| (s.group(), s.public_value()));
        let request = child_rekey_request(self.esp.inbound_spi(), new_spi, &ni, ke, SUITE.cipher);
        let answer = self.ask(exchange::CREATE_CHILD_SA, &request).await;
        let (proposal, nr, ker) = reply_parts(&answer.payloads);
        assert_eq!(proposal.protocol, protocol::ESP);
        let client_spi: [u8; 4] = proposal.spi.as_slice().try_into().unwrap();
        let shared = share.map(|s| s.agree(&ker.expect("KEr with PFS")).unwrap());
        let keys = keys::derive_child_keys(
            SUITE.prf,
            SUITE.cipher,
            &self.sk_d,
            shared.as_deref().map(|s| s.as_slice()),
            &ni,
            &nr,
        )
        .unwrap();
        let new = EspSa::new(&ChildSa {
            inbound_spi: new_spi,
            outbound_spi: client_spi,
            cipher: SUITE.cipher,
            keys,
            role: Role::Initiator,
        })
        .unwrap();
        self.old_esp = Some(std::mem::replace(&mut self.esp, new));
        answer
    }

    /// Deletes the CHILD SA a rekey replaced, naming the SPI the gateway receives on.
    async fn delete_old_child(&mut self) -> Answer {
        let spi = self
            .old_esp
            .as_ref()
            .expect("an old CHILD SA")
            .inbound_spi();
        self.ask(
            exchange::INFORMATIONAL,
            &[Payload::Delete(Delete {
                protocol: protocol::ESP,
                spis: vec![spi.to_vec()],
            })],
        )
        .await
    }

    /// Rekeys the IKE SA as the gateway: the request with a key exchange, and the new SA
    /// keyed with the RFC 7296 §2.18 formula from the old `SK_d`. The gateway becomes its
    /// original initiator, and the old SA stays until the test deletes it.
    async fn rekey_ike(&mut self) -> Answer {
        let rng = SystemRandom::new();
        self.rekeys += 1;
        let new_spi = [0xe0 + self.rekeys; 8];
        let ni = [0x70 + self.rekeys; 32];
        let share = KeyShare::generate(DhGroup::Curve25519, &rng).unwrap();
        let request = ike_rekey_request(
            new_spi,
            &ni,
            (DhGroup::Curve25519, share.public_value()),
            SUITE,
        );
        let answer = self.ask(exchange::CREATE_CHILD_SA, &request).await;
        let (proposal, nr, ker) = reply_parts(&answer.payloads);
        assert_eq!(proposal.protocol, protocol::IKE);
        let client_spi: [u8; 8] = proposal.spi.as_slice().try_into().unwrap();
        let shared = share.agree(&ker.expect("KEr")).unwrap();
        let seed = keys::rekey_skeyseed(SUITE.prf, &self.sk_d, &shared, &ni, &nr);
        let k = keys::derive_ike_keys(
            SUITE.prf,
            SUITE.cipher,
            &seed,
            &ni,
            &nr,
            &new_spi,
            &client_spi,
        )
        .unwrap();
        let crypto = IkeSaCrypto::new(&k.sk_ei, &k.sk_er).unwrap();
        self.old_ike = Some(OldIke {
            spis: self.spis,
            crypto: std::mem::replace(&mut self.crypto, crypto),
            initiator: self.initiator,
            next_id: self.next_id,
            sk_d: std::mem::take(&mut self.sk_d),
        });
        self.spis = (new_spi, client_spi);
        self.initiator = true;
        self.next_id = 0;
        self.sk_d = k.sk_d.to_vec();
        answer
    }
}

impl Peer {
    /// Goes on with the IKE SA the last IKE rekey replaced, as a gateway that rejected the
    /// client's response does.
    fn reject_ike_rekey(&mut self) {
        let old = self.old_ike.take().expect("an old IKE SA");
        self.spis = old.spis;
        self.crypto = old.crypto;
        self.initiator = old.initiator;
        self.next_id = old.next_id;
        self.sk_d = old.sk_d;
    }

    /// Deletes the CHILD SA the last rekey created and goes on with the old one, as a
    /// gateway that rejected the client's response does.
    async fn reject_child_rekey(&mut self) -> Answer {
        let spi = self.esp.inbound_spi();
        let answer = self
            .ask(
                exchange::INFORMATIONAL,
                &[Payload::Delete(Delete {
                    protocol: protocol::ESP,
                    spis: vec![spi.to_vec()],
                })],
            )
            .await;
        self.esp = self.old_esp.take().expect("an old CHILD SA");
        answer
    }
}

/// The SA proposal, nonce and KE public value of a rekey response.
fn reply_parts(payloads: &[Payload]) -> (Proposal, Vec<u8>, Option<Vec<u8>>) {
    let mut sa = None;
    let mut nonce = None;
    let mut ke = None;
    for p in payloads {
        match p {
            Payload::Sa(proposals) => sa = proposals.first().cloned(),
            Payload::Nonce(n) => nonce = Some(n.clone()),
            Payload::Ke { data, .. } => ke = Some(data.clone()),
            Payload::Notify(n) => panic!("rekey refused: notify {}", n.kind),
            _ => {}
        }
    }
    (sa.expect("SA"), nonce.expect("Nr"), ke)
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
        suite: SUITE,
        compat: false,
        original_initiator: true,
        sk_d: Zeroizing::new(SK_D.to_vec()),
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
        spis: (SPI_I, SPI_R),
        crypto: IkeSaCrypto::new(&sk_er, &sk_ei).unwrap(),
        initiator: false,
        next_id: 0,
        sk_d: SK_D.to_vec(),
        old_ike: None,
        esp: EspSa::new(&child(GATEWAY_SPI, CLIENT_SPI, 2, 1)).unwrap(),
        old_esp: None,
        last_esp_spi: [0; 4],
        rekeys: 0,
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
async fn gateway_deletes_end_the_tunnel_and_an_additional_child_sa_is_refused() {
    let cases: [(u8, Vec<Payload>, &str); 2] = [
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

    // A CREATE_CHILD_SA without REKEY_SA asks for a second CHILD SA: refused, and the
    // tunnel goes on.
    let mut r = rig(IDLE).await;
    let mut request = child_rekey_request(GATEWAY_SPI, [0xd9; 4], &[7; 32], None, SUITE.cipher);
    request.remove(0);
    let answer = r.peer.ask(exchange::CREATE_CHILD_SA, &request).await;
    assert!(matches!(
        answer.payloads.as_slice(),
        [Payload::Notify(n)] if n.kind == notify::NO_ADDITIONAL_SAS
    ));
    let back = ipv4(GATEWAY_INNER, LOCAL, 40);
    r.peer.send_esp(&back).await;
    assert_eq!(r.rx.recv().await.unwrap().as_ref(), back.as_slice());
    assert!(!r.driver.is_finished());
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

/// Sends `out` from the netstack and returns the gateway SPI the client sealed it with.
async fn outbound_spi(r: &mut Rig) -> [u8; 4] {
    let out = ipv4(LOCAL, GATEWAY_INNER, 60);
    r.tx.as_ref()
        .unwrap()
        .send(Bytes::from(out.clone()))
        .await
        .unwrap();
    loop {
        match r.peer.recv(Duration::from_secs(1)).await {
            Some(Sent::Esp(p)) => {
                assert_eq!(p, out);
                return r.peer.last_esp_spi;
            }
            Some(_) => continue,
            None => panic!("no ESP from the client"),
        }
    }
}

/// Whether an inner packet from the gateway reaches the netstack within a second.
async fn delivered(r: &mut Rig, len: usize) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(1), r.rx.recv()).await,
        Ok(Some(p)) if p.len() == len
    )
}

fn deletes_esp(payloads: &[Payload], spi: [u8; 4]) -> bool {
    matches!(
        payloads,
        [Payload::Delete(Delete { protocol: protocol::ESP, spis })] if spis == &[spi.to_vec()]
    )
}

#[tokio::test(start_paused = true)]
async fn gateway_child_rekey_with_and_without_pfs_moves_traffic_to_the_new_sa() {
    for group in [None, Some(DhGroup::Ecp256), Some(DhGroup::Curve25519)] {
        let mut r = rig(IDLE).await;
        let answer = r.peer.rekey_child(group).await;
        assert_eq!(answer.header.flags, flags::INITIATOR | flags::RESPONSE);
        let p = &answer.payloads;
        assert!(matches!(p[0], Payload::Sa(_)), "{group:?}: SA first");
        assert_eq!(
            p.iter().any(|p| matches!(p, Payload::Ke { .. })),
            group.is_some(),
            "KEr only with PFS"
        );
        assert!(p.contains(&Payload::TsI(vec![any_ipv4()])));
        assert!(p.contains(&Payload::TsR(vec![any_ipv4()])));

        // The client keeps sending on the old SA until the gateway shows it has the new.
        assert_eq!(outbound_spi(&mut r).await, GATEWAY_SPI, "{group:?}");
        // The new inbound SA was installed before the response: the gateway's first
        // packet on it is delivered, and the client switches.
        let back = ipv4(GATEWAY_INNER, LOCAL, 40);
        r.peer.send_esp(&back).await;
        assert!(delivered(&mut r, 40).await, "{group:?}");
        let new_gateway_spi = r.peer.esp.inbound_spi();
        assert_eq!(outbound_spi(&mut r).await, new_gateway_spi, "{group:?}");

        let answer = r.peer.delete_old_child().await;
        assert!(deletes_esp(&answer.payloads, CLIENT_SPI), "{group:?}");
        assert_eq!(outbound_spi(&mut r).await, new_gateway_spi);
        assert!(!r.driver.is_finished());
    }
}

#[tokio::test(start_paused = true)]
async fn outbound_stays_on_the_old_child_sa_until_the_gateway_deletes_it() {
    let mut r = rig(IDLE).await;
    r.peer.rekey_child(None).await;
    for _ in 0..3 {
        assert_eq!(outbound_spi(&mut r).await, GATEWAY_SPI);
    }
    let answer = r.peer.delete_old_child().await;
    assert!(deletes_esp(&answer.payloads, CLIENT_SPI));
    assert_eq!(outbound_spi(&mut r).await, r.peer.esp.inbound_spi());
    // Deleting the new SA, now the only one, ends the tunnel as before.
    let spi = r.peer.esp.inbound_spi();
    let new_client_spi = r.peer.esp.outbound_spi();
    let answer = r
        .peer
        .ask(
            exchange::INFORMATIONAL,
            &[Payload::Delete(Delete {
                protocol: protocol::ESP,
                spis: vec![spi.to_vec()],
            })],
        )
        .await;
    assert!(deletes_esp(&answer.payloads, new_client_spi));
    lost_with(finished(r.driver).await, "deleted the child SA");
}

#[tokio::test(start_paused = true)]
async fn the_old_child_sa_receives_until_five_seconds_after_its_delete() {
    let mut r = rig(IDLE).await;
    r.peer.rekey_child(None).await;
    // Before the DELETE both SAs receive.
    r.peer.send_esp_old(&ipv4(GATEWAY_INNER, LOCAL, 41)).await;
    assert!(delivered(&mut r, 41).await);
    r.peer.send_esp(&ipv4(GATEWAY_INNER, LOCAL, 42)).await;
    assert!(delivered(&mut r, 42).await);
    r.peer.delete_old_child().await;
    let deleted = Instant::now();
    tokio::time::sleep(Duration::from_secs(3)).await;
    r.peer.send_esp_old(&ipv4(GATEWAY_INNER, LOCAL, 43)).await;
    assert!(delivered(&mut r, 43).await, "in flight within the linger");
    tokio::time::sleep_until(deleted + RETIRED_SA_LINGER + Duration::from_millis(500)).await;
    r.peer.send_esp_old(&ipv4(GATEWAY_INNER, LOCAL, 44)).await;
    assert!(!delivered(&mut r, 44).await, "dropped after the linger");
    r.peer.send_esp(&ipv4(GATEWAY_INNER, LOCAL, 45)).await;
    assert!(delivered(&mut r, 45).await, "the new SA still receives");
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn gateway_ike_rekey_then_a_child_rekey_on_the_new_ike_sa() {
    let dpd = Duration::from_secs(60);
    let mut r = rig(dpd).await;
    let answer = r.peer.rekey_ike().await;
    assert_eq!(
        (answer.header.spi_i, answer.header.spi_r),
        (SPI_I, SPI_R),
        "answered on the old IKE SA"
    );
    assert_eq!(answer.payloads.len(), 3, "SA, Nr, KEr");

    // On the new SA the gateway is the original initiator: the client clears the I flag,
    // and message ids start at 0.
    let answer = r.peer.ask(exchange::INFORMATIONAL, &[]).await;
    assert_eq!(answer.header.flags, flags::RESPONSE);
    assert_eq!(answer.header.message_id, 0);
    assert_eq!((answer.header.spi_i, answer.header.spi_r), r.peer.spis);

    // The gateway deletes the old IKE SA, the last request on it: answered there, and the
    // tunnel goes on.
    let answer = r
        .peer
        .ask_old(
            exchange::INFORMATIONAL,
            &[Payload::Delete(Delete {
                protocol: protocol::IKE,
                spis: vec![],
            })],
        )
        .await;
    assert!(answer.payloads.is_empty());
    assert_eq!((answer.header.spi_i, answer.header.spi_r), (SPI_I, SPI_R));
    assert_eq!(answer.header.flags, flags::INITIATOR | flags::RESPONSE);

    // A CHILD rekey on the new IKE SA derives from its SK_d.
    let answer = r.peer.rekey_child(Some(DhGroup::Curve25519)).await;
    assert_eq!(answer.header.flags, flags::RESPONSE);
    assert_eq!(answer.header.message_id, 1);
    r.peer.send_esp(&ipv4(GATEWAY_INNER, LOCAL, 46)).await;
    assert!(delivered(&mut r, 46).await);
    assert_eq!(outbound_spi(&mut r).await, r.peer.esp.inbound_spi());

    // The client's own liveness check goes on the new SA, without the I flag.
    let (h, _, _) = r
        .peer
        .recv_ike(dpd + Duration::from_secs(5))
        .await
        .expect("liveness check");
    assert!(!h.is_response());
    assert_eq!((h.spi_i, h.spi_r), r.peer.spis);
    assert_eq!((h.flags, h.message_id), (0, 0));
    let response = r.peer.response(&h);
    r.peer.send_ike(&response).await;
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn unacceptable_rekey_requests_are_refused_and_the_tunnel_stays() {
    let mut r = rig(IDLE).await;
    let rng = SystemRandom::new();
    let x25519 = KeyShare::generate(DhGroup::Curve25519, &rng).unwrap();
    let cbc = Cipher::Cbc {
        key_len: 32,
        integ: crate::cbc_hmac::Integ::Sha256,
    };
    let ni = [0x55; 32];
    // AES-CBC without the opt-in.
    let not_offered = child_rekey_request(GATEWAY_SPI, [0xd1; 4], &ni, None, cbc);
    // MODP-2048, which this client never offers.
    let mut modp = child_rekey_request(
        GATEWAY_SPI,
        [0xd2; 4],
        &ni,
        Some((DhGroup::Curve25519, x25519.public_value())),
        SUITE.cipher,
    );
    for p in &mut modp {
        match p {
            Payload::Sa(s) => s[0].transforms[1].id = 14,
            Payload::Ke { group, data } => (*group, *data) = (14, vec![1; 256]),
            _ => {}
        }
    }
    // A KE payload in another group than the proposal's.
    let mut wrong_ke = child_rekey_request(
        GATEWAY_SPI,
        [0xd3; 4],
        &ni,
        Some((DhGroup::Curve25519, x25519.public_value())),
        SUITE.cipher,
    );
    for p in &mut wrong_ke {
        if let Payload::Ke { group, data } = p {
            (*group, *data) = (19, vec![1; 64]);
        }
    }
    // An IKE rekey with another PRF.
    let other_prf = ike_rekey_request(
        [0xe9; 8],
        &ni,
        (DhGroup::Curve25519, x25519.public_value()),
        IkeSuite {
            prf: Prf::HmacSha384,
            ..SUITE
        },
    );
    let invalid_ke = Payload::Notify(Notify::new(notify::INVALID_KE_PAYLOAD, vec![0, 31]));
    let no_proposal = Payload::Notify(Notify::new(notify::NO_PROPOSAL_CHOSEN, vec![]));
    for (request, expected) in [
        (not_offered, &no_proposal),
        (modp, &no_proposal),
        (wrong_ke, &invalid_ke),
        (other_prf, &no_proposal),
    ] {
        let answer = r.peer.ask(exchange::CREATE_CHILD_SA, &request).await;
        assert_eq!(answer.payloads, vec![expected.clone()]);
    }
    // The current SAs carry on in both directions, and the gateway can still delete them.
    r.peer.send_esp(&ipv4(GATEWAY_INNER, LOCAL, 47)).await;
    assert!(delivered(&mut r, 47).await);
    assert_eq!(outbound_spi(&mut r).await, GATEWAY_SPI);
    let answer = r.peer.ask(exchange::INFORMATIONAL, &[]).await;
    assert_eq!(answer.header.message_id, 4);
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_retransmitted_rekey_request_gets_the_cached_response() {
    let mut r = rig(IDLE).await;
    let answer = r.peer.rekey_child(Some(DhGroup::Ecp256)).await;
    r.peer.send_ike(&answer.request).await;
    let (_, _, again) = r.peer.recv_ike(Duration::from_secs(1)).await.unwrap();
    assert_eq!(again, answer.raw, "the identical response, no second SA");
    // The SA from the first answer is the one in use.
    r.peer.send_esp(&ipv4(GATEWAY_INNER, LOCAL, 48)).await;
    assert!(delivered(&mut r, 48).await);
    assert_eq!(outbound_spi(&mut r).await, r.peer.esp.inbound_spi());

    // The same for an IKE rekey, whose retransmit arrives on the old IKE SA.
    let answer = r.peer.rekey_ike().await;
    r.peer.send_ike(&answer.request).await;
    let (h, _, again) = r.peer.recv_ike(Duration::from_secs(1)).await.unwrap();
    assert_eq!((h.spi_i, h.spi_r), (SPI_I, SPI_R));
    assert_eq!(again, answer.raw);
    let answer = r.peer.ask(exchange::INFORMATIONAL, &[]).await;
    assert_eq!((answer.header.spi_i, answer.header.spi_r), r.peer.spis);
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_rekey_of_an_unknown_or_replaced_child_sa_is_refused() {
    let mut r = rig(IDLE).await;
    let unknown = child_rekey_request([9; 4], [0xd4; 4], &[0x56; 32], None, SUITE.cipher);
    let answer = r.peer.ask(exchange::CREATE_CHILD_SA, &unknown).await;
    let n = find_notify(&answer.payloads).expect("a notify");
    assert_eq!(
        (n.kind, n.protocol, n.spi.as_slice()),
        (notify::CHILD_SA_NOT_FOUND, protocol::ESP, &[9u8; 4][..])
    );
    // The SA a rekey replaced is being deleted: TEMPORARY_FAILURE.
    r.peer.rekey_child(None).await;
    let replaced = child_rekey_request(GATEWAY_SPI, [0xd5; 4], &[0x57; 32], None, SUITE.cipher);
    let answer = r.peer.ask(exchange::CREATE_CHILD_SA, &replaced).await;
    assert_eq!(
        find_notify(&answer.payloads).map(|n| n.kind),
        Some(notify::TEMPORARY_FAILURE)
    );
    // A CHILD SA request on the IKE SA a rekey replaced, once the gateway has used the
    // new one: TEMPORARY_FAILURE too.
    r.peer.rekey_ike().await;
    r.peer.ask(exchange::INFORMATIONAL, &[]).await;
    let current = r.peer.esp.inbound_spi();
    let on_old = child_rekey_request(current, [0xd6; 4], &[0x58; 32], None, SUITE.cipher);
    let answer = r.peer.ask_old(exchange::CREATE_CHILD_SA, &on_old).await;
    assert_eq!(
        find_notify(&answer.payloads).map(|n| n.kind),
        Some(notify::TEMPORARY_FAILURE)
    );
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_gateway_ike_rekey_during_a_liveness_check_does_not_lose_the_tunnel() {
    let dpd = Duration::from_secs(10);
    // The gateway answers the outstanding check on the old SA, or deletes the old SA.
    for answer_on_old in [true, false] {
        let mut r = rig(dpd).await;
        let (check, _, _) = r
            .peer
            .recv_ike(dpd + Duration::from_secs(1))
            .await
            .expect("liveness check");
        assert!(!check.is_response());
        r.peer.rekey_ike().await;
        if answer_on_old {
            let response = r.peer.response(&check);
            r.peer.send_ike(&response).await;
        } else {
            r.peer
                .ask_old(
                    exchange::INFORMATIONAL,
                    &[Payload::Delete(Delete {
                        protocol: protocol::IKE,
                        spis: vec![],
                    })],
                )
                .await;
        }
        let cleared = Instant::now();
        // Three more rounds of liveness checks, all on the new SA from message id 0.
        for round in 0..3u32 {
            let (h, _, _) = loop {
                let (h, p, raw) = r
                    .peer
                    .recv_ike(dpd + Duration::from_secs(2))
                    .await
                    .unwrap_or_else(|| panic!("round {round} (answered: {answer_on_old})"));
                // A retransmit of the old check that crossed the answer.
                if (h.spi_i, h.spi_r) == (SPI_I, SPI_R) && h.message_id == check.message_id {
                    assert!(Instant::now() - cleared < Duration::from_secs(1));
                    continue;
                }
                break (h, p, raw);
            };
            assert_eq!((h.spi_i, h.spi_r), r.peer.spis, "round {round}");
            assert_eq!(h.message_id, round);
            let response = r.peer.response(&h);
            r.peer.send_ike(&response).await;
        }
        assert!(
            !r.driver.is_finished(),
            "no TunnelLost (answered: {answer_on_old})"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_gateway_that_deletes_the_new_child_sa_keeps_the_old_one() {
    let mut r = rig(IDLE).await;
    let answer = r.peer.rekey_child(Some(DhGroup::Ecp256)).await;
    let (proposal, _, _) = reply_parts(&answer.payloads);
    let new_client_spi: [u8; 4] = proposal.spi.as_slice().try_into().unwrap();
    // The gateway rejected our response and deletes the SA it created.
    let answer = r.peer.reject_child_rekey().await;
    assert!(deletes_esp(&answer.payloads, new_client_spi));
    assert!(!r.driver.is_finished());
    // The old SA carries traffic both ways.
    assert_eq!(outbound_spi(&mut r).await, GATEWAY_SPI);
    r.peer.send_esp(&ipv4(GATEWAY_INNER, LOCAL, 49)).await;
    assert!(delivered(&mut r, 49).await);
    // A later rekey of the restored SA succeeds and moves traffic.
    r.peer.rekey_child(None).await;
    r.peer.send_esp(&ipv4(GATEWAY_INNER, LOCAL, 50)).await;
    assert!(delivered(&mut r, 50).await);
    assert_eq!(outbound_spi(&mut r).await, r.peer.esp.inbound_spi());
    let answer = r.peer.delete_old_child().await;
    assert!(deletes_esp(&answer.payloads, CLIENT_SPI));
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_rejected_ike_rekey_rolls_back_to_the_old_ike_sa() {
    // The gateway goes on with the old IKE SA with a CHILD SA rekey, or with a liveness
    // check.
    for child_rekey in [true, false] {
        let mut r = rig(Duration::from_secs(30)).await;
        r.peer.rekey_ike().await;
        r.peer.reject_ike_rekey();
        if child_rekey {
            // Keyed from the old SK_d: the peer derives with it, so ESP proves it.
            let answer = r.peer.rekey_child(None).await;
            assert_eq!((answer.header.spi_i, answer.header.spi_r), (SPI_I, SPI_R));
            assert_eq!(answer.header.flags, flags::INITIATOR | flags::RESPONSE);
            r.peer.send_esp(&ipv4(GATEWAY_INNER, LOCAL, 51)).await;
            assert!(delivered(&mut r, 51).await);
        } else {
            let answer = r.peer.ask(exchange::INFORMATIONAL, &[]).await;
            assert_eq!((answer.header.spi_i, answer.header.spi_r), (SPI_I, SPI_R));
            assert_eq!(answer.header.message_id, 1);
        }
        // The client's own requests go on the old SA again, with the I flag.
        let (h, _, _) = r
            .peer
            .recv_ike(Duration::from_secs(35))
            .await
            .expect("liveness check");
        assert!(!h.is_response());
        assert_eq!(
            (h.spi_i, h.spi_r, h.flags),
            (SPI_I, SPI_R, flags::INITIATOR)
        );
        assert_eq!(h.message_id, FIRST_DRIVER_ID);
        let response = r.peer.response(&h);
        r.peer.send_ike(&response).await;
        assert!(!r.driver.is_finished(), "child rekey: {child_rekey}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_old_ike_sa_delete_confirms_the_new_sa_and_its_esp_deletes_are_ignored() {
    let mut r = rig(IDLE).await;
    r.peer.rekey_ike().await;
    // The DELETE of the old IKE SA is the gateway's last request there, sent only once it
    // has the new SA: no rollback, and the new SA carries on.
    let delete_ike = [Payload::Delete(Delete {
        protocol: protocol::IKE,
        spis: vec![],
    })];
    let answer = r.peer.ask_old(exchange::INFORMATIONAL, &delete_ike).await;
    assert!(answer.payloads.is_empty());
    let answer = r.peer.ask(exchange::INFORMATIONAL, &[]).await;
    assert_eq!((answer.header.spi_i, answer.header.spi_r), r.peer.spis);
    assert!(!r.driver.is_finished());

    // Once the gateway has used the new IKE SA, a CHILD SA DELETE on the old one does not
    // touch the CHILD SA, which belongs to the new one.
    let mut r = rig(IDLE).await;
    r.peer.rekey_ike().await;
    r.peer.ask(exchange::INFORMATIONAL, &[]).await;
    let answer = r
        .peer
        .ask_old(
            exchange::INFORMATIONAL,
            &[Payload::Delete(Delete {
                protocol: protocol::ESP,
                spis: vec![GATEWAY_SPI.to_vec()],
            })],
        )
        .await;
    assert!(answer.payloads.is_empty());
    r.peer.send_esp(&ipv4(GATEWAY_INNER, LOCAL, 52)).await;
    assert!(delivered(&mut r, 52).await);
    assert_eq!(outbound_spi(&mut r).await, GATEWAY_SPI);
    assert!(!r.driver.is_finished());
}

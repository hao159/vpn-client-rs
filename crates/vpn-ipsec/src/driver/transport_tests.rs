//! Driver tests of a transport-mode CHILD SA (L2TP/IPsec, RFC 3193) against a scripted
//! gateway peer on loopback. The packet channel carries UDP payloads between one local
//! port and the gateway's port 1701. The peer opens every ESP packet strictly as
//! transport-mode UDP with a valid checksum, so a child that seals anything else, before or
//! after a rekey, fails the test. Every CREATE_CHILD_SA the client sends is checked for
//! the transport notify and the exact selectors. Time is paused, as in the tunnel tests.

use std::net::{Ipv4Addr, SocketAddrV4};

use smoltcp::wire::{IpAddress, UdpPacket};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::*;
use crate::esp::seal_raw;
use crate::esp::transport::{Checksum, open_udp, seal_udp};
use crate::handshake::{ChildSa, HandshakeStats, TunnelParams};
use crate::keys::{self, DhGroup, KeyShare, Prf};
use crate::l2tp_policy::{Nat, USE_TRANSPORT_MODE, selector};
use crate::testing::in_flight::Link;
use crate::testing::{
    ESP_CLIENT_SPI as CLIENT_SPI, ESP_GATEWAY_SPI as GATEWAY_SPI, any_ipv4, child_rekey_request,
    esp_child, ike_rekey_request,
};
use crate::wire::{Notify, Proposal, transform_type};

/// A rekey time long enough for a test to answer late, and the expiry after it.
const LIFETIME: Duration = Duration::from_secs(100);
/// A day: a lifetime no test reaches.
pub(crate) const NEVER: Duration = Duration::from_secs(86_400);
pub(crate) const IDLE: Duration = Duration::from_secs(3600);

/// The protected L2TP flow: our source port to the gateway's port 1701. Only the UDP
/// framing and checksums use these; ESP-in-UDP runs on the loopback sockets.
const CLIENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 4), 45020);
const GATEWAY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 5), 1701);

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

/// The client rekeys its CHILD SA after `child`, and its IKE SA never.
pub(crate) fn child_lifetime(child: Duration) -> Lifetimes {
    Lifetimes::fixed(child, NEVER)
}

/// The client rekeys its IKE SA after `ike`, and its CHILD SA never.
pub(crate) fn ike_lifetime(ike: Duration) -> Lifetimes {
    Lifetimes::fixed(NEVER, ike)
}

/// A UDP payload of `len` bytes of `fill`.
fn payload(fill: u8, len: usize) -> Vec<u8> {
    vec![fill; len]
}

/// A UDP datagram from `src` to `dst` with a correct checksum.
fn udp(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let len = 8 + payload.len();
    let mut udp = UdpPacket::new_unchecked(vec![0; len]);
    udp.set_src_port(src.port());
    udp.set_dst_port(dst.port());
    udp.set_len(u16::try_from(len).unwrap());
    udp.payload_mut().copy_from_slice(payload);
    udp.fill_checksum(&IpAddress::Ipv4(*src.ip()), &IpAddress::Ipv4(*dst.ip()));
    udp.into_inner()
}

/// The empty `USE_TRANSPORT_MODE` status notify (RFC 7296 §1.3.1).
fn mode_notify() -> Payload {
    Payload::Notify(Notify::new(USE_TRANSPORT_MODE, Vec::new()))
}

fn no_proposal() -> Payload {
    Payload::Notify(Notify::new(notify::NO_PROPOSAL_CHOSEN, Vec::new()))
}

/// Replaces the traffic selectors of a CREATE_CHILD_SA message.
fn set_selectors(payloads: &mut [Payload], tsi: &[TrafficSelector], tsr: &[TrafficSelector]) {
    for p in payloads {
        match p {
            Payload::TsI(ts) => *ts = tsi.to_vec(),
            Payload::TsR(ts) => *ts = tsr.to_vec(),
            _ => {}
        }
    }
}

/// A gateway's CHILD SA rekey request for the transport child: the strongSwan layout with
/// `N(USE_TRANSPORT_MODE)` after `N(REKEY_SA)`, the gateway's selector as TSi and ours as
/// TSr.
fn transport_rekey_request(
    rekey_spi: [u8; 4],
    new_spi: [u8; 4],
    ni: &[u8],
    ke: Option<(DhGroup, &[u8])>,
) -> Vec<Payload> {
    let mut request = child_rekey_request(rekey_spi, new_spi, ni, ke, SUITE.cipher);
    set_selectors(&mut request, &[selector(GATEWAY)], &[selector(CLIENT)]);
    request.insert(1, mode_notify());
    request
}

/// Asserts that a CREATE_CHILD_SA message from the client keeps the transport child. Our
/// CHILD SA rekey request carries one empty `USE_TRANSPORT_MODE` right after `REKEY_SA`,
/// with our selector as TSi and the gateway's as TSr; our answer to the gateway's CHILD SA
/// rekey carries it right before TSi, with the gateway's selectors echoed. An IKE SA rekey
/// and a refusal carry none. `seen` is the gateway's own view of both ends, its own first.
fn assert_keeps_transport(header: &Header, payloads: &[Payload], seen: [SocketAddrV4; 2]) {
    if header.exchange != exchange::CREATE_CHILD_SA {
        return;
    }
    let modes: Vec<usize> = payloads
        .iter()
        .enumerate()
        .filter(|(_, p)| matches!(p, Payload::Notify(n) if n.kind == USE_TRANSPORT_MODE))
        .map(|(i, _)| i)
        .collect();
    let child = payloads.iter().any(
        |p| matches!(p, Payload::Sa(s) if s.first().is_some_and(|p| p.protocol == protocol::ESP)),
    );
    if !child {
        assert!(
            modes.is_empty(),
            "transport mode outside a CHILD SA: {payloads:?}"
        );
        return;
    }
    let [at] = modes[..] else {
        panic!("not exactly one transport mode notify: {payloads:?}")
    };
    assert_eq!(payloads[at], mode_notify(), "an empty status notify");
    let (tsi, tsr) = if header.is_response() {
        assert!(
            matches!(payloads.get(at + 1), Some(Payload::TsI(_))),
            "the mode right before TSi: {payloads:?}"
        );
        (seen[0], seen[1])
    } else {
        assert!(
            at == 1 && matches!(&payloads[0], Payload::Notify(n) if n.kind == notify::REKEY_SA),
            "the mode right after REKEY_SA: {payloads:?}"
        );
        (CLIENT, GATEWAY)
    };
    let found = |initiator: bool| -> Vec<&Vec<TrafficSelector>> {
        payloads
            .iter()
            .filter_map(|p| match (p, initiator) {
                (Payload::TsI(ts), true) | (Payload::TsR(ts), false) => Some(ts),
                _ => None,
            })
            .collect()
    };
    assert_eq!(found(true), [&vec![selector(tsi)]], "TSi: {payloads:?}");
    assert_eq!(found(false), [&vec![selector(tsr)]], "TSr: {payloads:?}");
}

/// Real time a datagram already sent gets to cross loopback before the paused clock may
/// move on.
const LOOPBACK_GRACE: std::time::Duration = std::time::Duration::from_millis(250);

/// `fut`'s output if it completes within `wait` of virtual time, after [`LOOPBACK_GRACE`]
/// of real time during which a blocking task holds the paused clock, so a datagram already
/// sent is not lost to an early timeout.
async fn within<T>(wait: Duration, fut: impl std::future::Future<Output = T>) -> Option<T> {
    let mut fut = std::pin::pin!(fut);
    let grace = tokio::task::spawn_blocking(|| std::thread::sleep(LOOPBACK_GRACE));
    tokio::select! {
        v = &mut fut => return Some(v),
        _ = grace => {}
    }
    tokio::time::timeout(wait, fut).await.ok()
}

/// What the client sent.
#[derive(Debug)]
pub(crate) enum Sent {
    Keepalive,
    Ike {
        header: Header,
        payloads: Vec<Payload>,
        raw: Vec<u8>,
    },
    /// The payload of a transport-mode UDP datagram from our port to 1701.
    Esp(Vec<u8>),
}

/// The client's response to a gateway request.
struct Answer {
    header: Header,
    payloads: Vec<Payload>,
}

/// The gateway's view of an IKE SA other than the one it sends new requests on.
struct OtherIke {
    spis: IkeSpis,
    crypto: IkeSaCrypto,
    initiator: bool,
    next_id: u32,
    sk_d: Vec<u8>,
}

/// The gateway side.
pub(crate) struct Peer {
    socket: UdpSocket,
    /// Holds the paused clock while a datagram to or from the client is in flight.
    link: Link,
    /// The current IKE SA: SPIs, keys, whether the gateway is its original initiator,
    /// the next request id and `SK_d`.
    spis: IkeSpis,
    crypto: IkeSaCrypto,
    initiator: bool,
    next_id: u32,
    sk_d: Vec<u8>,
    /// The IKE SA a rekey replaced.
    old_ike: Option<OtherIke>,
    /// The nonce of the gateway's next rekey request, if a test fixes it.
    next_ni: Option<[u8; 32]>,
    /// The CHILD SA the gateway sends on, and the one it replaced.
    esp: EspSa,
    old_esp: Option<EspSa>,
    /// The SPI of the last ESP packet from the client: the gateway's inbound SPI.
    last_esp_spi: [u8; 4],
    /// The gateway's view of its own end and of ours, which a translator changes.
    seen: [SocketAddrV4; 2],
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

impl Peer {
    async fn recv(&mut self, wait: Duration) -> Option<Sent> {
        let mut buf = vec![0u8; BUF_SIZE];
        let until = Instant::now() + wait;
        let n = loop {
            let left = until.saturating_duration_since(Instant::now());
            match within(left, self.socket.recv(&mut buf)).await? {
                Ok(n) => break n,
                // The client's socket has closed (the driver ended the tunnel): no datagram.
                Err(e) if crate::testing::client_closed(&e) => continue,
                Err(e) => panic!("peer receive: {e}"),
            }
        };
        self.link.gateway_read();
        Some(self.decode(&buf[..n]))
    }

    /// The client's next datagram, however long it takes. Unlike [`Self::recv`] it holds
    /// no loopback grace, so a caller may race it against other work in a loop: dropping
    /// it loses no datagram.
    pub(crate) async fn next(&mut self) -> Sent {
        let mut buf = vec![0u8; BUF_SIZE];
        let n = loop {
            match self.socket.recv(&mut buf).await {
                Ok(n) => break n,
                Err(e) if crate::testing::client_closed(&e) => continue,
                Err(e) => panic!("peer receive: {e}"),
            }
        };
        self.link.gateway_read();
        self.decode(&buf[..n])
    }

    /// Opens one datagram from the client.
    fn decode(&mut self, d: &[u8]) -> Sent {
        if d == KEEPALIVE {
            Sent::Keepalive
        } else if d[..4] == NON_ESP_MARKER {
            let (h, _) = Header::decode(&d[4..]).unwrap();
            let (header, payloads) = self
                .ike_sa((h.spi_i, h.spi_r))
                .0
                .open(&d[4..])
                .expect("client IKE message authenticates");
            assert_keeps_transport(&header, &payloads, self.seen);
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
            // Next header 17 only: a packet sealed as a tunnel (4) fails to open here.
            let opened = open_udp(
                sa,
                GATEWAY,
                CLIENT,
                d,
                std::time::Instant::now(),
                Checksum::Required,
            )
            .expect("client ESP authenticates as transport-mode UDP");
            match opened {
                Some(crate::esp::EspInbound::Packet(udp)) => Sent::Esp(udp),
                other => panic!(
                    "expected UDP from our port to 1701 with a valid checksum, got {other:?}"
                ),
            }
        }
    }

    /// The next IKE message, skipping keepalives and ESP.
    async fn recv_ike(&mut self, wait: Duration) -> Option<(Header, Vec<Payload>, Vec<u8>)> {
        let until = Instant::now() + wait;
        loop {
            if let Sent::Ike {
                header,
                payloads,
                raw,
            } = self
                .recv(until.saturating_duration_since(Instant::now()))
                .await?
            {
                return Some((header, payloads, raw));
            }
        }
    }

    /// The client's response with `message_id` on the IKE SA `spis`, skipping its own
    /// requests.
    async fn recv_response(&mut self, spis: IkeSpis, message_id: u32) -> Answer {
        loop {
            let (header, payloads, _) = self
                .recv_ike(Duration::from_secs(1))
                .await
                .expect("a response");
            if header.is_response()
                && (header.spi_i, header.spi_r) == spis
                && header.message_id == message_id
            {
                return Answer { header, payloads };
            }
        }
    }

    async fn send_ike(&self, msg: &[u8]) {
        self.send_raw(&[&NON_ESP_MARKER[..], msg].concat()).await;
    }

    /// Sends one datagram to the client.
    async fn send_raw(&self, datagram: &[u8]) {
        self.socket.send(datagram).await.unwrap();
        self.link.gateway_sent();
    }

    /// Sends a request on the current IKE SA and returns the client's response.
    async fn ask(&mut self, exchange: u8, payloads: &[Payload]) -> Answer {
        let (spis, id) = (self.spis, self.next_id);
        let header = Header {
            spi_i: spis.0,
            spi_r: spis.1,
            exchange,
            flags: flags_for(self.initiator, false),
            message_id: id,
        };
        self.next_id += 1;
        let request = self.crypto.seal(&header, payloads).unwrap();
        self.send_ike(&request).await;
        self.recv_response(spis, id).await
    }

    /// Sends a request on the IKE SA a rekey replaced and returns the client's response.
    async fn ask_old(&mut self, exchange: u8, payloads: &[Payload]) -> Answer {
        let old = self.old_ike.as_mut().expect("an old IKE SA");
        let (spis, id) = (old.spis, old.next_id);
        let header = Header {
            spi_i: spis.0,
            spi_r: spis.1,
            exchange,
            flags: flags_for(old.initiator, false),
            message_id: id,
        };
        old.next_id += 1;
        let request = old.crypto.seal(&header, payloads).unwrap();
        self.send_ike(&request).await;
        self.recv_response(spis, id).await
    }

    /// The keys of the IKE SA `spis`, and whether the gateway is its original initiator.
    fn ike_sa(&mut self, spis: IkeSpis) -> (&mut IkeSaCrypto, bool) {
        if self.old_ike.as_ref().is_some_and(|o| o.spis == spis) {
            let old = self.old_ike.as_mut().expect("checked");
            return (&mut old.crypto, old.initiator);
        }
        (&mut self.crypto, self.initiator)
    }

    /// The `SK_d` of the IKE SA `spis`.
    fn sk_d_of(&self, spis: IkeSpis) -> Vec<u8> {
        match &self.old_ike {
            Some(old) if old.spis == spis => old.sk_d.clone(),
            _ => self.sk_d.clone(),
        }
    }

    /// Answers the client request `to` with `payloads`, on the IKE SA it came on.
    async fn respond(&mut self, to: &Header, payloads: &[Payload]) {
        let (crypto, initiator) = self.ike_sa((to.spi_i, to.spi_r));
        let header = Header {
            flags: flags_for(initiator, true),
            ..*to
        };
        let msg = crypto.seal(&header, payloads).unwrap();
        self.send_ike(&msg).await;
    }

    /// The client's next request within `wait`, skipping its responses, ESP, keepalives
    /// and retransmits of `skip`.
    async fn client_request(
        &mut self,
        wait: Duration,
        skip: Option<&Header>,
    ) -> Option<(Header, Vec<Payload>)> {
        let until = Instant::now() + wait;
        loop {
            let (h, payloads, _) = self
                .recv_ike(until.saturating_duration_since(Instant::now()))
                .await?;
            let retransmit = skip.is_some_and(|s| {
                (s.spi_i, s.spi_r, s.message_id) == (h.spi_i, h.spi_r, h.message_id)
            });
            if !h.is_response() && !retransmit {
                return Some((h, payloads));
            }
        }
    }

    /// A gateway's success response to the client's CHILD SA rekey request `to`: proposal
    /// 1 with a key exchange (PFS) or proposal 2 without, `nr` as its nonce, the transport
    /// notify and the client's selectors echoed. Returns the response, the gateway's side
    /// of the new SA (not yet installed) and the client's new inbound SPI.
    fn child_rekey_reply(
        &mut self,
        to: &Header,
        payloads: &[Payload],
        pfs: bool,
        nr: [u8; 32],
    ) -> (Vec<Payload>, EspSa, [u8; 4]) {
        let Ok(rekey::Request::Child(req)) = rekey::parse(payloads) else {
            panic!("a CHILD SA rekey request: {payloads:?}")
        };
        let number = if pfs { 1 } else { 2 };
        let mut proposal = req
            .proposals
            .iter()
            .find(|p| p.number == number)
            .expect("offered")
            .clone();
        let kei_group = req.ke.as_ref().map(|ke| ke.group);
        proposal
            .transforms
            .retain(|t| t.kind != transform_type::KE || Some(t.id) == kei_group);
        let client_spi: [u8; 4] = proposal.spi.as_slice().try_into().unwrap();
        self.rekeys += 1;
        let gateway_spi = [0xd8, 0, 0, self.rekeys];
        let mut reply = vec![
            Payload::Sa(vec![Proposal {
                spi: gateway_spi.to_vec(),
                ..proposal
            }]),
            Payload::Nonce(nr.to_vec()),
        ];
        let shared = if pfs {
            let ke = req.ke.as_ref().expect("KEi");
            let group = DhGroup::from_id(ke.group).unwrap();
            let share = KeyShare::generate(group, &SystemRandom::new()).unwrap();
            reply.push(Payload::Ke {
                group: ke.group,
                data: share.public_value().to_vec(),
            });
            Some(share.agree(&ke.data).unwrap())
        } else {
            None
        };
        reply.push(mode_notify());
        reply.push(Payload::TsI(req.tsi.clone()));
        reply.push(Payload::TsR(req.tsr.clone()));
        let keys = keys::derive_child_keys(
            SUITE.prf,
            SUITE.cipher,
            &self.sk_d_of((to.spi_i, to.spi_r)),
            shared.as_deref().map(|s| s.as_slice()),
            &req.ni,
            &nr,
        )
        .unwrap();
        let esp = EspSa::new(&ChildSa {
            inbound_spi: gateway_spi,
            outbound_spi: client_spi,
            cipher: SUITE.cipher,
            keys,
            role: Role::Responder,
        })
        .unwrap();
        (reply, esp, client_spi)
    }

    /// Answers the client's CHILD SA rekey request `to` with [`Self::child_rekey_reply`].
    async fn answer_child_rekey(
        &mut self,
        to: &Header,
        payloads: &[Payload],
        pfs: bool,
        nr: [u8; 32],
    ) -> (EspSa, [u8; 4]) {
        let (reply, esp, client_spi) = self.child_rekey_reply(to, payloads, pfs, nr);
        self.respond(to, &reply).await;
        (esp, client_spi)
    }

    /// Sends on `esp` from now on; the SA it replaces still receives.
    fn install_child(&mut self, esp: EspSa) {
        self.old_esp = Some(std::mem::replace(&mut self.esp, esp));
    }

    /// Answers the client's IKE SA rekey request `to` as a gateway would, with `nr` as its
    /// nonce, keyed with the RFC 7296 §2.18 formula from the old `SK_d`. Returns the new
    /// SA, whose original initiator is the client, not yet installed.
    async fn answer_ike_rekey(
        &mut self,
        to: &Header,
        payloads: &[Payload],
        nr: [u8; 32],
    ) -> OtherIke {
        let Ok(rekey::Request::Ike(req)) = rekey::parse(payloads) else {
            panic!("an IKE SA rekey request: {payloads:?}")
        };
        let proposal = req.proposals[0].clone();
        let client_spi: [u8; 8] = proposal.spi.as_slice().try_into().unwrap();
        self.rekeys += 1;
        let gateway_spi = [0xf0 + self.rekeys; 8];
        let share = KeyShare::generate(
            DhGroup::from_id(req.ke.group).unwrap(),
            &SystemRandom::new(),
        )
        .unwrap();
        let reply = vec![
            Payload::Sa(vec![Proposal {
                spi: gateway_spi.to_vec(),
                ..proposal
            }]),
            Payload::Nonce(nr.to_vec()),
            Payload::Ke {
                group: req.ke.group,
                data: share.public_value().to_vec(),
            },
        ];
        let shared = share.agree(&req.ke.data).unwrap();
        let sk_d = self.sk_d_of((to.spi_i, to.spi_r));
        let seed = keys::rekey_skeyseed(SUITE.prf, &sk_d, &shared, &req.ni, &nr);
        let k = keys::derive_ike_keys(
            SUITE.prf,
            SUITE.cipher,
            &seed,
            &req.ni,
            &nr,
            &client_spi,
            &gateway_spi,
        )
        .unwrap();
        self.respond(to, &reply).await;
        OtherIke {
            spis: (client_spi, gateway_spi),
            crypto: IkeSaCrypto::new(&k.sk_er, &k.sk_ei).unwrap(),
            initiator: false,
            next_id: 0,
            sk_d: k.sk_d.to_vec(),
        }
    }

    /// Sends new requests on `new` from now on; the current SA becomes the old one.
    fn install_ike(&mut self, new: OtherIke) {
        self.old_ike = Some(OtherIke {
            spis: self.spis,
            crypto: std::mem::replace(&mut self.crypto, new.crypto),
            initiator: self.initiator,
            next_id: self.next_id,
            sk_d: std::mem::replace(&mut self.sk_d, new.sk_d),
        });
        self.spis = new.spis;
        self.initiator = new.initiator;
        self.next_id = new.next_id;
    }

    /// Sends `payload` as transport-mode UDP from 1701 to our port on the current SA.
    pub(crate) async fn send_udp(&mut self, payload: &[u8]) {
        let mut out = Vec::new();
        seal_udp(&mut self.esp, GATEWAY, CLIENT, true, payload, &mut out).unwrap();
        self.send_raw(&out).await;
    }

    /// Sends `payload` on the CHILD SA a rekey replaced.
    async fn send_udp_old(&mut self, payload: &[u8]) {
        let mut out = Vec::new();
        let old = self.old_esp.as_mut().expect("an old CHILD SA");
        seal_udp(old, GATEWAY, CLIENT, true, payload, &mut out).unwrap();
        self.send_raw(&out).await;
    }

    /// Seals the datagram `udp` as it is, as transport-mode ESP (next header 17) on the
    /// current SA, so a test sets its ports, length and checksum.
    async fn send_udp_raw(&mut self, udp: &[u8]) {
        self.send_esp_raw(udp, 17).await;
    }

    /// Seals `inner` as it is with `next_header` on the current SA.
    async fn send_esp_raw(&mut self, inner: &[u8], next_header: u8) {
        let mut plaintext = inner.to_vec();
        // RFC 4303 padding to the AES-GCM block of 4, then pad length and next header.
        let pad = (4 - (inner.len() + 2) % 4) % 4;
        plaintext.extend((1..=pad).map(|i| i as u8));
        plaintext.extend([pad as u8, next_header]);
        let seq = self.esp.sealed() + 1;
        let packet = seal_raw(&mut self.esp, u32::try_from(seq).unwrap(), &plaintext);
        self.esp.skip_to_sequence(seq + 1);
        self.send_raw(&packet).await;
    }

    /// Rekeys the CHILD SA as the gateway: the transport request, with a key exchange in
    /// `group` if any, and the new SA from the client's response, keyed with the RFC 7296
    /// §2.17 formula as the exchange initiator. The new SA becomes the one the gateway
    /// sends on; the old one stays until the test deletes it.
    async fn rekey_child(&mut self, group: Option<DhGroup>) -> Answer {
        let rng = SystemRandom::new();
        self.rekeys += 1;
        let new_spi = [0xd0, 0, 0, self.rekeys];
        let ni = self.next_ni.take().unwrap_or([0x60 + self.rekeys; 32]);
        let share = group.map(|g| KeyShare::generate(g, &rng).unwrap());
        let ke = share.as_ref().map(|s| (s.group(), s.public_value()));
        let request = transport_rekey_request(self.esp.inbound_spi(), new_spi, &ni, ke);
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
        self.install_child(new);
        answer
    }

    /// Deletes the CHILD SA a rekey replaced, naming the SPI the gateway receives on.
    async fn delete_old_child(&mut self) -> Answer {
        let spi = self
            .old_esp
            .as_ref()
            .expect("an old CHILD SA")
            .inbound_spi();
        self.ask(exchange::INFORMATIONAL, &delete_child(spi)).await
    }

    /// Rekeys the IKE SA as the gateway: the request with a key exchange, and the new SA
    /// keyed with the RFC 7296 §2.18 formula from the old `SK_d`. The gateway becomes its
    /// original initiator, and the old SA stays until the test deletes it.
    async fn rekey_ike(&mut self) -> Answer {
        self.rekeys += 1;
        let new_spi = [0xe0 + self.rekeys; 8];
        let ni = self.next_ni.take().unwrap_or([0x70 + self.rekeys; 32]);
        let share = KeyShare::generate(DhGroup::Curve25519, &SystemRandom::new()).unwrap();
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
        self.install_ike(OtherIke {
            spis: (new_spi, client_spi),
            crypto: IkeSaCrypto::new(&k.sk_ei, &k.sk_er).unwrap(),
            initiator: true,
            next_id: 0,
            sk_d: k.sk_d.to_vec(),
        });
        answer
    }
}

/// How [`Peer::answer_request`] answered a request of the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answered {
    ChildRekey,
    IkeRekey,
    DeleteChild,
    /// A DELETE of the IKE SA: the one a rekey replaced, or the current one.
    DeleteIke {
        current: bool,
    },
    /// Any other INFORMATIONAL, such as a liveness check.
    Informational,
}

impl Peer {
    /// Answers a request of the client as a cooperating gateway: a CHILD SA rekey with
    /// PFS or an IKE SA rekey is accepted and its new SA installed; a DELETE of the old
    /// CHILD SA is answered with the gateway's SPI of the pair; any other INFORMATIONAL
    /// gets an empty response.
    pub(crate) async fn answer_request(&mut self, to: &Header, payloads: &[Payload]) -> Answered {
        assert!(!to.is_response(), "a request: {to:?}");
        let nonce = [0x50 + self.rekeys; 32];
        if to.exchange == exchange::CREATE_CHILD_SA {
            return match rekey::parse(payloads) {
                Ok(rekey::Request::Child(_)) => {
                    let (esp, _) = self.answer_child_rekey(to, payloads, true, nonce).await;
                    self.install_child(esp);
                    Answered::ChildRekey
                }
                Ok(rekey::Request::Ike(_)) => {
                    let new = self.answer_ike_rekey(to, payloads, nonce).await;
                    self.install_ike(new);
                    Answered::IkeRekey
                }
                other => panic!("unexpected CREATE_CHILD_SA request: {other:?}"),
            };
        }
        assert_eq!(to.exchange, exchange::INFORMATIONAL, "{to:?}");
        match payloads {
            [
                Payload::Delete(Delete {
                    protocol: protocol::ESP,
                    ..
                }),
            ] => {
                let old = self.old_esp.as_ref().expect("an old CHILD SA");
                let reply = delete_child(old.inbound_spi());
                self.respond(to, &reply).await;
                Answered::DeleteChild
            }
            [
                Payload::Delete(Delete {
                    protocol: protocol::IKE,
                    ..
                }),
            ] => {
                let current = (to.spi_i, to.spi_r) == self.spis;
                self.respond(to, &[]).await;
                Answered::DeleteIke { current }
            }
            _ => {
                self.respond(to, &[]).await;
                Answered::Informational
            }
        }
    }
}

/// The SA proposal, nonce and KE public value of a rekey response. The transport notify
/// is expected; any other notify is a refusal.
fn reply_parts(payloads: &[Payload]) -> (Proposal, Vec<u8>, Option<Vec<u8>>) {
    let mut sa = None;
    let mut nonce = None;
    let mut ke = None;
    for p in payloads {
        match p {
            Payload::Sa(proposals) => sa = proposals.first().cloned(),
            Payload::Nonce(n) => nonce = Some(n.clone()),
            Payload::Ke { data, .. } => ke = Some(data.clone()),
            Payload::Notify(n) if n.kind == USE_TRANSPORT_MODE => {}
            Payload::Notify(n) => panic!("rekey refused: notify {}", n.kind),
            _ => {}
        }
    }
    (sa.expect("SA"), nonce.expect("Nr"), ke)
}

pub(crate) struct Rig {
    pub(crate) peer: Peer,
    pub(crate) tx: Option<mpsc::Sender<Bytes>>,
    pub(crate) rx: mpsc::Receiver<Bytes>,
    pub(crate) events: mpsc::Receiver<SessionEvent>,
    pub(crate) cancel: CancellationToken,
    pub(crate) driver: JoinHandle<vpn_core::Result<()>>,
}

/// A driver running the transport child on `CLIENT` and `GATEWAY`, and its gateway peer.
pub(crate) async fn rig(dpd_interval: Duration, lifetimes: Lifetimes) -> Rig {
    rig_over(Nat::default(), dpd_interval, lifetimes).await
}

/// [`rig`] over a path with the translation `nat`.
async fn rig_over(nat: Nat, dpd_interval: Duration, lifetimes: Lifetimes) -> Rig {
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
        original_initiator: true,
        sk_d: Zeroizing::new(SK_D.to_vec()),
        child: esp_child(CLIENT_SPI, GATEWAY_SPI, 1, 2),
        // As the handshake hands over a transport child.
        tunnel: TunnelParams {
            address: *CLIENT.ip(),
            address6: None,
            dns: vec![],
            routes: vec![selector(GATEWAY)],
            local_selectors: vec![selector(CLIENT)],
            subnets: vec![],
            subnets6: vec![],
        },
        auth_lifetime: None,
        #[cfg(feature = "l2tp")]
        nat: Default::default(),
        stats: HandshakeStats::default(),
    };
    let esp = EspSa::new(&ike.child).unwrap();
    let peer = Peer {
        socket: peer_socket,
        link: Link::install(),
        spis: (SPI_I, SPI_R),
        crypto: IkeSaCrypto::new(&sk_er, &sk_ei).unwrap(),
        initiator: false,
        next_id: 0,
        sk_d: SK_D.to_vec(),
        old_ike: None,
        next_ni: None,
        esp: EspSa::new(&esp_child(GATEWAY_SPI, CLIENT_SPI, 2, 1)).unwrap(),
        old_esp: None,
        last_esp_spi: [0; 4],
        seen: [GATEWAY, CLIENT],
        rekeys: 0,
    };
    let (netstack, engine) = vpn_core::packet_channel(64);
    let (events_tx, events) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let driver = tokio::spawn(run_with_kind(
        DriverParams {
            exchanger: ex,
            ike,
            esp,
            packets: engine,
            routes: vec![IpNet::from(IpAddr::V4(*GATEWAY.ip()))],
            local: vec![IpAddr::V4(*CLIENT.ip())],
            mtu: crate::l2tp_session::DRIVER_MTU,
            dpd_interval,
            lifetimes,
            events: events_tx,
            cancel: cancel.clone(),
        },
        ChildKind::Transport {
            local: CLIENT,
            remote: GATEWAY,
            nat,
        },
    ));
    Rig {
        peer,
        tx: Some(netstack.tx),
        rx: netstack.rx,
        events,
        cancel,
        driver,
    }
}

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

/// Sends a payload from the session and returns the gateway SPI the client sealed it with.
async fn outbound_spi(r: &mut Rig) -> [u8; 4] {
    let out = payload(0x0c, 60);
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

/// Whether `sent` reaches the session, as sent, within a second.
async fn delivered(r: &mut Rig, sent: &[u8]) -> bool {
    matches!(
        within(Duration::from_secs(1), r.rx.recv()).await,
        Some(Some(p)) if p.as_ref() == sent
    )
}

/// The inbound drops the client reports until it has reported nothing for two seconds.
async fn inbound_drops(r: &mut Rig) -> u64 {
    let mut dropped = 0;
    while let Ok(Some(e)) = tokio::time::timeout(Duration::from_secs(2), r.events.recv()).await {
        if let SessionEvent::PacketsDropped {
            direction: Direction::Inbound,
            count,
        } = e
        {
            dropped += count;
        }
    }
    dropped
}

fn deletes_esp(payloads: &[Payload], spi: [u8; 4]) -> bool {
    matches!(
        payloads,
        [Payload::Delete(Delete { protocol: protocol::ESP, spis })] if spis == &[spi.to_vec()]
    )
}

fn deletes_ike_sa(payloads: &[Payload]) -> bool {
    matches!(
        payloads,
        [Payload::Delete(Delete {
            protocol: protocol::IKE,
            ..
        })]
    )
}

fn rekeys_child(payloads: &[Payload], spi: [u8; 4]) -> bool {
    matches!(
        payloads.first(),
        Some(Payload::Notify(n)) if n.kind == notify::REKEY_SA && n.spi == spi
    )
}

/// The DELETE the client sends for the CHILD SA it receives on `client_spi`, and the
/// gateway's answer naming its own SPI of the pair.
async fn delete_of_child_answered(r: &mut Rig, client_spi: [u8; 4], gateway_spi: [u8; 4]) {
    let (h, payloads) = r
        .peer
        .client_request(Duration::from_secs(1), None)
        .await
        .expect("a CHILD SA DELETE");
    assert_eq!(h.exchange, exchange::INFORMATIONAL);
    assert!(deletes_esp(&payloads, client_spi), "{payloads:?}");
    r.peer.respond(&h, &delete_child(gateway_spi)).await;
}

/// The first CHILD SA still carries traffic in both directions, and the tunnel stands.
async fn first_child_carries(r: &mut Rig, fill: u8) {
    let back = payload(fill, 44);
    r.peer.send_udp(&back).await;
    assert!(delivered(r, &back).await, "the first SA receives");
    assert_eq!(outbound_spi(r).await, GATEWAY_SPI, "the first SA sends");
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn transport_payloads_cross_in_both_directions() {
    let mut r = rig(IDLE, Lifetimes::default()).await;
    // The peer's receive opens the packet as UDP from our port to 1701 and checks its
    // checksum against the selector addresses.
    assert_eq!(outbound_spi(&mut r).await, GATEWAY_SPI);
    for (fill, len) in [(0xb0, 40), (0xb1, 1), (0xb2, 1200)] {
        let back = payload(fill, len);
        r.peer.send_udp(&back).await;
        assert!(delivered(&mut r, &back).await, "{len} bytes");
    }
    assert_eq!(inbound_drops(&mut r).await, 0);
    r.cancel.cancel();
    assert!(finished(r.driver).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn zero_udp_checksum_is_accepted_inside_esp() {
    let mut r = rig(IDLE, Lifetimes::default()).await;
    // Stock xl2tpd sends UDP without a checksum; ESP integrity already covers it.
    let back = payload(0xc0, 48);
    let mut datagram = udp(GATEWAY, CLIENT, &back);
    datagram[6..8].fill(0);
    r.peer.send_udp_raw(&datagram).await;
    assert!(delivered(&mut r, &back).await);
    assert_eq!(inbound_drops(&mut r).await, 0);
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_wrong_nonzero_udp_checksum_is_dropped() {
    let mut r = rig(IDLE, Lifetimes::default()).await;
    let bad = payload(0xc1, 48);
    let mut datagram = udp(GATEWAY, CLIENT, &bad);
    let correct = u16::from_be_bytes([datagram[6], datagram[7]]);
    let wrong: u16 = if correct == 0x1234 { 0x4321 } else { 0x1234 };
    datagram[6..8].copy_from_slice(&wrong.to_be_bytes());
    r.peer.send_udp_raw(&datagram).await;
    assert!(
        !delivered(&mut r, &bad).await,
        "a wrong checksum is dropped"
    );
    assert_eq!(inbound_drops(&mut r).await, 1, "and counted");
    // The SA itself is unharmed.
    first_child_carries(&mut r, 0xc2).await;
}

#[tokio::test(start_paused = true)]
async fn a_datagram_for_another_port_is_dropped() {
    let mut r = rig(IDLE, Lifetimes::default()).await;
    let stray = payload(0xc3, 48);
    // Valid checksums, but not the negotiated flow: another destination port, and another
    // source port on the gateway.
    let other_local = SocketAddrV4::new(*CLIENT.ip(), CLIENT.port() + 1);
    let other_remote = SocketAddrV4::new(*GATEWAY.ip(), GATEWAY.port() + 1);
    r.peer
        .send_udp_raw(&udp(GATEWAY, other_local, &stray))
        .await;
    r.peer
        .send_udp_raw(&udp(other_remote, CLIENT, &stray))
        .await;
    assert!(!delivered(&mut r, &stray).await, "neither is delivered");
    assert!(r.rx.try_recv().is_err());
    assert_eq!(inbound_drops(&mut r).await, 2, "both are counted");
    first_child_carries(&mut r, 0xc4).await;
}

#[tokio::test(start_paused = true)]
async fn gateway_child_rekey_with_and_without_pfs_moves_traffic_to_the_new_sa() {
    for group in [None, Some(DhGroup::Ecp256), Some(DhGroup::Curve25519)] {
        let mut r = rig(IDLE, Lifetimes::default()).await;
        let answer = r.peer.rekey_child(group).await;
        assert_eq!(answer.header.flags, flags::INITIATOR | flags::RESPONSE);
        let p = &answer.payloads;
        assert!(matches!(p[0], Payload::Sa(_)), "{group:?}: SA first");
        assert_eq!(
            p.iter().any(|p| matches!(p, Payload::Ke { .. })),
            group.is_some(),
            "KEr only with PFS"
        );
        assert!(p.contains(&mode_notify()), "{group:?}: transport mode kept");
        assert!(p.contains(&Payload::TsI(vec![selector(GATEWAY)])));
        assert!(p.contains(&Payload::TsR(vec![selector(CLIENT)])));

        // The client keeps sending on the old SA until the gateway shows it has the new.
        assert_eq!(outbound_spi(&mut r).await, GATEWAY_SPI, "{group:?}");
        // The new inbound SA was installed before the response: the gateway's first
        // datagram on it is delivered, and the client switches, still as transport UDP.
        let back = payload(0x40, 40);
        r.peer.send_udp(&back).await;
        assert!(delivered(&mut r, &back).await, "{group:?}");
        let new_gateway_spi = r.peer.esp.inbound_spi();
        assert_eq!(outbound_spi(&mut r).await, new_gateway_spi, "{group:?}");

        let answer = r.peer.delete_old_child().await;
        assert!(deletes_esp(&answer.payloads, CLIENT_SPI), "{group:?}");
        assert_eq!(outbound_spi(&mut r).await, new_gateway_spi);
        assert!(!r.driver.is_finished());
    }
}

#[tokio::test(start_paused = true)]
async fn our_child_rekey_against_pfs_and_non_pfs_gateways() {
    let short = Duration::from_secs(10);
    for pfs in [true, false] {
        let mut r = rig(IDLE, child_lifetime(short)).await;
        let start = Instant::now();
        let (h, payloads) = r
            .peer
            .client_request(short + Duration::from_secs(1), None)
            .await
            .expect("a CHILD SA rekey");
        assert!(Instant::now() - start >= short);
        assert_eq!(
            (h.exchange, h.flags, h.message_id),
            (exchange::CREATE_CHILD_SA, flags::INITIATOR, FIRST_DRIVER_ID)
        );
        assert!(rekeys_child(&payloads, CLIENT_SPI), "{payloads:?}");
        assert_eq!(payloads[1], mode_notify());
        assert!(matches!(&payloads[2], Payload::Sa(offer) if offer.len() == 2));
        assert!(
            payloads
                .iter()
                .any(|p| matches!(p, Payload::Ke { group: 19, .. })),
            "KEi in the IKE SA's group"
        );
        assert!(payloads.contains(&Payload::TsI(vec![selector(CLIENT)])));
        assert!(payloads.contains(&Payload::TsR(vec![selector(GATEWAY)])));

        let (esp, client_spi) = r
            .peer
            .answer_child_rekey(&h, &payloads, pfs, [0x42; 32])
            .await;
        let new_gateway_spi = esp.inbound_spi();
        r.peer.install_child(esp);
        // The client deletes the old SA, naming its inbound SPI, and sends on the new one
        // at once, as transport UDP.
        delete_of_child_answered(&mut r, CLIENT_SPI, GATEWAY_SPI).await;
        assert_eq!(outbound_spi(&mut r).await, new_gateway_spi, "pfs: {pfs}");
        // The old SA still receives datagrams in flight for a while; the new one receives.
        let (late, new, gone) = (payload(0x41, 41), payload(0x42, 42), payload(0x43, 43));
        r.peer.send_udp_old(&late).await;
        assert!(delivered(&mut r, &late).await, "pfs: {pfs}");
        r.peer.send_udp(&new).await;
        assert!(delivered(&mut r, &new).await);
        tokio::time::sleep(RETIRED_SA_LINGER).await;
        r.peer.send_udp_old(&gone).await;
        assert!(!delivered(&mut r, &gone).await, "the old SA is gone");

        // The new SA has its own schedule, and the next rekey names it, again in
        // transport mode.
        let (h, payloads) = r
            .peer
            .client_request(short, None)
            .await
            .expect("the next CHILD SA rekey");
        assert!(rekeys_child(&payloads, client_spi));
        assert_eq!(h.message_id, FIRST_DRIVER_ID + 2);
        assert!(!r.driver.is_finished());
    }
}

#[tokio::test(start_paused = true)]
async fn gateway_ike_rekey_then_a_child_rekey_on_the_new_ike_sa() {
    let dpd = Duration::from_secs(60);
    let mut r = rig(dpd, Lifetimes::default()).await;
    let answer = r.peer.rekey_ike().await;
    assert_eq!(
        (answer.header.spi_i, answer.header.spi_r),
        (SPI_I, SPI_R),
        "answered on the old IKE SA"
    );
    assert_eq!(
        answer.payloads.len(),
        3,
        "SA, Nr, KEr, and no transport mode"
    );

    // On the new SA the gateway is the original initiator: the client clears the I flag,
    // and message ids start at 0.
    let answer = r.peer.ask(exchange::INFORMATIONAL, &[]).await;
    assert_eq!(answer.header.flags, flags::RESPONSE);
    assert_eq!(answer.header.message_id, 0);
    assert_eq!((answer.header.spi_i, answer.header.spi_r), r.peer.spis);

    // The gateway deletes the old IKE SA, the last request on it: answered there, and the
    // tunnel goes on.
    let answer = r.peer.ask_old(exchange::INFORMATIONAL, &delete_ike()).await;
    assert!(answer.payloads.is_empty());
    assert_eq!((answer.header.spi_i, answer.header.spi_r), (SPI_I, SPI_R));
    assert_eq!(answer.header.flags, flags::INITIATOR | flags::RESPONSE);

    // A CHILD rekey on the new IKE SA derives from its SK_d and keeps transport mode.
    let answer = r.peer.rekey_child(Some(DhGroup::Curve25519)).await;
    assert_eq!(answer.header.flags, flags::RESPONSE);
    assert_eq!(answer.header.message_id, 1);
    let back = payload(0x46, 46);
    r.peer.send_udp(&back).await;
    assert!(delivered(&mut r, &back).await);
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
    r.peer.respond(&h, &[]).await;
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn our_ike_rekey_moves_the_child_sa_and_deletes_the_old_ike_sa() {
    let mut r = rig(IDLE, Lifetimes::fixed(NEVER, LIFETIME)).await;
    let (h, payloads) = r
        .peer
        .client_request(LIFETIME + Duration::from_secs(1), None)
        .await
        .expect("an IKE SA rekey");
    assert_eq!(
        (h.exchange, h.spi_i, h.spi_r, h.flags),
        (exchange::CREATE_CHILD_SA, SPI_I, SPI_R, flags::INITIATOR)
    );
    assert!(
        matches!(&payloads[0], Payload::Sa(o) if o[0].protocol == protocol::IKE && o[0].spi.len() == 8)
    );
    assert!(!payloads.contains(&mode_notify()), "not on an IKE SA rekey");
    let new = r.peer.answer_ike_rekey(&h, &payloads, [0x43; 32]).await;
    let new_spis = new.spis;
    r.peer.install_ike(new);

    // The old IKE SA's last request is its DELETE.
    let (h, payloads) = r
        .peer
        .client_request(Duration::from_secs(1), None)
        .await
        .expect("the old IKE SA's DELETE");
    assert_eq!((h.spi_i, h.spi_r), (SPI_I, SPI_R));
    assert_eq!(
        (h.exchange, h.message_id),
        (exchange::INFORMATIONAL, FIRST_DRIVER_ID + 1)
    );
    assert!(deletes_ike_sa(&payloads));
    r.peer.respond(&h, &[]).await;

    // On the new SA the client stays the original initiator, with message ids from 0.
    let answer = r.peer.ask(exchange::INFORMATIONAL, &[]).await;
    assert_eq!((answer.header.spi_i, answer.header.spi_r), new_spis);
    assert_eq!(answer.header.flags, flags::INITIATOR | flags::RESPONSE);
    // The transport child moved: it carries traffic, and a gateway CHILD SA rekey on the
    // new IKE SA derives from its SK_d.
    r.peer.rekey_child(Some(DhGroup::Ecp256)).await;
    let back = payload(0x46, 46);
    r.peer.send_udp(&back).await;
    assert!(delivered(&mut r, &back).await);
    assert_eq!(outbound_spi(&mut r).await, r.peer.esp.inbound_spi());
    // The next IKE SA rekey goes on the new SA, as its original initiator, from id 0.
    let (h, _) = r
        .peer
        .client_request(LIFETIME + Duration::from_secs(1), None)
        .await
        .expect("the next IKE SA rekey");
    assert_eq!((h.spi_i, h.spi_r), new_spis);
    assert_eq!(
        (h.exchange, h.flags, h.message_id),
        (exchange::CREATE_CHILD_SA, flags::INITIATOR, 0)
    );
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_child_rekey_collision_leaves_one_sa_on_each_side() {
    // The SA whose exchange holds the lowest nonce is redundant: ours when the gateway's
    // nonce in our exchange is all zeros, the gateway's when its own request carries it.
    for gateway_wins in [true, false] {
        let mut r = rig(IDLE, child_lifetime(LIFETIME)).await;
        let (ours, ours_payloads) = r
            .peer
            .client_request(LIFETIME + Duration::from_secs(1), None)
            .await
            .expect("our CHILD SA rekey");
        // The gateway rekeys the same SA before it answers; the client answers it.
        r.peer.next_ni = Some(if gateway_wins { [0x80; 32] } else { [0; 32] });
        let answer = r.peer.rekey_child(None).await;
        let (proposal, _, _) = reply_parts(&answer.payloads);
        let theirs_client_spi: [u8; 4] = proposal.spi.as_slice().try_into().unwrap();
        let theirs_gateway_spi = r.peer.esp.inbound_spi();
        let nr = if gateway_wins { [0; 32] } else { [0xff; 32] };
        let (ours_sa, ours_client_spi) = r
            .peer
            .answer_child_rekey(&ours, &ours_payloads, false, nr)
            .await;
        let ours_gateway_spi = ours_sa.inbound_spi();
        if gateway_wins {
            // The client deletes the SA it created; the gateway, initiator of the
            // survivor, deletes the old one.
            delete_of_child_answered(&mut r, ours_client_spi, ours_gateway_spi).await;
            let answer = r.peer.delete_old_child().await;
            assert!(deletes_esp(&answer.payloads, CLIENT_SPI));
            assert_eq!(outbound_spi(&mut r).await, theirs_gateway_spi);
            let back = payload(0x50, 50);
            r.peer.send_udp(&back).await;
            assert!(delivered(&mut r, &back).await);
        } else {
            // The client keeps its SA, sends on it, and deletes the old one; the gateway
            // deletes the SA it created, which receives until then.
            delete_of_child_answered(&mut r, CLIENT_SPI, GATEWAY_SPI).await;
            let theirs = std::mem::replace(&mut r.peer.esp, ours_sa);
            r.peer.old_esp = Some(theirs);
            assert_eq!(outbound_spi(&mut r).await, ours_gateway_spi);
            let (redundant, survivor, gone) =
                (payload(0x51, 51), payload(0x52, 52), payload(0x53, 53));
            r.peer.send_udp_old(&redundant).await;
            assert!(
                delivered(&mut r, &redundant).await,
                "the redundant SA receives"
            );
            let answer = r
                .peer
                .ask(exchange::INFORMATIONAL, &delete_child(theirs_gateway_spi))
                .await;
            assert!(deletes_esp(&answer.payloads, theirs_client_spi));
            r.peer.send_udp(&survivor).await;
            assert!(delivered(&mut r, &survivor).await);
            tokio::time::sleep(RETIRED_SA_LINGER).await;
            r.peer.send_udp_old(&gone).await;
            assert!(!delivered(&mut r, &gone).await, "the redundant SA is gone");
        }
        assert!(
            r.peer
                .client_request(Duration::from_secs(5), None)
                .await
                .is_none(),
            "nothing more to delete (gateway wins: {gateway_wins})"
        );
        assert!(!r.driver.is_finished());
    }
}

#[tokio::test(start_paused = true)]
async fn silent_gateway_is_declared_lost_after_the_retransmits() {
    let dpd = Duration::from_secs(10);
    let mut r = rig(dpd, Lifetimes::default()).await;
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
async fn exit_sends_exactly_one_delete_on_both_paths() {
    for cancel in [false, true] {
        let mut r = rig(IDLE, Lifetimes::default()).await;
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
        assert!(deletes_ike_sa(&payloads));
        assert!(
            r.peer.recv(Duration::from_secs(5)).await.is_none(),
            "exactly one DELETE (cancel: {cancel})"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn payloads_queued_before_exit_are_sealed_as_transport_udp_before_the_delete() {
    let mut r = rig(IDLE, Lifetimes::default()).await;
    // Queued and cancelled before the driver first runs: only the exit flush sends them.
    // They are L2TP frames, not IPv4 packets, so a tunnel filter would drop them.
    let queued = [payload(0x0e, 30), payload(0x0f, 1200)];
    let tx = r.tx.as_ref().unwrap();
    for p in &queued {
        tx.try_send(Bytes::from(p.clone())).unwrap();
    }
    r.cancel.cancel();
    assert!(finished(r.driver).await.is_ok());
    for p in &queued {
        // The peer opens them as UDP from our port to 1701 with a valid checksum.
        match r.peer.recv(Duration::from_secs(1)).await {
            Some(Sent::Esp(got)) => assert_eq!(&got, p),
            other => panic!("expected the queued payload before the DELETE, got {other:?}"),
        }
        assert_eq!(r.peer.last_esp_spi, GATEWAY_SPI);
    }
    let (h, payloads, _) = r
        .peer
        .recv_ike(Duration::from_secs(1))
        .await
        .expect("DELETE on exit");
    assert_eq!(
        (h.exchange, h.message_id),
        (exchange::INFORMATIONAL, FIRST_DRIVER_ID)
    );
    assert!(deletes_ike_sa(&payloads));
    assert!(
        r.peer.recv(Duration::from_secs(5)).await.is_none(),
        "exactly one DELETE"
    );
}

#[tokio::test(start_paused = true)]
async fn our_child_rekey_retried_after_invalid_ke_keeps_transport_mode() {
    let mut r = rig(IDLE, child_lifetime(LIFETIME)).await;
    let (h, _) = r
        .peer
        .client_request(LIFETIME + Duration::from_secs(1), None)
        .await
        .expect("a CHILD SA rekey");
    let invalid_ke = Notify::new(
        notify::INVALID_KE_PAYLOAD,
        DhGroup::Curve25519.id().to_be_bytes().to_vec(),
    );
    r.peer.respond(&h, &[Payload::Notify(invalid_ke)]).await;
    // The rebuilt request goes out at once in the named group, and the peer's receive
    // checks it still carries the transport mode and the exact selectors.
    let (again, payloads) = r
        .peer
        .client_request(Duration::from_secs(1), Some(&h))
        .await
        .expect("the request rebuilt at once");
    assert_eq!(again.message_id, h.message_id + 1);
    assert!(rekeys_child(&payloads, CLIENT_SPI), "{payloads:?}");
    assert_eq!(payloads[1], mode_notify());
    assert!(
        payloads
            .iter()
            .any(|p| matches!(p, Payload::Ke { group: 31, data } if data.len() == 32))
    );
    assert!(payloads.contains(&Payload::TsI(vec![selector(CLIENT)])));
    assert!(payloads.contains(&Payload::TsR(vec![selector(GATEWAY)])));

    let (esp, _) = r
        .peer
        .answer_child_rekey(&again, &payloads, true, [0x46; 32])
        .await;
    let new_gateway_spi = esp.inbound_spi();
    r.peer.install_child(esp);
    delete_of_child_answered(&mut r, CLIENT_SPI, GATEWAY_SPI).await;
    assert_eq!(outbound_spi(&mut r).await, new_gateway_spi);
    let back = payload(0x55, 55);
    r.peer.send_udp(&back).await;
    assert!(delivered(&mut r, &back).await);
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn an_authenticated_dummy_packet_is_not_counted_as_a_drop() {
    let mut r = rig(IDLE, Lifetimes::default()).await;
    // RFC 4303 §2.6: next header 59 is traffic-flow padding, discarded silently.
    r.peer.send_esp_raw(&payload(0, 16), 59).await;
    assert!(within(Duration::from_secs(1), r.rx.recv()).await.is_none());
    assert_eq!(inbound_drops(&mut r).await, 0);
    first_child_carries(&mut r, 0x63).await;
}

#[tokio::test(start_paused = true)]
async fn a_gateway_rekey_dropping_transport_mode_is_refused() {
    let mut r = rig(IDLE, Lifetimes::default()).await;
    // A rekey into a tunnel: the same flow's selectors, without the mode notify.
    let mut request = transport_rekey_request(GATEWAY_SPI, [0xd1, 0, 0, 1], &[0x55; 32], None);
    request.retain(|p| *p != mode_notify());
    let answer = r.peer.ask(exchange::CREATE_CHILD_SA, &request).await;
    assert_eq!(answer.payloads, vec![no_proposal()]);
    first_child_carries(&mut r, 0x60).await;
}

#[tokio::test(start_paused = true)]
async fn a_gateway_rekey_changing_selectors_is_refused() {
    let mut r = rig(IDLE, Lifetimes::default()).await;
    let other_gateway = SocketAddrV4::new(*GATEWAY.ip(), GATEWAY.port() + 1);
    let other_client = SocketAddrV4::new(*CLIENT.ip(), CLIENT.port() + 1);
    let tcp = TrafficSelector {
        ip_protocol: 6,
        ..any_ipv4()
    };
    let other_ports = TrafficSelector {
        start_port: CLIENT.port() + 1,
        ..any_ipv4()
    };
    let other_hosts = TrafficSelector {
        start: Ipv4Addr::from_bits(GATEWAY.ip().to_bits() + 1).into(),
        ..any_ipv4()
    };
    // TSi is the gateway's side of its own request.
    let cases = [
        (vec![selector(other_gateway)], vec![selector(CLIENT)]),
        (vec![selector(GATEWAY)], vec![selector(other_client)]),
        (vec![selector(CLIENT)], vec![selector(GATEWAY)]),
        (vec![any_ipv4()], vec![tcp]),
        (vec![any_ipv4()], vec![other_ports]),
        (vec![other_hosts], vec![any_ipv4()]),
    ];
    for (n, (tsi, tsr)) in (1u8..).zip(cases) {
        let mut request = transport_rekey_request(GATEWAY_SPI, [0xd1, 0, 0, n], &[0x55; 32], None);
        set_selectors(&mut request, &tsi, &tsr);
        let answer = r.peer.ask(exchange::CREATE_CHILD_SA, &request).await;
        assert_eq!(answer.payloads, vec![no_proposal()], "{tsi:?} {tsr:?}");
    }
    first_child_carries(&mut r, 0x61).await;
}

/// strongSwan rekeys with the selectors of its configuration, here every UDP port of the
/// client. The answer narrows them to the one flow and never widens it.
#[tokio::test(start_paused = true)]
async fn a_gateway_rekey_with_wider_selectors_is_narrowed_to_the_flow() {
    let other_gateway = SocketAddrV4::new(*GATEWAY.ip(), GATEWAY.port() + 1);
    let every_port = |endpoint| TrafficSelector {
        start_port: 0,
        end_port: u16::MAX,
        ..selector(endpoint)
    };
    let cases = [
        (vec![selector(GATEWAY)], vec![every_port(CLIENT)]),
        (
            vec![selector(other_gateway), selector(GATEWAY)],
            vec![selector(CLIENT)],
        ),
        (vec![any_ipv4()], vec![any_ipv4()]),
    ];
    for (tsi, tsr) in cases {
        let mut r = rig(IDLE, Lifetimes::default()).await;
        let mut request = transport_rekey_request(GATEWAY_SPI, [0xd1, 0, 0, 1], &[0x55; 32], None);
        set_selectors(&mut request, &tsi, &tsr);
        let p = r
            .peer
            .ask(exchange::CREATE_CHILD_SA, &request)
            .await
            .payloads;
        assert!(p.contains(&mode_notify()), "{p:?}");
        assert!(p.contains(&Payload::TsI(vec![selector(GATEWAY)])), "{p:?}");
        assert!(p.contains(&Payload::TsR(vec![selector(CLIENT)])), "{p:?}");
    }

    // The same over a translated path, where the gateway knows the client by another
    // address. A range of addresses would not say which one.
    let seen = SocketAddrV4::new([203, 0, 113, 9].into(), CLIENT.port());
    let nat = Nat {
        local: true,
        peer: false,
    };
    let mut r = rig_over(nat, IDLE, Lifetimes::default()).await;
    r.peer.seen = [GATEWAY, seen];
    let mut request = transport_rekey_request(GATEWAY_SPI, [0xd1, 0, 0, 1], &[0x55; 32], None);
    let range = TrafficSelector {
        end: Ipv4Addr::new(203, 0, 113, 10).into(),
        ..every_port(seen)
    };
    let another = SocketAddrV4::new([198, 51, 100, 1].into(), CLIENT.port());
    for unclear in [
        vec![range],
        vec![any_ipv4()],
        vec![selector(another), selector(seen)],
    ] {
        set_selectors(&mut request, &[selector(GATEWAY)], &unclear);
        let refused = r.peer.ask(exchange::CREATE_CHILD_SA, &request).await;
        assert_eq!(refused.payloads, vec![no_proposal()], "{unclear:?}");
    }
    set_selectors(&mut request, &[selector(GATEWAY)], &[every_port(seen)]);
    let answer = r.peer.ask(exchange::CREATE_CHILD_SA, &request).await;
    assert!(
        answer
            .payloads
            .contains(&Payload::TsR(vec![selector(seen)]))
    );
}

/// Over a translated path the gateway names each side by the address it sees, and its UDP
/// checksums cover those addresses. Only the translated side's address may differ.
#[tokio::test(start_paused = true)]
async fn a_translated_path_carries_traffic_and_rekeys_with_the_gateways_addresses() {
    let seen = |ip: [u8; 4], port| SocketAddrV4::new(ip.into(), port);
    let client_seen = seen([203, 0, 113, 9], CLIENT.port());
    let gateway_own = seen([10, 9, 8, 7], GATEWAY.port());
    let ask = async |r: &mut Rig, n: u8, tsi: SocketAddrV4, tsr: SocketAddrV4| {
        let mut request = transport_rekey_request(GATEWAY_SPI, [0xd1, 0, 0, n], &[0x55; 32], None);
        set_selectors(&mut request, &[selector(tsi)], &[selector(tsr)]);
        r.peer.ask(exchange::CREATE_CHILD_SA, &request).await
    };
    let both = Nat {
        local: true,
        peer: true,
    };
    let mut r = rig_over(both, IDLE, Lifetimes::default()).await;
    r.peer.seen = [gateway_own, client_seen];
    // A checksum over the addresses the gateway knows.
    let back = payload(0xc5, 48);
    r.peer
        .send_udp_raw(&udp(gateway_own, client_seen, &back))
        .await;
    assert!(delivered(&mut r, &back).await);
    // Another port is still another flow.
    let other = seen([203, 0, 113, 9], CLIENT.port() + 1);
    r.peer.send_udp_raw(&udp(gateway_own, other, &back)).await;
    assert!(!delivered(&mut r, &back).await);
    let refused = ask(&mut r, 1, gateway_own, other).await;
    assert_eq!(refused.payloads, vec![no_proposal()]);
    let answer = ask(&mut r, 2, gateway_own, client_seen).await;
    let p = &answer.payloads;
    assert!(p.contains(&mode_notify()), "{p:?}");
    assert!(p.contains(&Payload::TsI(vec![selector(gateway_own)])));
    assert!(p.contains(&Payload::TsR(vec![selector(client_seen)])));

    // Only our side is translated: the gateway's address must be the one we use.
    let ours = Nat {
        local: true,
        peer: false,
    };
    let mut r = rig_over(ours, IDLE, Lifetimes::default()).await;
    r.peer.seen = [GATEWAY, client_seen];
    let refused = ask(&mut r, 1, gateway_own, client_seen).await;
    assert_eq!(refused.payloads, vec![no_proposal()]);
    let answer = ask(&mut r, 2, GATEWAY, client_seen).await;
    assert!(answer.payloads.contains(&mode_notify()));
}

/// Lets the client rekey its CHILD SA and answers with a success response that `edit`
/// spoils. The client must decline it: delete the SA the response describes, keep the
/// first SA carrying traffic in both directions, and try the rekey again.
async fn our_rekey_declined(edit: impl FnOnce(&mut Vec<Payload>)) {
    let mut r = rig(IDLE, child_lifetime(LIFETIME)).await;
    let (h, payloads) = r
        .peer
        .client_request(LIFETIME + Duration::from_secs(1), None)
        .await
        .expect("our CHILD SA rekey");
    let (mut reply, gateway_sa, client_spi) =
        r.peer.child_rekey_reply(&h, &payloads, false, [0x4a; 32]);
    edit(&mut reply);
    r.peer.respond(&h, &reply).await;
    let (delete, payloads) = r
        .peer
        .client_request(Duration::from_secs(1), Some(&h))
        .await
        .expect("a DELETE of the gateway's new SA");
    assert_eq!(delete.exchange, exchange::INFORMATIONAL);
    assert!(deletes_esp(&payloads, client_spi), "{payloads:?}");
    r.peer
        .respond(&delete, &delete_child(gateway_sa.inbound_spi()))
        .await;
    first_child_carries(&mut r, 0x62).await;
    let (_, payloads) = r
        .peer
        .client_request(LIFETIME, None)
        .await
        .expect("the rekey tried again");
    assert!(rekeys_child(&payloads, CLIENT_SPI));
    assert!(!r.driver.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_rekey_answer_without_transport_mode_is_declined() {
    our_rekey_declined(|reply| reply.retain(|p| *p != mode_notify())).await;
}

#[tokio::test(start_paused = true)]
async fn a_rekey_answer_with_other_selectors_is_declined() {
    let other_gateway = SocketAddrV4::new(*GATEWAY.ip(), GATEWAY.port() + 1);
    let other_client = SocketAddrV4::new(*CLIENT.ip(), CLIENT.port() + 1);
    // TSi is our side of our own request.
    let cases = [
        (vec![selector(other_client)], vec![selector(GATEWAY)]),
        (vec![selector(CLIENT)], vec![selector(other_gateway)]),
        (vec![selector(GATEWAY)], vec![selector(CLIENT)]),
        (vec![any_ipv4()], vec![any_ipv4()]),
    ];
    for (tsi, tsr) in cases {
        our_rekey_declined(|reply| set_selectors(reply, &tsi, &tsr)).await;
    }
}

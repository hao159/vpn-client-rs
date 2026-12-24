//! The client against a scripted IKEv1 gateway over loopback UDP with a paused clock. The
//! gateway derives its phase 1 keys and proofs here, from the RFC 2409 formulas.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use vpn_core::{ConnectDeadline, NetstackPackets, SecurityPolicy, packet_channel};

use super::dh::{Group, Share};
use super::phase1::{self, attribute, notify};
use super::phase2::Accepted;
use super::wire::{Header, Raw, Transform};
use super::*;
use crate::cbc_hmac;
use crate::config::IkePresharedKey;
use crate::esp::EspInbound;
use crate::esp::EspSa;
use crate::esp::transport::{Checksum, open_udp, seal_udp};
use crate::exchange::NON_ESP_MARKER;
use crate::keys::Prf;
use crate::testing::in_flight::Link;

mod driver;
mod handshake;

const PSK: &str = "not-a-real-shared-key";
const LOCAL_PORT: u16 = 41_701;
const GATEWAY_NAME: &str = "gw.example.test";

/// How the scripted gateway departs from a correct one.
#[derive(Clone)]
struct Behaviour {
    psk: &'static str,
    id: Identification,
    group: Group,
    prf: Prf,
    nat_t: bool,
    dpd: bool,
    /// Claims to see the client and itself at other addresses.
    translated: bool,
    /// Lose the first copy of each message that confirms a quick mode.
    lose_confirmations: bool,
    /// Changes the transform the gateway selects in main mode.
    tamper_phase1: fn(&mut Transform),
    /// Replaces the answer to the client's quick mode.
    quick: Quick,
    /// Sends unusable copies of its key exchange message ahead of the real one.
    forge_key_exchange: bool,
    /// Drops the first copy of every message.
    lossy: bool,
    /// Lifetime announced for the ISAKMP SA in message 6.
    phase1_lifetime: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quick {
    Answer,
    Refuse,
    /// Answers for another UDP port.
    OtherFlow,
    /// Answers with a hash over other data.
    Forge,
    /// Answers with the client's SPI as its own.
    OurSpi,
    /// Adds a key exchange payload.
    KeyExchange,
    /// Announces a lifetime of 600 s in a proper notify.
    Claim,
    /// The same, with the notify behind the end of the payload chain.
    Mislinked,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            psk: PSK,
            id: Identification::new(id_type::FQDN, GATEWAY_NAME.into()),
            group: Group::Ecp256,
            prf: Prf::HmacSha256,
            nat_t: true,
            dpd: true,
            translated: false,
            lose_confirmations: false,
            tamper_phase1: |_| {},
            quick: Quick::Answer,
            forge_key_exchange: false,
            lossy: false,
            phase1_lifetime: None,
        }
    }
}

fn config(gateway: SocketAddr) -> IpsecConfig {
    IpsecConfig {
        gateway: gateway.to_string(),
        gateway_id: GATEWAY_NAME.into(),
        psk: Some(IkePresharedKey::new(PSK.into())),
        security: SecurityPolicy::STRICT
            .allow(LegacyMechanism::IkeV1)
            .allow(LegacyMechanism::IkePresharedKey),
        ..IpsecConfig::default()
    }
}

/// What the gateway saw, for the test to read.
#[derive(Default, Clone, Debug)]
struct Log {
    main_modes: usize,
    /// Confirmations of a quick mode that arrived again.
    repeats: usize,
    quick_modes: usize,
    confirmed: usize,
    probes: usize,
    acks: Vec<u32>,
    deleted: Vec<u8>,
    refusals: usize,
    payloads: Vec<Vec<u8>>,
    /// What the client reported, in declaration order.
    reported: Vec<LegacyMechanism>,
}

fn reporter() -> LegacyReporter {
    LegacyReporter::new(mpsc::channel(8).0)
}

/// What a test tells the running gateway to do.
enum Order {
    /// Send this UDP payload on the newest ESP SA.
    Data(Vec<u8>),
    /// Start a quick mode of the gateway's own.
    Rekey,
    /// Send an INFORMATIONAL payload built from the ISAKMP SA and the newest child's SPI.
    Inform(fn(&IsakmpSa, [u8; 4]) -> Raw),
    /// Delete the ISAKMP SA that was replaced.
    DeletePrevious,
    /// Send deletes of both SAs whose hash does not verify.
    Forge,
    /// Send again, unchanged, the n-th message the gateway started an exchange with.
    Replay(usize),
    /// Answer main mode with a key exchange value outside its group, or not at all, and
    /// everything else as before.
    BreakMainMode(BrokenMainMode),
    /// Lose the answer to the next message, once.
    LoseAnswer,
    /// Start a quick mode for another flow, and send it twice.
    RekeyOtherFlow,
    /// Send every IKE message of the client back to it from now on, before answering it.
    Reflect,
    /// Claim another address for the client in main mode, as someone on the path could.
    ForgeNat,
    /// Stop answering anything.
    Silence,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BrokenMainMode {
    BadShare,
    Unanswered,
}

struct Pending {
    cookie_i: [u8; 8],
    cookie_r: [u8; 8],
    sa_body: Vec<u8>,
    sa: Option<(IsakmpSa, crate::keys::Secret, Vec<u8>, Vec<u8>)>,
}

struct Peer {
    socket: UdpSocket,
    link: Link,
    client: Option<SocketAddr>,
    addr: SocketAddr,
    behaviour: Behaviour,
    log: Arc<Mutex<Log>>,
    rng: SystemRandom,
    pending: Option<Pending>,
    sa: Option<IsakmpSa>,
    /// The one `sa` replaced.
    previous: Option<IsakmpSa>,
    accepted: Option<Accepted>,
    /// The bodies of the confirmations that arrived, lost ones included.
    confirmations: Vec<Vec<u8>>,
    offer: Option<Offer>,
    children: Vec<EspSa>,
    seen: Vec<Vec<u8>>,
    /// The answer to each handled message, for retransmissions.
    answers: Vec<(Vec<u8>, Vec<u8>)>,
    silent: bool,
    lose_answer: bool,
    reflect: bool,
    forge_nat: bool,
    /// What the client has sent, to send back.
    reflected: Vec<Vec<u8>>,
    broken: Option<BrokenMainMode>,
    client_key_exchange: Option<Vec<Raw>>,
    /// The messages that started an exchange.
    started: Vec<Vec<u8>>,
}

fn serve(
    socket: UdpSocket,
    behaviour: Behaviour,
) -> (
    Arc<Mutex<Log>>,
    mpsc::UnboundedSender<Order>,
    JoinHandle<()>,
) {
    let log = Arc::new(Mutex::new(Log::default()));
    let (orders, mut inbox) = mpsc::unbounded_channel();
    let mut peer = Peer {
        addr: socket.local_addr().unwrap(),
        socket,
        link: Link::install(),
        client: None,
        behaviour,
        log: Arc::clone(&log),
        rng: SystemRandom::new(),
        pending: None,
        sa: None,
        previous: None,
        accepted: None,
        confirmations: Vec::new(),
        offer: None,
        children: Vec::new(),
        seen: Vec::new(),
        answers: Vec::new(),
        silent: false,
        lose_answer: false,
        reflect: false,
        forge_nat: false,
        reflected: Vec::new(),
        broken: None,
        client_key_exchange: None,
        started: Vec::new(),
    };
    let task = tokio::spawn(async move {
        let mut buf = vec![0; 65_536];
        loop {
            tokio::select! {
                order = inbox.recv() => match order {
                    Some(order) => peer.obey(order).await,
                    None => break,
                },
                r = peer.socket.recv_from(&mut buf) => {
                    let Ok((n, from)) = r else { continue };
                    peer.link.gateway_read();
                    peer.client = Some(from);
                    let datagram = buf[..n].to_vec();
                    peer.on_datagram(&datagram).await;
                }
            }
        }
        peer.link.close();
    });
    (log, orders, task)
}

impl Peer {
    async fn send(&self, datagram: &[u8]) {
        self.link.gateway_sent();
        let client = self.client.expect("the client spoke first");
        let _ = self.socket.send_to(datagram, client).await;
    }

    async fn send_ike(&self, message: &[u8]) {
        self.send(&[&NON_ESP_MARKER[..], message].concat()).await;
    }

    fn log(&self, change: impl FnOnce(&mut Log)) {
        change(&mut self.log.lock().unwrap());
    }

    /// The UDP flow from the gateway's side.
    fn flow(&self, nat: Nat) -> Flow {
        let ip = |a: SocketAddr| match a.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => unreachable!(),
        };
        Flow {
            local: SocketAddrV4::new(ip(self.addr), L2TP_PORT),
            remote: SocketAddrV4::new(ip(self.client.unwrap()), LOCAL_PORT),
            nat,
        }
    }

    async fn obey(&mut self, order: Order) {
        match order {
            Order::Data(payload) => {
                let flow = self.flow(Nat::default());
                let mut out = Vec::new();
                let esp = self.children.last_mut().unwrap();
                seal_udp(esp, flow.local, flow.remote, true, &payload, &mut out).unwrap();
                self.send(&out).await;
            }
            Order::Rekey => {
                let flow = self.flow(Nat::default());
                let offer = Offer::new(
                    self.sa.as_ref().unwrap(),
                    flow,
                    Lifetimes::default().esp,
                    &self.rng,
                )
                .unwrap();
                self.started.push(offer.request().to_vec());
                self.send_ike(offer.request()).await;
                self.offer = Some(offer);
            }
            Order::Inform(build) => {
                let sa = self.sa.as_ref().unwrap();
                let spi = self.children.last().unwrap().inbound_spi();
                let (_, message) = sa.informational(build(sa, spi), &self.rng).unwrap();
                self.started.push(message.clone());
                self.send_ike(&message).await;
            }
            Order::DeletePrevious => {
                let sa = self.previous.take().expect("a replaced ISAKMP SA");
                let (_, message) = sa.informational(sa.delete(None), &self.rng).unwrap();
                self.send_ike(&message).await;
            }
            Order::Forge => {
                let sa = self.sa.as_ref().unwrap();
                let spi = self.children.last().unwrap().inbound_spi();
                let deletes = [sa.delete(Some(spi)), sa.delete(None)];
                let id = 0x0102_0304;
                let covered: [&[u8]; 1] = [b"nope"];
                let (message, _) =
                    sa.seal(exchange::INFORMATIONAL, id, &sa.iv(id), &covered, &deletes);
                self.send_ike(&message).await;
            }
            Order::Replay(n) => self.send_ike(&self.started[n]).await,
            Order::BreakMainMode(how) => self.broken = Some(how),
            Order::LoseAnswer => self.lose_answer = true,
            Order::RekeyOtherFlow => {
                let mut flow = self.flow(Nat::default());
                flow.local.set_port(1702);
                let sa = self.sa.as_ref().unwrap();
                let offer = Offer::new(sa, flow, Lifetimes::default().esp, &self.rng).unwrap();
                for _ in 0..2 {
                    self.send_ike(offer.request()).await;
                }
            }
            Order::Reflect => self.reflect = true,
            Order::ForgeNat => self.forge_nat = true,
            Order::Silence => self.silent = true,
        }
    }

    async fn on_datagram(&mut self, datagram: &[u8]) {
        if datagram == [0xff] {
            return;
        }
        if self.reflect && datagram.starts_with(&NON_ESP_MARKER) {
            // The newest first: a refusal it provokes can meet the exchange it belongs to.
            self.reflected.push(datagram.to_vec());
            for message in self.reflected.iter().rev() {
                self.send(message).await;
            }
        }
        if self.silent {
            return;
        }
        let Some(message) = datagram.strip_prefix(&NON_ESP_MARKER) else {
            let nat = Nat {
                local: self.behaviour.translated,
                peer: self.behaviour.translated,
            };
            let flow = self.flow(nat);
            let checksum = if nat.any() {
                Checksum::Ignored
            } else {
                Checksum::Required
            };
            let esp = self
                .children
                .iter_mut()
                .find(|c| c.inbound_spi() == datagram[..4])
                .expect("ESP for a child SA of ours");
            let now = std::time::Instant::now();
            let opened = open_udp(esp, flow.local, flow.remote, datagram, now, checksum);
            let Ok(Some(EspInbound::Packet(p))) = opened else {
                panic!("the client's ESP does not open");
            };
            self.log(|l| l.payloads.push(p));
            return;
        };
        if self.behaviour.lossy && !self.seen.iter().any(|m| m == message) {
            self.seen.push(message.to_vec());
            return;
        }
        if let Some((_, answer)) = self.answers.iter().find(|(m, _)| m == message) {
            let answer = answer.clone();
            self.send_ike(&answer).await;
            return;
        }
        if let Some(answer) = self.on_isakmp(message) {
            if self.behaviour.forge_key_exchange && self.pending_key_exchange(&answer) {
                for forged in self.forged_key_exchanges(&answer) {
                    self.send_ike(&forged).await;
                }
            }
            self.answers.push((message.to_vec(), answer.clone()));
            if !std::mem::take(&mut self.lose_answer) {
                self.send_ike(&answer).await;
            }
        }
    }

    fn on_isakmp(&mut self, message: &[u8]) -> Option<Vec<u8>> {
        let (header, first, body) = wire::decode(message).unwrap();
        match header.exchange {
            exchange::MAIN if self.broken == Some(BrokenMainMode::Unanswered) => {
                self.log(|l| l.main_modes += usize::from(header.cookie_r == [0; 8]));
                None
            }
            exchange::MAIN if header.cookie_r == [0; 8] => self.on_offer(&header, first, body),
            exchange::MAIN if !header.encrypted => self.on_key_exchange(first, body),
            exchange::MAIN => self.on_identity(&header, first, body),
            exchange::QUICK => self.on_quick(&header, first, body),
            exchange::INFORMATIONAL => self.on_informational(&header, first, body),
            other => panic!("exchange {other}"),
        }
    }

    /// Whether `answer` is the gateway's key exchange message.
    fn pending_key_exchange(&self, answer: &[u8]) -> bool {
        let (header, first, _) = wire::decode(answer).unwrap();
        header.exchange == exchange::MAIN && !header.encrypted && first == payload::KE
    }

    /// What anyone on the path can make of `genuine` without a key: no NAT detection, the
    /// client's own nonce or share reflected, another responder cookie.
    fn forged_key_exchanges(&self, genuine: &[u8]) -> Vec<Vec<u8>> {
        let (header, first, body) = wire::decode(genuine).unwrap();
        let (payloads, _) = wire::decode_chain(first, body).unwrap();
        let build = |header: &Header, payloads: &[Raw]| {
            wire::encode(header, payloads[0].kind, &wire::encode_chain(payloads))
        };
        let undetected: Vec<Raw> = payloads
            .iter()
            .filter(|p| p.kind != payload::NAT_D)
            .cloned()
            .collect();
        let reflected = self.client_key_exchange.iter().flat_map(|theirs| {
            [payload::KE, payload::NONCE].map(|kind| {
                let mut payloads = payloads.clone();
                let ours = payloads.iter_mut().find(|p| p.kind == kind).unwrap();
                ours.body = wire::only(theirs, kind).unwrap().to_vec();
                build(&header, &payloads)
            })
        });
        let mut other = header;
        other.cookie_r = [0xee; 8];
        let mut forged = vec![build(&header, &undetected), build(&other, &payloads)];
        forged.extend(reflected);
        assert_eq!(forged.len(), 4);
        forged
    }

    fn on_offer(&mut self, header: &Header, first: u8, body: &[u8]) -> Option<Vec<u8>> {
        self.log(|l| l.main_modes += 1);
        let (payloads, _) = wire::decode_chain(first, body).unwrap();
        let sa_body = wire::only(&payloads, payload::SA).unwrap();
        let mut proposal = wire::decode_sa(sa_body).unwrap().remove(0);
        let hash = match self.behaviour.prf {
            Prf::HmacSha256 => 4,
            Prf::HmacSha384 => 5,
            Prf::HmacSha512 => 6,
        };
        let group = u64::from(self.behaviour.group.id());
        proposal.transforms.retain(|t| {
            t.get(attribute::HASH) == Some(hash) && t.get(attribute::GROUP) == Some(group)
        });
        proposal.transforms.truncate(1);
        (self.behaviour.tamper_phase1)(&mut proposal.transforms[0]);
        let cookie_r = crate::handshake::random(&self.rng).unwrap();
        self.pending = Some(Pending {
            cookie_i: header.cookie_i,
            cookie_r,
            sa_body: sa_body.to_vec(),
            sa: None,
        });
        let mut answer = vec![Raw::new(payload::SA, wire::encode_sa(&proposal))];
        if self.behaviour.nat_t {
            answer.push(Raw::new(payload::VENDOR, phase1::VENDOR_NAT_T));
        }
        if self.behaviour.dpd {
            answer.push(Raw::new(payload::VENDOR, phase1::VENDOR_DPD));
        }
        Some(self.plain(&answer))
    }

    fn header(&self, encrypted: bool) -> Header {
        let p = self.pending.as_ref().unwrap();
        Header {
            cookie_i: p.cookie_i,
            cookie_r: p.cookie_r,
            exchange: exchange::MAIN,
            encrypted,
            message_id: 0,
        }
    }

    fn plain(&self, payloads: &[Raw]) -> Vec<u8> {
        let body = wire::encode_chain(payloads);
        wire::encode(&self.header(false), payloads[0].kind, &body)
    }

    fn on_key_exchange(&mut self, first: u8, body: &[u8]) -> Option<Vec<u8>> {
        let (payloads, _) = wire::decode_chain(first, body).unwrap();
        self.client_key_exchange = Some(payloads.clone());
        let gxi = wire::only(&payloads, payload::KE).unwrap().to_vec();
        let ni = wire::only(&payloads, payload::NONCE).unwrap();
        let prf = self.behaviour.prf;
        let share = Share::generate(self.behaviour.group, &self.rng).unwrap();
        let mut gxr = share.public_value().to_vec();
        if self.broken == Some(BrokenMainMode::BadShare) {
            gxr.fill(0);
        }
        let shared = share.agree(&gxi).unwrap();
        let nr = [7; 20];
        let pending = self.pending.as_mut().unwrap();
        let (ci, cr) = (pending.cookie_i, pending.cookie_r);
        // The client hides its address, so that the gateway always encapsulates ESP.
        let seen: Vec<&[u8]> = wire::all(&payloads, payload::NAT_D).collect();
        let client = self.client.unwrap();
        assert_eq!(seen[0], phase1::nat_hash(prf, [&ci, &cr], self.addr));
        assert!(!seen.contains(&&phase1::nat_hash(prf, [&ci, &cr], client)[..]));

        let skeyid = prf.prf(self.behaviour.psk.as_bytes(), &[ni, &nr].concat());
        let d = prf.prf(&skeyid, &[&shared[..], &ci, &cr, &[0]].concat());
        let a = prf.prf(&skeyid, &[&d[..], &shared, &ci, &cr, &[1]].concat());
        let mut e = prf.prf(&skeyid, &[&a[..], &shared, &ci, &cr, &[2]].concat());
        e.truncate(32);
        let algorithm = match prf {
            Prf::HmacSha256 => &ring::digest::SHA256,
            Prf::HmacSha384 => &ring::digest::SHA384,
            Prf::HmacSha512 => &ring::digest::SHA512,
        };
        let iv = ring::digest::digest(algorithm, &[&gxi[..], &gxr].concat());
        let sa = IsakmpSa {
            cookie_i: ci,
            cookie_r: cr,
            prf,
            skeyid_d: d,
            skeyid_a: a,
            encryption_key: e,
            phase1_iv: iv.as_ref()[..16].try_into().unwrap(),
            dpd: true,
            nat: Nat::default(),
            lifetime: Duration::from_secs(3600),
        };
        pending.sa = Some((sa, skeyid, gxi, gxr.clone()));
        let hash = |addr: SocketAddr| {
            let addr = if self.behaviour.translated || self.forge_nat {
                SocketAddr::new([203, 0, 113, 9].into(), addr.port())
            } else {
                addr
            };
            Raw::new(payload::NAT_D, phase1::nat_hash(prf, [&ci, &cr], addr))
        };
        Some(self.plain(&[
            Raw::new(payload::KE, gxr),
            Raw::new(payload::NONCE, nr),
            hash(client),
            hash(self.addr),
        ]))
    }

    fn on_identity(&mut self, header: &Header, first: u8, body: &[u8]) -> Option<Vec<u8>> {
        let pending = self.pending.as_mut().unwrap();
        let (mut sa, skeyid, gxi, gxr) = pending.sa.take()?;
        let (ci, cr, prf) = (sa.cookie_i, sa.cookie_r, sa.prf);
        let read = phase1::decrypt(&sa.encryption_key, &sa.phase1_iv, body)
            .and_then(|(plain, iv)| Ok((wire::decode_chain(first, &plain)?.0, iv)));
        let own = [&self.behaviour.id.id_type.to_be_bytes()[..], &[0; 3]].concat();
        let own = [&own[..], &self.behaviour.id.data].concat();
        let hash_r = prf.prf(
            &skeyid,
            &[&gxr[..], &gxi, &cr, &ci, &pending.sa_body, &own].concat(),
        );
        // A gateway with another key reads garbage; a careless one answers all the same.
        if let Ok((payloads, iv)) = read {
            let id = wire::only(&payloads, payload::ID).unwrap();
            assert_eq!(id[1..4], [0; 3]);
            let hash_i = prf.prf(
                &skeyid,
                &[&gxi[..], &gxr, &ci, &cr, &pending.sa_body, id].concat(),
            );
            assert_eq!(wire::only(&payloads, payload::HASH).unwrap(), &hash_i[..]);
            sa.phase1_iv = iv;
        }
        let mut answer = vec![
            Raw::new(payload::ID, own),
            Raw::new(payload::HASH, hash_r.to_vec()),
        ];
        if let Some(seconds) = self.behaviour.phase1_lifetime {
            let mut life = vec![0x80, 11, 0, 1, 0, 12, 0, 4];
            life.extend_from_slice(&seconds.to_be_bytes());
            answer.push(sa.notify(notify::RESPONDER_LIFETIME, &life));
        }
        let (message, iv) = phase1::encrypt(&sa.encryption_key, &sa.phase1_iv, header, &answer);
        sa.phase1_iv = iv;
        self.previous = self.sa.replace(sa);
        Some(message)
    }

    fn on_quick(&mut self, header: &Header, first: u8, body: &[u8]) -> Option<Vec<u8>> {
        let id = header.message_id;
        // The client may repeat a message of the SA that it has just replaced.
        let sa = [&self.sa, &self.previous]
            .into_iter()
            .flatten()
            .find(|sa| (sa.cookie_i, sa.cookie_r) == (header.cookie_i, header.cookie_r))
            .expect("a quick mode under an ISAKMP SA of ours");
        if let Some(offer) = self.offer.take_if(|o| o.message_id == id) {
            let Answer::Done(agreement, last) = offer.on_message(sa, first, body) else {
                panic!("the client's answer is unusable");
            };
            self.children.push(EspSa::new(&agreement.child).unwrap());
            return Some(last);
        }
        let repeated = self.confirmations.iter().any(|c| c == body);
        if self.behaviour.lose_confirmations
            && !repeated
            && self.accepted.as_ref().is_some_and(|a| a.message_id == id)
        {
            self.confirmations.push(body.to_vec());
            return None;
        }
        if let Some(accepted) = self.accepted.take_if(|a| a.message_id == id) {
            self.confirmations.push(body.to_vec());
            assert!(accepted.confirmed_by(sa, first, body));
            self.children
                .push(EspSa::new(&accepted.agreement.child).unwrap());
            self.log(|l| l.confirmed += 1);
            return None;
        }
        if repeated {
            self.log(|l| l.repeats += 1);
            return None;
        }
        if self.behaviour.quick == Quick::Claim && self.log.lock().unwrap().quick_modes > 0 {
            // The confirmation; its hash covers the answer as it was sent, not `accepted`'s.
            return None;
        }
        self.log(|l| l.quick_modes += 1);
        let mut flow = self.flow(Nat {
            local: self.behaviour.translated,
            peer: self.behaviour.translated,
        });
        if self.behaviour.quick == Quick::Refuse {
            let refusal = phase1::encode_notify(PROTO_ESP, &[], notify::NO_PROPOSAL_CHOSEN, &[]);
            return Some(sa.informational(refusal, &self.rng).unwrap().1);
        }
        let accepted = Accepted::new(sa, flow, id, (first, body), &self.rng)
            .unwrap()
            .expect("an authentic quick mode")
            .unwrap_or_else(|_| panic!("a usable quick mode"));
        if self.behaviour.quick == Quick::Answer {
            let reply = accepted.reply.clone();
            self.accepted = Some(accepted);
            return Some(reply);
        }
        // The right answer, changed and sealed again under the right or a wrong hash.
        let opened = sa.open(first, body, &sa.iv(id)).unwrap();
        let ni = wire::only(&opened.payloads, payload::NONCE).unwrap();
        let reply = wire::decode(&accepted.reply).unwrap();
        let mut answer = sa.open(reply.1, reply.2, &opened.next_iv).unwrap().payloads;
        flow.local.set_port(1702);
        let port = flow.local.port().to_be_bytes();
        let last = answer.iter().rposition(|p| p.kind == payload::ID).unwrap();
        let mut prefix = id.to_be_bytes();
        let life = [0x80, 1, 0, 1, 0, 2, 0, 4, 0, 0, 2, 0x58];
        let claim = phase1::encode_notify(PROTO_ESP, &[1; 4], notify::RESPONDER_LIFETIME, &life);
        match self.behaviour.quick {
            Quick::Forge => prefix[0] ^= 1,
            Quick::OurSpi => {
                let theirs = wire::only(&opened.payloads, payload::SA).unwrap();
                let spi = wire::decode_sa(theirs).unwrap().remove(0).spi;
                let mut sa = wire::decode_sa(&answer[0].body).unwrap().remove(0);
                sa.spi = spi;
                answer[0].body = wire::encode_sa(&sa);
            }
            Quick::KeyExchange => answer.push(Raw::new(payload::KE, [1; 64])),
            Quick::Claim => answer.push(claim),
            Quick::Mislinked => {
                // The first NAT-OA is labelled as the notify, which itself follows the end.
                answer[last + 1].kind = payload::NOTIFY;
                let trailing = wire::encode_chain(&[claim]);
                let chain = [wire::encode_chain(&answer), trailing].concat();
                let hash = sa.hash(&[&prefix, ni], &chain);
                let head = [&[payload::SA, 0, 0, 4 + hash.len() as u8][..], &hash].concat();
                let mut body = [head, chain].concat();
                body.resize(body.len().next_multiple_of(16), 0);
                cbc_hmac::encrypt(&sa.encryption_key, &opened.next_iv, &mut body).unwrap();
                let header = wire::decode(&accepted.reply).unwrap().0;
                return Some(wire::encode(&header, payload::HASH, &body));
            }
            _ => answer[last].body[2..4].copy_from_slice(&port),
        }
        let covered: [&[u8]; 2] = [&prefix, ni];
        Some(
            sa.seal(exchange::QUICK, id, &opened.next_iv, &covered, &answer)
                .0,
        )
    }

    fn on_informational(&mut self, header: &Header, first: u8, body: &[u8]) -> Option<Vec<u8>> {
        let sa = self.sa.as_ref().filter(|sa| sa.owns(header))?;
        let payloads = sa
            .open_informational(header, first, body)
            .expect("authentic");
        let mut answer = None;
        for (_, kind, data) in
            wire::all(&payloads, payload::NOTIFY).filter_map(phase1::decode_notify)
        {
            match kind {
                notify::R_U_THERE => {
                    self.log(|l| l.probes += 1);
                    let ack = sa.notify(notify::R_U_THERE_ACK, data);
                    answer = Some(sa.informational(ack, &self.rng).unwrap().1);
                }
                notify::R_U_THERE_ACK => {
                    let sequence = u32::from_be_bytes(data.try_into().unwrap());
                    self.log(|l| l.acks.push(sequence));
                }
                notify::NO_PROPOSAL_CHOSEN => self.log(|l| l.refusals += 1),
                _ => {}
            }
        }
        for delete in wire::all(&payloads, payload::DELETE) {
            self.log(|l| l.deleted.push(delete[4]));
            // The child SAs belong to the newest ISAKMP SA and go with it, as in strongSwan.
            if delete[4] == 1 {
                self.children.clear();
            }
        }
        answer
    }
}

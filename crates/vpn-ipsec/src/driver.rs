//! Steady-state loop of an established IPsec tunnel.
//!
//! One task owns the UDP socket (through the [`Exchanger`]) and a small SA table: the
//! current IKE SA and CHILD SA, and the previous one of each while a gateway rekey
//! retires it. Datagrams are told apart by their first bytes: the non-ESP marker for IKE
//! (routed to an IKE SA by its SPIs), `0xFF` for a NAT keepalive, one of our inbound SPIs
//! for ESP. A single deadline covers the liveness check, its retransmissions, NAT
//! keepalives, drop reports and the end of retired SAs; it is checked before every
//! `select!` so a busy packet arm cannot starve the timers. Channel sends never wait: a
//! full channel drops the packet and the drop is counted.
//!
//! The client answers the rekeys the gateway starts (RFC 7296 §1.3, §2.8):
//! - CHILD SA: the new inbound SA is installed before the response leaves. Outbound
//!   traffic stays on the old SA until the gateway deletes it or the first authenticated
//!   packet arrives on the new one. The old inbound SA is kept for
//!   [`RETIRED_SA_LINGER`] after its DELETE, for packets in flight.
//! - IKE SA: the response goes out on the old SA, the new SA starts at message id 0 in
//!   both directions with the gateway as its original initiator, and the CHILD SA moves to
//!   it. The old SA answers until the gateway deletes it.
//! - A rekey the gateway abandons after our response is rolled back: a DELETE of the new
//!   CHILD SA while the old one stands, or a request other than its DELETE on the old IKE
//!   SA before the gateway has used the new one, makes the old SA current again.
//!
//! A refused rekey leaves every SA in place; the tunnel ends only when the gateway
//! deletes the SA in use.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use bytes::Bytes;
use ipnet::IpNet;
use ring::rand::SystemRandom;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpn_core::{Direction, EnginePackets, SessionEvent, VpnError};

use crate::esp::{EspDrop, EspInbound, EspSa, SealError};
use crate::exchange::{Exchanger, NON_ESP_MARKER};
use crate::handshake::IkeSa;
use crate::keys::{Role, Secret};
use crate::proposal::{Cipher, IkeSuite};
use crate::rekey::{self, Refusal, Request};
use crate::sk::IkeSaCrypto;
use crate::wire::{Delete, Header, Payload, exchange, flags, notify, protocol};

/// Interval of drop reports.
const REPORT_INTERVAL: Duration = Duration::from_secs(1);
/// A NAT keepalive goes out after this long without outbound traffic (RFC 3948 §2.3).
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
/// A NAT keepalive datagram.
const KEEPALIVE: [u8; 1] = [0xff];
/// Waits between sends of our liveness request: it is sent once and retransmitted after
/// each wait but the last; the gateway is lost when the last wait ends unanswered.
const LIVENESS_WAITS: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
];
/// How long an SA the gateway deleted after a rekey still receives: for ESP packets in
/// flight, and for a retransmitted DELETE of an old IKE SA. strongSwan's own value is
/// `delete_rekeyed_delay`, 5 s.
const RETIRED_SA_LINGER: Duration = Duration::from_secs(5);
/// Exit reasons after which the gateway holds no IKE SA worth deleting (it deleted it) or
/// cannot be reached (it stopped answering).
const GATEWAY_DELETED_IKE_SA: &str = "gateway deleted the IKE SA";
const LIVENESS_FAILED: &str = "gateway did not answer the liveness check";
/// Receive buffer: one datagram of the largest IP packet plus overhead.
pub(crate) const BUF_SIZE: usize = vpn_core::MAX_IP_PACKET + 64;

/// Everything [`run`] needs.
pub(crate) struct DriverParams {
    /// The handshake's exchanger; its socket is connected to the gateway, so the kernel
    /// drops datagrams from any other address.
    pub(crate) exchanger: Exchanger,
    pub(crate) ike: IkeSa,
    pub(crate) esp: EspSa,
    pub(crate) packets: EnginePackets,
    /// The gateway's traffic selectors.
    pub(crate) routes: Vec<IpNet>,
    /// The assigned address.
    pub(crate) local: IpAddr,
    pub(crate) mtu: usize,
    /// Check liveness after this long without authenticated inbound traffic.
    pub(crate) dpd_interval: Duration,
    pub(crate) events: mpsc::Sender<SessionEvent>,
    pub(crate) cancel: CancellationToken,
}

/// The SPI pair that names an IKE SA.
type IkeSpis = ([u8; 8], [u8; 8]);

/// One IKE SA: its keys and its own message-id state in both directions.
struct IkeEntry {
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    crypto: IkeSaCrypto,
    /// We are this SA's original initiator and set the I flag.
    original_initiator: bool,
    suite: IkeSuite,
    sk_d: Secret,
    /// Message id of our next request.
    next_request_id: u32,
    /// Message id the gateway's next request must carry.
    next_peer_request_id: u32,
    /// Message id and bytes of our last response, resent for a retransmitted request.
    last_response: Option<(u32, Vec<u8>)>,
    /// Set when the gateway deleted this (previous) SA: it is dropped then.
    retire_at: Option<Instant>,
    /// The gateway has used this SA: an authenticated message arrived on it, or it deleted
    /// the SA this one rekeyed. Until then a rekey's initiator may still have rejected our
    /// response and gone on with the old SA.
    confirmed: bool,
}

impl IkeEntry {
    fn spis(&self) -> IkeSpis {
        (self.spi_i, self.spi_r)
    }

    fn header(&self, exchange: u8, response: bool, message_id: u32) -> Header {
        let mut f = if response { flags::RESPONSE } else { 0 };
        if self.original_initiator {
            f |= flags::INITIATOR;
        }
        Header {
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            exchange,
            flags: f,
            message_id,
        }
    }

    /// Seals our next request, advancing the message id.
    fn seal_request(&mut self, exchange: u8, payloads: &[Payload]) -> vpn_core::Result<Vec<u8>> {
        let header = self.header(exchange, false, self.next_request_id);
        let msg = self
            .crypto
            .seal(&header, payloads)
            .map_err(|e| VpnError::TunnelLost(format!("ike protection: {e}")))?;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        Ok(msg)
    }
}

/// One CHILD SA: ESP state with its own sequence counter and replay window.
struct ChildEntry {
    esp: EspSa,
    cipher: Cipher,
    /// Set when the gateway deleted this (previous) SA: it stops receiving then.
    retire_at: Option<Instant>,
}

/// Which IKE SA of the table a message belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Current,
    Previous,
}

/// Our outstanding request (window size 1).
struct Pending {
    /// Its exchange type, which the response must carry.
    exchange: u8,
    /// The IKE SA it was sent on. After a gateway IKE rekey that is the previous SA: its
    /// answer there still clears the request, and the gateway's DELETE of that SA, which
    /// proves it alive, retires it.
    spis: IkeSpis,
    message_id: u32,
    datagram: Vec<u8>,
    /// Index into [`LIVENESS_WAITS`] of the current wait.
    attempt: usize,
    resend_at: Instant,
}

/// Counters for the stop log.
#[derive(Debug, Default)]
struct Counters {
    transient_io: u64,
    foreign: u64,
    ike_dropped: u64,
    esp: [u64; 6],
    child_rekeys: u64,
    ike_rekeys: u64,
    rekeys_rolled_back: u64,
}

/// What answering a gateway request changes once the response is sealed.
enum Effect {
    /// The tunnel ends after the response, for this reason.
    End(String),
    /// A CHILD SA replaces the current one.
    ChildRekeyed(Box<ChildEntry>),
    /// An IKE SA replaces the current one.
    IkeRekeyed(Box<IkeEntry>),
    /// The gateway deleted the previous CHILD SA.
    PreviousChildDeleted,
    /// The gateway deleted the CHILD SA it just created by a rekey and kept the previous
    /// one, as after rejecting our rekey response: the previous SA is current again.
    CurrentChildRejected,
    /// The gateway deleted the previous IKE SA.
    PreviousIkeDeleted,
}

struct State {
    ex: Exchanger,
    ike: IkeEntry,
    previous_ike: Option<IkeEntry>,
    child: ChildEntry,
    previous_child: Option<ChildEntry>,
    /// Outbound packets still use the previous CHILD SA (RFC 7296 §2.8: the rekey
    /// responder switches on the DELETE or on the first packet on the new SA).
    outbound_on_previous: bool,
    /// Our offers included AES-CBC/HMAC, so a rekey may select it.
    compat: bool,
    rng: SystemRandom,
    pending: Option<Pending>,
    to_netstack: mpsc::Sender<Bytes>,
    routes: Vec<IpNet>,
    local: IpAddr,
    mtu: usize,
    dpd_interval: Duration,
    last_tx: Instant,
    last_rx: Instant,
    next_report: Instant,
    dropped_in: u64,
    dropped_out: u64,
    esp_confirmed: bool,
    counters: Counters,
    out: Vec<u8>,
}

/// Maps a UDP I/O result: errors that ICMP or a local condition can cause are counted
/// and ignored (`Ok(None)`), as unauthenticated input must not end the tunnel.
fn check_io<T>(r: io::Result<T>, transient: &mut u64) -> vpn_core::Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if vpn_core::is_transient_udp_error(&e) => {
            *transient += 1;
            Ok(None)
        }
        Err(e) => Err(VpnError::Io(e)),
    }
}

impl State {
    fn deadline(&self) -> Instant {
        let mut d = self.next_report.min(self.last_tx + KEEPALIVE_INTERVAL);
        match &self.pending {
            Some(p) => d = d.min(p.resend_at),
            None => d = d.min(self.last_rx + self.dpd_interval),
        }
        let retiring = [
            self.previous_child.as_ref().and_then(|c| c.retire_at),
            self.previous_ike.as_ref().and_then(|i| i.retire_at),
        ];
        retiring.into_iter().flatten().fold(d, Instant::min)
    }

    fn slot(&self, spis: IkeSpis) -> Option<Slot> {
        if spis == self.ike.spis() {
            Some(Slot::Current)
        } else if self.previous_ike.as_ref().is_some_and(|i| i.spis() == spis) {
            Some(Slot::Previous)
        } else {
            None
        }
    }

    fn entry(&self, slot: Slot) -> &IkeEntry {
        match (slot, &self.previous_ike) {
            (Slot::Previous, Some(previous)) => previous,
            _ => &self.ike,
        }
    }

    fn entry_mut(&mut self, slot: Slot) -> &mut IkeEntry {
        match (slot, &mut self.previous_ike) {
            (Slot::Previous, Some(previous)) => previous,
            _ => &mut self.ike,
        }
    }

    /// Drops our outstanding request if it was sent on the IKE SA `spis`, which will
    /// never answer it.
    fn retire_pending_on(&mut self, spis: IkeSpis) {
        if self.pending.as_ref().is_some_and(|p| p.spis == spis) {
            tracing::debug!("request on a deleted IKE SA retired");
            self.pending = None;
        }
    }

    async fn send_ike(&mut self, msg: &[u8]) -> vpn_core::Result<()> {
        check_io(self.ex.send(msg).await, &mut self.counters.transient_io)?;
        self.last_tx = Instant::now();
        Ok(())
    }

    async fn timers(&mut self, events: &mpsc::Sender<SessionEvent>) -> vpn_core::Result<()> {
        let now = Instant::now();
        if self
            .previous_child
            .as_ref()
            .and_then(|c| c.retire_at)
            .is_some_and(|t| now >= t)
        {
            tracing::debug!("previous child SA removed");
            self.previous_child = None;
        }
        if self
            .previous_ike
            .as_ref()
            .and_then(|i| i.retire_at)
            .is_some_and(|t| now >= t)
            && let Some(previous) = self.previous_ike.take()
        {
            tracing::debug!("previous IKE SA removed");
            self.retire_pending_on(previous.spis());
        }
        if let Some(p) = &mut self.pending {
            if now >= p.resend_at {
                p.attempt += 1;
                if p.attempt == LIVENESS_WAITS.len() {
                    let waited: Duration = LIVENESS_WAITS.iter().sum();
                    return Err(VpnError::TunnelLost(format!(
                        "{LIVENESS_FAILED} within {}s",
                        waited.as_secs()
                    )));
                }
                p.resend_at = now + LIVENESS_WAITS[p.attempt];
                let datagram = p.datagram.clone();
                self.send_ike(&datagram).await?;
            }
        } else if now >= self.last_rx + self.dpd_interval {
            let message_id = self.ike.next_request_id;
            let datagram = self.ike.seal_request(exchange::INFORMATIONAL, &[])?;
            self.pending = Some(Pending {
                exchange: exchange::INFORMATIONAL,
                spis: self.ike.spis(),
                message_id,
                datagram: datagram.clone(),
                attempt: 0,
                resend_at: now + LIVENESS_WAITS[0],
            });
            tracing::debug!(message_id, "liveness check sent");
            self.send_ike(&datagram).await?;
        }
        if now >= self.last_tx + KEEPALIVE_INTERVAL {
            check_io(
                self.ex.send_raw(&KEEPALIVE).await,
                &mut self.counters.transient_io,
            )?;
            self.last_tx = now;
        }
        if now >= self.next_report {
            for (direction, count) in [
                (Direction::Inbound, &mut self.dropped_in),
                (Direction::Outbound, &mut self.dropped_out),
            ] {
                if *count > 0 {
                    let _ = events.try_send(SessionEvent::PacketsDropped {
                        direction,
                        count: *count,
                    });
                    *count = 0;
                }
            }
            self.next_report = now + REPORT_INTERVAL;
        }
        Ok(())
    }

    async fn inbound(&mut self, datagram: &[u8]) -> vpn_core::Result<()> {
        if datagram == KEEPALIVE {
            return Ok(());
        }
        if datagram.len() > 4 && datagram[..4] == NON_ESP_MARKER {
            return self.inbound_ike(&datagram[4..]).await;
        }
        if datagram.len() >= 4 {
            let spi = &datagram[..4];
            if spi == self.child.esp.inbound_spi() {
                self.inbound_esp(datagram, false);
                return Ok(());
            }
            let now = Instant::now();
            if self
                .previous_child
                .as_ref()
                .is_some_and(|c| spi == c.esp.inbound_spi() && c.retire_at.is_none_or(|t| now < t))
            {
                self.inbound_esp(datagram, true);
                return Ok(());
            }
        }
        self.counters.foreign += 1;
        Ok(())
    }

    fn inbound_esp(&mut self, datagram: &[u8], previous: bool) {
        let sa = match (&mut self.previous_child, previous) {
            (Some(c), true) => &mut c.esp,
            _ => &mut self.child.esp,
        };
        match sa.open(datagram, Instant::now().into_std()) {
            Ok(inbound) => {
                self.last_rx = Instant::now();
                if !self.esp_confirmed {
                    self.esp_confirmed = true;
                    tracing::debug!("first authenticated ESP-in-UDP packet from the gateway");
                }
                if !previous && self.outbound_on_previous {
                    self.outbound_on_previous = false;
                    tracing::debug!("first packet on the new child SA; outbound switched");
                }
                if let EspInbound::Packet(p) = inbound
                    && (!vpn_core::inbound_allowed(&p, self.mtu, &self.routes, self.local)
                        || self.to_netstack.try_send(Bytes::from(p)).is_err())
                {
                    self.dropped_in += 1;
                }
            }
            Err(reason) => {
                let slot = match reason {
                    EspDrop::Short => 0,
                    EspDrop::Spi => 1,
                    EspDrop::Replay => 2,
                    EspDrop::Authentication => 3,
                    EspDrop::Padding => 4,
                    EspDrop::NextHeader(_) => 5,
                };
                self.counters.esp[slot] += 1;
                tracing::trace!(?reason, "ESP packet dropped");
                self.dropped_in += 1;
            }
        }
    }

    async fn inbound_ike(&mut self, msg: &[u8]) -> vpn_core::Result<()> {
        let Ok((h, first)) = Header::decode(msg) else {
            self.counters.ike_dropped += 1;
            return Ok(());
        };
        if first == crate::wire::payload_type::SKF {
            // Only the handshake reassembles fragments; after it, the gateway's messages
            // are small enough to come whole.
            tracing::debug!(
                message_id = h.message_id,
                "IKE fragment after the handshake dropped"
            );
            self.counters.ike_dropped += 1;
            return Ok(());
        }
        let Some(slot) = self.slot((h.spi_i, h.spi_r)) else {
            self.counters.ike_dropped += 1;
            return Ok(());
        };
        if h.is_response() {
            return self.inbound_response(slot, &h, msg);
        }
        let entry = self.entry(slot);
        if h.message_id == entry.next_peer_request_id.wrapping_sub(1)
            && let Some((id, response)) = &entry.last_response
            && *id == h.message_id
            && entry.crypto.open(msg).is_ok()
        {
            // A retransmitted request: resend our response unchanged. It does not count
            // as liveness: a byte-for-byte replay authenticates every time, so an
            // on-path attacker could repeat it to hide a dead tunnel.
            let response = response.clone();
            return self.send_ike(&response).await;
        }
        if h.message_id != entry.next_peer_request_id {
            self.counters.ike_dropped += 1;
            return Ok(());
        }
        let Ok((_, payloads)) = entry.crypto.open(msg) else {
            self.counters.ike_dropped += 1;
            return Ok(());
        };
        self.last_rx = Instant::now();
        let mut slot = slot;
        if slot == Slot::Current {
            self.ike.confirmed = true;
        } else if !self.ike.confirmed {
            if deletes_ike(h.exchange, &payloads) {
                // The rekey initiator deletes the old IKE SA only once it has the new one,
                // as its last request there (RFC 7296 §2.8).
                self.ike.confirmed = true;
            } else {
                // Any other request on the old SA: the gateway did not adopt the new one.
                self.roll_back_ike();
                slot = Slot::Current;
            }
        }
        let (reply, effects) = self.answer(slot, h.exchange, &payloads);
        let entry = self.entry_mut(slot);
        entry.next_peer_request_id = h.message_id.wrapping_add(1);
        let header = entry.header(h.exchange, true, h.message_id);
        let response = entry
            .crypto
            .seal(&header, &reply)
            .map_err(|e| VpnError::TunnelLost(format!("ike protection: {e}")))?;
        entry.last_response = Some((h.message_id, response.clone()));
        // New SAs are in place before the response leaves (RFC 7296 §2.8).
        let end = self.apply(effects);
        self.send_ike(&response).await?;
        match end {
            Some(why) => Err(VpnError::TunnelLost(why)),
            None => Ok(()),
        }
    }

    /// Our response to an authenticated gateway request on the IKE SA in `slot`, and what
    /// it changes once sealed.
    fn answer(&self, slot: Slot, kind: u8, payloads: &[Payload]) -> (Vec<Payload>, Vec<Effect>) {
        match kind {
            exchange::INFORMATIONAL => self.answer_informational(slot, payloads),
            // The CHILD SA moved to the new IKE SA, which the gateway has used; the old one
            // only waits for its DELETE.
            exchange::CREATE_CHILD_SA if slot == Slot::Previous => {
                (vec![Refusal::TemporaryFailure.notify()], Vec::new())
            }
            exchange::CREATE_CHILD_SA => match self.answer_create_child(payloads) {
                Ok((reply, effect)) => (reply, vec![effect]),
                Err(refusal) => {
                    tracing::debug!(?refusal, "gateway CREATE_CHILD_SA refused");
                    (vec![refusal.notify()], Vec::new())
                }
            },
            _ => (
                vec![Payload::Notify(crate::wire::Notify::new(
                    notify::INVALID_SYNTAX,
                    Vec::new(),
                ))],
                Vec::new(),
            ),
        }
    }

    /// DELETEs, liveness checks, and notifications this client does not act on.
    fn answer_informational(
        &self,
        slot: Slot,
        payloads: &[Payload],
    ) -> (Vec<Payload>, Vec<Effect>) {
        let mut ours = Vec::new();
        let mut effects = Vec::new();
        for p in payloads {
            let Payload::Delete(d) = p else { continue };
            if d.protocol == protocol::IKE {
                if slot == Slot::Current {
                    return (Vec::new(), vec![Effect::End(GATEWAY_DELETED_IKE_SA.into())]);
                }
                effects.push(Effect::PreviousIkeDeleted);
                continue;
            }
            // CHILD SAs belong to the current IKE SA; the old one only waits for its
            // DELETE.
            if d.protocol != protocol::ESP || slot != Slot::Current {
                continue;
            }
            // The gateway names the SPIs it receives on: our outbound SPIs.
            let named = |spi: [u8; 4]| d.spis.iter().any(|s| s.as_slice() == spi);
            let undeleted_previous = self
                .previous_child
                .as_ref()
                .filter(|c| c.retire_at.is_none());
            let previous_named = undeleted_previous.is_some_and(|c| named(c.esp.outbound_spi()));
            if let Some(previous) = undeleted_previous
                && previous_named
            {
                ours.push(previous.esp.inbound_spi().to_vec());
                effects.push(Effect::PreviousChildDeleted);
            }
            if named(self.child.esp.outbound_spi()) {
                ours.push(self.child.esp.inbound_spi().to_vec());
                // The SA the gateway just created goes while the one it rekeyed stays:
                // the gateway rejected our rekey response, and the previous SA goes on.
                effects.push(if undeleted_previous.is_some() && !previous_named {
                    Effect::CurrentChildRejected
                } else {
                    Effect::End("gateway deleted the child SA".into())
                });
            }
        }
        let reply = if ours.is_empty() {
            Vec::new()
        } else {
            vec![Payload::Delete(Delete {
                protocol: protocol::ESP,
                spis: ours,
            })]
        };
        (reply, effects)
    }

    /// Answers a `CREATE_CHILD_SA` request on the current IKE SA: a rekey of the CHILD SA
    /// or of the IKE SA. Additional CHILD SAs are refused.
    fn answer_create_child(&self, payloads: &[Payload]) -> Result<(Vec<Payload>, Effect), Refusal> {
        let ctx = rekey::Context {
            suite: self.ike.suite,
            sk_d: &self.ike.sk_d,
            compat: self.compat,
        };
        match rekey::parse(payloads)? {
            Request::NewChild => Err(Refusal::NoAdditionalSas),
            Request::Child(req) => {
                if req.spi != self.child.esp.outbound_spi() {
                    let previous = self
                        .previous_child
                        .as_ref()
                        .is_some_and(|c| c.esp.outbound_spi() == req.spi);
                    return Err(if previous {
                        Refusal::TemporaryFailure
                    } else {
                        Refusal::ChildNotFound(req.spi)
                    });
                }
                let taken = |spi: [u8; 4]| {
                    spi == self.child.esp.inbound_spi()
                        || self
                            .previous_child
                            .as_ref()
                            .is_some_and(|c| c.esp.inbound_spi() == spi)
                };
                let (reply, child) =
                    rekey::answer_child(&req, ctx, self.child.cipher, taken, &self.rng)?;
                let esp = EspSa::new(&child).map_err(|_| Refusal::TemporaryFailure)?;
                let entry = ChildEntry {
                    esp,
                    cipher: child.cipher,
                    retire_at: None,
                };
                Ok((reply, Effect::ChildRekeyed(Box::new(entry))))
            }
            Request::Ike(req) => {
                let (reply, sa) = rekey::answer_ike(&req, ctx, &self.rng)?;
                let entry = IkeEntry {
                    spi_i: sa.spi_i,
                    spi_r: sa.spi_r,
                    crypto: sa.crypto,
                    original_initiator: sa.role == Role::Initiator,
                    suite: sa.suite,
                    sk_d: sa.sk_d,
                    next_request_id: 0,
                    next_peer_request_id: 0,
                    last_response: None,
                    retire_at: None,
                    confirmed: false,
                };
                Ok((reply, Effect::IkeRekeyed(Box::new(entry))))
            }
        }
    }

    /// Applies what a sealed response changes; returns the reason the tunnel ends, if it
    /// does.
    fn apply(&mut self, effects: Vec<Effect>) -> Option<String> {
        let mut end = None;
        for effect in effects {
            match effect {
                Effect::End(why) => end = Some(why),
                Effect::ChildRekeyed(new) => {
                    // A rekey before the previous rekey's DELETE: the SA it replaced goes.
                    self.previous_child = Some(std::mem::replace(&mut self.child, *new));
                    self.outbound_on_previous = true;
                    self.counters.child_rekeys += 1;
                    tracing::debug!("gateway rekeyed the child SA");
                }
                Effect::IkeRekeyed(new) => {
                    let replaced = std::mem::replace(&mut self.ike, *new);
                    if let Some(older) = self.previous_ike.replace(replaced) {
                        self.retire_pending_on(older.spis());
                    }
                    self.counters.ike_rekeys += 1;
                    tracing::debug!("gateway rekeyed the IKE SA");
                }
                Effect::CurrentChildRejected => {
                    if let Some(previous) = self.previous_child.take() {
                        self.child = previous;
                        self.outbound_on_previous = false;
                        self.counters.rekeys_rolled_back += 1;
                        tracing::debug!("gateway deleted the new child SA; previous restored");
                    }
                }
                Effect::PreviousChildDeleted => {
                    self.outbound_on_previous = false;
                    if let Some(c) = &mut self.previous_child {
                        c.retire_at = Some(Instant::now() + RETIRED_SA_LINGER);
                    }
                }
                Effect::PreviousIkeDeleted => {
                    if let Some(previous) = &mut self.previous_ike {
                        previous.retire_at = Some(Instant::now() + RETIRED_SA_LINGER);
                        let spis = previous.spis();
                        self.retire_pending_on(spis);
                    }
                }
            }
        }
        end
    }

    fn inbound_response(&mut self, slot: Slot, h: &Header, msg: &[u8]) -> vpn_core::Result<()> {
        let entry = self.entry(slot);
        let matches = self.pending.as_ref().is_some_and(|p| {
            p.spis == entry.spis() && p.message_id == h.message_id && p.exchange == h.exchange
        });
        if !matches || entry.crypto.open(msg).is_err() {
            self.counters.ike_dropped += 1;
            return Ok(());
        }
        tracing::debug!(message_id = h.message_id, "liveness check answered");
        self.pending = None;
        self.last_rx = Instant::now();
        if slot == Slot::Current {
            self.ike.confirmed = true;
        }
        Ok(())
    }

    /// Makes the previous IKE SA current again, dropping the one a rekey created that the
    /// gateway never used.
    fn roll_back_ike(&mut self) {
        if let Some(previous) = self.previous_ike.take() {
            let rejected = std::mem::replace(&mut self.ike, previous);
            self.retire_pending_on(rejected.spis());
            self.counters.rekeys_rolled_back += 1;
            tracing::debug!("gateway went on with the old IKE SA; rekey rolled back");
        }
    }

    /// Seals `p` into `self.out` on the CHILD SA outbound traffic uses.
    fn seal_outbound(&mut self, p: &[u8]) -> Result<(), SealError> {
        let sa = match (&mut self.previous_child, self.outbound_on_previous) {
            (Some(c), true) => &mut c.esp,
            _ => &mut self.child.esp,
        };
        sa.seal(p, &mut self.out)
    }

    async fn outbound(&mut self, p: &[u8]) -> vpn_core::Result<()> {
        if !vpn_core::outbound_allowed(p, self.mtu, &self.routes) {
            self.dropped_out += 1;
            return Ok(());
        }
        self.seal_outbound(p)
            .map_err(|e| VpnError::TunnelLost(e.to_string()))?;
        check_io(
            self.ex.send_raw(&self.out).await,
            &mut self.counters.transient_io,
        )?;
        self.last_tx = Instant::now();
        Ok(())
    }

    /// Best-effort DELETE of the current IKE SA on the way out, so the gateway frees the
    /// SAs and the lease at once. Not retransmitted and not awaited. If our liveness
    /// request is still unanswered, the DELETE takes the next message id; a gateway that
    /// never got that request (window size 1) drops it, which only happens on a path
    /// already losing packets.
    fn notify_exit(&mut self) {
        let ike = &mut self.ike;
        send_delete_with(
            &self.ex,
            ike.header(exchange::INFORMATIONAL, false, ike.next_request_id),
            &mut ike.crypto,
            &mut ike.next_request_id,
        );
    }

    /// Flushes what the netstack already queued (typically RSTs), without waiting.
    fn flush_outbound(&mut self, from_netstack: &mut mpsc::Receiver<Bytes>) {
        while let Ok(p) = from_netstack.try_recv() {
            if vpn_core::outbound_allowed(&p, self.mtu, &self.routes)
                && self.seal_outbound(&p).is_ok()
            {
                let _ = self.ex.try_send_raw(&self.out);
            }
        }
    }
}

/// Whether a request deletes the IKE SA it arrives on.
fn deletes_ike(exchange: u8, payloads: &[Payload]) -> bool {
    exchange == exchange::INFORMATIONAL
        && payloads
            .iter()
            .any(|p| matches!(p, Payload::Delete(d) if d.protocol == protocol::IKE))
}

/// Seals and sends a DELETE of the IKE SA without waiting for space or an answer, as the
/// SA's original initiator.
pub(crate) fn send_delete(
    ex: &Exchanger,
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    crypto: &mut IkeSaCrypto,
    next_request_id: &mut u32,
) {
    let header = Header {
        spi_i,
        spi_r,
        exchange: exchange::INFORMATIONAL,
        flags: flags::INITIATOR,
        message_id: *next_request_id,
    };
    send_delete_with(ex, header, crypto, next_request_id);
}

/// Seals and sends a DELETE of the IKE SA under `header`, without waiting.
fn send_delete_with(
    ex: &Exchanger,
    header: Header,
    crypto: &mut IkeSaCrypto,
    next_request_id: &mut u32,
) {
    let delete = [Payload::Delete(Delete {
        protocol: protocol::IKE,
        spis: Vec::new(),
    })];
    match crypto.seal(&header, &delete) {
        Ok(msg) => {
            *next_request_id = next_request_id.wrapping_add(1);
            if let Err(e) = ex.try_send(&msg) {
                tracing::debug!(error = %e, "DELETE on exit not sent");
            }
        }
        Err(e) => tracing::debug!(error = %e, "DELETE on exit not sealed"),
    }
}

/// Runs the tunnel until cancellation, the netstack closing its channel, the gateway
/// deleting the SA in use, or a failed liveness check.
pub(crate) async fn run(params: DriverParams) -> vpn_core::Result<()> {
    let DriverParams {
        exchanger,
        ike,
        esp,
        packets,
        routes,
        local,
        mtu,
        dpd_interval,
        events,
        cancel,
    } = params;
    let EnginePackets {
        to_netstack,
        mut from_netstack,
    } = packets;
    let now = Instant::now();
    let mut st = State {
        ex: exchanger,
        ike: IkeEntry {
            spi_i: ike.spi_i,
            spi_r: ike.spi_r,
            crypto: ike.crypto,
            original_initiator: ike.original_initiator,
            suite: ike.suite,
            sk_d: ike.sk_d,
            next_request_id: ike.next_request_id,
            next_peer_request_id: ike.next_peer_request_id,
            last_response: None,
            retire_at: None,
            confirmed: true,
        },
        previous_ike: None,
        child: ChildEntry {
            esp,
            cipher: ike.child.cipher,
            retire_at: None,
        },
        previous_child: None,
        outbound_on_previous: false,
        compat: ike.compat,
        rng: SystemRandom::new(),
        pending: None,
        to_netstack,
        routes,
        local,
        mtu,
        dpd_interval,
        last_tx: now,
        last_rx: now,
        next_report: now + REPORT_INTERVAL,
        dropped_in: 0,
        dropped_out: 0,
        esp_confirmed: false,
        counters: Counters::default(),
        out: Vec::with_capacity(BUF_SIZE),
    };
    let mut inb = vec![0u8; BUF_SIZE];
    let result = loop {
        if Instant::now() >= st.deadline()
            && let Err(e) = st.timers(&events).await
        {
            break Err(e);
        }
        let deadline = st.deadline();
        let step = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                st.flush_outbound(&mut from_netstack);
                st.notify_exit();
                break Ok(());
            }
            _ = tokio::time::sleep_until(deadline) => st.timers(&events).await,
            r = st.ex.recv_raw(&mut inb) => match check_io(r, &mut st.counters.transient_io) {
                Ok(Some(n)) => st.inbound(&inb[..n]).await,
                Ok(None) => Ok(()),
                Err(e) => Err(e),
            },
            p = from_netstack.recv() => match p {
                Some(p) => st.outbound(&p).await,
                None => {
                    // The session retires its netstack before cancelling the tunnel.
                    st.notify_exit();
                    break Ok(());
                }
            },
        };
        if let Err(e) = step {
            break Err(e);
        }
    };
    // Every other error exit (child SA deleted, sequence numbers exhausted, socket
    // failure) leaves the IKE SA and the lease on the gateway unless we delete them.
    if let Err(e) = &result {
        let gateway_gone = matches!(e, VpnError::TunnelLost(why)
            if why == GATEWAY_DELETED_IKE_SA || why.starts_with(LIVENESS_FAILED));
        if !gateway_gone {
            st.notify_exit();
        }
    }
    tracing::debug!(
        counters = ?st.counters,
        esp_confirmed = st.esp_confirmed,
        ok = result.is_ok(),
        "ipsec driver stopped"
    );
    result
}

#[cfg(test)]
mod tests;

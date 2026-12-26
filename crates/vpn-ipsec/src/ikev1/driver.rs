//! Runs an established IKEv1 transport tunnel: the ESP data path of the L2TP UDP flow, and
//! the upkeep of its SAs.
//!
//! - A quick mode replaces the ESP SA pair before it expires, ours or the gateway's; the
//!   newest pair seals, and every older one still opens until its own lifetime ends.
//! - A new main mode replaces the ISAKMP SA before it expires, and at once when the gateway
//!   deletes it. ESP SAs outlive the ISAKMP SA that made them.
//! - After `dpd_interval` without authenticated traffic the client asks `R-U-THERE`, when
//!   the gateway announced dead peer detection. Without it only the L2TP Hello of the
//!   session above notices a dead gateway.
//! - Our requests are retransmitted on [`LIVENESS_WAITS`]; an unanswered one ends the
//!   tunnel. Every exit tells the gateway to delete the SAs, best effort.

use std::collections::VecDeque;
use std::time::Duration;

use bytes::Bytes;
use ring::rand::SystemRandom;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpn_core::{Direction, EnginePackets, SessionEvent, VpnError};

use super::phase1::{IsakmpSa, MainMode, Parties, Step, decode_notify, isakmp_lifetime, notify};
use super::phase2::{Accepted, Agreement, Answer, Flow, Offer, refusal};
use super::wire::{self, exchange, payload};
use super::{Established, PROTO_ESP, Repeatable};
use crate::driver::{
    BUF_SIZE, CHILD_PACKET_LIMIT, KEEPALIVE, KEEPALIVE_INTERVAL, LIVENESS_WAITS, MIN_REKEY_RETRY,
    REPORT_INTERVAL, RETIRED_SA_LINGER, check_io,
};
use crate::esp::transport::{Checksum, open_udp, seal_udp};
use crate::esp::{EspInbound, EspSa};
use crate::exchange::{Exchanger, NON_ESP_MARKER};
use crate::handshake::random;

/// No SA is replaced sooner than this, whatever lifetime a gateway announces, so a tiny one
/// cannot make the client negotiate in a tight loop.
const MIN_LIFETIME: Duration = Duration::from_secs(60);
/// A gateway may name any number of seconds, more than the clock can hold.
const MAX_LIFETIME: Duration = Duration::from_secs(365 * 86_400);
/// SAs kept at most, of each kind; the oldest goes first.
const MAX_SAS: usize = 4;
/// Message ids remembered per ISAKMP SA. A gateway that probes every few seconds uses fewer
/// within the SA's longest lifetime.
const MAX_SEEN: usize = 4096;

/// Everything [`run`] needs besides the established SAs.
pub(crate) struct Params {
    pub(crate) exchanger: Exchanger,
    pub(crate) packets: EnginePackets,
    /// Bounds an L2TP message with its IPv4 and UDP headers.
    pub(crate) mtu: usize,
    pub(crate) dpd_interval: Duration,
    pub(crate) events: mpsc::Sender<SessionEvent>,
    pub(crate) cancel: CancellationToken,
}

/// When an SA is replaced and when it ends.
#[derive(Debug, Clone, Copy)]
struct Schedule {
    renew_at: Instant,
    expire_at: Instant,
}

impl Schedule {
    /// Replacement at 85 to 90 % of `lifetime`, which began at `since`.
    fn new(since: Instant, lifetime: Duration, rng: &SystemRandom) -> Self {
        let lifetime = lifetime.clamp(MIN_LIFETIME, MAX_LIFETIME);
        let jitter = random::<1>(rng).map_or(0, |[b]| u32::from(b));
        Self {
            renew_at: since + lifetime / 100 * 85 + lifetime / 20 * jitter / 255,
            expire_at: since + lifetime,
        }
    }

    /// Tries a refused replacement again at half the time left.
    fn retry(&mut self, now: Instant) {
        let left = self.expire_at.saturating_duration_since(now);
        self.renew_at = now + (left / 2).max(MIN_REKEY_RETRY);
    }
}

struct Phase1 {
    sa: IsakmpSa,
    schedule: Schedule,
    /// Message ids of the authentic exchanges either side started, oldest first. IKEv1 has
    /// no other replay protection: the hash of an old message stays valid as long as the
    /// SA. Nor does it tell the directions apart, so a message of ours that is sent back to
    /// us would pass for the gateway's.
    seen: VecDeque<u32>,
}

impl Phase1 {
    fn new(sa: IsakmpSa, schedule: Schedule) -> Self {
        Self {
            sa,
            schedule,
            seen: VecDeque::new(),
        }
    }

    /// Records the message id of an authentic message; false when it was used before.
    fn is_fresh(&mut self, message_id: u32) -> bool {
        if self.seen.contains(&message_id) {
            return false;
        }
        if self.seen.len() == MAX_SEEN {
            self.seen.pop_front();
        }
        self.seen.push_back(message_id);
        true
    }

    /// Seals an INFORMATIONAL message of ours.
    fn informational(
        &mut self,
        payload: wire::Raw,
        rng: &SystemRandom,
    ) -> vpn_core::Result<Vec<u8>> {
        let (message_id, message) = self.sa.informational(payload, rng)?;
        self.is_fresh(message_id);
        Ok(message)
    }
}

struct Child {
    esp: EspSa,
    schedule: Schedule,
}

/// A request of ours that waits for an answer.
struct Retry {
    attempt: usize,
    resend_at: Instant,
}

impl Retry {
    fn new() -> Self {
        Self {
            attempt: 0,
            resend_at: Instant::now() + LIVENESS_WAITS[0],
        }
    }

    /// Moves on to the next transmission; fails when the last one went unanswered.
    fn next(&mut self, what: &str) -> vpn_core::Result<()> {
        self.attempt += 1;
        let Some(wait) = LIVENESS_WAITS.get(self.attempt) else {
            let waited: Duration = LIVENESS_WAITS.iter().sum();
            return Err(VpnError::TunnelLost(format!(
                "gateway did not answer the {what} within {}s",
                waited.as_secs()
            )));
        };
        self.resend_at = Instant::now() + *wait;
        Ok(())
    }
}

/// An unanswered liveness check: every sequence number sent since the first.
struct Liveness {
    first: u32,
    retry: Retry,
}

struct State {
    ex: Exchanger,
    parties: Parties,
    flow: Flow,
    rng: SystemRandom,
    /// Newest first, never empty.
    phase1: Vec<Phase1>,
    /// Newest first, never empty.
    children: Vec<Child>,
    main: Option<(MainMode, Retry)>,
    quick: Option<(Offer, Retry)>,
    last: Repeatable,
    /// Repeats the reply in `last` until ESP arrives on the newest SA pair. The gateway has
    /// no use for the pair before that message, and may wait long before it asks again.
    unconfirmed: Option<Retry>,
    /// The gateway's quick mode and the request it answers. Our answer is repeated until
    /// the confirmation comes: a gateway that sent one already uses the new SA pair, and
    /// sends it again only when asked.
    accepted: Option<(Accepted, Vec<u8>, Retry)>,
    /// The gateway's last quick mode we refused, and the refusal.
    refused: Option<Repeatable>,
    liveness: Option<Liveness>,
    next_sequence: u32,
    to_netstack: mpsc::Sender<Bytes>,
    mtu: usize,
    dpd_interval: Duration,
    last_tx: Instant,
    last_rx: Instant,
    next_report: Instant,
    dropped: [u64; 2],
    transient_io: u64,
    out: Vec<u8>,
}

const IN: usize = 0;
const OUT: usize = 1;

fn lost(why: impl Into<String>) -> VpnError {
    VpnError::TunnelLost(why.into())
}

impl State {
    fn sa(&self) -> &IsakmpSa {
        &self.phase1[0].sa
    }

    async fn send(&mut self, message: &[u8]) -> vpn_core::Result<()> {
        self.last_tx = Instant::now();
        check_io(self.ex.send(message).await, &mut self.transient_io).map(drop)
    }

    async fn informational(&mut self, payload: wire::Raw) -> vpn_core::Result<()> {
        self.informational_on(0, payload).await
    }

    async fn informational_on(&mut self, at: usize, payload: wire::Raw) -> vpn_core::Result<()> {
        let message = self.phase1[at].informational(payload, &self.rng)?;
        self.send(&message).await
    }

    /// The next time [`timers`](Self::timers) has something to do.
    fn deadline(&self) -> Instant {
        let mut at = self.last_tx + KEEPALIVE_INTERVAL;
        let mut consider = |t: Instant| at = at.min(t);
        consider(self.next_report);
        // While its replacement is negotiated, that exchange alone decides when to give up.
        let replaced = usize::from(self.main.is_some());
        for p in &self.phase1[replaced..] {
            consider(p.schedule.expire_at);
        }
        for c in &self.children {
            consider(c.schedule.expire_at);
        }
        if let Some((_, retry)) = &self.main {
            consider(retry.resend_at);
        }
        if let Some((_, retry)) = &self.quick {
            consider(retry.resend_at);
        }
        if let Some((_, _, retry)) = &self.accepted {
            consider(retry.resend_at);
        }
        if let Some(retry) = &self.unconfirmed {
            consider(retry.resend_at);
        }
        if self.main.is_none() && self.quick.is_none() {
            consider(self.phase1[0].schedule.renew_at);
            consider(self.children[0].schedule.renew_at);
        }
        match &self.liveness {
            Some(l) => consider(l.retry.resend_at),
            None if self.may_probe() => consider(self.last_rx + self.dpd_interval),
            None => {}
        }
        at
    }

    /// Whether a silent gateway should be asked for a sign of life: it answers such
    /// requests, and no other request of ours is already waiting.
    fn may_probe(&self) -> bool {
        self.sa().dpd && self.main.is_none() && self.quick.is_none()
    }

    async fn timers(&mut self, events: &mpsc::Sender<SessionEvent>) -> vpn_core::Result<()> {
        let now = Instant::now();
        if now >= self.children[0].schedule.expire_at {
            return Err(lost("child SA expired without a successful rekey"));
        }
        if now >= self.phase1[0].schedule.expire_at && self.main.is_none() {
            return Err(lost("ISAKMP SA expired without a successful replacement"));
        }
        self.children.retain(|c| now < c.schedule.expire_at);
        let current = self.phase1.remove(0);
        self.phase1.retain(|p| now < p.schedule.expire_at);
        self.phase1.insert(0, current);
        if let Some(retry) = &mut self.unconfirmed
            && now >= retry.resend_at
        {
            if retry.next("quick mode").is_ok() {
                let reply = self.last.reply.clone();
                self.send(&reply).await?;
            } else {
                self.unconfirmed = None;
            }
        }
        if let Some((accepted, _, retry)) = &mut self.accepted
            && now >= retry.resend_at
        {
            if retry.next("quick mode answer").is_ok() {
                let reply = accepted.reply.clone();
                self.send(&reply).await?;
            } else {
                self.accepted = None;
            }
        }
        if let Some((mode, retry)) = &mut self.main
            && now >= retry.resend_at
        {
            match retry.next("main mode") {
                Ok(()) => {
                    let request = mode.request().to_vec();
                    self.send(&request).await?;
                }
                // Anyone on the path can stall main mode with a forged answer. Dead peer
                // detection, back on now, tells a stalled exchange from a dead gateway.
                Err(e) if self.sa().dpd => self.main_mode_failed(&e.to_string()),
                Err(e) => return Err(e),
            }
        }
        if let Some((offer, retry)) = &mut self.quick
            && now >= retry.resend_at
        {
            retry.next("quick mode")?;
            let request = offer.request().to_vec();
            self.send(&request).await?;
        }
        if self.main.is_none() && self.quick.is_none() {
            if now >= self.phase1[0].schedule.renew_at {
                self.start_main_mode().await?;
            } else if now >= self.children[0].schedule.renew_at {
                self.start_quick_mode().await?;
            }
        }
        let silent = self.may_probe() && now >= self.last_rx + self.dpd_interval;
        match &mut self.liveness {
            Some(l) if now >= l.retry.resend_at => {
                l.retry.next("liveness check")?;
                self.probe().await?;
            }
            None if silent => {
                self.liveness = Some(Liveness {
                    first: self.next_sequence,
                    retry: Retry::new(),
                });
                self.probe().await?;
            }
            _ => {}
        }
        if now >= self.last_tx + KEEPALIVE_INTERVAL {
            check_io(self.ex.send_raw(&KEEPALIVE).await, &mut self.transient_io)?;
            self.last_tx = now;
        }
        if now >= self.next_report {
            for (at, direction) in [(IN, Direction::Inbound), (OUT, Direction::Outbound)] {
                let count = std::mem::take(&mut self.dropped[at]);
                if count > 0 {
                    let _ = events.try_send(SessionEvent::PacketsDropped { direction, count });
                }
            }
            self.next_report = now + REPORT_INTERVAL;
        }
        Ok(())
    }

    async fn probe(&mut self) -> vpn_core::Result<()> {
        let sequence = self.next_sequence;
        self.next_sequence = sequence.wrapping_add(1);
        let request = self.sa().notify(notify::R_U_THERE, &sequence.to_be_bytes());
        self.informational(request).await
    }

    async fn start_main_mode(&mut self) -> vpn_core::Result<()> {
        tracing::debug!("replacing the ISAKMP SA");
        // Its answer would arrive on the SA being replaced; the new one starts afresh.
        self.quick = None;
        self.liveness = None;
        let mode = MainMode::new(self.parties.clone(), &self.rng)?;
        let request = mode.request().to_vec();
        self.main = Some((mode, Retry::new()));
        self.send(&request).await
    }

    /// The current ISAKMP SA stays in use, and another main mode follows while it lasts.
    fn main_mode_failed(&mut self, why: &str) {
        tracing::debug!(why, "the ISAKMP SA was not replaced");
        self.main = None;
        self.phase1[0].schedule.retry(Instant::now());
    }

    async fn start_quick_mode(&mut self) -> vpn_core::Result<()> {
        tracing::debug!("rekeying the child SA");
        self.liveness = None;
        let offer = Offer::new(self.sa(), self.flow, self.parties.lifetimes.esp, &self.rng)?;
        let request = offer.request().to_vec();
        self.phase1[0].is_fresh(offer.message_id);
        self.quick = Some((offer, Retry::new()));
        self.send(&request).await
    }

    /// Puts a new SA pair in front: it seals from now on, the older ones only open.
    fn install(&mut self, agreement: &Agreement) -> vpn_core::Result<()> {
        let esp =
            EspSa::new(&agreement.child).map_err(|e| VpnError::Engine(format!("esp keys: {e}")))?;
        self.children[0].schedule.expire_at += RETIRED_SA_LINGER;
        self.children.insert(
            0,
            Child {
                esp,
                schedule: Schedule::new(Instant::now(), agreement.lifetime, &self.rng),
            },
        );
        self.children.truncate(MAX_SAS);
        tracing::debug!("new child SA installed");
        Ok(())
    }

    async fn inbound(&mut self, datagram: &[u8]) -> vpn_core::Result<()> {
        if let Some(message) = datagram.strip_prefix(&NON_ESP_MARKER) {
            return self.on_isakmp(message).await;
        }
        let Some(spi) = datagram.first_chunk::<4>() else {
            return Ok(());
        };
        let Some(child) = self
            .children
            .iter_mut()
            .find(|c| c.esp.inbound_spi() == *spi)
        else {
            self.dropped[IN] += 1;
            return Ok(());
        };
        let checksum = if self.flow.nat.any() {
            Checksum::Ignored
        } else {
            Checksum::ZeroAllowed
        };
        let now = Instant::now();
        let Flow { local, remote, .. } = self.flow;
        let opened = open_udp(
            &mut child.esp,
            local,
            remote,
            datagram,
            now.into_std(),
            checksum,
        );
        if matches!(opened, Ok(Some(_))) && self.children[0].esp.inbound_spi() == *spi {
            self.unconfirmed = None;
        }
        match opened {
            Ok(Some(EspInbound::Packet(p))) => {
                self.alive(now);
                if self.to_netstack.try_send(Bytes::from(p)).is_err() {
                    self.dropped[IN] += 1;
                }
            }
            Ok(Some(EspInbound::Dummy)) => self.alive(now),
            // Authentic UDP that is not our flow, or a packet that is not authentic.
            Ok(None) | Err(_) => self.dropped[IN] += 1,
        }
        Ok(())
    }

    fn alive(&mut self, now: Instant) {
        self.last_rx = now;
        self.liveness = None;
    }

    async fn on_isakmp(&mut self, message: &[u8]) -> vpn_core::Result<()> {
        let Ok((header, first, body)) = wire::decode(message) else {
            return Ok(());
        };
        if self.main.as_ref().is_some_and(|(m, _)| m.owns(&header)) {
            return self.on_main_mode(message).await;
        }
        let Some(at) = self.phase1.iter().position(|p| p.sa.owns(&header)) else {
            return Ok(());
        };
        if !header.encrypted {
            return Ok(());
        }
        match header.exchange {
            exchange::QUICK => self.on_quick_mode(at, header.message_id, first, body).await,
            exchange::INFORMATIONAL => {
                let phase1 = &mut self.phase1[at];
                match phase1.sa.open_informational(&header, first, body) {
                    Some(payloads) if phase1.is_fresh(header.message_id) => {
                        self.on_informational(at, &payloads).await
                    }
                    _ => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }

    async fn on_main_mode(&mut self, message: &[u8]) -> vpn_core::Result<()> {
        let Some((mode, retry)) = &mut self.main else {
            return Ok(());
        };
        match mode.on_message(message, &self.rng) {
            Step::Ignore(why) => {
                if let Some(why) = why {
                    tracing::debug!(%why, "main mode message ignored");
                }
                Ok(())
            }
            Step::Send => {
                *retry = Retry::new();
                let request = mode.request().to_vec();
                self.send(&request).await
            }
            // The gateway proved the key, and is another one than configured.
            Step::Failed(e @ VpnError::Rejected(_)) => {
                Err(lost(format!("replacing the ISAKMP SA: {e}")))
            }
            // Nothing authentic said so: the current SAs are as good as before.
            Step::Failed(e) => {
                self.main_mode_failed(&e.to_string());
                Ok(())
            }
            Step::Done(sa) => {
                // `sa.nat` is ignored: detection is not authenticated, so a difference may be
                // forged, and `flow.nat` stays as first negotiated. The SA itself is
                // authentic, and deleting it could take the gateway's ESP SAs with it.
                self.main = None;
                let now = Instant::now();
                self.alive(now);
                let schedule = Schedule::new(now, sa.lifetime, &self.rng);
                self.phase1.insert(0, Phase1::new(*sa, schedule));
                self.phase1.truncate(MAX_SAS);
                tracing::debug!("ISAKMP SA replaced");
                Ok(())
            }
        }
    }

    async fn on_quick_mode(
        &mut self,
        at: usize,
        message_id: u32,
        first: u8,
        body: &[u8],
    ) -> vpn_core::Result<()> {
        let sa = &self.phase1[at].sa;
        if let Some((offer, _)) = &self.quick
            && offer.message_id == message_id
        {
            match offer.on_message(sa, first, body) {
                Answer::Ignore(why) => tracing::debug!(why, "quick mode message ignored"),
                Answer::Refused(why) => self.declined(&why),
                Answer::Done(agreement, reply) => {
                    self.quick = None;
                    self.alive(Instant::now());
                    self.send(&reply).await?;
                    self.last = Repeatable {
                        message_id,
                        answer: body.to_vec(),
                        reply,
                    };
                    self.install(&agreement)?;
                    self.unconfirmed = Some(Retry::new());
                }
            }
            return Ok(());
        }
        if message_id == self.last.message_id {
            if body == self.last.answer {
                let reply = self.last.reply.clone();
                self.send(&reply).await?;
            }
            return Ok(());
        }
        if let Some((accepted, request, _)) = &self.accepted
            && accepted.message_id == message_id
        {
            if body == request {
                let reply = accepted.reply.clone();
                self.send(&reply).await?;
            } else if accepted.confirmed_by(sa, first, body)
                && let Some((accepted, _, _)) = self.accepted.take()
            {
                self.alive(Instant::now());
                self.install(&accepted.agreement)?;
                self.unconfirmed = None;
            }
            return Ok(());
        }
        if let Some(refused) = &self.refused
            && refused.message_id == message_id
            && refused.answer == body
        {
            let reply = refused.reply.clone();
            return self.send(&reply).await;
        }
        let answer = Accepted::new(sa, self.flow, message_id, (first, body), &self.rng)?;
        if answer.is_some() && !self.phase1[at].is_fresh(message_id) {
            tracing::debug!("a repeated quick mode was ignored");
            return Ok(());
        }
        match answer {
            None => Ok(()),
            Some(Err(refusal)) => {
                let reply = self.phase1[at].informational(refusal, &self.rng)?;
                self.refused = Some(Repeatable {
                    message_id,
                    answer: body.to_vec(),
                    reply: reply.clone(),
                });
                self.send(&reply).await
            }
            Some(Ok(accepted)) => {
                let reply = accepted.reply.clone();
                self.accepted = Some((accepted, body.to_vec(), Retry::new()));
                self.send(&reply).await
            }
        }
    }

    /// The gateway refused our quick mode; the current SA pair still carries traffic.
    fn declined(&mut self, why: &str) {
        tracing::debug!(why, "gateway declined the child SA rekey");
        self.quick = None;
        self.children[0].schedule.retry(Instant::now());
    }

    async fn on_informational(
        &mut self,
        at: usize,
        payloads: &[wire::Raw],
    ) -> vpn_core::Result<()> {
        let now = Instant::now();
        self.last_rx = now;
        if let Some(lifetime) = isakmp_lifetime(payloads) {
            let shorter = Schedule::new(now, lifetime, &self.rng);
            let schedule = &mut self.phase1[at].schedule;
            if shorter.expire_at < schedule.expire_at {
                *schedule = shorter;
            }
        }
        if self.quick.is_some()
            && let Some(why) = refusal(payloads)
        {
            self.declined(&why);
        }
        for (_, kind, data) in wire::all(payloads, payload::NOTIFY).filter_map(decode_notify) {
            match (kind, <[u8; 4]>::try_from(data)) {
                (notify::R_U_THERE, Ok(sequence)) => {
                    let ack = self.phase1[at].sa.notify(notify::R_U_THERE_ACK, &sequence);
                    self.informational_on(at, ack).await?;
                }
                (notify::R_U_THERE_ACK, Ok(sequence)) => {
                    let sequence = u32::from_be_bytes(sequence);
                    let sent = |l: &Liveness| {
                        sequence.wrapping_sub(l.first) < self.next_sequence.wrapping_sub(l.first)
                    };
                    if self.liveness.as_ref().is_some_and(sent) {
                        self.liveness = None;
                    }
                }
                _ => {}
            }
        }
        for delete in wire::all(payloads, payload::DELETE) {
            self.on_delete(at, delete)?;
        }
        Ok(())
    }

    fn on_delete(&mut self, at: usize, delete: &[u8]) -> vpn_core::Result<()> {
        let now = Instant::now();
        for spi in IsakmpSa::deleted(PROTO_ESP, delete).unwrap_or_default() {
            // The gateway names its inbound SA, the one we seal for.
            let Some(i) = self
                .children
                .iter()
                .position(|c| c.esp.outbound_spi() == *spi)
            else {
                continue;
            };
            if i == 0 && self.children.len() == 1 {
                return Err(lost("gateway deleted the child SA"));
            }
            if i == 0 {
                // An older pair is still up: go back to it and agree on a new one now.
                self.children.remove(0);
                self.children[0].schedule.renew_at = now;
            } else {
                let expire_at = &mut self.children[i].schedule.expire_at;
                *expire_at = (*expire_at).min(now + RETIRED_SA_LINGER);
            }
        }
        if self
            .phase1
            .get(at)
            .is_some_and(|p| p.sa.is_deleted_by(delete))
        {
            if at == 0 {
                // Its keys stay readable while the replacement is negotiated, and no longer:
                // the gateway does not answer on it any more.
                self.quick = None;
                let schedule = &mut self.phase1[0].schedule;
                schedule.renew_at = now;
                schedule.expire_at = schedule.expire_at.min(now + RETIRED_SA_LINGER);
            } else {
                self.phase1.remove(at);
            }
        }
        Ok(())
    }

    async fn outbound(&mut self, payload: &[u8]) -> vpn_core::Result<()> {
        if payload.len() + 28 > self.mtu {
            self.dropped[OUT] += 1;
            return Ok(());
        }
        let Flow { local, remote, nat } = self.flow;
        let child = &mut self.children[0];
        seal_udp(
            &mut child.esp,
            local,
            remote,
            !nat.any(),
            payload,
            &mut self.out,
        )
        .map_err(|e| lost(format!("cannot protect a packet: {e:?}")))?;
        if child.esp.sealed() == CHILD_PACKET_LIMIT {
            child.schedule.renew_at = Instant::now();
        }
        self.last_tx = Instant::now();
        let sent = self.ex.send_raw(&self.out).await;
        check_io(sent, &mut self.transient_io).map(drop)
    }

    /// Deletes every SA pair and then the ISAKMP SA, without waiting for anything.
    fn say_goodbye(&self) {
        let sa = self.sa();
        let children = self.children.iter().map(|c| Some(c.esp.inbound_spi()));
        for spi in children.chain([None]) {
            if let Ok((_, message)) = sa.informational(sa.delete(spi), &self.rng) {
                let _ = self.ex.try_send(&message);
            }
        }
    }
}

/// Runs the tunnel until the netstack side closes, `cancel` fires or the tunnel is lost.
pub(crate) async fn run(established: Established, params: Params) -> vpn_core::Result<()> {
    let Established {
        sa,
        since,
        agreement,
        parties,
        flow,
        last,
    } = established;
    let Params {
        exchanger,
        packets,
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
    let rng = SystemRandom::new();
    let esp =
        EspSa::new(&agreement.child).map_err(|e| VpnError::Engine(format!("esp keys: {e}")))?;
    let schedule = Schedule::new(since, sa.lifetime, &rng);
    let mut phase1 = Phase1::new(sa, schedule);
    phase1.is_fresh(last.message_id);
    let mut st = State {
        ex: exchanger,
        parties,
        flow,
        phase1: vec![phase1],
        children: vec![Child {
            esp,
            schedule: Schedule::new(now, agreement.lifetime, &rng),
        }],
        main: None,
        quick: None,
        last,
        unconfirmed: Some(Retry::new()),
        accepted: None,
        refused: None,
        liveness: None,
        // RFC 3706 §7: random, and small enough never to wrap.
        next_sequence: u32::from_be_bytes(random::<4>(&rng)?) >> 1,
        rng,
        to_netstack,
        mtu,
        dpd_interval,
        last_tx: now,
        last_rx: now,
        next_report: now + REPORT_INTERVAL,
        dropped: [0; 2],
        transient_io: 0,
        out: Vec::with_capacity(BUF_SIZE),
    };
    let mut inb = vec![0u8; BUF_SIZE];
    let result = loop {
        let deadline = st.deadline();
        let step = tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            _ = tokio::time::sleep_until(deadline) => st.timers(&events).await,
            r = st.ex.recv_raw(&mut inb) => match check_io(r, &mut st.transient_io) {
                Ok(Some(n)) => st.inbound(&inb[..n]).await,
                Ok(None) => Ok(()),
                Err(e) => Err(e),
            },
            p = from_netstack.recv() => match p {
                Some(p) => st.outbound(&p).await,
                None => break Ok(()),
            },
        };
        if let Err(e) = step {
            break Err(e);
        }
    };
    st.say_goodbye();
    result
}

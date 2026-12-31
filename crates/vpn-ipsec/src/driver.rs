//! Steady-state loop of an established IPsec tunnel.
//!
//! One task owns the UDP socket (through the [`Exchanger`]) and a small SA table: the
//! current IKE SA and CHILD SA, the previous one of each while a rekey retires it, and
//! the redundant one of each after a rekey collision until it is deleted. Datagrams are
//! told apart by their first bytes: the non-ESP marker for IKE (routed to an IKE SA by
//! its SPIs), `0xFF` for a NAT keepalive, one of our inbound SPIs for ESP. A single
//! deadline covers the liveness check, our rekeys, request retransmissions, NAT
//! keepalives, drop reports, SA expiry, the gateway's authentication lifetime and the
//! end of retired SAs; it is checked before every `select!` so a busy packet arm cannot
//! starve the timers. Channel sends never wait: a full channel drops the packet and the
//! drop is counted.
//!
//! The client answers the rekeys the gateway starts (RFC 7296 §1.3, §2.8):
//! - CHILD SA: the new inbound SA is installed before the response leaves. Outbound
//!   traffic stays on the old SA until the gateway deletes it, the first authenticated
//!   packet arrives on the new one, or the old SA reaches its expiry or
//!   [`CHILD_PACKET_LIMIT`]; the gateway holds the new SA since it got our response, so
//!   no SA seals past its limits. The old inbound SA is kept for [`RETIRED_SA_LINGER`]
//!   after its DELETE, for packets in flight.
//! - IKE SA: the response goes out on the old SA, the new SA starts at message id 0 in
//!   both directions with the gateway as its original initiator, and the CHILD SA moves to
//!   it. The old SA answers until the gateway deletes it.
//! - A rekey the gateway abandons after our response is rolled back: a DELETE of the
//!   CHILD SA its rekey created while the old one stands, or a request other than its DELETE on the old IKE
//!   SA before the gateway has used the new one, makes the old SA current again.
//!
//! It also rekeys on its own, on fixed lifetimes ([`Lifetimes`]): the CHILD SA after
//! 72 min ± 3 min or [`CHILD_PACKET_LIMIT`] outbound packets, the IKE SA after
//! 4.5 h ± 10 min. A strongSwan gateway with default settings rekeys before either.
//! - CHILD SA: two proposals, the IKE SA's group with a key exchange and none, so PFS and
//!   non-PFS gateways both accept. On the response we send on the new SA at once and
//!   delete the old one, which still receives for [`RETIRED_SA_LINGER`]. A gateway DELETE
//!   of the new SA ends the tunnel: the old one is already being deleted.
//! - IKE SA: a new SPI and a key exchange; we stay the original initiator of the new SA,
//!   the CHILD SA moves to it, and the old SA is deleted with its last request.
//! - One request is outstanding at a time (window size 1): the liveness check waits while
//!   a rekey is outstanding, and the gateway's requests are still answered (§2.3).
//! - A declined rekey keeps the SA and retries at half the time left before the SA
//!   expires; `INVALID_KE_PAYLOAD` rebuilds the request once, at once, in the named
//!   group. An SA that reaches its expiry or [`EspSa`]'s sequence limit without a
//!   successor ends the tunnel, as does a request the gateway never answers.
//! - When both sides rekey the same SA at once, each answers the other; the new SA whose
//!   exchange holds the lowest of the four nonces is redundant and the side that created
//!   it deletes it (§2.8.1).
//!
//! A gateway `AUTH_LIFETIME` ends the tunnel at 90 % of that time, with the reason
//! [`REAUTHENTICATION_DUE`], so the session reconnects with a fresh authentication before
//! the gateway deletes the IKE SA.
//!
//! A refused gateway rekey leaves every SA in place; the tunnel ends only when the gateway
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
use crate::handshake::{IkeSa, parse_auth_lifetime, random};
use crate::keys::{Role, Secret};
use crate::proposal::{Cipher, IkeSuite};
use crate::rekey::{self, Declined, Refusal, Request};
use crate::sk::IkeSaCrypto;
use crate::wire::{Delete, Header, Payload, TrafficSelector, exchange, flags, notify, protocol};

/// Interval of drop reports.
pub(crate) const REPORT_INTERVAL: Duration = Duration::from_secs(1);
/// A NAT keepalive goes out after this long without outbound traffic (RFC 3948 §2.3).
pub(crate) const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
/// A NAT keepalive datagram.
pub(crate) const KEEPALIVE: [u8; 1] = [0xff];
/// Waits between sends of our requests: each is sent once and retransmitted after each
/// wait but the last; the gateway is lost when the last wait ends unanswered.
pub(crate) const LIVENESS_WAITS: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
];
/// How long an SA the gateway deleted after a rekey still receives: for ESP packets in
/// flight, and for a retransmitted DELETE of an old IKE SA. strongSwan's own value is
/// `delete_rekeyed_delay`, 5 s.
pub(crate) const RETIRED_SA_LINGER: Duration = Duration::from_secs(5);
/// Our CHILD SA rekey time, before jitter. Above strongSwan's default (54 to 60 min), so a
/// default gateway rekeys first and collisions stay rare.
const CHILD_LIFETIME: Duration = Duration::from_secs(72 * 60);
const CHILD_JITTER: Duration = Duration::from_secs(3 * 60);
/// Our IKE SA rekey time, before jitter; strongSwan's default is 3 h 36 min to 4 h.
const IKE_LIFETIME: Duration = Duration::from_secs(270 * 60);
const IKE_JITTER: Duration = Duration::from_secs(10 * 60);
/// Outbound packets after which the CHILD SA is rekeyed, half of the 32-bit sequence
/// space [`EspSa`] stops at.
pub(crate) const CHILD_PACKET_LIMIT: u64 = 1 << 31;
/// Shortest wait before a declined rekey is tried again.
pub(crate) const MIN_REKEY_RETRY: Duration = Duration::from_secs(2);
/// Exit reason when the gateway's authentication lifetime is nearly over.
pub(crate) const REAUTHENTICATION_DUE: &str = "gateway authentication lifetime";
/// The earliest a gateway authentication lifetime ends the tunnel, so a tiny or zero
/// lifetime cannot make the session reconnect in a tight loop.
pub(crate) const MIN_REAUTHENTICATION: Duration = Duration::from_secs(60);
/// Stands in for a time later than the clock can hold.
const FAR_FUTURE: Duration = Duration::from_secs(30 * 365 * 86_400);
/// Exit reason when the gateway answered our IKE SA rekey with a response we cannot use;
/// the gateway deletes the old IKE SA anyway, so the tunnel cannot go on.
pub(crate) const IKE_REKEY_REJECTED: &str = "gateway IKE rekey response rejected";
/// Exit reasons after which the gateway holds no IKE SA worth deleting (it deleted it) or
/// cannot be reached (it stopped answering).
const GATEWAY_DELETED_IKE_SA: &str = "gateway deleted the IKE SA";
const NO_ANSWER: &str = "gateway did not answer";
/// Receive buffer: one datagram of the largest IP packet plus overhead.
pub(crate) const BUF_SIZE: usize = vpn_core::MAX_IP_PACKET + 64;

/// When the client rekeys its SAs. Fixed in production; tests shorten them through
/// `IpsecEngine::with_test_lifetimes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lifetimes {
    /// CHILD SA rekey time.
    pub(crate) child: Duration,
    /// Up to this much earlier or later, drawn per SA.
    pub(crate) child_jitter: Duration,
    /// IKE SA rekey time.
    pub(crate) ike: Duration,
    /// Up to this much earlier or later, drawn per SA.
    pub(crate) ike_jitter: Duration,
}

impl Default for Lifetimes {
    fn default() -> Self {
        Self {
            child: CHILD_LIFETIME,
            child_jitter: CHILD_JITTER,
            ike: IKE_LIFETIME,
            ike_jitter: IKE_JITTER,
        }
    }
}

impl Lifetimes {
    /// Exact rekey times without jitter.
    pub(crate) fn fixed(child: Duration, ike: Duration) -> Self {
        Self {
            child,
            child_jitter: Duration::ZERO,
            ike,
            ike_jitter: Duration::ZERO,
        }
    }
}

/// What the CHILD SA carries. The handshake negotiated it; every rekey keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildKind {
    /// Tunnel mode: inner IP packets to and from the netstack.
    Tunnel,
    /// Transport mode on one UDP flow between these two endpoints (RFC 3193): the
    /// packet channel carries the UDP payloads, never IP packets.
    #[cfg(feature = "l2tp")]
    Transport {
        local: std::net::SocketAddrV4,
        remote: std::net::SocketAddrV4,
        /// The translation between them. The gateway may name a translated host by
        /// another address, and a UDP checksum over the addresses proves nothing.
        nat: crate::l2tp_policy::Nat,
    },
}

impl ChildKind {
    /// Adds `USE_TRANSPORT_MODE` after the leading `REKEY_SA` notify of our CHILD SA
    /// rekey request: every CREATE_CHILD_SA of a transport child repeats the mode
    /// (RFC 7296 §1.3.1). A tunnel request is unchanged.
    fn mark_request(self, payloads: &mut Vec<Payload>) {
        #[cfg(feature = "l2tp")]
        if let ChildKind::Transport { .. } = self {
            payloads.insert(1, transport_mode());
        }
        let _ = payloads;
    }

    /// Adds `USE_TRANSPORT_MODE` before the selectors of our answer to a gateway rekey.
    fn mark_answer(self, reply: &mut Vec<Payload>) {
        #[cfg(feature = "l2tp")]
        if let ChildKind::Transport { .. } = self {
            let at = reply
                .iter()
                .position(|p| matches!(p, Payload::TsI(_)))
                .unwrap_or(reply.len());
            reply.insert(at, transport_mode());
        }
        let _ = reply;
    }

    /// Narrows the selectors of the gateway's CHILD SA rekey `req`, whose TSi is its own
    /// side, to the ones this child keeps; the answer repeats them. A tunnel takes them as
    /// offered if they still carry each of its `addresses`. A transport child takes only
    /// its UDP flow, and refuses when `payloads` do not ask for transport mode or do not
    /// cover that flow.
    fn narrow(
        self,
        payloads: &[Payload],
        req: &mut rekey::ChildRekey,
        addresses: &[IpAddr],
    ) -> Result<(), Refusal> {
        #[cfg(feature = "l2tp")]
        if let ChildKind::Transport { local, remote, nat } = self {
            use crate::l2tp_policy::narrow;
            let (Some(tsi), Some(tsr)) = (
                narrow(&req.tsi, remote, nat.peer),
                narrow(&req.tsr, local, nat.local),
            ) else {
                return Err(Refusal::NoProposal);
            };
            req.tsi = vec![tsi];
            req.tsr = vec![tsr];
            return if asks_transport_once(payloads) {
                Ok(())
            } else {
                Err(Refusal::NoProposal)
            };
        }
        let _ = payloads;
        if carries(&req.tsr, &req.tsi, addresses) {
            Ok(())
        } else {
            Err(Refusal::Selectors)
        }
    }

    /// Whether the answer to our CHILD SA rekey keeps the child's mode and selectors:
    /// for a tunnel, selectors that still carry each of its `addresses`; for a transport
    /// child, one `USE_TRANSPORT_MODE` and exactly its UDP flow, with our side as TSi.
    fn kept(self, payloads: &[Payload], addresses: &[IpAddr]) -> bool {
        #[cfg(feature = "l2tp")]
        if let ChildKind::Transport { local, remote, nat } = self {
            let selectors = |endpoint, translated, tsi: bool| {
                let found = payloads
                    .iter()
                    .filter_map(|p| match (p, tsi) {
                        (Payload::TsI(ts), true) | (Payload::TsR(ts), false) => Some(ts),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                matches!(found[..], [ts] if crate::l2tp_policy::names(ts, endpoint, translated))
            };
            return asks_transport_once(payloads)
                && selectors(local, nat.local, true)
                && selectors(remote, nat.peer, false);
        }
        let (mut ours, mut theirs) = (&[][..], &[][..]);
        for payload in payloads {
            match payload {
                Payload::TsI(ts) => ours = ts,
                Payload::TsR(ts) => theirs = ts,
                _ => {}
            }
        }
        carries(ours, theirs, addresses)
    }
}

/// Whether a CHILD SA with the selectors `ours` and `theirs` carries traffic of each of
/// the tunnel's `addresses`: `ours` contains it and `theirs` has a range of its family. A
/// rekey should not narrow the selectors (RFC 7296 §2.9.2); one that drops a family would
/// leave the tunnel up while the peer discards everything of that family.
fn carries(ours: &[TrafficSelector], theirs: &[TrafficSelector], addresses: &[IpAddr]) -> bool {
    addresses.iter().all(|address| {
        let family = |ts: &&TrafficSelector| ts.start.is_ipv4() == address.is_ipv4();
        ours.iter()
            .filter(family)
            .any(|ts| ts.start <= *address && *address <= ts.end)
            && theirs.iter().any(|ts| family(&ts))
    })
}

/// The empty `USE_TRANSPORT_MODE` status notify.
#[cfg(feature = "l2tp")]
fn transport_mode() -> Payload {
    Payload::Notify(crate::wire::Notify::new(
        crate::l2tp_policy::USE_TRANSPORT_MODE,
        Vec::new(),
    ))
}

/// Exactly one `USE_TRANSPORT_MODE`, and an empty one.
#[cfg(feature = "l2tp")]
fn asks_transport_once(payloads: &[Payload]) -> bool {
    let modes: Vec<_> = payloads
        .iter()
        .filter(
            |p| matches!(p, Payload::Notify(n) if n.kind == crate::l2tp_policy::USE_TRANSPORT_MODE),
        )
        .collect();
    modes == [&transport_mode()]
}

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
    /// The assigned addresses; IPv6 is carried when one of them is IPv6.
    pub(crate) local: Vec<IpAddr>,
    pub(crate) mtu: usize,
    /// Check liveness after this long without authenticated inbound traffic.
    pub(crate) dpd_interval: Duration,
    /// When the client rekeys.
    pub(crate) lifetimes: Lifetimes,
    pub(crate) events: mpsc::Sender<SessionEvent>,
    pub(crate) cancel: CancellationToken,
}

/// The SPI pair that names an IKE SA.
type IkeSpis = ([u8; 8], [u8; 8]);

/// When an SA is rekeyed, and when it expires if no rekey succeeded: a tenth of its
/// rekey time later, as strongSwan derives its hard lifetime.
#[derive(Debug, Clone, Copy)]
struct Schedule {
    rekey_at: Instant,
    expire_at: Instant,
}

impl Schedule {
    /// A schedule from now: `base` moved by up to `jitter` either way.
    fn new(base: Duration, jitter: Duration, rng: &SystemRandom) -> Self {
        let interval = match random::<8>(rng) {
            Ok(r) if !jitter.is_zero() => {
                let span = 2 * jitter.as_millis() + 1;
                let offset = u128::from(u64::from_be_bytes(r)) % span;
                let offset = Duration::from_millis(u64::try_from(offset).unwrap_or(u64::MAX));
                base.saturating_sub(jitter) + offset
            }
            _ => base,
        };
        let now = Instant::now();
        Self {
            rekey_at: later(now, interval),
            expire_at: later(now, interval.saturating_add(interval / 10)),
        }
    }

    /// Tries a declined rekey again at half the time left before expiry.
    fn retry(&mut self, now: Instant) {
        let left = self.expire_at.saturating_duration_since(now);
        self.rekey_at = now + (left / 2).max(MIN_REKEY_RETRY);
    }
}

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
    /// Set when the gateway deleted this (previous or redundant) SA: it is dropped then.
    retire_at: Option<Instant>,
    /// The gateway has used this SA: an authenticated message arrived on it, or it deleted
    /// the SA this one rekeyed. Until then a rekey's initiator may still have rejected our
    /// response and gone on with the old SA.
    confirmed: bool,
    schedule: Schedule,
    /// For an SA the gateway created by rekeying, the lower nonce of that exchange, which
    /// decides a collision with our own rekey.
    lowest_nonce: Option<Vec<u8>>,
}

impl IkeEntry {
    fn spis(&self) -> IkeSpis {
        (self.spi_i, self.spi_r)
    }

    /// An IKE SA that a rekey created, in either direction.
    fn rekeyed(sa: rekey::NewIkeSa, schedule: Schedule) -> Self {
        let gateway_created = sa.role == Role::Responder;
        IkeEntry {
            spi_i: sa.spi_i,
            spi_r: sa.spi_r,
            crypto: sa.crypto,
            original_initiator: !gateway_created,
            suite: sa.suite,
            sk_d: sa.sk_d,
            next_request_id: 0,
            next_peer_request_id: 0,
            last_response: None,
            retire_at: None,
            // The gateway answered our rekey, so it holds the new SA.
            confirmed: !gateway_created,
            schedule,
            lowest_nonce: gateway_created.then_some(sa.lowest_nonce),
        }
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
    /// Set when this (previous or redundant) SA was deleted: it stops receiving then.
    retire_at: Option<Instant>,
    schedule: Schedule,
    /// The SA sealed [`CHILD_PACKET_LIMIT`] packets, which brought its rekey forward.
    packet_limit_reached: bool,
    /// For an SA the gateway created by rekeying, the lower nonce of that exchange, which
    /// decides a collision with our own rekey.
    lowest_nonce: Option<Vec<u8>>,
}

impl ChildEntry {
    fn new(esp: EspSa, cipher: Cipher, schedule: Schedule, lowest_nonce: Option<Vec<u8>>) -> Self {
        Self {
            esp,
            cipher,
            retire_at: None,
            schedule,
            packet_limit_reached: false,
            lowest_nonce,
        }
    }

    /// The gateway created this SA by rekeying; only such an SA has a collision nonce.
    fn gateway_created(&self) -> bool {
        self.lowest_nonce.is_some()
    }
}

/// Which IKE SA of the table a message belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Current,
    Previous,
    Redundant,
}

/// What our outstanding request is for.
enum Purpose {
    /// A liveness check: an empty INFORMATIONAL request.
    Liveness,
    /// Our CHILD SA rekey.
    ChildRekey(Box<rekey::ChildOffer>),
    /// Our IKE SA rekey.
    IkeRekey(Box<rekey::IkeOffer>),
    /// A DELETE of the CHILD SA we receive on this SPI: the one our rekey replaced, or our
    /// redundant one after a collision.
    DeleteChild([u8; 4]),
    /// A DELETE of the IKE SA the request went on: the one our rekey replaced, or our
    /// redundant one after a collision.
    DeleteIke,
}

impl Purpose {
    fn what(&self) -> &'static str {
        match self {
            Purpose::Liveness => "liveness check",
            Purpose::ChildRekey(_) => "CHILD SA rekey",
            Purpose::IkeRekey(_) => "IKE SA rekey",
            Purpose::DeleteChild(_) => "CHILD SA delete",
            Purpose::DeleteIke => "IKE SA delete",
        }
    }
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
    purpose: Purpose,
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
    our_child_rekeys: u64,
    our_ike_rekeys: u64,
    our_rekeys_declined: u64,
    collisions: u64,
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
    /// The gateway deleted the redundant CHILD SA it created in a collision.
    RedundantChildDeleted,
    /// The gateway deleted the previous IKE SA.
    PreviousIkeDeleted,
    /// The gateway deleted the redundant IKE SA it created in a collision.
    RedundantIkeDeleted,
    /// The gateway (re)stated its authentication lifetime.
    AuthLifetime(Duration),
}

struct State {
    ex: Exchanger,
    kind: ChildKind,
    ike: IkeEntry,
    previous_ike: Option<IkeEntry>,
    redundant_ike: Option<IkeEntry>,
    child: ChildEntry,
    previous_child: Option<ChildEntry>,
    redundant_child: Option<ChildEntry>,
    /// Outbound packets still use the previous CHILD SA (RFC 7296 §2.8: the rekey
    /// responder switches on the DELETE or on the first packet on the new SA).
    outbound_on_previous: bool,
    /// Our and the gateway's traffic selectors, which our CHILD SA rekeys propose.
    selectors: (Vec<TrafficSelector>, Vec<TrafficSelector>),
    lifetimes: Lifetimes,
    /// When the tunnel ends so the session authenticates again.
    reauthenticate_at: Option<Instant>,
    rng: SystemRandom,
    pending: Option<Pending>,
    to_netstack: mpsc::Sender<Bytes>,
    routes: Vec<IpNet>,
    local: Vec<IpAddr>,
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
pub(crate) fn check_io<T>(r: io::Result<T>, transient: &mut u64) -> vpn_core::Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if vpn_core::is_transient_udp_error(&e) => {
            *transient += 1;
            Ok(None)
        }
        Err(e) => Err(VpnError::Io(e)),
    }
}

/// The random generator failed while building a request; nothing secure can follow.
fn rng_failed(_: crate::keys::KeyError) -> VpnError {
    VpnError::Engine("random generator failed".into())
}

/// When the tunnel ends for a gateway authentication lifetime received now: at 90 % of
/// it but not before [`MIN_REAUTHENTICATION`], or never if that lies beyond what the clock
/// can hold.
fn reauthentication_time(lifetime: Duration) -> Option<Instant> {
    Instant::now().checked_add((lifetime / 10 * 9).max(MIN_REAUTHENTICATION))
}

/// `now + d`, or a time decades away when the clock cannot hold it.
fn later(now: Instant, d: Duration) -> Instant {
    now.checked_add(d).unwrap_or_else(|| now + FAR_FUTURE)
}

/// A DELETE payload for the CHILD SA we receive on `spi`.
fn delete_child(spi: [u8; 4]) -> [Payload; 1] {
    [Payload::Delete(Delete {
        protocol: protocol::ESP,
        spis: vec![spi.to_vec()],
    })]
}

/// A DELETE payload for the IKE SA the message goes on.
fn delete_ike() -> [Payload; 1] {
    [Payload::Delete(Delete {
        protocol: protocol::IKE,
        spis: Vec::new(),
    })]
}

impl State {
    fn deadline(&self) -> Instant {
        let mut d = self
            .next_report
            .min(self.last_tx + KEEPALIVE_INTERVAL)
            .min(self.ike.schedule.expire_at)
            .min(self.child.schedule.expire_at);
        if let Some(t) = self.reauthenticate_at {
            d = d.min(t);
        }
        if let Some(previous) = self.outbound_previous() {
            d = d.min(previous.schedule.expire_at);
        }
        match &self.pending {
            Some(p) => d = d.min(p.resend_at),
            None => {
                d = d
                    .min(self.last_rx + self.dpd_interval)
                    .min(self.ike.schedule.rekey_at)
                    .min(self.child.schedule.rekey_at);
            }
        }
        let retiring = [
            self.previous_child.as_ref().and_then(|c| c.retire_at),
            self.redundant_child.as_ref().and_then(|c| c.retire_at),
            self.previous_ike.as_ref().and_then(|i| i.retire_at),
            self.redundant_ike.as_ref().and_then(|i| i.retire_at),
        ];
        retiring.into_iter().flatten().fold(d, Instant::min)
    }

    fn slot(&self, spis: IkeSpis) -> Option<Slot> {
        let named = |e: &Option<IkeEntry>| e.as_ref().is_some_and(|i| i.spis() == spis);
        if spis == self.ike.spis() {
            Some(Slot::Current)
        } else if named(&self.previous_ike) {
            Some(Slot::Previous)
        } else if named(&self.redundant_ike) {
            Some(Slot::Redundant)
        } else {
            None
        }
    }

    fn entry(&self, slot: Slot) -> &IkeEntry {
        match slot {
            Slot::Current => &self.ike,
            Slot::Previous => self.previous_ike.as_ref().unwrap_or(&self.ike),
            Slot::Redundant => self.redundant_ike.as_ref().unwrap_or(&self.ike),
        }
    }

    fn entry_mut(&mut self, slot: Slot) -> &mut IkeEntry {
        match slot {
            Slot::Current => &mut self.ike,
            Slot::Previous => self.previous_ike.as_mut().unwrap_or(&mut self.ike),
            Slot::Redundant => self.redundant_ike.as_mut().unwrap_or(&mut self.ike),
        }
    }

    /// The rekey context of the IKE SA in `slot`.
    fn context(&self, slot: Slot) -> rekey::Context<'_> {
        let entry = self.entry(slot);
        rekey::Context {
            suite: entry.suite,
            sk_d: &entry.sk_d,
        }
    }

    /// Whether one of our CHILD SAs receives on `spi`.
    fn spi_taken(&self, spi: [u8; 4]) -> bool {
        [
            Some(&self.child),
            self.previous_child.as_ref(),
            self.redundant_child.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(|c| c.esp.inbound_spi() == spi)
    }

    fn child_schedule(&self) -> Schedule {
        let l = self.lifetimes;
        Schedule::new(l.child, l.child_jitter, &self.rng)
    }

    fn ike_schedule(&self) -> Schedule {
        let l = self.lifetimes;
        Schedule::new(l.ike, l.ike_jitter, &self.rng)
    }

    /// Drops our outstanding request if it was sent on the IKE SA `spis`, which will
    /// never answer it. A CHILD SA it was deleting still gets its linger.
    fn retire_pending_on(&mut self, spis: IkeSpis) {
        if self.pending.as_ref().is_some_and(|p| p.spis == spis) {
            tracing::debug!("request on a deleted IKE SA retired");
            if let Some(Pending {
                purpose: Purpose::DeleteChild(spi),
                ..
            }) = self.pending.take()
            {
                self.linger_previous_child(spi);
            }
        }
    }

    /// The previous CHILD SA, which we receive on `spi` and have deleted, still receives
    /// packets in flight for a while.
    fn linger_previous_child(&mut self, spi: [u8; 4]) {
        if let Some(previous) = &mut self.previous_child
            && previous.esp.inbound_spi() == spi
            && previous.retire_at.is_none()
        {
            previous.retire_at = Some(Instant::now() + RETIRED_SA_LINGER);
        }
    }

    async fn send_ike(&mut self, msg: &[u8]) -> vpn_core::Result<()> {
        check_io(self.ex.send(msg).await, &mut self.counters.transient_io)?;
        self.last_tx = Instant::now();
        Ok(())
    }

    /// Seals and sends our request on the IKE SA in `slot`; it stays outstanding until
    /// answered.
    async fn send_request(
        &mut self,
        slot: Slot,
        exchange: u8,
        payloads: &[Payload],
        purpose: Purpose,
    ) -> vpn_core::Result<()> {
        let entry = self.entry_mut(slot);
        let message_id = entry.next_request_id;
        let datagram = entry.seal_request(exchange, payloads)?;
        let spis = entry.spis();
        tracing::debug!(message_id, what = purpose.what(), "request sent");
        self.pending = Some(Pending {
            exchange,
            spis,
            message_id,
            datagram: datagram.clone(),
            attempt: 0,
            resend_at: Instant::now() + LIVENESS_WAITS[0],
            purpose,
        });
        self.send_ike(&datagram).await
    }

    /// Removes SAs whose linger after a DELETE is over.
    fn retire_expired(&mut self, now: Instant) {
        let due = |t: Option<Instant>| t.is_some_and(|t| now >= t);
        if due(self.previous_child.as_ref().and_then(|c| c.retire_at)) {
            tracing::debug!("previous child SA removed");
            self.previous_child = None;
        }
        if due(self.redundant_child.as_ref().and_then(|c| c.retire_at)) {
            tracing::debug!("redundant child SA removed");
            self.redundant_child = None;
        }
        if due(self.previous_ike.as_ref().and_then(|i| i.retire_at))
            && let Some(previous) = self.previous_ike.take()
        {
            tracing::debug!("previous IKE SA removed");
            self.retire_pending_on(previous.spis());
        }
        if due(self.redundant_ike.as_ref().and_then(|i| i.retire_at))
            && let Some(redundant) = self.redundant_ike.take()
        {
            tracing::debug!("redundant IKE SA removed");
            self.retire_pending_on(redundant.spis());
        }
    }

    async fn timers(&mut self, events: &mpsc::Sender<SessionEvent>) -> vpn_core::Result<()> {
        let now = Instant::now();
        self.retire_expired(now);
        if self.reauthenticate_at.is_some_and(|t| now >= t) {
            return Err(VpnError::TunnelLost(REAUTHENTICATION_DUE.into()));
        }
        if now >= self.ike.schedule.expire_at {
            return Err(VpnError::TunnelLost(
                "IKE SA expired without a successful rekey".into(),
            ));
        }
        if now >= self.child.schedule.expire_at {
            return Err(VpnError::TunnelLost(
                "child SA expired without a successful rekey".into(),
            ));
        }
        if self
            .outbound_previous()
            .is_some_and(|c| now >= c.schedule.expire_at)
        {
            self.outbound_on_previous = false;
            tracing::debug!("previous child SA expired; outbound switched");
        }
        // The gateway may never delete them.
        for replaced in [&mut self.previous_child, &mut self.redundant_child] {
            if let Some(child) = replaced
                && now >= child.schedule.expire_at
            {
                child.retire_at.get_or_insert(now + RETIRED_SA_LINGER);
            }
        }
        if let Some(p) = &mut self.pending {
            if now >= p.resend_at {
                p.attempt += 1;
                if p.attempt == LIVENESS_WAITS.len() {
                    // A rekey or DELETE the gateway never answers is a liveness failure,
                    // as an unanswered liveness check is (RFC 7296 §2.4).
                    let waited: Duration = LIVENESS_WAITS.iter().sum();
                    return Err(VpnError::TunnelLost(format!(
                        "{NO_ANSWER} the {} within {}s",
                        p.purpose.what(),
                        waited.as_secs()
                    )));
                }
                p.resend_at = now + LIVENESS_WAITS[p.attempt];
                let datagram = p.datagram.clone();
                self.send_ike(&datagram).await?;
            }
        } else if now >= self.ike.schedule.rekey_at {
            self.start_ike_rekey().await?;
        } else if now >= self.child.schedule.rekey_at {
            self.start_child_rekey().await?;
        } else if now >= self.last_rx + self.dpd_interval {
            self.send_request(
                Slot::Current,
                exchange::INFORMATIONAL,
                &[],
                Purpose::Liveness,
            )
            .await?;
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

    /// Starts our rekey of the current CHILD SA, offering the IKE SA's group.
    async fn start_child_rekey(&mut self) -> vpn_core::Result<()> {
        let (mut payloads, offer) = rekey::offer_child(
            self.child.esp.inbound_spi(),
            self.child.cipher,
            self.ike.suite.group,
            (&self.selectors.0, &self.selectors.1),
            |spi| self.spi_taken(spi),
            &self.rng,
        )
        .map_err(rng_failed)?;
        self.kind.mark_request(&mut payloads);
        self.send_request(
            Slot::Current,
            exchange::CREATE_CHILD_SA,
            &payloads,
            Purpose::ChildRekey(Box::new(offer)),
        )
        .await
    }

    /// Starts our rekey of the current IKE SA, in its group.
    async fn start_ike_rekey(&mut self) -> vpn_core::Result<()> {
        let (payloads, offer) =
            rekey::offer_ike(self.context(Slot::Current), self.ike.suite.group, &self.rng)
                .map_err(rng_failed)?;
        self.send_request(
            Slot::Current,
            exchange::CREATE_CHILD_SA,
            &payloads,
            Purpose::IkeRekey(Box::new(offer)),
        )
        .await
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
                self.inbound_esp(datagram, Receiver::Current);
                return Ok(());
            }
            let now = Instant::now();
            let receives = |c: &Option<ChildEntry>| {
                c.as_ref().is_some_and(|c| {
                    spi == c.esp.inbound_spi() && c.retire_at.is_none_or(|t| now < t)
                })
            };
            if receives(&self.previous_child) {
                self.inbound_esp(datagram, Receiver::Previous);
                return Ok(());
            }
            if receives(&self.redundant_child) {
                self.inbound_esp(datagram, Receiver::Redundant);
                return Ok(());
            }
        }
        self.counters.foreign += 1;
        Ok(())
    }

    fn inbound_esp(&mut self, datagram: &[u8], receiver: Receiver) {
        let sa = match receiver {
            Receiver::Current => &mut self.child.esp,
            Receiver::Previous => match &mut self.previous_child {
                Some(c) => &mut c.esp,
                None => return,
            },
            Receiver::Redundant => match &mut self.redundant_child {
                Some(c) => &mut c.esp,
                None => return,
            },
        };
        let opened = match self.kind {
            ChildKind::Tunnel => {
                let ipv6 = self.local.iter().any(IpAddr::is_ipv6);
                sa.open_tunnel(ipv6, datagram, Instant::now().into_std())
                    .map(Some)
            }
            #[cfg(feature = "l2tp")]
            ChildKind::Transport { local, remote, nat } => crate::esp::transport::open_udp(
                sa,
                local,
                remote,
                datagram,
                Instant::now().into_std(),
                if nat.any() {
                    crate::esp::transport::Checksum::Ignored
                } else {
                    crate::esp::transport::Checksum::ZeroAllowed
                },
            ),
        };
        match opened {
            Ok(inbound) => {
                self.last_rx = Instant::now();
                if !self.esp_confirmed {
                    self.esp_confirmed = true;
                    tracing::debug!("first authenticated ESP-in-UDP packet from the gateway");
                }
                if receiver == Receiver::Current && self.outbound_on_previous {
                    self.outbound_on_previous = false;
                    tracing::debug!("first packet on the new child SA; outbound switched");
                }
                let allowed = |p: &[u8]| match self.kind {
                    ChildKind::Tunnel => {
                        vpn_core::inbound_allowed(p, self.mtu, &self.routes, &self.local)
                    }
                    #[cfg(feature = "l2tp")]
                    ChildKind::Transport { .. } => true,
                };
                // `None`: authenticated transport UDP with the wrong ports, length or checksum.
                let Some(inbound) = inbound else {
                    self.dropped_in += 1;
                    return;
                };
                if let EspInbound::Packet(p) = inbound
                    && (!allowed(&p) || self.to_netstack.try_send(Bytes::from(p)).is_err())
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
            return self.inbound_response(slot, &h, msg).await;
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
        } else if slot == Slot::Previous && !self.ike.confirmed {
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
            // The CHILD SA moved to the current IKE SA; the others only wait for their
            // DELETE.
            exchange::CREATE_CHILD_SA if slot != Slot::Current => {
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

    /// DELETEs, liveness checks, the authentication lifetime, and notifications this
    /// client does not act on.
    fn answer_informational(
        &self,
        slot: Slot,
        payloads: &[Payload],
    ) -> (Vec<Payload>, Vec<Effect>) {
        let mut ours = Vec::new();
        let mut effects = Vec::new();
        for p in payloads {
            if let Payload::Notify(n) = p
                && n.kind == notify::AUTH_LIFETIME
                && slot == Slot::Current
                && let Some(lifetime) = parse_auth_lifetime(&n.data)
            {
                effects.push(Effect::AuthLifetime(lifetime));
            }
            let Payload::Delete(d) = p else { continue };
            if d.protocol == protocol::IKE {
                match slot {
                    Slot::Current => {
                        return (Vec::new(), vec![Effect::End(GATEWAY_DELETED_IKE_SA.into())]);
                    }
                    Slot::Previous => effects.push(Effect::PreviousIkeDeleted),
                    Slot::Redundant => effects.push(Effect::RedundantIkeDeleted),
                }
                continue;
            }
            // CHILD SAs belong to the current IKE SA; the others only wait for their
            // DELETE.
            if d.protocol != protocol::ESP || slot != Slot::Current {
                continue;
            }
            // The gateway names the SPIs it receives on: our outbound SPIs.
            let named = |spi: [u8; 4]| d.spis.iter().any(|s| s.as_slice() == spi);
            if let Some(redundant) = self
                .redundant_child
                .as_ref()
                .filter(|c| c.retire_at.is_none() && named(c.esp.outbound_spi()))
            {
                ours.push(redundant.esp.inbound_spi().to_vec());
                effects.push(Effect::RedundantChildDeleted);
            }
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
                // An SA our own rekey created is different: we already asked the gateway
                // to delete the one it replaced, so that one cannot carry traffic again.
                let rejected =
                    self.child.gateway_created() && undeleted_previous.is_some() && !previous_named;
                effects.push(if rejected {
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
    /// or of the IKE SA. Additional CHILD SAs are refused, and so is a rekey of the other
    /// kind than ours while ours is outstanding (RFC 7296 §2.25.2); a rekey of the same
    /// kind is a collision, resolved when ours is answered.
    fn answer_create_child(&self, payloads: &[Payload]) -> Result<(Vec<Payload>, Effect), Refusal> {
        let ctx = self.context(Slot::Current);
        let request = rekey::parse(payloads)?;
        let ours = self.pending.as_ref().map(|p| &p.purpose);
        match (&request, ours) {
            (Request::Ike(_), Some(Purpose::ChildRekey(_)))
            | (Request::Child(_) | Request::NewChild, Some(Purpose::IkeRekey(_))) => {
                tracing::debug!("gateway rekey of the other kind refused while ours is out");
                return Err(Refusal::TemporaryFailure);
            }
            _ => {}
        }
        match request {
            Request::NewChild => Err(Refusal::NoAdditionalSas),
            Request::Child(mut req) => {
                if req.spi != self.child.esp.outbound_spi() {
                    let replaced = [&self.previous_child, &self.redundant_child]
                        .into_iter()
                        .flatten()
                        .any(|c| c.esp.outbound_spi() == req.spi);
                    return Err(if replaced {
                        Refusal::TemporaryFailure
                    } else {
                        Refusal::ChildNotFound(req.spi)
                    });
                }
                self.kind
                    .narrow(payloads, &mut req, &self.local)
                    .inspect_err(|why| {
                        tracing::debug!(?why, "gateway CHILD SA rekey changes the child; refused");
                    })?;
                let (mut reply, child) = rekey::answer_child(
                    &req,
                    ctx,
                    self.child.cipher,
                    |spi| self.spi_taken(spi),
                    &self.rng,
                )?;
                self.kind.mark_answer(&mut reply);
                let esp = EspSa::new(&child).map_err(|_| Refusal::TemporaryFailure)?;
                let lowest = rekey::lowest_nonce(&req.ni, rekey::nonce(&reply).unwrap_or_default());
                let entry = ChildEntry::new(esp, child.cipher, self.child_schedule(), Some(lowest));
                Ok((reply, Effect::ChildRekeyed(Box::new(entry))))
            }
            Request::Ike(req) => {
                let (reply, sa) = rekey::answer_ike(&req, ctx, &self.rng)?;
                let entry = IkeEntry::rekeyed(sa, self.ike_schedule());
                Ok((reply, Effect::IkeRekeyed(Box::new(entry))))
            }
        }
    }

    /// Applies what a sealed response changes; returns the reason the tunnel ends, if it
    /// does.
    fn apply(&mut self, effects: Vec<Effect>) -> Option<String> {
        let mut end = None;
        let linger = Instant::now() + RETIRED_SA_LINGER;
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
                        c.retire_at = Some(linger);
                    }
                }
                Effect::RedundantChildDeleted => {
                    if let Some(c) = &mut self.redundant_child {
                        c.retire_at = Some(linger);
                    }
                }
                Effect::PreviousIkeDeleted => {
                    if let Some(previous) = &mut self.previous_ike {
                        previous.retire_at = Some(linger);
                        let spis = previous.spis();
                        self.retire_pending_on(spis);
                    }
                }
                Effect::RedundantIkeDeleted => {
                    if let Some(redundant) = &mut self.redundant_ike {
                        redundant.retire_at = Some(linger);
                        let spis = redundant.spis();
                        self.retire_pending_on(spis);
                    }
                }
                Effect::AuthLifetime(lifetime) => {
                    tracing::debug!(secs = lifetime.as_secs(), "gateway authentication lifetime");
                    self.reauthenticate_at = reauthentication_time(lifetime);
                }
            }
        }
        end
    }

    async fn inbound_response(
        &mut self,
        slot: Slot,
        h: &Header,
        msg: &[u8],
    ) -> vpn_core::Result<()> {
        let entry = self.entry(slot);
        let matches = self.pending.as_ref().is_some_and(|p| {
            p.spis == entry.spis() && p.message_id == h.message_id && p.exchange == h.exchange
        });
        let payloads = match entry.crypto.open(msg) {
            Ok((_, payloads)) if matches => payloads,
            _ => {
                self.counters.ike_dropped += 1;
                return Ok(());
            }
        };
        let Some(pending) = self.pending.take() else {
            return Ok(());
        };
        tracing::debug!(
            message_id = h.message_id,
            what = pending.purpose.what(),
            "request answered"
        );
        self.last_rx = Instant::now();
        if slot == Slot::Current {
            self.ike.confirmed = true;
        }
        match pending.purpose {
            Purpose::Liveness => Ok(()),
            Purpose::DeleteChild(spi) => {
                self.linger_previous_child(spi);
                Ok(())
            }
            Purpose::DeleteIke => {
                match slot {
                    Slot::Previous => self.previous_ike = None,
                    Slot::Redundant => self.redundant_ike = None,
                    Slot::Current => {}
                }
                Ok(())
            }
            Purpose::ChildRekey(offer) => self.child_rekey_answered(slot, *offer, &payloads).await,
            Purpose::IkeRekey(offer) => {
                self.ike_rekey_answered(slot, pending.spis, *offer, &payloads)
                    .await
            }
        }
    }

    /// Completes our CHILD SA rekey from the gateway's response on the IKE SA in `slot`.
    async fn child_rekey_answered(
        &mut self,
        slot: Slot,
        mut offer: rekey::ChildOffer,
        payloads: &[Payload],
    ) -> vpn_core::Result<()> {
        let target = offer.rekeyed;
        let result =
            rekey::complete_child(&mut offer, self.context(slot), payloads).and_then(|done| {
                if self.kind.kept(payloads, &self.local) {
                    Ok(done)
                } else {
                    Err(Declined::Malformed("transport mode or selectors not kept"))
                }
            });
        let still_current = self.child.esp.inbound_spi() == target;
        match result {
            Ok((child, lowest)) => {
                let esp =
                    EspSa::new(&child).map_err(|e| VpnError::Engine(format!("esp keys: {e}")))?;
                let new = ChildEntry::new(esp, child.cipher, self.child_schedule(), None);
                self.counters.our_child_rekeys += 1;
                self.install_our_child(new, target, lowest).await
            }
            Err(Declined::InvalidKe(group)) if !offer.retried && still_current => {
                tracing::debug!(
                    group = group.id(),
                    "child SA rekey retried in another group"
                );
                let (mut payloads, offer) = offer
                    .rebuilt(group, |spi| self.spi_taken(spi), &self.rng)
                    .map_err(rng_failed)?;
                self.kind.mark_request(&mut payloads);
                self.send_request(
                    Slot::Current,
                    exchange::CREATE_CHILD_SA,
                    &payloads,
                    Purpose::ChildRekey(Box::new(offer)),
                )
                .await
            }
            Err(why) => {
                self.counters.our_rekeys_declined += 1;
                tracing::debug!(?why, "child SA rekey declined");
                if still_current {
                    self.child.schedule.retry(Instant::now());
                }
                if matches!(why, Declined::Malformed(_)) {
                    // The gateway may have created the SA its response describes; delete
                    // it by the SPI we would receive on (RFC 7296 §3.11).
                    let spi = offer.spi;
                    self.send_request(
                        Slot::Current,
                        exchange::INFORMATIONAL,
                        &delete_child(spi),
                        Purpose::DeleteChild(spi),
                    )
                    .await?;
                }
                Ok(())
            }
        }
    }

    /// Installs the CHILD SA our rekey of the SA we receive on `target` created, unless a
    /// collision made it redundant, and deletes what our side must delete.
    async fn install_our_child(
        &mut self,
        new: ChildEntry,
        target: [u8; 4],
        lowest: Vec<u8>,
    ) -> vpn_core::Result<()> {
        let ours = new.esp.inbound_spi();
        let delete = if self.child.esp.inbound_spi() == target {
            // We send on the new SA at once (RFC 7296 §2.8) and delete the old one.
            self.previous_child = Some(std::mem::replace(&mut self.child, new));
            self.outbound_on_previous = false;
            tracing::debug!("child SA rekeyed");
            target
        } else if let Some(theirs) = self.child.lowest_nonce.clone()
            && self
                .previous_child
                .as_ref()
                .is_some_and(|c| c.esp.inbound_spi() == target && c.retire_at.is_none())
        {
            // The gateway rekeyed the same SA meanwhile, and we answered (RFC 7296
            // §2.8.1): the SA whose exchange holds the lowest nonce is redundant, and the
            // side that created it deletes it. The survivor's initiator deletes the old.
            self.counters.collisions += 1;
            if lowest <= theirs {
                tracing::debug!("child SA rekey collision; ours is redundant");
                ours
            } else {
                tracing::debug!("child SA rekey collision; the gateway's is redundant");
                let theirs = std::mem::replace(&mut self.child, new);
                self.redundant_child = Some(theirs);
                self.outbound_on_previous = false;
                target
            }
        } else {
            // The SA we rekeyed is gone; the new one has nothing to replace.
            tracing::debug!("child SA rekey answered after its SA went; new SA deleted");
            ours
        };
        self.send_request(
            Slot::Current,
            exchange::INFORMATIONAL,
            &delete_child(delete),
            Purpose::DeleteChild(delete),
        )
        .await
    }

    /// Completes our rekey of the IKE SA `target` from the gateway's response on it (in
    /// `slot`).
    async fn ike_rekey_answered(
        &mut self,
        slot: Slot,
        target: IkeSpis,
        mut offer: rekey::IkeOffer,
        payloads: &[Payload],
    ) -> vpn_core::Result<()> {
        let result = rekey::complete_ike(&mut offer, self.context(slot), payloads);
        let still_current = self.ike.spis() == target;
        match result {
            Ok(sa) => {
                let lowest = sa.lowest_nonce.clone();
                let new = IkeEntry::rekeyed(sa, self.ike_schedule());
                self.counters.our_ike_rekeys += 1;
                let delete = if still_current {
                    // We stay the original initiator of the new SA, the CHILD SA moves to
                    // it, and the old SA's last request is its DELETE (RFC 7296 §2.8).
                    let old = std::mem::replace(&mut self.ike, new);
                    self.previous_ike = Some(old);
                    tracing::debug!("IKE SA rekeyed");
                    Slot::Previous
                } else if slot == Slot::Previous
                    && let Some(theirs) = self.ike.lowest_nonce.clone()
                {
                    // The gateway rekeyed the same IKE SA meanwhile (RFC 7296 §2.8.2).
                    self.counters.collisions += 1;
                    if lowest <= theirs {
                        tracing::debug!("IKE SA rekey collision; ours is redundant");
                        self.redundant_ike = Some(new);
                        Slot::Redundant
                    } else {
                        tracing::debug!("IKE SA rekey collision; the gateway's is redundant");
                        let theirs = std::mem::replace(&mut self.ike, new);
                        self.redundant_ike = Some(theirs);
                        Slot::Previous
                    }
                } else {
                    tracing::debug!("IKE SA rekey answered after its SA went; new SA deleted");
                    self.redundant_ike = Some(new);
                    Slot::Redundant
                };
                self.send_request(
                    delete,
                    exchange::INFORMATIONAL,
                    &delete_ike(),
                    Purpose::DeleteIke,
                )
                .await
            }
            Err(Declined::InvalidKe(group)) if !offer.retried && still_current => {
                tracing::debug!(group = group.id(), "IKE SA rekey retried in another group");
                let (payloads, offer) = offer
                    .rebuilt(self.context(Slot::Current), group, &self.rng)
                    .map_err(rng_failed)?;
                self.send_request(
                    Slot::Current,
                    exchange::CREATE_CHILD_SA,
                    &payloads,
                    Purpose::IkeRekey(Box::new(offer)),
                )
                .await
            }
            Err(Declined::Malformed(why)) => {
                // The gateway installed an IKE SA we cannot derive and will delete the
                // old one; nothing can carry on.
                Err(VpnError::TunnelLost(format!("{IKE_REKEY_REJECTED}: {why}")))
            }
            Err(why) => {
                self.counters.our_rekeys_declined += 1;
                tracing::debug!(?why, "IKE SA rekey declined");
                if still_current {
                    self.ike.schedule.retry(Instant::now());
                }
                Ok(())
            }
        }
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

    /// The previous CHILD SA while outbound traffic still uses it.
    fn outbound_previous(&self) -> Option<&ChildEntry> {
        self.previous_child
            .as_ref()
            .filter(|_| self.outbound_on_previous)
    }

    /// Seals `p` into `self.out` on the CHILD SA outbound traffic uses.
    fn seal_outbound(&mut self, p: &[u8]) -> Result<(), SealError> {
        let sa = match (&mut self.previous_child, self.outbound_on_previous) {
            (Some(c), true) => &mut c.esp,
            _ => &mut self.child.esp,
        };
        match self.kind {
            ChildKind::Tunnel => sa.seal(p, &mut self.out),
            #[cfg(feature = "l2tp")]
            ChildKind::Transport { local, remote, nat } => {
                use crate::esp::transport::{Failure, seal_udp};
                match seal_udp(sa, local, remote, !nat.any(), p, &mut self.out) {
                    Ok(()) => Ok(()),
                    Err(Failure::Protection(e)) => Err(e),
                    Err(Failure::Size) => unreachable!("outbound() bounds the payload"),
                }
            }
        }
    }

    /// Whether `p` from the netstack may be sealed: a packet inside the routes for
    /// a tunnel; for a transport child an opaque UDP payload (the session above filters
    /// what it sends) whose IPv4 and UDP headers fit the MTU.
    fn outbound_ok(&self, p: &[u8]) -> bool {
        match self.kind {
            ChildKind::Tunnel => vpn_core::outbound_allowed(p, self.mtu, &self.routes, &self.local),
            #[cfg(feature = "l2tp")]
            ChildKind::Transport { .. } => p.len() + 28 <= self.mtu,
        }
    }

    async fn outbound(&mut self, p: &[u8]) -> vpn_core::Result<()> {
        if !self.outbound_ok(p) {
            self.dropped_out += 1;
            return Ok(());
        }
        self.seal_outbound(p)
            .map_err(|e| VpnError::TunnelLost(e.to_string()))?;
        if self
            .outbound_previous()
            .is_some_and(|c| c.esp.sealed() >= CHILD_PACKET_LIMIT)
        {
            // The gateway's rekey already replaced this SA; move on rather than rekey it.
            self.outbound_on_previous = false;
            tracing::debug!("previous child SA packet limit reached; outbound switched");
        }
        let child = &mut self.child;
        if !child.packet_limit_reached && child.esp.sealed() >= CHILD_PACKET_LIMIT {
            // Half the sequence space is used: rekey now rather than at the time limit.
            child.packet_limit_reached = true;
            child.schedule.rekey_at = child.schedule.rekey_at.min(Instant::now());
            tracing::debug!("child SA packet limit reached; rekey due");
        }
        check_io(
            self.ex.send_raw(&self.out).await,
            &mut self.counters.transient_io,
        )?;
        self.last_tx = Instant::now();
        Ok(())
    }

    /// Best-effort DELETE of the current IKE SA on the way out, so the gateway frees the
    /// SAs and the lease at once. Not retransmitted and not awaited. If our request is
    /// still unanswered, the DELETE takes the next message id; a gateway that never got
    /// that request (window size 1) drops it, which only happens on a path already losing
    /// packets.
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
            if self.outbound_ok(&p) && self.seal_outbound(&p).is_ok() {
                let _ = self.ex.try_send_raw(&self.out);
            }
        }
    }
}

/// Which CHILD SA an inbound ESP packet is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Receiver {
    Current,
    Previous,
    Redundant,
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
    match crypto.seal(&header, &delete_ike()) {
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
/// deleting the SA in use, an unanswered request, an SA expiring without a rekey, or the
/// gateway's authentication lifetime running low.
pub(crate) async fn run(params: DriverParams) -> vpn_core::Result<()> {
    run_with_kind(params, ChildKind::Tunnel).await
}

/// [`run`] for a CHILD SA of `kind`.
pub(crate) async fn run_with_kind(params: DriverParams, kind: ChildKind) -> vpn_core::Result<()> {
    let DriverParams {
        exchanger,
        ike,
        esp,
        packets,
        routes,
        local,
        mtu,
        dpd_interval,
        lifetimes,
        events,
        cancel,
    } = params;
    let EnginePackets {
        to_netstack,
        mut from_netstack,
    } = packets;
    let now = Instant::now();
    let rng = SystemRandom::new();
    let child_schedule = Schedule::new(lifetimes.child, lifetimes.child_jitter, &rng);
    let ike_schedule = Schedule::new(lifetimes.ike, lifetimes.ike_jitter, &rng);
    let mut st = State {
        ex: exchanger,
        kind,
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
            schedule: ike_schedule,
            lowest_nonce: None,
        },
        previous_ike: None,
        redundant_ike: None,
        child: ChildEntry::new(esp, ike.child.cipher, child_schedule, None),
        previous_child: None,
        redundant_child: None,
        outbound_on_previous: false,
        selectors: (ike.tunnel.local_selectors, ike.tunnel.routes),
        lifetimes,
        reauthenticate_at: ike.auth_lifetime.and_then(reauthentication_time),
        rng,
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
    // Every other error exit (child SA deleted, sequence numbers exhausted, an SA expired,
    // reauthentication due, socket failure) leaves the IKE SA and the lease on the gateway
    // unless we delete them.
    if let Err(e) = &result {
        let gateway_gone = matches!(e, VpnError::TunnelLost(why)
            if why == GATEWAY_DELETED_IKE_SA || why.starts_with(NO_ANSWER));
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
#[cfg(all(test, feature = "l2tp"))]
pub(crate) mod transport_tests;

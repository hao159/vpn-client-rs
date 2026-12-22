//! LCP duties of an opened PPP link during the data phase (RFC 1661 §§5.7–5.8):
//! echo keepalive, answering peer echoes and rejecting unknown protocols.
//! Sans-I/O: the caller seals replies and supplies the clock.

use super::{
    CHAP, EAP, IPCP, IPV4, LCP, code_reject, known_lcp_code, protocol_reject, reply_limit,
    terminate_ack,
};
use crate::Ipcp;
use std::time::{Duration, Instant};

/// Interval between our LCP Echo-Requests.
const ECHO_INTERVAL: Duration = Duration::from_secs(20);
/// Unanswered Echo-Requests after which the link is considered lost.
const MISSED_ECHOES: u8 = 3;
/// IPv4 with address and control fields; ACFC and PFC are never negotiated.
const FRAMED_IPV4: [u8; 4] = [255, 3, 0x00, 0x21];

/// Meaning of one incoming PPP frame on an opened link.
#[derive(Debug, PartialEq, Eq)]
pub enum PppFrame<'a> {
    /// An IPv4 datagram, not yet checked against any packet policy.
    Ipv4(&'a [u8]),
    /// A PPP frame to send back: an Echo-Reply, a Protocol-Reject, a
    /// Code-Reject or a repeated IPCP Configure-Ack.
    Reply(Vec<u8>),
    /// The peer terminated the link (RFC 1661 §5.5): send this Terminate-Ack,
    /// then end the call. Every later call fails with [PppLinkError::Closed].
    Terminated(Vec<u8>),
    /// Nothing to deliver or answer.
    Discarded,
}

/// Terminal end of an opened link. After either, every call fails with
/// [PppLinkError::Closed].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PppLinkError {
    /// Several consecutive Echo-Requests went unanswered: the peer is gone.
    Unresponsive,
    /// The peer terminated or renegotiated the link, or rejected IPv4.
    Closed,
}

/// LCP state of an opened link, created by [crate::PppSetup::open].
///
/// Route every PPP frame of the call through [Self::receive], and call
/// [Self::poll] no later than [Self::next_poll]. Echo-Requests go out every
/// 20 s; when three in a row stay unanswered, the next poll fails with
/// [PppLinkError::Unresponsive].
pub struct PppLinkControl {
    peer_magic: [u8; 4],
    peer_mru: usize,
    ipcp: Ipcp,
    reject_id: u8,
    /// The peer's Configure-Ack of our last LCP request, unframed.
    acked: Vec<u8>,
    /// The link authenticated with CHAP, whose verdict may arrive twice.
    chap: bool,
    echo_id: u8,
    missed: u8,
    due: Instant,
    retired: bool,
}

impl PppLinkControl {
    pub(super) fn new(
        peer_magic: [u8; 4],
        peer_mru: usize,
        ipcp: Ipcp,
        reject_id: u8,
        now: Instant,
    ) -> Self {
        Self {
            peer_magic,
            peer_mru,
            ipcp,
            reject_id,
            acked: vec![2, 1, 0, 4],
            chap: false,
            echo_id: 0,
            missed: 0,
            due: now + ECHO_INTERVAL,
            retired: false,
        }
    }

    /// Discard late duplicates of `acked`, the Configure-Ack of our last LCP
    /// request, rather than ending the link.
    pub(super) fn acknowledging(self, acked: Vec<u8>) -> Self {
        Self { acked, ..self }
    }

    /// Discard late CHAP packets, which would otherwise get a Protocol-Reject.
    pub(super) fn discarding_chap(self, chap: bool) -> Self {
        Self { chap, ..self }
    }

    /// The latest instant at which [Self::poll] must run next.
    pub fn next_poll(&self) -> Instant {
        self.due
    }

    /// Send at most one Echo-Request when due; never catch up with a burst
    /// after a stalled caller. Fails once three requests went unanswered.
    pub fn poll(&mut self, now: Instant) -> Result<Option<Vec<u8>>, PppLinkError> {
        if self.retired {
            return Err(PppLinkError::Closed);
        }
        if now < self.due {
            return Ok(None);
        }
        if self.missed >= MISSED_ECHOES {
            self.retired = true;
            return Err(PppLinkError::Unresponsive);
        }
        self.echo_id = self.echo_id.wrapping_add(1);
        self.missed += 1;
        self.due = now + ECHO_INTERVAL;
        // No local Magic-Number was negotiated, so it is zero (RFC 1661 §6.4).
        Ok(Some(vec![
            255,
            3,
            0xc0,
            0x21,
            9,
            self.echo_id,
            0,
            8,
            0,
            0,
            0,
            0,
        ]))
    }

    /// Classify one authenticated PPP frame of this call.
    pub fn receive<'a>(&mut self, ppp: &'a [u8]) -> Result<PppFrame<'a>, PppLinkError> {
        if self.retired {
            return Err(PppLinkError::Closed);
        }
        let result = self.input(ppp);
        if matches!(result, Err(_) | Ok(PppFrame::Terminated(_))) {
            self.retired = true;
        }
        result
    }

    fn input<'a>(&mut self, ppp: &'a [u8]) -> Result<PppFrame<'a>, PppLinkError> {
        // Do not relax IPv4 framing: address and control are mandatory.
        if let Some(ip) = ppp.strip_prefix(&FRAMED_IPV4) {
            return Ok(PppFrame::Ipv4(ip));
        }
        let frame = ppp.strip_prefix(&[255, 3]).unwrap_or(ppp);
        let Some((protocol, body)) = frame.split_first_chunk::<2>() else {
            return Ok(PppFrame::Discarded);
        };
        match *protocol {
            LCP => self.lcp(body),
            IPCP => match self.ipcp.repeated(frame) {
                Ok(Some(ack)) => Ok(PppFrame::Reply(ack)),
                Ok(None) => Ok(PppFrame::Discarded),
                Err(_) => Err(PppLinkError::Closed),
            },
            // Reauthentication is unsupported; unframed IPv4 is not accepted.
            EAP | IPV4 => Ok(PppFrame::Discarded),
            CHAP if self.chap => Ok(PppFrame::Discarded),
            _ => {
                self.reject_id = self.reject_id.wrapping_add(1);
                Ok(PppFrame::Reply(protocol_reject(
                    self.reject_id,
                    self.peer_mru,
                    frame,
                )))
            }
        }
    }

    fn lcp<'a>(&mut self, body: &[u8]) -> Result<PppFrame<'a>, PppLinkError> {
        let &[code, id, a, b, ..] = body else {
            return Ok(PppFrame::Discarded);
        };
        let Some(packet) = usize::from(u16::from_be_bytes([a, b]))
            .checked_sub(4)
            .and_then(|len| body.get(..4 + len))
        else {
            return Ok(PppFrame::Discarded);
        };
        // Echo codes carry the sender's Magic-Number (RFC 1661 §5.8).
        let echo = packet
            .get(4..8)
            .filter(|magic| *magic == self.peer_magic)
            .map(|_| &packet[8..]);
        match (code, echo) {
            (9, Some(data)) => {
                // Never exceed the peer's MRU, nor what the link's frames carry.
                let data = &data[..data.len().min(reply_limit(self.peer_mru) - 8)];
                let [hi, lo] = ((8 + data.len()) as u16).to_be_bytes();
                let reply = [&[255, 3, 0xc0, 0x21, 10, id, hi, lo, 0, 0, 0, 0][..], data].concat();
                Ok(PppFrame::Reply(reply))
            }
            (10, Some(_)) => {
                // Any reply to one of the outstanding requests proves liveness.
                if self.echo_id.wrapping_sub(id) < self.missed {
                    self.missed = 0;
                }
                Ok(PppFrame::Discarded)
            }
            // Echoes with a foreign magic, and Discard-Requests.
            (9..=11, _) => Ok(PppFrame::Discarded),
            // A late duplicate Ack of our last Configure-Request.
            (2, _) if packet == self.acked.as_slice() => Ok(PppFrame::Discarded),
            (5, _) => Ok(PppFrame::Terminated(terminate_ack(id))),
            _ if !known_lcp_code(code) => {
                self.reject_id = self.reject_id.wrapping_add(1);
                Ok(PppFrame::Reply(code_reject(
                    self.reject_id,
                    self.peer_mru,
                    packet,
                )))
            }
            // The peer refuses IPCP or IPv4: the link cannot carry traffic.
            (8, _) => match packet.get(4..6) {
                Some(protocol) if protocol == IPCP || protocol == IPV4 => Err(PppLinkError::Closed),
                _ => Ok(PppFrame::Discarded),
            },
            // Renegotiation, Terminate-Ack, Code-Reject: not supported once open.
            _ => Err(PppLinkError::Closed),
        }
    }
}

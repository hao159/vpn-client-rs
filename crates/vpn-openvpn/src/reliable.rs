//! Reliability layer of the control channel: numbered messages, retransmission with
//! exponential backoff, bounded windows, in-order delivery and acknowledgements.
//!
//! Sans-I/O: callers pass the current time and drain [`Reliable::poll_transmit`].

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use crate::wire::{ACK_V1, ControlPacket, SessionId};

/// Messages in flight at once. The openvpn reference server keeps 12 receive buffers
/// (`TLS_RELIABLE_N_REC_BUFFERS`); staying well below avoids drops at its end.
pub(crate) const SEND_WINDOW: u32 = 4;
/// Messages accepted ahead of the next expected id. The reference implementation sends
/// at most 6 (`TLS_RELIABLE_N_SEND_BUFFERS`).
pub(crate) const RECV_WINDOW: u32 = 8;
/// Acknowledgements carried by one packet; some servers read no more than four.
pub(crate) const MAX_ACKS_SENT: usize = 4;
/// First retransmission timeout.
pub(crate) const INITIAL_RTO: Duration = Duration::from_secs(1);
/// Retransmission timeout cap. With it a message lost three times is still delivered
/// within 1 + 2 + 4 = 7 s, inside the default connect budget.
pub(crate) const MAX_RTO: Duration = Duration::from_secs(4);

/// One message waiting for its acknowledgement.
#[derive(Debug)]
struct Outgoing {
    id: u32,
    opcode: u8,
    payload: Vec<u8>,
    /// `None` until first sent.
    resend_at: Option<Instant>,
    rto: Duration,
}

/// What [`Reliable::on_message`] did with an incoming message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Received {
    /// New message stored for in-order delivery and acknowledged.
    Fresh,
    /// Already received; acknowledged again (our earlier ACK may have been lost).
    Duplicate,
    /// Beyond the receive window; dropped without acknowledgement.
    OutOfWindow,
}

/// Counters for diagnostics.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReliableStats {
    /// Messages sent again after a timeout.
    pub(crate) retransmits: u64,
    /// Duplicate messages received.
    pub(crate) duplicates: u64,
    /// Messages dropped for being outside the receive window.
    pub(crate) out_of_window: u64,
}

/// Reliable message state for one key id of a control session. Every key id has its own
/// instance, so message ids restart at 0 with each renegotiation.
#[derive(Debug)]
pub(crate) struct Reliable {
    local_sid: SessionId,
    remote_sid: Option<SessionId>,
    key_id: u8,
    next_send_id: u32,
    unacked: VecDeque<Outgoing>,
    next_recv_id: u32,
    received: BTreeMap<u32, Vec<u8>>,
    pending_acks: VecDeque<u32>,
    stats: ReliableStats,
}

impl Reliable {
    /// Creates the state of key id 0 for `local_sid`; the remote session id is set once
    /// known.
    #[cfg(test)]
    pub(crate) fn new(local_sid: SessionId) -> Self {
        Self::for_key(local_sid, 0)
    }

    /// Creates the state of `key_id` (0..=7) for `local_sid`; every packet it builds
    /// carries that key id.
    pub(crate) fn for_key(local_sid: SessionId, key_id: u8) -> Self {
        debug_assert!(key_id < 8, "key ids are three bits");
        Self {
            local_sid,
            remote_sid: None,
            key_id,
            next_send_id: 0,
            unacked: VecDeque::new(),
            next_recv_id: 0,
            received: BTreeMap::new(),
            pending_acks: VecDeque::new(),
            stats: ReliableStats::default(),
        }
    }

    /// Records the peer's session id, needed for every packet that carries ACKs.
    pub(crate) fn set_remote_session(&mut self, sid: SessionId) {
        self.remote_sid = Some(sid);
    }

    /// The local and remote session ids, once the remote one is known.
    pub(crate) fn sessions(&self) -> Option<(SessionId, SessionId)> {
        self.remote_sid.map(|remote| (self.local_sid, remote))
    }

    /// Queues `payload` as the next numbered message with `opcode`.
    pub(crate) fn queue(&mut self, opcode: u8, payload: Vec<u8>) {
        let id = self.next_send_id;
        self.next_send_id += 1;
        self.unacked.push_back(Outgoing {
            id,
            opcode,
            payload,
            resend_at: None,
            rto: INITIAL_RTO,
        });
    }

    /// Removes acknowledged messages. Unknown ids are ignored.
    pub(crate) fn on_acks(&mut self, acks: &[u32]) {
        self.unacked.retain(|m| !acks.contains(&m.id));
    }

    /// Accepts message `id` for in-order delivery.
    pub(crate) fn on_message(&mut self, id: u32, payload: Vec<u8>) -> Received {
        if id < self.next_recv_id || self.received.contains_key(&id) {
            self.stats.duplicates += 1;
            self.ack(id);
            return Received::Duplicate;
        }
        if id - self.next_recv_id >= RECV_WINDOW {
            self.stats.out_of_window += 1;
            return Received::OutOfWindow;
        }
        self.received.insert(id, payload);
        self.ack(id);
        Received::Fresh
    }

    fn ack(&mut self, id: u32) {
        if !self.pending_acks.contains(&id) {
            self.pending_acks.push_back(id);
        }
    }

    /// Next message in order, if it has arrived.
    pub(crate) fn pop_in_order(&mut self) -> Option<Vec<u8>> {
        let payload = self.received.remove(&self.next_recv_id)?;
        self.next_recv_id += 1;
        Some(payload)
    }

    /// True when sent messages still wait for acknowledgement.
    pub(crate) fn has_unacked(&self) -> bool {
        !self.unacked.is_empty()
    }

    /// Diagnostic counters.
    pub(crate) fn stats(&self) -> ReliableStats {
        self.stats
    }

    fn window_end(&self) -> u32 {
        self.unacked
            .front()
            .map_or(self.next_send_id, |m| m.id)
            .saturating_add(SEND_WINDOW)
    }

    fn take_acks(&mut self) -> (Vec<u32>, Option<SessionId>) {
        let Some(remote) = self.remote_sid else {
            return (Vec::new(), None);
        };
        let n = self.pending_acks.len().min(MAX_ACKS_SENT);
        let acks: Vec<u32> = self.pending_acks.drain(..n).collect();
        let sid = (!acks.is_empty()).then_some(remote);
        (acks, sid)
    }

    /// Next datagram to send at `now`: a due message (with piggybacked ACKs) first,
    /// otherwise a standalone ACK. Call until it returns `None`.
    pub(crate) fn poll_transmit(&mut self, now: Instant) -> Option<ControlPacket> {
        let end = self.window_end();
        let due = self
            .unacked
            .iter()
            .position(|m| m.id < end && m.resend_at.is_none_or(|t| t <= now));
        if let Some(i) = due {
            let (acks, ack_session_id) = self.take_acks();
            let m = &mut self.unacked[i];
            if m.resend_at.is_some() {
                self.stats.retransmits += 1;
                m.rto = (m.rto * 2).min(MAX_RTO);
            }
            m.resend_at = Some(now + m.rto);
            return Some(ControlPacket {
                opcode: m.opcode,
                key_id: self.key_id,
                session_id: self.local_sid,
                acks,
                ack_session_id,
                message_id: Some(m.id),
                payload: m.payload.clone(),
            });
        }
        let (acks, ack_session_id) = self.take_acks();
        if acks.is_empty() {
            return None;
        }
        Some(ControlPacket {
            opcode: ACK_V1,
            key_id: self.key_id,
            session_id: self.local_sid,
            acks,
            ack_session_id,
            message_id: None,
            payload: Vec::new(),
        })
    }

    /// Earliest retransmission deadline of a message inside the send window.
    pub(crate) fn next_timeout(&self) -> Option<Instant> {
        let end = self.window_end();
        self.unacked
            .iter()
            .filter(|m| m.id < end)
            .filter_map(|m| m.resend_at)
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{CONTROL_V1, HARD_RESET_CLIENT_V2};

    const LOCAL: SessionId = [1; 8];
    const REMOTE: SessionId = [2; 8];

    fn drain(r: &mut Reliable, now: Instant) -> Vec<ControlPacket> {
        std::iter::from_fn(|| r.poll_transmit(now)).collect()
    }

    fn ids(packets: &[ControlPacket]) -> Vec<Option<u32>> {
        packets.iter().map(|p| p.message_id).collect()
    }

    #[test]
    fn first_message_is_hard_reset_with_id_zero() {
        let now = Instant::now();
        let mut r = Reliable::new(LOCAL);
        r.queue(HARD_RESET_CLIENT_V2, Vec::new());
        let sent = drain(&mut r, now);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].opcode, HARD_RESET_CLIENT_V2);
        assert_eq!(sent[0].message_id, Some(0));
        assert!(sent[0].acks.is_empty());
        assert_eq!(r.next_timeout(), Some(now + INITIAL_RTO));
    }

    #[test]
    fn loss_retransmits_with_capped_backoff() {
        let t0 = Instant::now();
        let mut r = Reliable::new(LOCAL);
        r.queue(CONTROL_V1, b"a".to_vec());
        assert_eq!(drain(&mut r, t0).len(), 1);
        assert!(drain(&mut r, t0 + Duration::from_millis(999)).is_empty());
        let mut t = t0;
        for expected_gap in [1u64, 2, 4, 4, 4] {
            t += Duration::from_secs(expected_gap);
            assert_eq!(r.next_timeout(), Some(t));
            assert_eq!(ids(&drain(&mut r, t)), vec![Some(0)]);
        }
        assert_eq!(r.stats().retransmits, 5);
        r.on_acks(&[0]);
        assert!(!r.has_unacked());
        assert_eq!(r.next_timeout(), None);
    }

    #[test]
    fn send_window_limits_messages_in_flight() {
        let now = Instant::now();
        let mut r = Reliable::new(LOCAL);
        for i in 0..6u8 {
            r.queue(CONTROL_V1, vec![i]);
        }
        assert_eq!(
            ids(&drain(&mut r, now)),
            vec![Some(0), Some(1), Some(2), Some(3)]
        );
        // Acknowledging a later message does not move the window base.
        r.on_acks(&[2]);
        assert!(drain(&mut r, now).is_empty());
        r.on_acks(&[0]);
        assert_eq!(ids(&drain(&mut r, now)), vec![Some(4)]);
        r.on_acks(&[1, 3]);
        assert_eq!(ids(&drain(&mut r, now)), vec![Some(5)]);
    }

    #[test]
    fn reordered_messages_are_delivered_in_order_and_acked() {
        let now = Instant::now();
        let mut r = Reliable::new(LOCAL);
        r.set_remote_session(REMOTE);
        assert_eq!(r.on_message(1, b"b".to_vec()), Received::Fresh);
        assert_eq!(r.pop_in_order(), None);
        assert_eq!(r.on_message(0, b"a".to_vec()), Received::Fresh);
        assert_eq!(r.pop_in_order().unwrap(), b"a");
        assert_eq!(r.pop_in_order().unwrap(), b"b");
        assert_eq!(r.pop_in_order(), None);
        let acks = drain(&mut r, now);
        assert_eq!(acks.len(), 1);
        assert_eq!(acks[0].opcode, ACK_V1);
        assert_eq!(acks[0].acks, vec![1, 0]);
        assert_eq!(acks[0].ack_session_id, Some(REMOTE));
    }

    #[test]
    fn duplicates_are_reacked_not_redelivered() {
        let now = Instant::now();
        let mut r = Reliable::new(LOCAL);
        r.set_remote_session(REMOTE);
        r.on_message(0, b"a".to_vec());
        assert_eq!(r.pop_in_order().unwrap(), b"a");
        drain(&mut r, now);
        assert_eq!(r.on_message(0, b"a".to_vec()), Received::Duplicate);
        assert_eq!(r.pop_in_order(), None);
        assert_eq!(drain(&mut r, now)[0].acks, vec![0]);
        r.on_message(2, b"c".to_vec());
        assert_eq!(r.on_message(2, b"c".to_vec()), Received::Duplicate);
        assert_eq!(r.stats().duplicates, 2);
    }

    #[test]
    fn messages_beyond_receive_window_are_dropped_unacked() {
        let now = Instant::now();
        let mut r = Reliable::new(LOCAL);
        r.set_remote_session(REMOTE);
        assert_eq!(r.on_message(RECV_WINDOW, vec![]), Received::OutOfWindow);
        assert!(drain(&mut r, now).is_empty());
        assert_eq!(r.stats().out_of_window, 1);
        assert_eq!(r.on_message(RECV_WINDOW - 1, vec![]), Received::Fresh);
    }

    #[test]
    fn acks_piggyback_at_most_four_per_packet() {
        let now = Instant::now();
        let mut r = Reliable::new(LOCAL);
        r.set_remote_session(REMOTE);
        for id in 0..6 {
            r.on_message(id, vec![]);
        }
        r.queue(CONTROL_V1, b"x".to_vec());
        let sent = drain(&mut r, now);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].opcode, CONTROL_V1);
        assert_eq!(sent[0].acks, vec![0, 1, 2, 3]);
        assert_eq!(sent[1].opcode, ACK_V1);
        assert_eq!(sent[1].acks, vec![4, 5]);
    }

    #[test]
    fn packets_carry_the_instance_key_id() {
        let now = Instant::now();
        let mut r = Reliable::for_key(LOCAL, 5);
        r.set_remote_session(REMOTE);
        r.queue(crate::wire::SOFT_RESET_V1, Vec::new());
        r.on_message(0, Vec::new());
        let sent = drain(&mut r, now);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            (sent[0].opcode, sent[0].key_id, sent[0].message_id),
            (crate::wire::SOFT_RESET_V1, 5, Some(0))
        );
        assert_eq!(sent[0].acks, vec![0]);
        r.on_message(1, Vec::new());
        let ack = drain(&mut r, now);
        assert_eq!((ack[0].opcode, ack[0].key_id), (ACK_V1, 5));
    }

    /// Two endpoints over a pipe that drops every other datagram still deliver
    /// everything in order.
    #[test]
    fn lossy_pipe_delivers_everything() {
        let mut t = Instant::now();
        let mut a = Reliable::new(LOCAL);
        let mut b = Reliable::new(REMOTE);
        a.set_remote_session(REMOTE);
        b.set_remote_session(LOCAL);
        for i in 0..20u8 {
            a.queue(CONTROL_V1, vec![i]);
        }
        let mut delivered = Vec::new();
        let mut n = 0u32;
        for _ in 0..200 {
            while let Some(p) = a.poll_transmit(t) {
                n += 1;
                if n.is_multiple_of(2) {
                    continue;
                }
                b.on_acks(&p.acks);
                if let Some(id) = p.message_id {
                    b.on_message(id, p.payload);
                }
            }
            while let Some(m) = b.pop_in_order() {
                delivered.push(m[0]);
            }
            while let Some(p) = b.poll_transmit(t) {
                n += 1;
                if n.is_multiple_of(3) {
                    continue;
                }
                a.on_acks(&p.acks);
            }
            if !a.has_unacked() {
                break;
            }
            t = a.next_timeout().unwrap_or(t + Duration::from_millis(100));
        }
        assert_eq!(delivered, (0..20).collect::<Vec<u8>>());
        assert!(!a.has_unacked());
        assert!(a.stats().retransmits > 0);
    }
}

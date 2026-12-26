//! What the stack remembers of each stream to make up for smoltcp.
//!
//! - **Silent peers.** smoltcp's timeout only counts segments inside the receive window.
//!   While the application does not read, the peer's answers can all lie outside: window
//!   scaling rounds the advertised window down, so its right edge can move back by a few
//!   bytes that the peer has already sent, and window probes carry an old sequence number
//!   by design. smoltcp would then abort a stream whose peer answers every probe. Here any
//!   segment of the connection counts.
//! - **Reported losses.** smoltcp ignores received selective acknowledgements. It repeats a
//!   segment early only after three bare duplicate ACKs with an unchanged window, so it
//!   repairs one loss of a window that way at best, and often none when the peer sends data
//!   too. Every other loss waits for the retransmission timer, which starts at 200 ms and
//!   doubles. Here an ACK whose blocks prove a loss is followed by three such duplicates.
//! - **Numbers of bare ACKs.** When the timer fires, smoltcp sets the next sequence number
//!   back, and numbers its bare ACKs and resets with it. The peer has seen that number, so
//!   the segment lies outside its window and it must ignore the ACK. When both ends do so,
//!   neither accepts an ACK again and the stream hangs. Here they carry the highest number
//!   sent, as RFC 9293 asks, or the one the peer expects while its window is closed: it
//!   has not taken the byte of a window probe.

use std::collections::HashMap;
use std::net::SocketAddr;

use bytes::Bytes;
use smoltcp::iface::SocketHandle;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{TcpPacket, TcpSeqNumber};

use crate::segment::Segment;

/// Duplicate ACKs that make smoltcp repeat the first unacknowledged segment.
pub(crate) const DUPLICATE_ACKS: usize = 3;

/// The two ends of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Flow {
    pub(crate) local: SocketAddr,
    pub(crate) remote: SocketAddr,
}

struct Stream {
    handle: SocketHandle,
    /// When the peer was last heard; `None` once the application has released the stream.
    last_heard: Option<Instant>,
    /// The latest loss that smoltcp was told of.
    lost: Option<TcpSeqNumber>,
    /// The end of the data sent so far.
    sent: Option<TcpSeqNumber>,
    /// The latest acknowledgement number of the peer, and whether its window is closed.
    acked: Option<(TcpSeqNumber, bool)>,
}

/// The tracked streams. Only [`Self::track`] adds one, so a peer cannot make the table grow.
#[derive(Default)]
pub(crate) struct Flows {
    streams: HashMap<Flow, Stream>,
    flows: HashMap<SocketHandle, Flow>,
    /// No peer is overdue before this time.
    next_check: Option<Instant>,
}

impl Flows {
    /// Starts tracking `handle`, as if its peer had been heard at `now`.
    pub(crate) fn track(&mut self, handle: SocketHandle, flow: Flow, now: Instant) {
        self.forget(handle);
        self.flows.insert(handle, flow);
        let stream = Stream {
            handle,
            last_heard: Some(now),
            lost: None,
            sent: None,
            acked: None,
        };
        // A new connection may reuse the ends of one that is closed but not yet removed.
        if let Some(previous) = self.streams.insert(flow, stream) {
            self.flows.remove(&previous.handle);
        }
        self.next_check.get_or_insert(now);
    }

    /// Stops timing the peer of `handle`.
    pub(crate) fn release(&mut self, handle: SocketHandle) {
        if let Some(flow) = self.flows.get(&handle)
            && let Some(stream) = self.streams.get_mut(flow)
        {
            stream.last_heard = None;
        }
    }

    /// Stops tracking `handle`.
    pub(crate) fn forget(&mut self, handle: SocketHandle) {
        if let Some(flow) = self.flows.remove(&handle) {
            self.streams.remove(&flow);
        }
    }

    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }

    /// Notes an inbound IP packet. Returns the ACK to repeat [`DUPLICATE_ACKS`] times after
    /// it if it is the first to show that the segment behind this ACK was lost.
    pub(crate) fn inbound(&mut self, packet: &[u8], mtu: usize, now: Instant) -> Option<Bytes> {
        if self.streams.is_empty() {
            return None;
        }
        let segment = Segment::find(packet)?;
        let tcp = segment.tcp(packet);
        // SYN and RST come from a peer that has lost the connection.
        if tcp.syn() || tcp.rst() {
            return None;
        }
        let stream = self.streams.get_mut(&Flow {
            local: segment.destination(packet),
            remote: segment.source(packet),
        })?;
        if !segment.is_intact(packet) {
            return None;
        }
        if let Some(last_heard) = &mut stream.last_heard {
            *last_heard = now;
        }
        // Anyone who can forge the peer's address can send any number. An old one, or one
        // of data that was never sent, says nothing, and smoltcp ignores it too.
        let acked = tcp.ack_number();
        if !tcp.ack()
            || stream.sent.is_none_or(|sent| acked > sent)
            || stream.acked.is_some_and(|(latest, _)| acked < latest)
        {
            return None;
        }
        stream.acked = Some((acked, tcp.window_len() == 0));
        let lost = lost_segment(&tcp, mtu)?;
        if stream.lost.replace(lost) == Some(lost) {
            return None;
        }
        Some(segment.bare_ack(packet))
    }

    /// Notes an outbound IP packet and corrects its sequence number if need be.
    pub(crate) fn outbound(&mut self, packet: &mut [u8]) {
        if self.streams.is_empty() {
            return;
        }
        let Some(segment) = Segment::find(packet) else {
            return;
        };
        let Some(stream) = self.streams.get_mut(&Flow {
            local: segment.source(packet),
            remote: segment.destination(packet),
        }) else {
            return;
        };
        let tcp = segment.tcp(packet);
        let (seq, len) = (tcp.seq_number(), tcp.segment_len());
        if len > 0 {
            let end = seq + len;
            if tcp.syn() {
                // The numbers of an earlier connection between the same ends are void.
                stream.sent = None;
                stream.acked = Some((end, false));
                stream.lost = None;
            }
            if stream.sent.is_none_or(|sent| end > sent) {
                stream.sent = Some(end);
            }
            return;
        }
        // A reset without an ACK answers a segment, with the number that this one expects.
        if tcp.rst() && !tcp.ack() {
            return;
        }
        let next = match stream.acked {
            Some((expected, true)) => Some(expected),
            _ => stream.sent,
        };
        if let Some(next) = next
            && seq != next
        {
            segment.edit(packet, |tcp| tcp.set_seq_number(next));
        }
    }

    /// Stops timing the peers not heard for `timeout` and returns their sockets.
    pub(crate) fn overdue(&mut self, now: Instant, timeout: Duration) -> Vec<SocketHandle> {
        if self.next_check.is_none_or(|at| now < at) {
            return Vec::new();
        }
        let mut overdue = Vec::new();
        let mut next = None;
        for stream in self.streams.values_mut() {
            let Some(last_heard) = stream.last_heard else {
                continue;
            };
            let deadline = last_heard + timeout;
            if now >= deadline {
                stream.last_heard = None;
                overdue.push(stream.handle);
            } else {
                next = Some(next.map_or(deadline, |next: Instant| next.min(deadline)));
            }
        }
        self.next_check = next;
        overdue
    }

    /// Time until [`Self::overdue`] has to run again, if any peer is timed.
    pub(crate) fn delay(&self, now: Instant) -> Option<Duration> {
        self.next_check
            .map(|at| if at > now { at - now } else { Duration::ZERO })
    }
}

/// The start of a segment that the SACK blocks of `tcp` show to be lost: the peer holds
/// more than two packets of `mtu` bytes from behind it (RFC 6675).
fn lost_segment(tcp: &TcpPacket<&[u8]>, mtu: usize) -> Option<TcpSeqNumber> {
    let ack = tcp.ack_number();
    let mut blocks = tcp.selective_ack_ranges().ok()?.map(|block| {
        let (start, end) = block?;
        Some([start, end].map(|seq| TcpSeqNumber(seq.cast_signed())))
    });
    // A first block inside the second reports a duplicate (RFC 2883).
    if let [Some(first), Some(second), _] = blocks
        && first[0] >= second[0]
        && first[1] <= second[1]
    {
        blocks[0] = None;
    }
    let mut held = 0;
    for [start, end] in blocks.into_iter().flatten() {
        // A block that is not beyond the ACK reports a duplicate and no gap.
        if start > ack && end > start {
            held += end - start;
        }
    }
    (held > 2 * mtu).then_some(ack)
}

#[cfg(test)]
mod tests;

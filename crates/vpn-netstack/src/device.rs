//! smoltcp device over the bounded packet channel.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::{Bytes, BytesMut};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use tokio::sync::mpsc;

use crate::flows::{DUPLICATE_ACKS, Flows};
use crate::reassembly::{Inbound, Reassembler};

/// Packets dropped inside the netstack; shared by the device and the stack handle.
#[derive(Default)]
pub(crate) struct DropCounters {
    /// Inbound packets rejected as malformed or larger than the MTU, and fragments of
    /// packets that never became whole.
    pub dropped_in: AtomicU64,
    /// Outbound packets lost because the channel was full or closed.
    pub dropped_out: AtomicU64,
}

/// Medium-IP device: inbound packets come from a queue filled by the stack task,
/// outbound packets go to the engine channel without blocking.
pub(crate) struct ChannelDevice {
    rx_queue: VecDeque<Bytes>,
    fragments: Reassembler,
    /// Sees every packet to and from smoltcp.
    pub(crate) flows: Flows,
    tx: Option<mpsc::Sender<Bytes>>,
    mtu: usize,
    counters: Arc<DropCounters>,
    /// Set when `transmit` found the outbound channel full since the last reset.
    pub(crate) tx_blocked: bool,
}

impl ChannelDevice {
    pub(crate) fn new(tx: mpsc::Sender<Bytes>, mtu: usize, counters: Arc<DropCounters>) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            fragments: Reassembler::default(),
            flows: Flows::default(),
            tx: Some(tx),
            mtu,
            counters,
            tx_blocked: false,
        }
    }

    /// Drops the outbound sender and buffered inbound packets once the stack shuts down,
    /// so surviving socket handles cannot keep the engine's packet channel open.
    pub(crate) fn close(&mut self) {
        self.tx = None;
        self.rx_queue.clear();
        self.fragments.clear();
        self.flows.clear();
    }

    /// Queues an inbound packet for the next poll once all its fragments are in, or counts
    /// it as dropped when it is not a plausible IP packet of at most `mtu` bytes.
    pub(crate) fn push_inbound(&mut self, packet: Bytes, now: Instant) {
        let dropped = if vpn_core::is_plausible_ip_packet(&packet, self.mtu) {
            match self.fragments.push(packet, now) {
                Inbound::Packet { packet, discarded } => {
                    self.rx_queue.push_back(packet);
                    discarded
                }
                Inbound::Held { discarded } | Inbound::Refused { discarded } => discarded,
            }
        } else {
            1
        };
        self.counters
            .dropped_in
            .fetch_add(dropped as u64, Ordering::Relaxed);
    }
}

/// Receive token holding one inbound packet.
pub(crate) struct RxTok(Bytes);

/// Transmit token writing one packet into the outbound channel.
pub(crate) struct TxTok<'a> {
    tx: Option<&'a mpsc::Sender<Bytes>>,
    flows: &'a mut Flows,
    dropped: &'a AtomicU64,
}

impl RxToken for RxTok {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl TxToken for TxTok<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = BytesMut::zeroed(len);
        let r = f(&mut buf);
        self.flows.outbound(&mut buf);
        match self.tx {
            Some(tx) if tx.try_send(buf.freeze()).is_ok() => {}
            _ => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        r
    }
}

impl Device for ChannelDevice {
    type RxToken<'a>
        = RxTok
    where
        Self: 'a;
    type TxToken<'a>
        = TxTok<'a>
    where
        Self: 'a;

    fn receive(&mut self, timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx_queue.pop_front()?;
        if let Some(ack) = self.flows.inbound(&packet, self.mtu, timestamp) {
            for _ in 0..DUPLICATE_ACKS {
                self.rx_queue.push_front(ack.clone());
            }
        }
        Some((
            RxTok(packet),
            TxTok {
                tx: self.tx.as_ref(),
                flows: &mut self.flows,
                dropped: &self.counters.dropped_out,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        let tx = self.tx.as_ref()?;
        if tx.capacity() == 0 {
            self.tx_blocked = true;
            return None;
        }
        Some(TxTok {
            tx: Some(tx),
            flows: &mut self.flows,
            dropped: &self.counters.dropped_out,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = None;
        caps
    }
}

//! Steady-state loop of an established IPsec tunnel.
//!
//! One task owns the UDP socket (through the [`Exchanger`]), the IKE SA and the ESP SA.
//! Datagrams are told apart by their first bytes: the non-ESP marker for IKE, `0xFF` for a
//! NAT keepalive, our inbound SPI for ESP. A single deadline covers the liveness check,
//! its retransmissions, NAT keepalives and drop reports; it is checked before every
//! `select!` so a busy packet arm cannot starve the timers. Channel sends never wait: a
//! full channel drops the packet and the drop is counted.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use bytes::Bytes;
use ipnet::IpNet;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpn_core::{Direction, EnginePackets, SessionEvent, VpnError};

use crate::esp::{EspDrop, EspInbound, EspSa};
use crate::exchange::{Exchanger, NON_ESP_MARKER};
use crate::handshake::IkeSa;
use crate::sk::IkeSaCrypto;
use crate::wire::{Delete, Header, Notify, Payload, exchange, flags, notify, protocol};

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

/// Our outstanding INFORMATIONAL request (window size 1).
struct Pending {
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
}

struct State {
    ex: Exchanger,
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    crypto: IkeSaCrypto,
    next_request_id: u32,
    next_peer_request_id: u32,
    /// Message id and bytes of our last response, resent for a retransmitted request.
    last_response: Option<(u32, Vec<u8>)>,
    esp: EspSa,
    child_outbound_spi: [u8; 4],
    child_inbound_spi: [u8; 4],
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
        d
    }

    fn header(&self, exchange: u8, response: bool, message_id: u32) -> Header {
        Header {
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            exchange,
            flags: if response {
                flags::INITIATOR | flags::RESPONSE
            } else {
                flags::INITIATOR
            },
            message_id,
        }
    }

    /// Seals our next INFORMATIONAL request, advancing the message id.
    fn seal_request(&mut self, payloads: &[Payload]) -> vpn_core::Result<(u32, Vec<u8>)> {
        let message_id = self.next_request_id;
        let header = self.header(exchange::INFORMATIONAL, false, message_id);
        let msg = self
            .crypto
            .seal(&header, payloads)
            .map_err(|e| VpnError::TunnelLost(format!("ike protection: {e}")))?;
        self.next_request_id = message_id.wrapping_add(1);
        Ok((message_id, msg))
    }

    async fn send_ike(&mut self, msg: &[u8]) -> vpn_core::Result<()> {
        check_io(self.ex.send(msg).await, &mut self.counters.transient_io)?;
        self.last_tx = Instant::now();
        Ok(())
    }

    async fn timers(&mut self, events: &mpsc::Sender<SessionEvent>) -> vpn_core::Result<()> {
        let now = Instant::now();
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
            let (message_id, datagram) = self.seal_request(&[])?;
            self.pending = Some(Pending {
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
        if datagram.len() >= 4 && datagram[..4] == self.esp.inbound_spi() {
            self.inbound_esp(datagram);
            return Ok(());
        }
        self.counters.foreign += 1;
        Ok(())
    }

    fn inbound_esp(&mut self, datagram: &[u8]) {
        match self.esp.open(datagram, Instant::now().into_std()) {
            Ok(inbound) => {
                self.last_rx = Instant::now();
                if !self.esp_confirmed {
                    self.esp_confirmed = true;
                    tracing::debug!("first authenticated ESP-in-UDP packet from the gateway");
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
        if h.spi_i != self.spi_i || h.spi_r != self.spi_r {
            self.counters.ike_dropped += 1;
            return Ok(());
        }
        if h.is_response() {
            return self.inbound_response(&h, msg);
        }
        if h.message_id == self.next_peer_request_id.wrapping_sub(1)
            && let Some((id, response)) = &self.last_response
            && *id == h.message_id
            && self.crypto.open(msg).is_ok()
        {
            // A retransmitted request: resend our response unchanged. It does not count
            // as liveness: a byte-for-byte replay authenticates every time, so an
            // on-path attacker could repeat it to hide a dead tunnel.
            let response = response.clone();
            return self.send_ike(&response).await;
        }
        if h.message_id != self.next_peer_request_id {
            self.counters.ike_dropped += 1;
            return Ok(());
        }
        let Ok((_, payloads)) = self.crypto.open(msg) else {
            self.counters.ike_dropped += 1;
            return Ok(());
        };
        self.last_rx = Instant::now();
        self.next_peer_request_id = h.message_id.wrapping_add(1);
        let (reply, end) = self.answer(h.exchange, &payloads);
        let header = self.header(h.exchange, true, h.message_id);
        let response = self
            .crypto
            .seal(&header, &reply)
            .map_err(|e| VpnError::TunnelLost(format!("ike protection: {e}")))?;
        self.last_response = Some((h.message_id, response.clone()));
        self.send_ike(&response).await?;
        match end {
            Some(why) => Err(VpnError::TunnelLost(why)),
            None => Ok(()),
        }
    }

    /// Our response to an authenticated gateway request, and the reason the tunnel ends
    /// after sending it, if it does.
    fn answer(&self, kind: u8, payloads: &[Payload]) -> (Vec<Payload>, Option<String>) {
        match kind {
            exchange::INFORMATIONAL => {
                for p in payloads {
                    let Payload::Delete(d) = p else { continue };
                    if d.protocol == protocol::IKE {
                        return (Vec::new(), Some(GATEWAY_DELETED_IKE_SA.into()));
                    }
                    // The gateway names the SPI it receives on: our outbound SPI.
                    if d.protocol == protocol::ESP
                        && d.spis
                            .iter()
                            .any(|s| s.as_slice() == self.child_outbound_spi)
                    {
                        let ours = Payload::Delete(Delete {
                            protocol: protocol::ESP,
                            spis: vec![self.child_inbound_spi.to_vec()],
                        });
                        return (vec![ours], Some("gateway deleted the child SA".into()));
                    }
                }
                // A liveness check, or notifications this client does not act on.
                (Vec::new(), None)
            }
            exchange::CREATE_CHILD_SA => (
                vec![Payload::Notify(Notify::new(
                    notify::NO_ADDITIONAL_SAS,
                    Vec::new(),
                ))],
                Some("gateway started a rekey, which this client does not support".into()),
            ),
            _ => (
                vec![Payload::Notify(Notify::new(
                    notify::INVALID_SYNTAX,
                    Vec::new(),
                ))],
                None,
            ),
        }
    }

    fn inbound_response(&mut self, h: &Header, msg: &[u8]) -> vpn_core::Result<()> {
        let matches = self
            .pending
            .as_ref()
            .is_some_and(|p| p.message_id == h.message_id && h.exchange == exchange::INFORMATIONAL);
        if !matches || self.crypto.open(msg).is_err() {
            self.counters.ike_dropped += 1;
            return Ok(());
        }
        tracing::debug!(message_id = h.message_id, "liveness check answered");
        self.pending = None;
        self.last_rx = Instant::now();
        Ok(())
    }

    async fn outbound(&mut self, p: &[u8]) -> vpn_core::Result<()> {
        if !vpn_core::outbound_allowed(p, self.mtu, &self.routes) {
            self.dropped_out += 1;
            return Ok(());
        }
        self.esp
            .seal(p, &mut self.out)
            .map_err(|e| VpnError::TunnelLost(e.to_string()))?;
        check_io(
            self.ex.send_raw(&self.out).await,
            &mut self.counters.transient_io,
        )?;
        self.last_tx = Instant::now();
        Ok(())
    }

    /// Best-effort DELETE of the IKE SA on the way out, so the gateway frees the SAs and
    /// the lease at once. Not retransmitted and not awaited. If our liveness request is
    /// still unanswered, the DELETE takes the next message id; a gateway that never got
    /// that request (window size 1) drops it, which only happens on a path already losing
    /// packets.
    fn notify_exit(&mut self) {
        send_delete(
            &self.ex,
            self.spi_i,
            self.spi_r,
            &mut self.crypto,
            &mut self.next_request_id,
        );
    }

    /// Flushes what the netstack already queued (typically RSTs), without waiting.
    fn flush_outbound(&mut self, from_netstack: &mut mpsc::Receiver<Bytes>) {
        while let Ok(p) = from_netstack.try_recv() {
            if vpn_core::outbound_allowed(&p, self.mtu, &self.routes)
                && self.esp.seal(&p, &mut self.out).is_ok()
            {
                let _ = self.ex.try_send_raw(&self.out);
            }
        }
    }
}

/// Seals and sends a DELETE of the IKE SA without waiting for space or an answer.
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
/// deleting or rekeying the SA, or a failed liveness check.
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
        spi_i: ike.spi_i,
        spi_r: ike.spi_r,
        crypto: ike.crypto,
        next_request_id: ike.next_request_id,
        next_peer_request_id: ike.next_peer_request_id,
        last_response: None,
        esp,
        child_outbound_spi: ike.child.outbound_spi,
        child_inbound_spi: ike.child.inbound_spi,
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
    // Every other error exit (child SA deleted, rekey, sequence numbers exhausted, socket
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

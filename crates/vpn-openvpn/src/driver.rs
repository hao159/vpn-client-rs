//! Steady-state loop of an established OpenVPN tunnel.
//!
//! One task owns the connection to the server, the control channel and the data channel. A single
//! deadline covers control retransmissions, renegotiation timers, pings, ping-restart
//! and drop reports; it is checked before every `select!` so a busy packet arm cannot
//! starve the timers. Channel sends never wait: a full channel drops the packet and the
//! drop is counted. While a TCP connection has too much unsent, no packet is taken from
//! the network stack.
//!
//! Renegotiation runs in the control channel; the driver applies the key changes it
//! reports to the data channel after every control step, and asks for a renegotiation
//! when the outbound packet ids reach their trigger. The control channel the driver
//! owns also holds the session's credentials: the password until the first
//! `auth-token`, then the latest token, for as long as renegotiations need them, and
//! drops them with the driver.

use std::net::IpAddr;
use std::time::Duration;

use bytes::Bytes;
use ipnet::IpNet;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpn_core::{Direction, EnginePackets, SessionEvent, VpnError};

use crate::control::{ControlChannel, KeyEvent};
use crate::data::{DataKeys, Inbound, OCC_EXIT, OCC_MAGIC, PING_MAGIC};
use crate::link::{Link, LinkEvent};
use crate::wire;

/// Interval of drop reports.
const REPORT_INTERVAL: Duration = Duration::from_secs(1);
/// Receive buffer: one datagram of the largest IP packet plus overhead.
pub(crate) const BUF_SIZE: usize = vpn_core::MAX_IP_PACKET + 64;

/// Sends every packet the control channel has ready.
pub(crate) async fn flush_control(
    control: &mut ControlChannel,
    link: &mut Link,
    now: Instant,
    transient: &mut u64,
) -> vpn_core::Result<()> {
    while let Some(d) = control.poll_transmit(now.into_std())? {
        link.send(&d, transient).await?;
    }
    Ok(())
}

/// Everything [`run`] needs.
pub(crate) struct DriverParams {
    pub(crate) control: ControlChannel,
    pub(crate) data: DataKeys,
    /// The connection to the server.
    pub(crate) link: Link,
    pub(crate) packets: EnginePackets,
    /// Pushed routes plus the tunnel subnet.
    pub(crate) routes: Vec<IpNet>,
    /// Pushed local addresses.
    pub(crate) local: Vec<IpAddr>,
    pub(crate) mtu: usize,
    /// Send a ping after this long without outbound traffic.
    pub(crate) ping: Option<Duration>,
    /// End the tunnel after this long without authenticated inbound traffic.
    pub(crate) ping_restart: Option<Duration>,
    pub(crate) events: mpsc::Sender<SessionEvent>,
    pub(crate) cancel: CancellationToken,
}

/// Packets taken from the server in a row before the tunnel's own traffic gets a turn, and
/// most packets of that turn. The driver prefers inbound packets, which would otherwise
/// keep outbound ones waiting for as long as the server sends.
const BURST: u32 = 32;

struct State {
    control: ControlChannel,
    data: DataKeys,
    to_netstack: mpsc::Sender<Bytes>,
    routes: Vec<IpNet>,
    local: Vec<IpAddr>,
    mtu: usize,
    ping: Option<Duration>,
    ping_restart: Option<Duration>,
    last_tx: Instant,
    last_rx: Instant,
    next_report: Instant,
    dropped_in: u64,
    dropped_out: u64,
    transient: u64,
    out: Vec<u8>,
}

impl State {
    fn deadline(&self) -> Instant {
        let mut d = self.next_report;
        if let Some(t) = self.control.next_timeout() {
            d = d.min(Instant::from_std(t));
        }
        if let Some(p) = self.ping {
            d = d.min(self.last_tx + p);
        }
        if let Some(r) = self.ping_restart {
            d = d.min(self.last_rx + r);
        }
        d
    }

    async fn send_data(&mut self, link: &mut Link, plaintext: &[u8]) -> vpn_core::Result<()> {
        self.data.seal(plaintext, &mut self.out)?;
        link.send(&self.out, &mut self.transient).await?;
        self.last_tx = Instant::now();
        self.renegotiate_worn_key(link).await
    }

    /// Asks for a renegotiation when the newest data key nears one of its limits.
    async fn renegotiate_worn_key(&mut self, link: &mut Link) -> vpn_core::Result<()> {
        if self.data.inbound_spent() {
            return Err(VpnError::TunnelLost(
                "data channel key reached its limit before a renegotiation replaced it".into(),
            ));
        }
        if self.data.wants_renegotiation() {
            let now = Instant::now();
            // A no-op while a renegotiation runs.
            self.control.request_renegotiation(now.into_std())?;
            flush_control(&mut self.control, link, now, &mut self.transient).await?;
        }
        Ok(())
    }

    /// Applies the control channel's key changes to the data channel, in order.
    fn apply_key_events(&mut self) {
        while let Some(event) = self.control.poll_key_event() {
            match event {
                KeyEvent::Install { key_id, keys } => {
                    self.data.install(key_id, &keys);
                    tracing::debug!(key_id, "openvpn data channel key installed");
                }
                KeyEvent::Switch { key_id } => self.data.switch_to(key_id),
                KeyEvent::Retire { key_id } => self.data.retire(key_id),
            }
        }
    }

    async fn timers(
        &mut self,
        link: &mut Link,
        events: &mpsc::Sender<SessionEvent>,
    ) -> vpn_core::Result<()> {
        let now = Instant::now();
        if let Some(r) = self.ping_restart
            && now >= self.last_rx + r
        {
            return Err(VpnError::TunnelLost(format!(
                "no authenticated traffic from the server for {}s (ping-restart)",
                r.as_secs()
            )));
        }
        self.control.handle_timeout(now.into_std())?;
        self.apply_key_events();
        flush_control(&mut self.control, link, now, &mut self.transient).await?;
        if let Some(p) = self.ping
            && now >= self.last_tx + p
        {
            self.send_data(link, &PING_MAGIC).await?;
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

    async fn inbound(&mut self, link: &mut Link, datagram: &[u8]) -> vpn_core::Result<()> {
        let Some(op) = wire::opcode(datagram) else {
            return Ok(());
        };
        if !wire::is_data(op) {
            if self
                .control
                .handle_datagram(datagram, Instant::now().into_std())?
            {
                self.last_rx = Instant::now();
            }
            self.apply_key_events();
            return flush_control(&mut self.control, link, Instant::now(), &mut self.transient)
                .await;
        }
        match self.data.open(datagram, Instant::now().into_std()) {
            Ok(Inbound::Packet(p)) => {
                self.last_rx = Instant::now();
                if !self.inbound_allowed(&p) || self.to_netstack.try_send(Bytes::from(p)).is_err() {
                    self.dropped_in += 1;
                }
            }
            Ok(Inbound::Ping) => self.last_rx = Instant::now(),
            Ok(Inbound::Occ(Some(OCC_EXIT))) => {
                return Err(VpnError::TunnelLost(
                    "server sent an exit notification".into(),
                ));
            }
            Ok(Inbound::Occ(_)) => self.last_rx = Instant::now(),
            Err(reason) => {
                tracing::trace!(?reason, "data packet dropped");
                self.dropped_in += 1;
            }
        }
        self.renegotiate_worn_key(link).await
    }

    /// Plausible, from a routed source, addressed to us.
    fn inbound_allowed(&self, p: &[u8]) -> bool {
        vpn_core::inbound_allowed(p, self.mtu, &self.routes, &self.local)
    }

    /// Plausible and routed into the tunnel; anything else is never encrypted.
    fn outbound_allowed(&self, p: &[u8]) -> bool {
        vpn_core::outbound_allowed(p, self.mtu, &self.routes, &self.local)
    }

    /// Best-effort OCC exit notification so the server frees the client slot at once
    /// instead of waiting for ping-restart. On TCP the end of the stream says the same.
    fn notify_exit(&mut self, link: &mut Link) {
        if link.is_stream() {
            return;
        }
        let mut exit = OCC_MAGIC.to_vec();
        exit.push(OCC_EXIT);
        if self.data.seal(&exit, &mut self.out).is_ok() {
            link.send_now(&self.out);
        }
    }

    async fn outbound(&mut self, link: &mut Link, p: &[u8]) -> vpn_core::Result<()> {
        if !self.outbound_allowed(p) {
            self.dropped_out += 1;
            return Ok(());
        }
        self.send_data(link, p).await
    }

    /// Sends what already waits, at most [`BURST`] packets.
    async fn outbound_burst(
        &mut self,
        link: &mut Link,
        from_netstack: &mut mpsc::Receiver<Bytes>,
    ) -> vpn_core::Result<()> {
        for _ in 0..BURST {
            if !link.has_room() {
                break;
            }
            let Ok(p) = from_netstack.try_recv() else {
                break;
            };
            self.outbound(link, &p).await?;
        }
        Ok(())
    }
}

/// Runs the tunnel until cancellation, the netstack closing its channel, a fatal
/// control-channel event or ping-restart.
pub(crate) async fn run(params: DriverParams) -> vpn_core::Result<()> {
    let DriverParams {
        control,
        data,
        mut link,
        packets,
        routes,
        local,
        mtu,
        ping,
        ping_restart,
        events,
        cancel,
    } = params;
    let EnginePackets {
        to_netstack,
        mut from_netstack,
    } = packets;
    let now = Instant::now();
    let mut st = State {
        control,
        data,
        to_netstack,
        routes,
        local,
        mtu,
        ping,
        ping_restart,
        last_tx: now,
        last_rx: now,
        next_report: now + REPORT_INTERVAL,
        dropped_in: 0,
        dropped_out: 0,
        transient: 0,
        out: Vec::with_capacity(BUF_SIZE),
    };
    let mut inb = vec![0u8; BUF_SIZE];
    // Inbound packets since the last chance for outbound ones.
    let mut streak = 0;
    let result = loop {
        if streak >= BURST {
            streak = 0;
            if let Err(e) = st.outbound_burst(&mut link, &mut from_netstack).await {
                break Err(e);
            }
        }
        if Instant::now() >= st.deadline()
            && let Err(e) = st.timers(&mut link, &events).await
        {
            break Err(e);
        }
        let deadline = st.deadline();
        let step = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                // Flush what the netstack already queued (typically RSTs).
                while let Ok(p) = from_netstack.try_recv() {
                    if st.outbound_allowed(&p) && st.data.seal(&p, &mut st.out).is_ok() {
                        link.send_now(&st.out);
                    }
                }
                st.notify_exit(&mut link);
                break Ok(());
            }
            _ = tokio::time::sleep_until(deadline) => st.timers(&mut link, &events).await,
            r = link.recv(&mut inb, &mut st.transient) => match r {
                Ok(Some(LinkEvent::Packet(n))) => {
                    streak += 1;
                    st.inbound(&mut link, &inb[..n]).await
                }
                Ok(Some(LinkEvent::Room) | None) => Ok(()),
                Err(e) => Err(e),
            },
            p = from_netstack.recv(), if link.has_room() => match p {
                Some(p) => {
                    streak = 0;
                    st.outbound(&mut link, &p).await
                }
                None => {
                    // The session retires its netstack before cancelling the tunnel.
                    st.notify_exit(&mut link);
                    break Ok(());
                }
            },
        };
        if let Err(e) = step {
            break Err(e);
        }
    };
    if matches!(result, Err(VpnError::TunnelLost(_))) {
        // A server that still reads our data keys frees the address for the next connection;
        // otherwise it may hand out another one, which ends a session that must keep its own.
        st.notify_exit(&mut link);
    }
    link.close().await;
    let drops = st.control.drops();
    tracing::debug!(
        transient_io = st.transient,
        control_malformed = drops.malformed,
        control_foreign = drops.foreign_session,
        control_out_of_window = drops.out_of_window,
        control_unknown_key = drops.unknown_key,
        control_lame_duck_failed = drops.lame_duck_failed,
        control_unauthenticated = drops.unauthenticated,
        control_replayed = drops.replayed,
        push_options_ignored = drops.push_options_ignored,
        ok = result.is_ok(),
        "openvpn driver stopped"
    );
    result
}

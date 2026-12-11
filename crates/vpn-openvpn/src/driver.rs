//! Steady-state loop of an established OpenVPN tunnel.
//!
//! One task owns the UDP socket, the control channel and the data channel. A single
//! deadline covers control retransmissions, renegotiation timers, pings, ping-restart
//! and drop reports; it is checked before every `select!` so a busy packet arm cannot
//! starve the timers. Channel sends never wait: a full channel drops the packet and the
//! drop is counted.
//!
//! Renegotiation runs in the control channel; the driver applies the key changes it
//! reports to the data channel after every control step, and asks for a renegotiation
//! when the outbound packet ids reach their trigger. The control channel the driver
//! owns also holds the session's credentials: the password until the first
//! `auth-token`, then the latest token, for as long as renegotiations need them, and
//! drops them with the driver.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use bytes::Bytes;
use ipnet::IpNet;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpn_core::{Direction, EnginePackets, SessionEvent, VpnError};

use crate::control::{ControlChannel, KeyEvent};
use crate::data::{DataKeys, Inbound, OCC_EXIT, OCC_MAGIC, PING_MAGIC};
use crate::wire;

/// Interval of drop reports.
const REPORT_INTERVAL: Duration = Duration::from_secs(1);
/// Receive buffer: one datagram of the largest IP packet plus overhead.
pub(crate) const BUF_SIZE: usize = vpn_core::MAX_IP_PACKET + 64;

/// Maps a UDP I/O result: errors that ICMP or a local condition can cause are counted
/// and ignored (`Ok(None)`), as unauthenticated input must not end the tunnel; any
/// other error ends the caller.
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

/// Sends one datagram without waiting, for the best-effort sends on the way out. A direct
/// non-blocking syscall: tokio's `try_send` refuses without one whenever its cached
/// readiness says not writable, which would silently drop the exit notification.
fn send_now(socket: &UdpSocket, datagram: &[u8]) {
    if let Err(e) = socket2::SockRef::from(socket).send(datagram) {
        tracing::debug!(error = %e, "best-effort send on exit failed");
    }
}

/// Sends every datagram the control channel has ready.
pub(crate) async fn flush_control(
    control: &mut ControlChannel,
    socket: &UdpSocket,
    now: Instant,
    transient: &mut u64,
) -> vpn_core::Result<()> {
    while let Some(d) = control.poll_transmit(now.into_std())? {
        check_io(socket.send(&d).await, transient)?;
    }
    Ok(())
}

/// Everything [`run`] needs.
pub(crate) struct DriverParams {
    pub(crate) control: ControlChannel,
    pub(crate) data: DataKeys,
    /// UDP socket connected to the server.
    pub(crate) socket: UdpSocket,
    pub(crate) packets: EnginePackets,
    /// Pushed routes plus the tunnel subnet.
    pub(crate) routes: Vec<IpNet>,
    /// Pushed local address.
    pub(crate) local: IpAddr,
    pub(crate) mtu: usize,
    /// Send a ping after this long without outbound traffic.
    pub(crate) ping: Option<Duration>,
    /// End the tunnel after this long without authenticated inbound traffic.
    pub(crate) ping_restart: Option<Duration>,
    pub(crate) events: mpsc::Sender<SessionEvent>,
    pub(crate) cancel: CancellationToken,
}

struct State {
    control: ControlChannel,
    data: DataKeys,
    to_netstack: mpsc::Sender<Bytes>,
    routes: Vec<IpNet>,
    local: IpAddr,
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

    async fn send_data(&mut self, socket: &UdpSocket, plaintext: &[u8]) -> vpn_core::Result<()> {
        self.data.seal(plaintext, &mut self.out)?;
        check_io(socket.send(&self.out).await, &mut self.transient)?;
        self.last_tx = Instant::now();
        if self.data.wants_renegotiation() {
            // A no-op while a renegotiation runs.
            self.control
                .request_renegotiation(self.last_tx.into_std())?;
            flush_control(&mut self.control, socket, self.last_tx, &mut self.transient).await?;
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
        socket: &UdpSocket,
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
        flush_control(&mut self.control, socket, now, &mut self.transient).await?;
        if let Some(p) = self.ping
            && now >= self.last_tx + p
        {
            self.send_data(socket, &PING_MAGIC).await?;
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

    async fn inbound(&mut self, socket: &UdpSocket, datagram: &[u8]) -> vpn_core::Result<()> {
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
            return flush_control(
                &mut self.control,
                socket,
                Instant::now(),
                &mut self.transient,
            )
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
        Ok(())
    }

    /// Plausible, from a routed source, addressed to us.
    fn inbound_allowed(&self, p: &[u8]) -> bool {
        vpn_core::inbound_allowed(p, self.mtu, &self.routes, self.local)
    }

    /// Plausible and routed into the tunnel; anything else is never encrypted.
    fn outbound_allowed(&self, p: &[u8]) -> bool {
        vpn_core::outbound_allowed(p, self.mtu, &self.routes)
    }

    /// Best-effort OCC exit notification so the server frees the client slot at once
    /// instead of waiting for ping-restart.
    fn notify_exit(&mut self, socket: &UdpSocket) {
        let mut exit = OCC_MAGIC.to_vec();
        exit.push(OCC_EXIT);
        if self.data.seal(&exit, &mut self.out).is_ok() {
            send_now(socket, &self.out);
        }
    }

    async fn outbound(&mut self, socket: &UdpSocket, p: &[u8]) -> vpn_core::Result<()> {
        if !self.outbound_allowed(p) {
            self.dropped_out += 1;
            return Ok(());
        }
        self.send_data(socket, p).await
    }
}

/// Runs the tunnel until cancellation, the netstack closing its channel, a fatal
/// control-channel event or ping-restart.
pub(crate) async fn run(params: DriverParams) -> vpn_core::Result<()> {
    let DriverParams {
        control,
        data,
        socket,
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
    let result = loop {
        if Instant::now() >= st.deadline()
            && let Err(e) = st.timers(&socket, &events).await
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
                        send_now(&socket, &st.out);
                    }
                }
                st.notify_exit(&socket);
                break Ok(());
            }
            _ = tokio::time::sleep_until(deadline) => st.timers(&socket, &events).await,
            r = socket.recv(&mut inb) => match check_io(r, &mut st.transient) {
                Ok(Some(n)) => st.inbound(&socket, &inb[..n]).await,
                Ok(None) => Ok(()),
                Err(e) => Err(e),
            },
            p = from_netstack.recv() => match p {
                Some(p) => st.outbound(&socket, &p).await,
                None => {
                    // The session retires its netstack before cancelling the tunnel.
                    st.notify_exit(&socket);
                    break Ok(());
                }
            },
        };
        if let Err(e) = step {
            break Err(e);
        }
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_errors_are_counted() {
        let mut n = 0;
        let r: io::Result<()> = Err(io::ErrorKind::ConnectionRefused.into());
        assert!(matches!(check_io(r, &mut n), Ok(None)));
        #[cfg(unix)]
        {
            // Protocol unreachable: an ICMP error with no portable ErrorKind.
            let r: io::Result<()> = Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT));
            assert!(matches!(check_io(r, &mut n), Ok(None)));
            n -= 1;
        }
        let r: io::Result<()> = Err(io::ErrorKind::InvalidInput.into());
        assert!(matches!(check_io(r, &mut n), Err(VpnError::Io(_))));
        assert_eq!(n, 1);
    }
}

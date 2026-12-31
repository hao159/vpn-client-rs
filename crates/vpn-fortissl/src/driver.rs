//! Steady-state loop of an established tunnel.
//!
//! One task owns the TLS connection, the PPP link and the session cookie. It deframes
//! what the gateway sends and dispatches it by PPP protocol: IPv4 goes to the netstack
//! after the shared inner-packet filters, LCP and IPCP to the link, and anything else
//! gets a Protocol-Reject. Packets from the netstack go out as frames.
//!
//! Timers, checked before every `select!` so busy traffic cannot starve them, and every
//! write is bounded by the liveness window (`idle` times [`MISSED_ECHOES`]) and raced
//! against cancellation, so a stalled connection cannot freeze them either:
//! - after `idle` without bytes from the gateway an LCP Echo-Request goes out, and the
//!   tunnel is lost after [`MISSED_ECHOES`] unanswered ones;
//! - after `idle` without sending anything, an LCP Discard-Request keeps the path warm;
//! - the gateway's XML `idle-timeout` (no IPv4 either way) and `auth-timeout` (since
//!   login) end the tunnel with an event, as the gateway would.
//!
//! Disconnect fits the session's shutdown timeout: an LCP Terminate-Request with up to
//! [`TERMINATE_WAIT`] for the Ack, a TLS close_notify, then the logout with what is left
//! less [`LOGOUT_RESERVE`]. Any other exit leaves the logout to the session guard, which
//! runs it detached.

use std::net::IpAddr;
use std::time::Duration;

use bytes::Bytes;
use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpn_core::{Direction, EnginePackets, SessionEvent, VpnError};

use crate::frame::{self, Decoder, READ_CHUNK};
use crate::logout::SessionGuard;
use crate::ppp::{self, Link};

/// Unanswered echoes after which the tunnel is lost.
pub(crate) const MISSED_ECHOES: u32 = 3;
/// Longest wait for the gateway's Terminate-Ack on disconnect.
pub(crate) const TERMINATE_WAIT: Duration = Duration::from_secs(1);
/// Part of the shutdown budget kept free after the logout, so the driver returns before
/// the session aborts it.
pub(crate) const LOGOUT_RESERVE: Duration = Duration::from_millis(500);
/// Interval of drop reports.
const REPORT_INTERVAL: Duration = Duration::from_secs(1);

/// Writes one PPP packet as a frame.
pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    ppp: &[u8],
) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(frame::HEADER_LEN + ppp.len());
    frame::encode(ppp, &mut out);
    w.write_all(&out).await?;
    w.flush().await
}

/// Everything [`run`] needs. `S` is the tunnel connection: TLS to the gateway in
/// production, an in-memory pipe in tests.
pub(crate) struct DriverParams<S> {
    pub(crate) tls: S,
    /// The decoder, which may already hold frames that followed the negotiation.
    pub(crate) decoder: Decoder,
    pub(crate) link: Link,
    pub(crate) packets: EnginePackets,
    pub(crate) routes: Vec<IpNet>,
    pub(crate) local: IpAddr,
    pub(crate) mtu: usize,
    pub(crate) idle: Duration,
    pub(crate) idle_timeout: Option<Duration>,
    /// When the gateway's `auth-timeout` ends the session.
    pub(crate) auth_expires: Option<Instant>,
    pub(crate) managed: bool,
    pub(crate) shutdown_timeout: Duration,
    pub(crate) guard: SessionGuard,
    pub(crate) events: mpsc::Sender<SessionEvent>,
    pub(crate) cancel: CancellationToken,
}

struct State {
    link: Link,
    decoder: Decoder,
    to_netstack: mpsc::Sender<Bytes>,
    routes: Vec<IpNet>,
    local: IpAddr,
    mtu: usize,
    idle: Duration,
    idle_timeout: Option<Duration>,
    auth_expires: Option<Instant>,
    managed: bool,
    events: mpsc::Sender<SessionEvent>,
    next_echo: Instant,
    missed: u32,
    last_tx: Instant,
    last_user: Instant,
    next_report: Instant,
    dropped_in: u64,
    dropped_out: u64,
    write_pending: bool,
    cancel: CancellationToken,
}

impl State {
    fn wake(&self) -> Instant {
        let mut at = self
            .next_echo
            .min(self.last_tx + self.idle)
            .min(self.next_report);
        if let Some(t) = self.auth_expires {
            at = at.min(t);
        }
        if let Some(t) = self.idle_timeout {
            at = at.min(self.last_user + t);
        }
        at
    }

    fn expired(&self, why: String) -> VpnError {
        let _ = self.events.try_send(SessionEvent::Warning(why.clone()));
        let _ = self.events.try_send(SessionEvent::ConnectionExpired);
        if self.managed {
            VpnError::Rejected(why)
        } else {
            VpnError::TunnelLost(why)
        }
    }

    fn io_error(&self, direction: &str, e: std::io::Error) -> VpnError {
        let transport_loss =
            crate::tls::is_transport_loss(&e) || crate::tls::is_unauthenticated_record(&e);
        let why = format!("tunnel {direction}: {e}");
        if self.managed && !transport_loss {
            VpnError::Rejected(why)
        } else {
            VpnError::TunnelLost(why)
        }
    }

    fn policy_expiry(&self, now: Instant) -> Option<String> {
        if self.auth_expires.is_some_and(|at| now >= at) {
            Some("the gateway's auth-timeout has passed; the session ended".into())
        } else {
            self.idle_timeout
                .filter(|t| now >= self.last_user + *t)
                .map(|t| {
                    format!(
                        "no traffic for the gateway's idle-timeout of {}s; the session ended",
                        t.as_secs()
                    )
                })
        }
    }

    /// Writes one frame. A write the gateway does not take within the liveness window
    /// loses the tunnel. Only a write actually polled before cancellation can
    /// leave a partial frame. The biased select may never poll the write at all.
    async fn send<W: AsyncWrite + Unpin>(&mut self, w: &mut W, ppp: &[u8]) -> Result<(), VpnError> {
        let stall = self.idle * MISSED_ECHOES;
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Err(VpnError::Cancelled),
            r = tokio::time::timeout(stall, async {
                self.write_pending = true;
                let result = write_frame(w, ppp).await;
                self.write_pending = false;
                result
            }) => match r {
                Ok(r) => r.map_err(|e| self.io_error("write", e))?,
                Err(_) => {
                    return Err(VpnError::TunnelLost(format!(
                        "the gateway took no data for {}s",
                        stall.as_secs()
                    )));
                }
            },
        }
        self.last_tx = Instant::now();
        Ok(())
    }

    async fn timers<W: AsyncWrite + Unpin>(&mut self, w: &mut W) -> Result<(), VpnError> {
        let now = Instant::now();
        if let Some(why) = self.policy_expiry(now) {
            return Err(self.expired(why));
        }
        if now >= self.next_echo {
            if self.missed >= MISSED_ECHOES {
                return Err(VpnError::TunnelLost(format!(
                    "no answer to {MISSED_ECHOES} LCP echoes"
                )));
            }
            let echo = self.link.echo_request();
            self.send(w, &echo).await?;
            self.missed += 1;
            self.next_echo = now + self.idle;
        }
        if now >= self.last_tx + self.idle {
            let keepalive = self.link.discard_request();
            self.send(w, &keepalive).await?;
        }
        if now >= self.next_report {
            self.dropped_in += self.decoder.take_dropped();
            for (direction, count) in [
                (Direction::Inbound, &mut self.dropped_in),
                (Direction::Outbound, &mut self.dropped_out),
            ] {
                if *count > 0 {
                    let _ = self.events.try_send(SessionEvent::PacketsDropped {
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

    /// Handles every complete frame in the decoder.
    async fn inbound<W: AsyncWrite + Unpin>(&mut self, w: &mut W) -> Result<(), VpnError> {
        while let Some(ppp) = self.decoder.next_packet().map_err(|e| {
            let why = format!("tunnel framing: {e}");
            if self.managed {
                VpnError::Rejected(why)
            } else {
                VpnError::TunnelLost(why)
            }
        })? {
            let out = self.link.on_packet(ppp, Instant::now());
            for reply in &out.replies {
                if let Err(e) = self.send(w, reply).await {
                    return Err(out.end.unwrap_or(e));
                }
            }
            if out.echo_reply {
                self.missed = 0;
            }
            if out.dropped {
                self.dropped_in += 1;
            }
            if let Some(ip) = out.ip {
                let allowed = vpn_core::inbound_allowed(&ip, self.mtu, &self.routes, &[self.local]);
                if allowed {
                    self.last_user = Instant::now();
                }
                if !allowed || self.to_netstack.try_send(ip).is_err() {
                    self.dropped_in += 1;
                }
            }
            if let Some(e) = out.end {
                return Err(e);
            }
        }
        Ok(())
    }

    async fn outbound<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut W,
        packet: Bytes,
    ) -> Result<(), VpnError> {
        let fits = packet.len() <= usize::from(self.link.send_mtu());
        if !fits || !vpn_core::outbound_allowed(&packet, self.mtu, &self.routes, &[self.local]) {
            self.dropped_out += 1;
            return Ok(());
        }
        self.send(w, &ppp::packet(ppp::IPV4, &packet)).await?;
        self.last_user = Instant::now();
        Ok(())
    }
}

/// Runs the tunnel until it is cancelled or lost.
pub(crate) async fn run<S>(p: DriverParams<S>) -> vpn_core::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let DriverParams {
        tls,
        decoder,
        link,
        packets,
        routes,
        local,
        mtu,
        idle,
        idle_timeout,
        auth_expires,
        managed,
        shutdown_timeout,
        guard,
        events,
        cancel,
    } = p;
    let EnginePackets {
        to_netstack,
        mut from_netstack,
    } = packets;
    let now = Instant::now();
    let mut st = State {
        link,
        decoder,
        to_netstack,
        routes,
        local,
        mtu,
        idle,
        idle_timeout,
        auth_expires,
        managed,
        events,
        next_echo: now + idle,
        missed: 0,
        last_tx: now,
        last_user: now,
        next_report: now + REPORT_INTERVAL,
        dropped_in: 0,
        dropped_out: 0,
        write_pending: false,
        cancel: cancel.clone(),
    };
    let (mut rd, mut wr) = tokio::io::split(tls);
    let mut chunk = vec![0u8; READ_CHUNK];
    let outcome = async {
        // Frames that arrived with the end of the negotiation.
        st.inbound(&mut wr).await?;
        // Cancellation, or the netstack going away, ends the loop with a clean disconnect.
        loop {
            st.timers(&mut wr).await?;
            let wake = st.wake();
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                r = rd.read(&mut chunk) => {
                    let n = r.map_err(|e| st.io_error("read", e))?;
                    if n == 0 {
                        return Err(if st.managed {
                            VpnError::Rejected("the gateway closed the authenticated TLS tunnel".into())
                        } else {
                            VpnError::TunnelLost("the gateway closed the tunnel".into())
                        });
                    }
                    st.decoder.push(&chunk[..n]);
                    st.next_echo = Instant::now() + st.idle;
                    st.missed = 0;
                    st.inbound(&mut wr).await?;
                }
                p = from_netstack.recv() => match p {
                    Some(packet) => st.outbound(&mut wr, packet).await?,
                    None => break,
                },
                _ = tokio::time::sleep_until(wake) => {}
            }
        }
        Ok::<(), VpnError>(())
    }
    .await;
    let outcome = match outcome {
        Err(VpnError::TunnelLost(_)) if st.managed => match st.policy_expiry(Instant::now()) {
            Some(why) => Err(st.expired(why)),
            None => outcome,
        },
        _ => outcome,
    };
    match outcome {
        // Cancelled inside a stalled write: the stream may hold half a frame, so no LCP
        // Terminate follows; dropping the guard logs out on a fresh connection.
        Err(VpnError::Cancelled) if st.write_pending => {
            tracing::debug!("cancelled during a stalled write");
            drop(guard);
            Ok(())
        }
        Ok(()) | Err(VpnError::Cancelled) => {
            disconnect(rd, wr, st.link, st.decoder, guard, shutdown_timeout).await;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Ends the link and the gateway session within `budget`: LCP Terminate with up to
/// [`TERMINATE_WAIT`] for the Ack, a TLS close_notify, then the logout with what is
/// left less [`LOGOUT_RESERVE`].
async fn disconnect<S: AsyncRead + AsyncWrite + Unpin>(
    mut rd: ReadHalf<S>,
    mut wr: WriteHalf<S>,
    mut link: Link,
    mut decoder: Decoder,
    guard: SessionGuard,
    budget: Duration,
) {
    let end = Instant::now() + budget;
    let terminate_end = (Instant::now() + TERMINATE_WAIT).min(end);
    let terminate = async {
        write_frame(&mut wr, &link.terminate_request()).await?;
        let mut chunk = vec![0u8; READ_CHUNK];
        loop {
            while let Some(ppp) = decoder
                .next_packet()
                .map_err(|e| std::io::Error::other(e.to_string()))?
            {
                if link.on_packet(ppp, Instant::now()).terminate_ack {
                    return Ok(());
                }
            }
            let n = rd.read(&mut chunk).await?;
            if n == 0 {
                return Ok::<(), std::io::Error>(());
            }
            decoder.push(&chunk[..n]);
        }
    };
    match tokio::time::timeout_at(terminate_end, terminate).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::debug!(error = %e, "lcp terminate failed"),
        Err(_) => tracing::debug!("no lcp terminate-ack"),
    }
    let mut tls = rd.unsplit(wr);
    let close_end = end.checked_sub(LOGOUT_RESERVE).unwrap_or(end);
    if tokio::time::timeout_at(close_end, tls.shutdown())
        .await
        .is_err()
    {
        tracing::debug!("tls close_notify timed out");
    }
    drop(tls);
    let left = end
        .saturating_duration_since(Instant::now())
        .saturating_sub(LOGOUT_RESERVE);
    guard.logout_within(left).await;
}

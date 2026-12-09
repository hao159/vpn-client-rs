//! Steady-state data and timer loop of an established tunnel.
//!
//! One task owns the [`Tunn`] and the UDP socket. Channel sends never wait: a full
//! channel drops the packet and the drop is counted and reported once per second.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use bytes::Bytes;
use ipnet::IpNet;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use vpn_core::{Direction, EnginePackets, MAX_IP_PACKET, SessionEvent, VpnError};

use crate::filter;

/// Interval of boringtun's timer processing.
const TIMER_INTERVAL: Duration = Duration::from_millis(250);
/// Minimum gap between two "peer under load" warnings.
const UNDERLOAD_WARN_INTERVAL: Duration = Duration::from_secs(5);

/// Size of the encapsulation and decapsulation buffers.
pub(crate) const BUF_SIZE: usize = MAX_IP_PACKET + 32;

/// Maps a UDP I/O result: errors that a spoofable ICMP message or a local condition can
/// cause ([`vpn_core::is_transient_udp_error`]) are transient and counted (`Ok(None)`),
/// as unauthenticated input must not tear down the tunnel; any other error ends the
/// caller.
pub(crate) fn check_io<T>(r: io::Result<T>, transient_io: &mut u64) -> vpn_core::Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if vpn_core::is_transient_udp_error(&e) => {
            tracing::debug!(?e, "transient udp error");
            *transient_io += 1;
            Ok(None)
        }
        Err(e) => Err(VpnError::Io(e)),
    }
}

/// Sends one datagram, applying the transient error rule.
pub(crate) async fn send(
    socket: &UdpSocket,
    datagram: &[u8],
    transient_io: &mut u64,
) -> vpn_core::Result<()> {
    check_io(socket.send(datagram).await, transient_io).map(|_| ())
}

/// Everything [`run`] needs to drive an established tunnel.
pub(crate) struct DriverParams {
    /// Tunnel with a completed handshake.
    pub(crate) tunn: Tunn,
    /// UDP socket connected to `endpoint`.
    pub(crate) socket: UdpSocket,
    /// Peer endpoint.
    pub(crate) endpoint: SocketAddr,
    /// Engine side of the packet channel.
    pub(crate) packets: EnginePackets,
    /// Networks accepted from and routed to the peer.
    pub(crate) allowed_ips: Vec<IpNet>,
    /// Tunnel MTU.
    pub(crate) mtu: usize,
    /// `time_since_last_handshake` when `connect` reported the first handshake.
    pub(crate) initial: Option<Duration>,
    /// Session event channel.
    pub(crate) events: mpsc::Sender<SessionEvent>,
    /// Stops the driver.
    pub(crate) cancel: CancellationToken,
    /// When true, `ConnectionExpired` exits the driver with `VpnError::TunnelLost`.
    pub(crate) exit_on_expiry: bool,
}

/// Mutable state shared by the loop arms and the timer body.
struct DriverState {
    tunn: Tunn,
    out: Vec<u8>,
    last_handshake: Option<Duration>,
    expired: bool,
    last_timer: Instant,
    dropped_in: u64,
    dropped_out: u64,
    transient_io: u64,
    last_underload_warn: Option<Instant>,
    ticks: u32,
    peer_ip: Option<IpAddr>,
    to_netstack: mpsc::Sender<Bytes>,
    allowed_ips: Vec<IpNet>,
    mtu: usize,
    exit_on_expiry: bool,
}

/// Runs the tunnel until cancellation, the netstack closing its channel, or a
/// non-transient socket error.
pub(crate) async fn run(params: DriverParams) -> vpn_core::Result<()> {
    let DriverParams {
        tunn,
        socket,
        endpoint,
        packets,
        allowed_ips,
        mtu,
        initial,
        events,
        cancel,
        exit_on_expiry,
    } = params;
    let EnginePackets {
        to_netstack,
        mut from_netstack,
    } = packets;
    let mut state = DriverState {
        tunn,
        out: vec![0u8; BUF_SIZE],
        last_handshake: initial,
        expired: false,
        last_timer: Instant::now(),
        dropped_in: 0,
        dropped_out: 0,
        transient_io: 0,
        last_underload_warn: None,
        ticks: 0,
        peer_ip: Some(endpoint.ip()),
        to_netstack,
        allowed_ips,
        mtu,
        exit_on_expiry,
    };
    let result = drive(&mut state, &socket, &mut from_netstack, &events, &cancel).await;
    tracing::debug!(
        transient_io = state.transient_io,
        ok = result.is_ok(),
        "wireguard driver stopped"
    );
    result
}

/// The driver loop proper; `run` wraps it to log the outcome.
async fn drive(
    state: &mut DriverState,
    socket: &UdpSocket,
    from_netstack: &mut mpsc::Receiver<Bytes>,
    events: &mpsc::Sender<SessionEvent>,
    cancel: &CancellationToken,
) -> vpn_core::Result<()> {
    let mut inb = vec![0u8; BUF_SIZE];
    let mut tick = tokio::time::interval(TIMER_INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        if state.last_timer.elapsed() >= TIMER_INTERVAL {
            run_timers(state, socket, events).await?;
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                // Flush everything already queued (typically the RSTs the netstack emits on
                // shutdown, possibly behind leftover data); the channel capacity bounds it.
                while let Ok(p) = from_netstack.try_recv() {
                    if !outbound_allowed(state, &p) {
                        continue;
                    }
                    if let TunnResult::WriteToNetwork(b) = state.tunn.encapsulate(&p, &mut state.out) {
                        let _ = socket.try_send(b);
                    }
                }
                return Ok(());
            }
            _ = tick.tick() => run_timers(state, socket, events).await?,
            r = socket.recv(&mut inb) => {
                if let Some(n) = check_io(r, &mut state.transient_io)? {
                    handle_datagram(state, socket, &inb[..n], events).await?;
                }
            }
            pkt = from_netstack.recv() => {
                let Some(p) = pkt else { return Ok(()) };
                handle_outbound(state, socket, &p).await?;
            }
        }
    }
}

/// Decapsulates one datagram from the peer and forwards an accepted inner packet.
async fn handle_datagram(
    state: &mut DriverState,
    socket: &UdpSocket,
    datagram: &[u8],
    events: &mpsc::Sender<SessionEvent>,
) -> vpn_core::Result<()> {
    let (packet, src): (&[u8], IpAddr) =
        match state
            .tunn
            .decapsulate(state.peer_ip, datagram, &mut state.out)
        {
            TunnResult::WriteToNetwork(b) => {
                send(socket, b, &mut state.transient_io).await?;
                while let TunnResult::WriteToNetwork(b) =
                    state.tunn.decapsulate(state.peer_ip, &[], &mut state.out)
                {
                    send(socket, b, &mut state.transient_io).await?;
                }
                return Ok(());
            }
            TunnResult::WriteToTunnelV4(p, src) => (p, src.into()),
            TunnResult::WriteToTunnelV6(p, src) => (p, src.into()),
            TunnResult::Err(WireGuardError::UnderLoad) => {
                if state
                    .last_underload_warn
                    .is_none_or(|t| t.elapsed() >= UNDERLOAD_WARN_INTERVAL)
                {
                    let _ =
                        events.try_send(SessionEvent::Warning("wireguard peer under load".into()));
                    state.last_underload_warn = Some(Instant::now());
                }
                return Ok(());
            }
            TunnResult::Err(e) => {
                tracing::debug!(?e, "decapsulate failed");
                return Ok(());
            }
            TunnResult::Done => return Ok(()),
        };
    let accepted = filter::allowed(&state.allowed_ips, src)
        && vpn_core::is_plausible_ip_packet(packet, state.mtu)
        && state
            .to_netstack
            .try_send(Bytes::copy_from_slice(packet))
            .is_ok();
    if !accepted {
        state.dropped_in += 1;
    }
    Ok(())
}

/// Encapsulates one packet from the netstack if its destination is routed to the peer.
async fn handle_outbound(
    state: &mut DriverState,
    socket: &UdpSocket,
    packet: &[u8],
) -> vpn_core::Result<()> {
    if !outbound_allowed(state, packet) {
        state.dropped_out += 1;
        return Ok(());
    }
    match state.tunn.encapsulate(packet, &mut state.out) {
        TunnResult::WriteToNetwork(b) => send(socket, b, &mut state.transient_io).await,
        TunnResult::Err(e) => {
            tracing::debug!(?e, "encapsulate failed");
            Ok(())
        }
        _ => Ok(()),
    }
}

/// An outbound packet must be a plausible IP packet within the MTU (boringtun panics on
/// oversized buffers) and its destination must be routed to the peer.
fn outbound_allowed(state: &DriverState, packet: &[u8]) -> bool {
    vpn_core::is_plausible_ip_packet(packet, state.mtu)
        && filter::inner_dst(packet).is_some_and(|dst| filter::allowed(&state.allowed_ips, dst))
}

/// boringtun timer processing, handshake and expiry events, and drop reports.
async fn run_timers(
    state: &mut DriverState,
    socket: &UdpSocket,
    events: &mpsc::Sender<SessionEvent>,
) -> vpn_core::Result<()> {
    match state.tunn.update_timers(&mut state.out) {
        TunnResult::WriteToNetwork(b) => send(socket, b, &mut state.transient_io).await?,
        TunnResult::Err(WireGuardError::ConnectionExpired) => {
            if !state.expired {
                state.expired = true;
                let _ = events.try_send(SessionEvent::ConnectionExpired);
            }
            if state.exit_on_expiry {
                return Err(VpnError::TunnelLost("wireguard connection expired".into()));
            }
        }
        TunnResult::Err(e) => tracing::debug!(?e, "update_timers failed"),
        _ => {}
    }
    if let Some(t) = state.tunn.time_since_last_handshake() {
        if state.last_handshake.is_none_or(|last| t < last) {
            let _ = events.try_send(SessionEvent::HandshakeCompleted);
            state.expired = false;
        }
        state.last_handshake = Some(t);
    }
    state.ticks = state.ticks.wrapping_add(1);
    if state.ticks.is_multiple_of(4) {
        for (direction, count) in [
            (Direction::Inbound, &mut state.dropped_in),
            (Direction::Outbound, &mut state.dropped_out),
        ] {
            if *count > 0 {
                let _ = events.try_send(SessionEvent::PacketsDropped {
                    direction,
                    count: *count,
                });
                *count = 0;
            }
        }
    }
    state.last_timer = Instant::now();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every errno an ICMP error can raise on the connected socket (Linux) is counted,
    /// not fatal: one spoofed ICMP packet quoting the 4-tuple must not end the tunnel.
    #[cfg(unix)]
    #[test]
    fn icmp_caused_errors_do_not_end_the_driver() {
        #[cfg(target_os = "linux")]
        let platform = [libc::ENONET];
        #[cfg(not(target_os = "linux"))]
        let platform: [i32; 0] = [];
        let codes = [
            libc::ECONNREFUSED,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::ENOPROTOOPT,
            libc::EHOSTDOWN,
            libc::EPROTO,
            libc::EMSGSIZE,
            libc::EACCES,
        ];
        for code in codes.into_iter().chain(platform) {
            let mut count = 0;
            let r: io::Result<()> = Err(io::Error::from_raw_os_error(code));
            assert!(matches!(check_io(r, &mut count), Ok(None)), "errno {code}");
            assert_eq!(count, 1);
        }
    }

    #[test]
    fn other_io_errors_end_the_driver() {
        #[cfg(unix)]
        {
            let mut count = 0;
            let r: io::Result<()> = Err(io::Error::from_raw_os_error(libc::EPERM));
            assert!(matches!(check_io(r, &mut count), Err(VpnError::Io(_))));
            assert_eq!(count, 0);
        }
        let mut count = 0;
        let r: io::Result<()> = Err(io::ErrorKind::InvalidInput.into());
        assert!(matches!(check_io(r, &mut count), Err(VpnError::Io(_))));
        assert_eq!(count, 0);
    }
}

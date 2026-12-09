//! Bounded packet channel between an engine and a network stack.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ipnet::IpNet;
use tokio::sync::mpsc;

/// Default capacity of each direction of the packet channel.
pub const DEFAULT_PACKET_CAPACITY: usize = 1024;
/// Largest possible IP packet.
pub const MAX_IP_PACKET: usize = 65_535;

/// Netstack side of the packet channel.
pub struct NetstackPackets {
    /// Packets sent from the netstack to the engine.
    pub tx: mpsc::Sender<Bytes>,
    /// Packets received from the engine.
    pub rx: mpsc::Receiver<Bytes>,
}

/// Engine side of the packet channel.
pub struct EnginePackets {
    /// Packets sent from the engine to the netstack.
    pub to_netstack: mpsc::Sender<Bytes>,
    /// Packets received from the netstack.
    pub from_netstack: mpsc::Receiver<Bytes>,
}

/// Creates a bounded bidirectional packet channel with `capacity` slots per direction.
///
/// # Panics
///
/// Panics if `capacity` is zero.
pub fn packet_channel(capacity: usize) -> (NetstackPackets, EnginePackets) {
    let (to_engine, from_netstack) = mpsc::channel(capacity);
    let (to_netstack, from_engine) = mpsc::channel(capacity);
    (
        NetstackPackets {
            tx: to_engine,
            rx: from_engine,
        },
        EnginePackets {
            to_netstack,
            from_netstack,
        },
    )
}

/// true when len is 20..=mtu and the version nibble is 4 (len >= 20) or 6 (len >= 40).
pub fn is_plausible_ip_packet(packet: &[u8], mtu: usize) -> bool {
    let len = packet.len();
    if len < 20 || len > mtu {
        return false;
    }
    match packet[0] >> 4 {
        4 => true,
        6 => len >= 40,
        _ => false,
    }
}

/// Packets a [`ReplayWindow`] tracks behind the highest accepted sequence number.
pub const REPLAY_WINDOW: u32 = 64;

/// Sliding anti-replay window over `u32` sequence numbers (0 is never valid). The caller
/// checks before authenticating a packet and commits only after it authenticated, so a
/// forged packet cannot move the window.
#[derive(Debug, Default, Clone)]
pub struct ReplayWindow {
    /// Highest accepted sequence number (0 = none yet).
    highest: u32,
    /// Bit i set = sequence number `highest - i` accepted.
    bits: u64,
    /// When `highest` was accepted.
    highest_at: Option<Instant>,
    /// Older packets are refused once the highest is older than this.
    max_age: Option<Duration>,
}

impl ReplayWindow {
    /// A window that refuses out-of-order packets once the highest accepted one is older
    /// than `max_age`, if set.
    pub fn new(max_age: Option<Duration>) -> Self {
        Self {
            max_age,
            ..Self::default()
        }
    }

    /// True when `seq` may be accepted at `now`. Does not change state.
    pub fn check(&self, seq: u32, now: Instant) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest {
            return true;
        }
        let back = self.highest - seq;
        back < REPLAY_WINDOW
            && self.bits & (1 << back) == 0
            && match (self.max_age, self.highest_at) {
                (Some(max), Some(t)) => now.duration_since(t) <= max,
                _ => true,
            }
    }

    /// Records `seq` as accepted; call only after a successful [`ReplayWindow::check`]
    /// and authentication.
    pub fn commit(&mut self, seq: u32, now: Instant) {
        if seq > self.highest {
            let shift = seq - self.highest;
            self.bits = if shift >= 64 { 0 } else { self.bits << shift };
            self.bits |= 1;
            self.highest = seq;
            self.highest_at = Some(now);
        } else {
            self.bits |= 1 << (self.highest - seq);
        }
    }
}

/// IPv4 source address of an inner packet; `None` for anything but IPv4. IPv6 inner
/// traffic is not carried by the userspace engines.
pub fn ipv4_source(packet: &[u8]) -> Option<IpAddr> {
    ipv4_field(packet, 12)
}

/// IPv4 destination address of an inner packet; `None` for anything but IPv4.
pub fn ipv4_destination(packet: &[u8]) -> Option<IpAddr> {
    ipv4_field(packet, 16)
}

fn ipv4_field(packet: &[u8], at: usize) -> Option<IpAddr> {
    if packet.first()? >> 4 != 4 || packet.len() < 20 {
        return None;
    }
    let b: [u8; 4] = packet[at..at + 4].try_into().ok()?;
    Some(IpAddr::from(b))
}

/// An inner packet from the tunnel may reach the netstack: plausible, from a routed
/// source, addressed to `local`.
pub fn inbound_allowed(packet: &[u8], mtu: usize, routes: &[IpNet], local: IpAddr) -> bool {
    is_plausible_ip_packet(packet, mtu)
        && ipv4_source(packet).is_some_and(|src| routes.iter().any(|n| n.contains(&src)))
        && ipv4_destination(packet) == Some(local)
}

/// A netstack packet may enter the tunnel: plausible and routed into it. Anything else is
/// never encrypted.
pub fn outbound_allowed(packet: &[u8], mtu: usize, routes: &[IpNet]) -> bool {
    is_plausible_ip_packet(packet, mtu)
        && ipv4_destination(packet).is_some_and(|dst| routes.iter().any(|n| n.contains(&dst)))
}

/// Whether a UDP socket error is one that ICMP or a passing local condition can cause. A
/// tunnel driver counts and ignores these instead of ending: an ICMP error is
/// unauthenticated, so anyone who can guess the 4-tuple can produce one, and liveness
/// checks catch a peer that is really gone.
///
/// Linux reports some ICMP destination-unreachable codes on a connected socket's receive
/// with errnos that have no portable `ErrorKind` (protocol unreachable `ENOPROTOOPT`, host
/// down `EHOSTDOWN`, `ENONET`); they are matched by number. ICMPv6 "administratively
/// prohibited" and its policy-failure codes arrive as `EACCES`, matched by number too,
/// so a local firewall rejecting our sends with `EACCES` shows as a dead peer at the
/// liveness timeout instead of failing at once. `EPERM`, which only local policy
/// (a dropping firewall rule, seccomp) produces, stays fatal.
pub fn is_transient_udp_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        e.kind(),
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::NetworkDown
            | ErrorKind::WouldBlock
            | ErrorKind::Interrupted
    ) || e.raw_os_error().is_some_and(is_icmp_errno)
}

/// Raw errnos that ICMP errors produce without a portable `ErrorKind`.
#[cfg(unix)]
fn is_icmp_errno(code: i32) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if code == libc::ENONET {
        return true;
    }
    [
        libc::ENOPROTOOPT,
        libc::EHOSTDOWN,
        libc::EPROTO,
        libc::EMSGSIZE,
        libc::EACCES,
    ]
    .contains(&code)
}

#[cfg(not(unix))]
fn is_icmp_errno(_code: i32) -> bool {
    false
}

/// Server-supplied text (reasons, notification data, EAP messages) made safe for errors
/// and logs: printable ASCII only, at most `max` bytes.
pub fn sanitize_text(text: &[u8], max: usize) -> String {
    text.iter()
        .copied()
        .filter(|b| (0x20..=0x7e).contains(b))
        .take(max)
        .map(char::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc::error::TrySendError;

    fn packet(version: u8, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        if len > 0 {
            p[0] = version << 4;
        }
        p
    }

    #[test]
    fn ipv4_header_accepted() {
        assert!(is_plausible_ip_packet(&packet(4, 20), 1420));
    }

    #[test]
    fn short_packet_rejected() {
        assert!(!is_plausible_ip_packet(&packet(4, 19), 1420));
    }

    #[test]
    fn unknown_version_rejected() {
        assert!(!is_plausible_ip_packet(&packet(5, 40), 1420));
    }

    #[test]
    fn ipv6_length_rules() {
        assert!(!is_plausible_ip_packet(&packet(6, 39), 1420));
        assert!(is_plausible_ip_packet(&packet(6, 40), 1420));
    }

    #[test]
    fn over_mtu_rejected() {
        assert!(!is_plausible_ip_packet(&packet(4, 1421), 1420));
    }

    #[test]
    fn channel_is_bounded() {
        let (net, _engine) = packet_channel(2);
        net.tx.try_send(Bytes::from_static(b"a")).unwrap();
        net.tx.try_send(Bytes::from_static(b"b")).unwrap();
        assert!(matches!(
            net.tx.try_send(Bytes::from_static(b"c")),
            Err(TrySendError::Full(_))
        ));
    }

    #[test]
    fn sanitize_text_keeps_printable_ascii_up_to_the_limit() {
        assert_eq!(
            sanitize_text(b"bad\x1b[2Jpass\r\nword\xff!", 64),
            "bad[2Jpassword!"
        );
        assert_eq!(sanitize_text(b"abcdef", 3), "abc");
        assert_eq!(sanitize_text("caf\u{e9}".as_bytes(), 10), "caf");
    }

    #[test]
    fn replay_window_checks_then_commits() {
        let t = Instant::now();
        let mut w = ReplayWindow::new(Some(Duration::from_secs(15)));
        assert!(!w.check(0, t));
        assert!(w.check(5, t));
        w.commit(5, t);
        assert!(!w.check(5, t));
        assert!(w.check(3, t));
        assert!(w.check(100, t), "checking does not move the window");
        assert!(w.check(4, t));
        w.commit(100, t);
        assert!(!w.check(36, t), "outside the 64-packet window");
        assert!(w.check(37, t));
        assert!(
            !w.check(37, t + Duration::from_secs(16)),
            "stale window refuses old packets"
        );
        assert!(w.check(101, t + Duration::from_secs(16)));
        let mut unbounded = ReplayWindow::new(None);
        unbounded.commit(10, t);
        assert!(unbounded.check(9, t + Duration::from_secs(3600)));
    }

    #[test]
    fn inner_addresses_and_filters() {
        let mut p = vec![0x45u8; 28];
        p[12..16].copy_from_slice(&[10, 209, 0, 1]);
        p[16..20].copy_from_slice(&[10, 209, 0, 2]);
        assert_eq!(ipv4_source(&p), Some(IpAddr::from([10, 209, 0, 1])));
        assert_eq!(ipv4_destination(&p), Some(IpAddr::from([10, 209, 0, 2])));
        assert_eq!(ipv4_destination(&p[..19]), None);
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        assert_eq!(ipv4_destination(&v6), None);
        let routes: Vec<IpNet> = vec!["10.209.0.1/32".parse().unwrap()];
        let local = IpAddr::from([10, 209, 0, 2]);
        assert!(inbound_allowed(&p, 1400, &routes, local));
        assert!(!inbound_allowed(
            &p,
            1400,
            &routes,
            IpAddr::from([10, 209, 0, 3])
        ));
        assert!(
            !inbound_allowed(&p, 20, &routes, local),
            "longer than the MTU"
        );
        assert!(
            !outbound_allowed(&p, 1400, &routes),
            "destination not routed"
        );
        p.swap(15, 19);
        assert!(outbound_allowed(&p, 1400, &routes));
    }

    #[test]
    fn icmp_caused_udp_errors_are_transient() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::HostUnreachable,
            ErrorKind::WouldBlock,
        ] {
            assert!(is_transient_udp_error(&Error::from(kind)), "{kind:?}");
        }
        #[cfg(unix)]
        for code in [
            libc::ENOPROTOOPT,
            libc::EHOSTDOWN,
            libc::EPROTO,
            libc::EMSGSIZE,
        ] {
            assert!(
                is_transient_udp_error(&Error::from_raw_os_error(code)),
                "errno {code}"
            );
        }
        #[cfg(target_os = "linux")]
        assert!(is_transient_udp_error(&Error::from_raw_os_error(
            libc::ENONET
        )));
        #[cfg(unix)]
        assert!(is_transient_udp_error(&Error::from_raw_os_error(
            libc::EACCES
        )));
        #[cfg(unix)]
        assert!(!is_transient_udp_error(&Error::from_raw_os_error(
            libc::EPERM
        )));
        assert!(!is_transient_udp_error(&Error::from(
            ErrorKind::InvalidInput
        )));
        #[cfg(unix)]
        assert!(!is_transient_udp_error(&Error::from_raw_os_error(
            libc::EBADF
        )));
    }
}

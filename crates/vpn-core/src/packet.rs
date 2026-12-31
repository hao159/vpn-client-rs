//! Bounded packet channel between an engine and a network stack.

use std::net::{IpAddr, Ipv6Addr};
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

/// Source address of an IPv4 or IPv6 packet; `None` when the header is cut short.
pub fn ip_source(packet: &[u8]) -> Option<IpAddr> {
    address(packet, 12, 8)
}

/// Destination address of an IPv4 or IPv6 packet; `None` when the header is cut short.
pub fn ip_destination(packet: &[u8]) -> Option<IpAddr> {
    address(packet, 16, 24)
}

/// The IPv4 address at `v4` or the IPv6 address at `v6`, by the packet's version.
fn address(packet: &[u8], v4: usize, v6: usize) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let b: [u8; 4] = packet[v4..v4 + 4].try_into().ok()?;
            Some(IpAddr::from(b))
        }
        6 if packet.len() >= 40 => {
            let b: [u8; 16] = packet[v6..v6 + 16].try_into().ok()?;
            Some(IpAddr::from(b))
        }
        _ => None,
    }
}

/// Whether `ip` can name one host inside a tunnel. Refused: the unspecified and loopback
/// addresses, multicast, link-local addresses (a tunnel has no neighbours) and
/// IPv4-mapped ones, which would carry an IPv4 address past the IPv4 routes.
pub fn is_tunnel_unicast_v6(ip: Ipv6Addr) -> bool {
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unicast_link_local()
        || ip.to_ipv4_mapped().is_some())
}

/// The other end of an inner packet: routed into the tunnel and, for IPv6, a host.
fn remote_allowed(remote: IpAddr, routes: &[IpNet]) -> bool {
    let host = match remote {
        IpAddr::V4(_) => true,
        IpAddr::V6(ip) => is_tunnel_unicast_v6(ip),
    };
    host && routes.iter().any(|n| n.contains(&remote))
}

/// An inner packet from the tunnel may reach the netstack: plausible, from a routed
/// source, addressed to one of the tunnel's own addresses `local`.
pub fn inbound_allowed(packet: &[u8], mtu: usize, routes: &[IpNet], local: &[IpAddr]) -> bool {
    is_plausible_ip_packet(packet, mtu)
        && ip_source(packet).is_some_and(|src| remote_allowed(src, routes))
        && ip_destination(packet).is_some_and(|dst| local.contains(&dst))
}

/// A netstack packet may enter the tunnel: plausible, from one of the tunnel's own
/// addresses `local` and routed into it. Anything else is never encrypted.
pub fn outbound_allowed(packet: &[u8], mtu: usize, routes: &[IpNet], local: &[IpAddr]) -> bool {
    is_plausible_ip_packet(packet, mtu)
        && ip_destination(packet).is_some_and(|dst| remote_allowed(dst, routes))
        && ip_source(packet).is_some_and(|src| local.contains(&src))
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

    fn ip_packet(src: &str, dst: &str) -> Vec<u8> {
        let (src, dst): (IpAddr, IpAddr) = (src.parse().unwrap(), dst.parse().unwrap());
        match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let mut p = packet(4, 28);
                p[12..16].copy_from_slice(&s.octets());
                p[16..20].copy_from_slice(&d.octets());
                p
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                let mut p = packet(6, 48);
                p[8..24].copy_from_slice(&s.octets());
                p[24..40].copy_from_slice(&d.octets());
                p
            }
            _ => unreachable!("one family per packet"),
        }
    }

    #[test]
    fn inner_addresses_need_a_whole_header() {
        for (src, dst, header) in [("10.209.0.1", "10.209.0.2", 20), ("fd00::1", "fd00::2", 40)] {
            let p = ip_packet(src, dst);
            assert_eq!(ip_source(&p), Some(src.parse().unwrap()));
            assert_eq!(ip_destination(&p), Some(dst.parse().unwrap()));
            assert_eq!(ip_source(&p[..header - 1]), None);
            assert_eq!(ip_destination(&p[..header - 1]), None);
        }
        assert_eq!(ip_source(&[]), None);
        assert_eq!(ip_destination(&packet(5, 60)), None);
    }

    #[test]
    fn filters_hold_for_both_families_in_both_directions() {
        let routes: Vec<IpNet> = ["10.209.0.1/32", "fd00:1::/64"]
            .map(|n| n.parse().unwrap())
            .to_vec();
        let local: Vec<IpAddr> = ["10.209.0.2", "fd00:2::2"]
            .map(|a| a.parse().unwrap())
            .to_vec();
        for (remote, own, allowed) in [
            ("10.209.0.1", "10.209.0.2", true),
            ("10.209.0.9", "10.209.0.2", false),
            ("10.209.0.1", "10.209.0.3", false),
            ("fd00:1::1", "fd00:2::2", true),
            ("fd00:3::1", "fd00:2::2", false),
            ("fd00:1::1", "fd00:2::3", false),
        ] {
            let inbound = ip_packet(remote, own);
            let outbound = ip_packet(own, remote);
            assert_eq!(
                inbound_allowed(&inbound, 1400, &routes, &local),
                allowed,
                "{remote} to {own}"
            );
            assert_eq!(
                outbound_allowed(&outbound, 1400, &routes, &local),
                allowed,
                "{own} to {remote}"
            );
            let short = inbound.len() - 1;
            assert!(!inbound_allowed(&inbound, short, &routes, &local), "MTU");
            assert!(!outbound_allowed(&outbound, short, &routes, &local), "MTU");
        }
    }

    #[test]
    fn a_full_ipv6_route_admits_only_hosts() {
        let routes: Vec<IpNet> = vec!["::/0".parse().unwrap()];
        let local: Vec<IpAddr> = vec!["fd00:2::2".parse().unwrap()];
        for (remote, allowed) in [
            ("2001:db8::1", true),
            ("::", false),
            ("::1", false),
            ("ff02::1", false),
            ("fe80::1", false),
            ("::ffff:10.0.0.1", false),
        ] {
            let inbound = ip_packet(remote, "fd00:2::2");
            let outbound = ip_packet("fd00:2::2", remote);
            assert_eq!(
                inbound_allowed(&inbound, 1400, &routes, &local),
                allowed,
                "{remote}"
            );
            assert_eq!(
                outbound_allowed(&outbound, 1400, &routes, &local),
                allowed,
                "{remote}"
            );
        }
    }

    #[test]
    fn a_tunnel_with_only_ipv4_refuses_ipv6() {
        let routes: Vec<IpNet> = vec!["0.0.0.0/0".parse().unwrap()];
        let local = [IpAddr::from([10, 209, 0, 2])];
        for (src, dst) in [
            ("2001:db8::1", "fd00:2::2"),
            ("::ffff:10.0.0.1", "::ffff:10.209.0.2"),
        ] {
            assert!(!inbound_allowed(
                &ip_packet(src, dst),
                1400,
                &routes,
                &local
            ));
            assert!(!outbound_allowed(
                &ip_packet(dst, src),
                1400,
                &routes,
                &local
            ));
        }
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

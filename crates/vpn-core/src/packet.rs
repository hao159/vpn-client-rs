//! Bounded packet channel between an engine and a network stack.

use bytes::Bytes;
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
}

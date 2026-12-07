//! Crypto-key routing checks on inner IP packets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

/// Reads the IPv4 address at `v4` or the IPv6 address at `v6` after a length check.
fn addr_at(
    packet: &[u8],
    v4: std::ops::Range<usize>,
    v6: std::ops::Range<usize>,
) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let b: [u8; 4] = packet[v4].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(b)))
        }
        6 if packet.len() >= 40 => {
            let b: [u8; 16] = packet[v6].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    }
}

/// Source address of an IPv4 or IPv6 packet.
#[cfg(test)]
pub(crate) fn inner_src(packet: &[u8]) -> Option<IpAddr> {
    addr_at(packet, 12..16, 8..24)
}

/// Destination address of an IPv4 or IPv6 packet.
pub(crate) fn inner_dst(packet: &[u8]) -> Option<IpAddr> {
    addr_at(packet, 16..20, 24..40)
}

/// True when `ip` is inside one of `nets`.
pub(crate) fn allowed(nets: &[IpNet], ip: IpAddr) -> bool {
    nets.iter().any(|net| net.contains(&ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_packet() -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[12..16].copy_from_slice(&[10, 99, 0, 2]);
        p[16..20].copy_from_slice(&[10, 99, 0, 1]);
        p
    }

    #[test]
    fn v4_src_dst() {
        let p = v4_packet();
        assert_eq!(inner_src(&p), Some("10.99.0.2".parse().unwrap()));
        assert_eq!(inner_dst(&p), Some("10.99.0.1".parse().unwrap()));
    }

    #[test]
    fn v6_src_dst() {
        let src: Ipv6Addr = "fd00::2".parse().unwrap();
        let dst: Ipv6Addr = "fd00::1".parse().unwrap();
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        assert_eq!(inner_src(&p), Some(IpAddr::V6(src)));
        assert_eq!(inner_dst(&p), Some(IpAddr::V6(dst)));
    }

    #[test]
    fn truncated_packet_is_none() {
        let p = v4_packet();
        assert_eq!(inner_src(&p[..19]), None);
        assert_eq!(inner_dst(&p[..19]), None);
        let mut v6 = vec![0u8; 39];
        v6[0] = 0x60;
        assert_eq!(inner_dst(&v6), None);
        assert_eq!(inner_dst(&[]), None);
    }

    #[test]
    fn allowed_checks_membership() {
        let nets: Vec<IpNet> = vec!["10.99.0.0/24".parse().unwrap()];
        assert!(allowed(&nets, "10.99.0.1".parse().unwrap()));
        assert!(!allowed(&nets, "10.98.0.1".parse().unwrap()));
    }
}

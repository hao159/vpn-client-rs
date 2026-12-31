//! Entry points for coverage-guided fuzzing.
//!
//! Each target feeds untrusted bytes to the checks the tunnel runs on inner packets,
//! ignores the result and never relaxes a check. Nothing here does I/O.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use ipnet::IpNet;

use super::peer::flood_packet;
use crate::WireGuardConfig;
use crate::filter;

/// Allowed IPs of the fixed peer: the loopback tests' IPv4 network and an IPv6 ULA.
fn allowed_ips() -> &'static [IpNet] {
    static NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
    NETS.get_or_init(|| {
        vec![
            IpNet::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 0)), 24).expect("valid prefix"),
            IpNet::new(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)), 64)
                .expect("valid prefix"),
        ]
    })
}

/// Routes of the fixed tunnel for the shared packet checks.
fn routes() -> &'static [IpNet] {
    static NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
    NETS.get_or_init(|| {
        vec![
            IpNet::new(IpAddr::V4(Ipv4Addr::new(10, 209, 0, 1)), 32).expect("valid prefix"),
            IpNet::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 0)), 24).expect("valid prefix"),
            IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).expect("valid prefix"),
        ]
    })
}

/// Local tunnel addresses for the shared packet checks.
const LOCAL: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(10, 209, 0, 2)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
];
/// MTU for the shared packet checks.
const SHARED_MTU: usize = 1400;

/// The WireGuard allowed-IPs filter in both directions with a fixed peer: inbound with
/// the source read from the packet itself (the engine takes it from boringtun), and
/// outbound by destination.
pub fn wireguard_filter(data: &[u8]) {
    let nets = allowed_ips();
    let mtu = usize::from(WireGuardConfig::DEFAULT_MTU);
    if let Some(src) = filter::inner_src(data) {
        let _ = filter::inbound_allowed(nets, mtu, src, data);
    }
    let _ = filter::outbound_allowed(nets, mtu, data);
}

/// The protocol-independent inner packet checks every engine shares: plausibility, and
/// the inbound and outbound route filters with a fixed tunnel.
pub fn ip_packet_filters(data: &[u8]) {
    let _ = vpn_core::is_plausible_ip_packet(data, SHARED_MTU);
    let _ = vpn_core::inbound_allowed(data, SHARED_MTU, routes(), &LOCAL);
    let _ = vpn_core::outbound_allowed(data, SHARED_MTU, routes(), &LOCAL);
}

/// Seed inputs per target, built from the unit-test packets and the loopback peer's
/// flood packet.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut v4 = vec![0u8; 20];
    v4[0] = 0x45;
    v4[12..16].copy_from_slice(&[10, 99, 0, 2]);
    v4[16..20].copy_from_slice(&[10, 99, 0, 1]);
    let mut v6 = vec![0u8; 40];
    v6[0] = 0x60;
    v6[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
    v6[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets());
    let mut routed = vec![0x45u8; 28];
    routed[12..16].copy_from_slice(&[10, 209, 0, 1]);
    routed[16..20].copy_from_slice(&[10, 209, 0, 2]);
    let mut outbound = routed.clone();
    outbound[12..16].copy_from_slice(&[10, 209, 0, 2]);
    outbound[16..20].copy_from_slice(&[10, 209, 0, 1]);

    let packets = [v4, v6, flood_packet(), routed, outbound];
    let mut out = Vec::new();
    for p in packets {
        out.push(("wireguard_filter", p.clone()));
        out.push(("ip_packet_filters", p));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(target: &str, entry: fn(&[u8])) {
        let seeds: Vec<Vec<u8>> = seeds()
            .into_iter()
            .filter(|(t, _)| *t == target)
            .map(|(_, s)| s)
            .collect();
        assert!(!seeds.is_empty(), "no seeds for {target}");
        let junk = [Vec::new(), vec![0x45], vec![0x60], vec![0xff; 64]];
        for input in seeds.iter().chain(&junk) {
            entry(input);
        }
    }

    #[test]
    fn wireguard_filter_entry_survives_seeds_and_junk() {
        run("wireguard_filter", wireguard_filter);
    }

    #[test]
    fn ip_packet_filter_entry_survives_seeds_and_junk() {
        run("ip_packet_filters", ip_packet_filters);
    }

    #[test]
    fn seeds_pass_the_filters_they_were_built_for() {
        let all = seeds();
        let nets = allowed_ips();
        let mtu = usize::from(WireGuardConfig::DEFAULT_MTU);
        let v4 = &all[0].1;
        assert!(filter::outbound_allowed(nets, mtu, v4));
        let v6 = &all[2].1;
        let src = filter::inner_src(v6).unwrap();
        assert!(filter::inbound_allowed(nets, mtu, src, v6));
        let routed = &all[6].1;
        assert!(vpn_core::inbound_allowed(
            routed,
            SHARED_MTU,
            routes(),
            &LOCAL
        ));
        let outbound = &all[8].1;
        assert!(vpn_core::outbound_allowed(
            outbound,
            SHARED_MTU,
            routes(),
            &LOCAL
        ));
        assert!(vpn_core::inbound_allowed(v6, SHARED_MTU, routes(), &LOCAL));
    }
}

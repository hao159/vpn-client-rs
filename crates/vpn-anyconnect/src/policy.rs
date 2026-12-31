//! Dual-stack split tunnel policy. No routes are installed on the host.

use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use vpn_core::{Direction, TunnelConfig, VpnError};

use crate::Parameters;

const MAX_ROUTES: usize = 256;

pub(crate) fn validate<N: Copy + Into<IpNet>>(allow: &[N]) -> Result<(), VpnError> {
    if !(1..=64).contains(&allow.len())
        || allow
            .iter()
            .map(|&net| net.into())
            .any(|net: IpNet| net.prefix_len() == 0 || net != net.trunc())
    {
        return Err(VpnError::Config(
            "CSTP requires 1–64 explicit, canonical non-default routes per family".into(),
        ));
    }
    Ok(())
}

fn rejected() -> VpnError {
    VpnError::Rejected("no usable CSTP split policy within the local route limits".into())
}

// A single /128 exclusion can split a broad IPv6 prefix many times. Use a
// depth-first work list rather than consuming one call frame per prefix bit.
fn subtract(route: IpNet, deny: &[IpNet], out: &mut Vec<IpNet>) -> Result<(), VpnError> {
    let mut work = vec![route];
    while let Some(net) = work.pop() {
        if deny.iter().any(|except| except.contains(&net)) {
            continue;
        }
        if deny.iter().any(|except| net.contains(except)) {
            let halves = net.subnets(net.prefix_len() + 1).map_err(|_| rejected())?;
            work.extend(halves);
        } else {
            if out.len() >= MAX_ROUTES || net.prefix_len() == 0 {
                return Err(rejected());
            }
            out.push(net);
        }
    }
    Ok(())
}

// Both families must independently produce at least one authorized network.
// The output cap applies across the entire session.
fn add_routes<N: Copy + Into<IpNet>>(
    allow: &[N],
    includes: &[N],
    excludes: &[N],
    routes: &mut Vec<IpNet>,
) -> Result<(), VpnError> {
    let mut common = Vec::new();
    for local in allow.iter().copied().map(Into::into) {
        for offered in includes.iter().copied().map(Into::into) {
            if offered.contains(&local) {
                common.push(local);
            } else if local.contains(&offered) {
                common.push(offered);
            }
        }
    }
    let start = routes.len();
    let deny: Vec<IpNet> = excludes.iter().copied().map(Into::into).collect();
    for route in IpNet::aggregate(&common) {
        subtract(route, &deny, routes)?;
    }
    if routes.len() == start {
        return Err(rejected());
    }
    Ok(())
}

/// A missing include list never grants a default route. Project the common
/// networks into disjoint, fully permitted CIDRs so the published configuration
/// matches both directions of the packet filter, including excluded holes.
pub(crate) fn tunnel(
    params: &Parameters,
    allow: &[Ipv4Net],
    allow6: &[Ipv6Net],
) -> Result<TunnelConfig, VpnError> {
    let mut routes = Vec::new();
    let mut addresses = vec![IpNet::V4(params.address)];
    let mut dns: Vec<IpAddr> = params.dns.iter().copied().map(IpAddr::V4).collect();
    add_routes(allow, &params.includes, &params.excludes, &mut routes)?;
    match &params.ipv6 {
        Some(v6) => {
            add_routes(allow6, &v6.includes, &v6.excludes, &mut routes)?;
            addresses.push(IpNet::V6(v6.address));
            dns.extend(v6.dns.iter().copied().map(IpAddr::V6));
        }
        None if !allow6.is_empty() => return Err(rejected()),
        None => {}
    }
    routes.sort_unstable();
    dns.retain(|ip| {
        !addresses.iter().any(|n| n.addr() == *ip) && routes.iter().any(|r| r.contains(ip))
    });
    Ok(TunnelConfig {
        addresses,
        dns,
        routes,
        mtu: params.mtu,
    })
}

/// An IPv6 record must hold one whole packet between two different hosts and pass the
/// filters every engine shares.
pub(crate) fn allowed6(packet: &[u8], cfg: &TunnelConfig, direction: Direction) -> bool {
    let filter = match direction {
        Direction::Inbound => vpn_core::inbound_allowed,
        Direction::Outbound => vpn_core::outbound_allowed,
    };
    let local: Vec<IpAddr> = cfg.addresses.iter().map(IpNet::addr).collect();
    crate::check_ipv6(packet).is_ok()
        && vpn_core::ip_source(packet) != vpn_core::ip_destination(packet)
        && filter(packet, usize::from(cfg.mtu), &cfg.routes, &local)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    fn lease() -> Parameters {
        Parameters {
            ipv6: None,
            address: "192.0.2.2/24".parse().unwrap(),
            dns: vec![
                "192.0.2.53".parse().unwrap(),
                "198.51.100.53".parse().unwrap(),
            ],
            includes: vec!["192.0.2.0/24".parse().unwrap()],
            excludes: vec![
                "192.0.2.66/32".parse().unwrap(),
                "192.0.2.80/28".parse().unwrap(),
            ],
            mtu: 1320,
            dpd: None,
            keepalive: None,
        }
    }

    #[test]
    fn published_routes_describe_the_intersection_minus_every_hole() {
        let cfg = tunnel(&lease(), &["192.0.2.0/25".parse().unwrap()], &[]).unwrap();
        for last in 0..=255 {
            let peer = IpAddr::from([192, 0, 2, last]);
            assert_eq!(
                cfg.routes.iter().any(|route| route.contains(&peer)),
                last < 128 && last != 66 && !(80..96).contains(&last)
            );
        }
        assert_eq!(cfg.dns, [IpAddr::from([192, 0, 2, 53])]);
    }

    #[test]
    fn no_implicit_default_or_fallback() {
        let mut params = lease();
        let allow = ["192.0.2.0/24".parse().unwrap()];
        assert!(validate::<Ipv4Net>(&[]).is_err());
        assert!(validate::<Ipv4Net>(&["0.0.0.0/0".parse().unwrap()]).is_err());
        params.excludes = allow.to_vec();
        assert!(tunnel(&params, &allow, &[]).is_err());
        params.excludes.clear();
        params.includes.clear();
        assert!(tunnel(&params, &allow, &[]).is_err());
    }

    #[test]
    fn ipv6_policy_is_independent_and_never_silently_truncated() {
        let allow = ["192.0.2.0/24".parse().unwrap()];
        let allow6 = ["2001:db8::/32".parse().unwrap()];
        assert!(validate::<Ipv6Net>(&[]).is_err());
        assert!(validate::<Ipv6Net>(&["::/0".parse().unwrap()]).is_err());
        assert!(validate::<Ipv6Net>(&["2001:db8::1/64".parse().unwrap()]).is_err());
        assert!(validate::<Ipv6Net>(&[allow6[0]; 65]).is_err());
        let mut params = lease();
        assert!(tunnel(&params, &allow, &allow6).is_err());
        params.ipv6 = Some(Box::new(crate::Ipv6Parameters {
            address: "2001:db8::2/64".parse().unwrap(),
            includes: allow6.to_vec(),
            excludes: vec!["2001:db8::1/128".parse().unwrap()],
            dns: Vec::new(),
        }));
        assert!(tunnel(&params, &allow, &[]).is_err());
        let cfg = tunnel(&params, &allow, &allow6).unwrap();
        assert_eq!(cfg.routes.iter().filter(|r| r.addr().is_ipv6()).count(), 96);
        let v6 = params.ipv6.as_mut().unwrap();
        v6.excludes.extend(
            ["2001:db8:4000::1/128", "2001:db8:8000::1/128"].map(|s| s.parse::<Ipv6Net>().unwrap()),
        );
        assert!(tunnel(&params, &allow, &allow6).is_err());
    }

    #[test]
    fn ipv6_packets_require_exact_local_and_routed_unicast_remote() {
        let cfg = TunnelConfig {
            addresses: vec!["2001:db8::2/64".parse().unwrap()],
            routes: vec!["2001:db8::/120".parse().unwrap()],
            dns: vec![],
            mtu: 1280,
        };
        let make = |src: &str, dst: &str| {
            let mut bytes = [0; 40];
            bytes[0] = 0x60;
            bytes[6] = 59;
            bytes[8..24].copy_from_slice(&src.parse::<Ipv6Addr>().unwrap().octets());
            bytes[24..].copy_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
            bytes
        };
        for (local, remote, expected) in [
            ("2001:db8::2", "2001:db8::1", true),
            ("2001:db8::3", "2001:db8::1", false),
            ("2001:db8::2", "2001:db8::101", false),
            ("2001:db8::2", "2001:db8::2", false),
        ] {
            assert_eq!(
                allowed6(&make(local, remote), &cfg, Direction::Outbound),
                expected
            );
            assert_eq!(
                allowed6(&make(remote, local), &cfg, Direction::Inbound),
                expected
            );
        }
    }
}

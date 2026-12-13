//! IPv4 split tunnel policy. No routes are installed on the host.

use std::net::IpAddr;

use ipnet::Ipv4Net;
use vpn_core::{TunnelConfig, VpnError};

use crate::Parameters;

const MAX_ROUTES: usize = 256;

pub(crate) fn validate(allow: &[Ipv4Net]) -> Result<(), VpnError> {
    if !(1..=64).contains(&allow.len())
        || allow
            .iter()
            .any(|net| net.prefix_len() == 0 || *net != net.trunc())
    {
        return Err(VpnError::Config(
            "CSTP requires 1–64 explicit, canonical non-default IPv4 routes".into(),
        ));
    }
    Ok(())
}

fn rejected() -> VpnError {
    VpnError::Rejected("no usable CSTP split policy within the local route limits".into())
}

// Recursion descends one prefix bit per call. The depth is at most 32.
fn subtract(route: Ipv4Net, deny: &[Ipv4Net], out: &mut Vec<Ipv4Net>) -> Result<(), VpnError> {
    if deny.iter().any(|except| except.contains(&route)) {
        return Ok(());
    }
    if deny.iter().any(|except| route.contains(except)) {
        for half in route
            .subnets(route.prefix_len() + 1)
            .map_err(|_| rejected())?
        {
            subtract(half, deny, out)?;
        }
    } else {
        if out.len() >= MAX_ROUTES {
            return Err(rejected());
        }
        out.push(route);
    }
    Ok(())
}

/// A missing include list never grants a default route. Project the common
/// networks into disjoint, fully permitted CIDRs so the published configuration
/// matches both directions of the packet filter, including excluded holes.
pub(crate) fn tunnel(params: &Parameters, allow: &[Ipv4Net]) -> Result<TunnelConfig, VpnError> {
    let mut common = Vec::new();
    for local in allow {
        for offered in &params.includes {
            if offered.contains(local) {
                common.push(*local);
            } else if local.contains(offered) {
                common.push(*offered);
            }
        }
    }
    let mut routes = Vec::new();
    for route in Ipv4Net::aggregate(&common) {
        subtract(route, &params.excludes, &mut routes)?;
    }
    if routes.is_empty() || routes.iter().any(|net| net.prefix_len() == 0) {
        return Err(rejected());
    }
    let dns = params
        .dns
        .iter()
        .filter(|ip| **ip != params.address.addr() && routes.iter().any(|r| r.contains(*ip)))
        .copied()
        .map(IpAddr::V4)
        .collect();
    Ok(TunnelConfig {
        addresses: vec![params.address.into()],
        dns,
        routes: routes.into_iter().map(Into::into).collect(),
        mtu: params.mtu,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease() -> Parameters {
        Parameters {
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
        let cfg = tunnel(&lease(), &["192.0.2.0/25".parse().unwrap()]).unwrap();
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
        assert!(validate(&[]).is_err());
        assert!(validate(&["0.0.0.0/0".parse().unwrap()]).is_err());
        params.excludes = allow.to_vec();
        assert!(tunnel(&params, &allow).is_err());
        params.excludes.clear();
        params.includes.clear();
        assert!(tunnel(&params, &allow).is_err());
    }
}

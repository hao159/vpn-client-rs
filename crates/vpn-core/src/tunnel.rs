//! Tunnel interface configuration negotiated by an engine.

use std::net::IpAddr;

use ipnet::IpNet;

use crate::error::{Result, VpnError};

/// Smallest MTU accepted by [`TunnelConfig::validate`].
const MIN_MTU: u16 = 576;
/// Largest MTU accepted by [`TunnelConfig::validate`].
const MAX_MTU: u16 = 9000;
/// Smallest MTU of a tunnel that carries IPv6 (RFC 8200 §5).
pub const MIN_IPV6_MTU: u16 = 1280;

/// Addresses, DNS servers, MTU and routes of an established tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    /// Interface addresses assigned to the local end.
    pub addresses: Vec<IpNet>,
    /// DNS servers to use inside the tunnel.
    pub dns: Vec<IpAddr>,
    /// Tunnel MTU in bytes.
    pub mtu: u16,
    /// Networks routed through the tunnel.
    pub routes: Vec<IpNet>,
}

impl TunnelConfig {
    /// Checks that at least one address is present and the MTU is within 576..=9000.
    pub fn validate(&self) -> Result<()> {
        if self.addresses.is_empty() {
            return Err(VpnError::Config("tunnel has no addresses".into()));
        }
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err(VpnError::Config(format!(
                "mtu {} outside {MIN_MTU}..={MAX_MTU}",
                self.mtu
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(addresses: Vec<IpNet>, mtu: u16) -> TunnelConfig {
        TunnelConfig {
            addresses,
            dns: Vec::new(),
            mtu,
            routes: Vec::new(),
        }
    }

    #[test]
    fn validate_rules() {
        let addr: IpNet = "10.0.0.2/24".parse().unwrap();
        assert!(matches!(
            config(Vec::new(), 1420).validate(),
            Err(VpnError::Config(_))
        ));
        assert!(matches!(
            config(vec![addr], 575).validate(),
            Err(VpnError::Config(_))
        ));
        assert!(config(vec![addr], 1420).validate().is_ok());
    }
}

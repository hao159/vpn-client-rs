//! WireGuard interface and peer configuration.

use std::net::IpAddr;

use ipnet::IpNet;
use vpn_core::VpnError;

use crate::keys::{PresharedKey, PrivateKey, PublicKey};

/// Smallest accepted tunnel MTU.
const MIN_MTU: u16 = 1280;
/// Largest accepted tunnel MTU.
const MAX_MTU: u16 = 1500;

/// The single remote peer of a tunnel.
///
/// Start from [`PeerConfig::new`] and set the other fields; later versions may add some.
#[derive(Debug)]
#[non_exhaustive]
pub struct PeerConfig {
    /// Peer static public key.
    pub public_key: PublicKey,
    /// Optional preshared key.
    pub preshared_key: Option<PresharedKey>,
    /// Outer UDP endpoint as `host:port`.
    pub endpoint: String,
    /// Networks routed to and accepted from the peer.
    pub allowed_ips: Vec<IpNet>,
    /// Persistent keepalive interval in seconds.
    pub persistent_keepalive: Option<u16>,
}

impl PeerConfig {
    /// A peer at `endpoint` (`host:port`) for the networks `allowed_ips`, without a
    /// preshared key or keepalive.
    pub fn new(
        public_key: PublicKey,
        endpoint: impl Into<String>,
        allowed_ips: Vec<IpNet>,
    ) -> Self {
        Self {
            public_key,
            preshared_key: None,
            endpoint: endpoint.into(),
            allowed_ips,
            persistent_keepalive: None,
        }
    }
}

/// Configuration of one userspace WireGuard tunnel.
///
/// Start from [`WireGuardConfig::new`] and set the other fields; later versions may add
/// some.
#[derive(Debug)]
#[non_exhaustive]
pub struct WireGuardConfig {
    /// Local static private key.
    pub private_key: PrivateKey,
    /// Interface addresses: at most one IPv4 and one IPv6 network.
    pub addresses: Vec<IpNet>,
    /// DNS servers to use inside the tunnel.
    pub dns: Vec<IpAddr>,
    /// Tunnel MTU in bytes (1280..=1500).
    pub mtu: u16,
    /// The remote peer.
    pub peer: PeerConfig,
}

impl WireGuardConfig {
    /// Default tunnel MTU.
    pub const DEFAULT_MTU: u16 = 1420;

    /// A tunnel to `peer` with the interface `addresses`, no DNS servers and
    /// [`DEFAULT_MTU`](Self::DEFAULT_MTU).
    pub fn new(private_key: PrivateKey, addresses: Vec<IpNet>, peer: PeerConfig) -> Self {
        Self {
            private_key,
            addresses,
            dns: Vec::new(),
            mtu: Self::DEFAULT_MTU,
            peer,
        }
    }

    /// Checks addresses, MTU, allowed IPs and the endpoint format.
    pub fn validate(&self) -> Result<(), VpnError> {
        if self.addresses.is_empty() {
            return Err(VpnError::Config("addresses must not be empty".into()));
        }
        let ipv4 = self.addresses.iter().filter(|n| n.addr().is_ipv4()).count();
        if ipv4 > 1 || self.addresses.len() - ipv4 > 1 {
            return Err(VpnError::Config(
                "addresses: at most one IPv4 and one IPv6 network are supported".into(),
            ));
        }
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err(VpnError::Config(format!(
                "mtu {} outside {MIN_MTU}..={MAX_MTU}",
                self.mtu
            )));
        }
        if self.peer.allowed_ips.is_empty() {
            return Err(VpnError::Config(
                "peer.allowed_ips must not be empty".into(),
            ));
        }
        if self.peer.endpoint.is_empty() || !self.peer.endpoint.contains(':') {
            return Err(VpnError::Config("peer.endpoint must be host:port".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> WireGuardConfig {
        WireGuardConfig {
            private_key: PrivateKey::generate(),
            addresses: vec!["10.99.0.2/32".parse().unwrap()],
            dns: Vec::new(),
            mtu: WireGuardConfig::DEFAULT_MTU,
            peer: PeerConfig {
                public_key: PrivateKey::generate().public_key(),
                preshared_key: None,
                endpoint: "127.0.0.1:51820".into(),
                allowed_ips: vec!["10.99.0.0/24".parse().unwrap()],
                persistent_keepalive: None,
            },
        }
    }

    fn config_error(c: &WireGuardConfig) -> String {
        match c.validate() {
            Err(VpnError::Config(msg)) => msg,
            other => panic!("expected config error, got {other:?}"),
        }
    }

    #[test]
    fn valid_config_passes() {
        assert!(config().validate().is_ok());
    }

    #[test]
    fn empty_addresses_rejected() {
        let mut c = config();
        c.addresses.clear();
        assert!(config_error(&c).contains("addresses"));
    }

    #[test]
    fn two_ipv4_addresses_rejected() {
        let mut c = config();
        c.addresses.push("10.99.0.3/32".parse().unwrap());
        assert!(config_error(&c).contains("addresses"));
    }

    #[test]
    fn mtu_1279_rejected() {
        let mut c = config();
        c.mtu = 1279;
        assert!(config_error(&c).contains("mtu"));
    }

    #[test]
    fn empty_allowed_ips_rejected() {
        let mut c = config();
        c.peer.allowed_ips.clear();
        assert!(config_error(&c).contains("allowed_ips"));
    }

    #[test]
    fn endpoint_without_port_rejected() {
        let mut c = config();
        c.peer.endpoint = "localhost".into();
        assert!(config_error(&c).contains("endpoint"));
    }
}

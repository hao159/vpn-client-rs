//! Static description of what an engine supports.

/// How the tunnel is attached to the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OperatingMode {
    /// Packets are handled by an in-process network stack.
    Userspace,
    /// Packets go through a system TUN interface.
    System,
}

/// VPN protocol implemented by an engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProtocolKind {
    /// WireGuard.
    WireGuard,
    /// OpenVPN (experimental).
    OpenVpn,
    /// IKEv2/IPsec with EAP-MSCHAPv2 (experimental).
    Ipsec,
    /// Fortinet SSL VPN tunnel mode (experimental).
    FortiSsl,
    /// Experimental AnyConnect-compatible CSTP v1 over TLS.
    AnyConnect,
    /// Experimental SSTP v1 with EAP-TLS and IPCP.
    Sstp,
    /// Experimental L2TP/IPsec: IKEv2 transport mode, L2TP, and PPP with EAP-TLS and IPCP.
    L2tp,
    /// In-process mock engine for tests.
    #[cfg(feature = "mock")]
    Mock,
}

/// Capabilities advertised by an engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// Protocol implemented.
    pub protocol: ProtocolKind,
    /// Supported operating modes.
    pub modes: Vec<OperatingMode>,
    /// IPv4 traffic is supported.
    pub ipv4: bool,
    /// IPv6 traffic is supported.
    pub ipv6: bool,
    /// The protocol may require interactive authentication.
    pub interactive_auth: bool,
}

impl Capabilities {
    /// Returns true when `mode` is listed in [`Capabilities::modes`].
    pub fn supports(&self, mode: OperatingMode) -> bool {
        self.modes.contains(&mode)
    }
}

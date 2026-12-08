//! Error types of the client façade.

/// Typed DNS resolution errors over the tunnel.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DnsError {
    /// The queried domain name is empty or syntactically invalid.
    #[error("invalid DNS name: {0}")]
    InvalidName(String),
    /// No configured tunnel DNS server is eligible (routable unicast matching a stack family).
    #[error("no eligible tunnel DNS servers configured")]
    NoServers,
    /// The domain does not exist (`NXDOMAIN`).
    #[error("domain not found: {0}")]
    NotFound(String),
    /// The domain exists, but has neither `A` nor `AAAA` records (`NODATA`).
    #[error("no address records found for {0}")]
    NoRecords(String),
    /// Resolution exceeded its time budget.
    #[error("DNS resolution timed out")]
    Timeout,
    /// Protocol violation, malformed response, unsupported referral, CNAME loop/conflict,
    /// or server failure (`SERVFAIL`/`REFUSED`/etc.).
    #[error("DNS protocol error: {0}")]
    Protocol(String),
    /// Underlying tunnel network stack transport error.
    #[error(transparent)]
    Net(#[from] vpn_netstack::NetStackError),
    /// I/O error on a tunnel TCP fallback stream.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Errors returned by [`VpnClient`](crate::VpnClient), [`Session`](crate::Session) and
/// [`Profile`](crate::Profile).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The tunnel engine or session failed.
    #[error(transparent)]
    Vpn(#[from] vpn_core::VpnError),
    /// The userspace network stack failed.
    #[error(transparent)]
    Net(#[from] vpn_netstack::NetStackError),
    /// Tunnel DNS resolution failed.
    #[error(transparent)]
    Dns(#[from] DnsError),
    /// A profile or key file is invalid; the message never contains file contents.
    #[error("profile error: {0}")]
    Profile(String),
    /// An I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

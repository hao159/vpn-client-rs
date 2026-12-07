//! Error type of the client façade.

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
    /// A profile or key file is invalid; the message never contains file contents.
    #[error("profile error: {0}")]
    Profile(String),
    /// An I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

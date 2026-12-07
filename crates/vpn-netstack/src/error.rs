//! Errors returned by the userspace network stack.

use std::net::SocketAddr;

/// Errors produced by [`NetStack`](crate::NetStack) and its sockets.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NetStackError {
    /// The stack has been shut down or its packet channel closed.
    #[error("netstack is shut down")]
    Closed,
    /// The TCP handshake did not finish within the configured connect timeout.
    #[error("connect timed out")]
    ConnectTimeout,
    /// The peer refused or reset the connection.
    #[error("connection refused or reset")]
    ConnectionReset,
    /// Every ephemeral port is in use.
    #[error("no free local ports")]
    NoFreePorts,
    /// The configured socket limit would be exceeded.
    #[error("socket limit {0} reached")]
    TooManySockets(usize),
    /// The stack has no address of the remote address family.
    #[error("address family not configured on this stack: {0}")]
    AddressFamily(SocketAddr),
    /// The stack configuration or a request argument is invalid.
    #[error("invalid netstack config: {0}")]
    Config(String),
}

//! Error type shared by every crate in the workspace.

use std::time::Duration;

use crate::state::SessionState;

/// Errors produced by engines, sessions and configuration handling.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VpnError {
    /// The configuration is invalid.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// An operation did not finish in time.
    #[error("{operation} timed out after {after:?}")]
    Timeout {
        /// Name of the operation that timed out.
        operation: &'static str,
        /// Time limit that was exceeded.
        after: Duration,
    },
    /// The operation was cancelled.
    #[error("operation cancelled")]
    Cancelled,
    /// The protocol handshake failed.
    #[error("handshake failed: {0}")]
    Handshake(String),
    /// The server or a client policy refused the connection (for example
    /// `AUTH_FAILED`, a rejected certificate or a refused pushed option). Never retried.
    #[error("connection rejected: {0}")]
    Rejected(String),
    /// Authentication failed in a way that another attempt could still change: an IKE
    /// gateway did not prove its identity, or refused ours, in every try of a connect, which
    /// someone on the path can also cause; an alert that nobody signed refused our certificate
    /// for OpenVPN; or an OpenVPN server refused the password when an established session
    /// renewed its keys. A session with a
    /// [`RecoveryPolicy`](crate::RecoveryPolicy) does not retry it; the other sessions treat
    /// it as they do [`Self::Handshake`] and [`Self::TunnelLost`].
    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),
    /// The engine failed.
    #[error("engine failure: {0}")]
    Engine(String),
    /// An established tunnel lost connectivity in a recoverable way (for example, key expiry).
    #[error("tunnel connection lost: {0}")]
    TunnelLost(String),
    /// The server ended an established tunnel in order. It ends the session unless
    /// [`RecoveryPolicy::after_server_close`](crate::RecoveryPolicy::after_server_close)
    /// is set.
    #[error("the server closed the tunnel: {0}")]
    ServerClosed(String),
    /// A session state transition outside the allowed table was requested.
    #[error("invalid session state transition {from:?} -> {to:?}")]
    InvalidTransition {
        /// State before the transition.
        from: SessionState,
        /// Requested state.
        to: SessionState,
    },
    /// The session is already closed.
    #[error("session is closed")]
    SessionClosed,
    /// The requested feature is not supported.
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    /// An I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Result alias defaulting to [`VpnError`].
pub type Result<T, E = VpnError> = std::result::Result<T, E>;

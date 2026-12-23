//! Session state machine and events.

use std::sync::Arc;
use std::time::Duration;

use crate::recovery::RecoveryStop;
use crate::security::SecurityWarning;
use crate::tunnel::TunnelConfig;

/// Lifecycle state of a tunnel session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// An engine connect attempt is running.
    Connecting,
    /// Waiting before the next connect attempt.
    Reconnecting {
        /// Number of the attempt that failed.
        attempt: u32,
    },
    /// The tunnel is established.
    Connected,
    /// The tunnel is being torn down.
    Disconnecting,
    /// The session ended cleanly.
    Disconnected,
    /// The session ended with an error.
    Failed,
}

impl SessionState {
    /// Returns true when the transition `self -> next` is allowed.
    pub fn can_transition_to(self, next: SessionState) -> bool {
        use SessionState::*;
        match (self, next) {
            (Connecting, Connected)
            | (Connecting, Reconnecting { .. })
            | (Connecting, Disconnecting)
            | (Connecting, Failed)
            | (Connecting, Disconnected) => true,
            (Reconnecting { .. }, Connecting)
            | (Reconnecting { .. }, Disconnecting)
            | (Reconnecting { .. }, Failed)
            | (Reconnecting { .. }, Disconnected) => true,
            (Connected, Reconnecting { .. }) | (Connected, Disconnecting) | (Connected, Failed) => {
                true
            }
            (Disconnecting, Disconnected) | (Disconnecting, Failed) => true,
            (Failed, Disconnected) => true,
            (Connecting, _)
            | (Reconnecting { .. }, _)
            | (Connected, _)
            | (Disconnecting, _)
            | (Disconnected, _)
            | (Failed, _) => false,
        }
    }
}

/// Direction of a packet relative to the local host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From the tunnel towards the local host.
    Inbound,
    /// From the local host into the tunnel.
    Outbound,
}

/// Event emitted by a session or its engine.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionEvent {
    /// The session entered a new state.
    StateChanged(SessionState),
    /// A protocol handshake completed.
    HandshakeCompleted,
    /// The server-side connection expired.
    ConnectionExpired,
    /// Packets were dropped because a channel was full.
    PacketsDropped {
        /// Direction of the dropped packets.
        direction: Direction,
        /// Number of packets dropped.
        count: u64,
    },
    /// A reconnect negotiated another tunnel configuration, and the session took it
    /// because [`SessionOptions::accept_new_tunnel_config`](crate::SessionOptions::accept_new_tunnel_config)
    /// is set. Emitted just before the `StateChanged(Connected)` of the new tunnel.
    /// Sockets of the old tunnel are already closed; open new ones, and drop anything that
    /// remembers the old addresses, routes or DNS servers.
    TunnelConfigChanged {
        /// Configuration of the tunnel that was lost.
        previous: Arc<TunnelConfig>,
        /// Configuration now in use.
        current: Arc<TunnelConfig>,
    },
    /// A managed session lost its tunnel. Sockets of that tunnel are closed.
    TunnelLost {
        /// What ended it.
        reason: String,
    },
    /// An attempt of a managed session to replace its tunnel failed, and another one
    /// follows.
    ReconnectAttemptFailed {
        /// Number of the failed attempt within this recovery, from 1.
        attempt: u32,
        /// Why it failed.
        reason: String,
        /// Delay before the next attempt.
        retry_in: Duration,
    },
    /// A managed session has a tunnel again. Emitted just before the
    /// `StateChanged(Connected)` of that tunnel.
    Reconnected {
        /// Attempts it took, this one included.
        attempts: u32,
        /// Time since the tunnel was lost.
        downtime: Duration,
    },
    /// A managed session lost its tunnel for good; `StateChanged(Failed)` came just before.
    ReconnectStopped {
        /// What kind of reason it was.
        cause: RecoveryStop,
        /// The reason in words.
        reason: String,
    },
    /// A non-fatal warning.
    Warning(String),
    /// The tunnel being set up uses a legacy mechanism that the connection's
    /// [`SecurityPolicy`](crate::SecurityPolicy) allows. Emitted once per connect attempt
    /// for each mechanism, when it is used, also when the attempt fails afterwards; show
    /// it to the user. [`TunnelSession::legacy_mechanisms`](crate::TunnelSession::legacy_mechanisms)
    /// has them all, whether or not the event was delivered.
    SecurityWarning(SecurityWarning),
    /// The engine needs the user to log in through a browser at `url`. The engine waits
    /// for the result itself, with the connect deadline paused.
    OpenBrowser {
        /// The login page to open.
        url: String,
    },
    /// The gateway sent an approval request to the user's device, and the engine waits
    /// for it within the connect deadline.
    PushPending {
        /// What the user should expect, sanitized.
        message: String,
    },
    /// The engine resolved one of its configured servers and is about to send to it.
    /// Emitted once for each server a connect attempt tries, so the last one before
    /// [`HandshakeCompleted`](Self::HandshakeCompleted) names the server in use.
    RemoteSelected {
        /// Resolved UDP or TCP endpoint of the server.
        remote: std::net::SocketAddr,
    },
}

#[cfg(test)]
mod tests {
    use super::SessionState::{self, *};

    const ALL: [SessionState; 6] = [
        Connecting,
        Reconnecting { attempt: 1 },
        Connected,
        Disconnecting,
        Disconnected,
        Failed,
    ];

    fn expected(from: SessionState, to: SessionState) -> bool {
        let allowed: &[SessionState] = match from {
            Connecting => &[
                Connected,
                Reconnecting { attempt: 1 },
                Disconnecting,
                Failed,
                Disconnected,
            ],
            Reconnecting { .. } => &[Connecting, Disconnecting, Failed, Disconnected],
            Connected => &[Reconnecting { attempt: 1 }, Disconnecting, Failed],
            Disconnecting => &[Disconnected, Failed],
            Disconnected => &[],
            Failed => &[Disconnected],
        };
        allowed.contains(&to)
    }

    #[test]
    fn state_transition_table() {
        for from in ALL {
            for to in ALL {
                assert_eq!(
                    from.can_transition_to(to),
                    expected(from, to),
                    "{from:?} -> {to:?}"
                );
            }
        }
    }

    #[test]
    fn state_disconnected_is_terminal() {
        assert!(ALL.iter().all(|s| !Disconnected.can_transition_to(*s)));
    }
}

//! Session factory and the protocol-specific connect configuration.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use vpn_core::{SessionId, SessionOptions, TunnelSession, VpnEngine};
use vpn_netstack::{NetStack, NetStackConfig};

use crate::Error;
use crate::session::Session;

/// Live sessions of one [`VpnClient`], shared with each [`Session`] so it can remove itself.
pub(crate) type Registry = Arc<Mutex<BTreeMap<SessionId, SessionSummary>>>;

/// Registry entry of a live session.
pub(crate) struct SessionSummary {
    id: SessionId,
}

/// Locks the registry; a poisoned lock still holds a consistent map.
pub(crate) fn lock(registry: &Registry) -> MutexGuard<'_, BTreeMap<SessionId, SessionSummary>> {
    registry.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Protocol and credentials of one connection. `Debug` never prints key material.
#[non_exhaustive]
pub enum ConnectConfig {
    /// A userspace WireGuard tunnel.
    #[cfg(feature = "wireguard")]
    WireGuard(vpn_wireguard::WireGuardConfig),
    /// An in-process mock tunnel for tests.
    #[cfg(feature = "mock")]
    Mock(vpn_core::mock::MockEngine),
}

impl fmt::Debug for ConnectConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "wireguard")]
            ConnectConfig::WireGuard(c) => f
                .debug_struct("ConnectConfig::WireGuard")
                .field("addresses", &c.addresses)
                .field("endpoint", &c.peer.endpoint)
                .field("mtu", &c.mtu)
                .field("private_key", &"<redacted>")
                .field("preshared_key", &"<redacted>")
                .finish(),
            #[cfg(feature = "mock")]
            ConnectConfig::Mock(_) => f.write_str("ConnectConfig::Mock"),
        }
    }
}

/// Options for [`VpnClient::connect`].
#[derive(Debug, Clone, Default)]
pub struct ConnectOptions {
    /// Timeouts, retry policy, channel capacities and parent cancellation of the tunnel.
    pub session: SessionOptions,
}

/// Creates isolated sessions; each session has its own tunnel and network stack.
pub struct VpnClient {
    registry: Registry,
}

impl VpnClient {
    /// Creates a client with no sessions.
    pub fn new() -> Self {
        Self {
            registry: Registry::default(),
        }
    }

    /// Establishes a tunnel and starts a network stack on its addresses.
    pub async fn connect(
        &self,
        config: ConnectConfig,
        options: ConnectOptions,
    ) -> Result<Session, Error> {
        let engine: Arc<dyn VpnEngine> = match config {
            #[cfg(feature = "wireguard")]
            ConnectConfig::WireGuard(c) => Arc::new(vpn_wireguard::WireGuardEngine::new(c)?),
            #[cfg(feature = "mock")]
            ConnectConfig::Mock(engine) => Arc::new(engine),
        };
        let mut tunnel = TunnelSession::connect(engine, options.session).await?;
        let packets = tunnel.take_packets().expect("fresh session has packets");
        let netstack = match NetStack::spawn(
            NetStackConfig::from_tunnel(tunnel.tunnel_config()),
            packets,
        ) {
            Ok(netstack) => netstack,
            Err(e) => {
                if let Err(disconnect) = tunnel.disconnect().await {
                    tracing::debug!(error = %disconnect, "tunnel disconnect after netstack failure");
                }
                return Err(e.into());
            }
        };
        let id = tunnel.id();
        lock(&self.registry).insert(id, SessionSummary { id });
        Ok(Session::new(
            id,
            tunnel,
            netstack,
            Arc::clone(&self.registry),
        ))
    }

    /// Identifiers of the live sessions, ascending.
    pub fn sessions(&self) -> Vec<SessionId> {
        lock(&self.registry).values().map(|s| s.id).collect()
    }
}

impl Default for VpnClient {
    fn default() -> Self {
        Self::new()
    }
}

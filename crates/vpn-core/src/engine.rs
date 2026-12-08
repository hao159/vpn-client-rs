//! Protocol engine contract.

use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::capabilities::Capabilities;
use crate::error::Result;
use crate::packet::NetstackPackets;
use crate::state::SessionEvent;
use crate::tunnel::TunnelConfig;

/// Inputs handed to [`VpnEngine::connect`] for one connect attempt.
pub struct EngineContext {
    /// Cancelled when the attempt or the established tunnel must stop.
    pub cancel: CancellationToken,
    /// Channel for engine events.
    pub events: mpsc::Sender<SessionEvent>,
    /// Capacity for each direction of the packet channel.
    pub packet_capacity: usize,
    /// Time limit for the connect attempt.
    pub connect_timeout: Duration,
}

/// A tunnel returned by a successful [`VpnEngine::connect`].
pub struct EstablishedTunnel {
    /// Negotiated interface configuration.
    pub config: TunnelConfig,
    /// Netstack side of the packet channel.
    pub packets: NetstackPackets,
    /// Task driving the tunnel; it finishes when the tunnel stops.
    pub driver: JoinHandle<Result<()>>,
}

/// Protocol engine contract for establishing one tunnel generation.
///
/// Raw [`TunnelSession::connect`](crate::TunnelSession::connect) applies retry/backoff to
/// the initial connect only. Managed rebinding sessions
/// ([`TunnelSession::connect_managed`](crate::TunnelSession::connect_managed)) invoke
/// `connect` again after a typed [`VpnError::TunnelLost`](crate::VpnError::TunnelLost)
/// exit to establish a fresh generation.
#[async_trait::async_trait]
pub trait VpnEngine: Send + Sync + 'static {
    /// Returns the engine's static capabilities.
    fn capabilities(&self) -> Capabilities;
    /// Authenticate and establish one tunnel. Dropping the future must release every resource.
    /// The driver must stop when `ctx.cancel` is cancelled.
    async fn connect(&self, ctx: EngineContext) -> Result<EstablishedTunnel>;
}

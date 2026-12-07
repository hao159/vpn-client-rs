//! One established tunnel with its network stack.

use std::net::SocketAddr;

use tokio::sync::mpsc;
use vpn_core::{SessionEvent, SessionId, SessionState, TunnelConfig, TunnelSession};
use vpn_netstack::{NetStack, TcpStream};

use crate::Error;
use crate::client::{Registry, lock};

/// A connected VPN session. Connections opened through it use only its tunnel.
///
/// Dropping the session cancels its tunnel and network stack without waiting;
/// [`Session::disconnect`] shuts both down in order.
pub struct Session {
    id: SessionId,
    netstack: Option<NetStack>,
    tunnel: Option<TunnelSession>,
    registry: Registry,
}

impl Session {
    pub(crate) fn new(
        id: SessionId,
        tunnel: TunnelSession,
        netstack: NetStack,
        registry: Registry,
    ) -> Self {
        Self {
            id,
            netstack: Some(netstack),
            tunnel: Some(tunnel),
            registry,
        }
    }

    fn tunnel(&self) -> &TunnelSession {
        self.tunnel
            .as_ref()
            .expect("tunnel present until disconnect")
    }

    fn netstack(&self) -> &NetStack {
        self.netstack
            .as_ref()
            .expect("netstack present until disconnect")
    }

    /// Session identifier.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Addresses, DNS servers, MTU and routes of the tunnel.
    pub fn tunnel_config(&self) -> &TunnelConfig {
        self.tunnel().tunnel_config()
    }

    /// Current tunnel state.
    pub fn state(&self) -> SessionState {
        self.tunnel().state()
    }

    /// Takes the event receiver; returns `None` after the first call.
    pub fn take_events(&mut self) -> Option<mpsc::Receiver<SessionEvent>> {
        self.tunnel
            .as_mut()
            .expect("tunnel present until disconnect")
            .take_events()
    }

    /// Opens a TCP connection to `remote` through the tunnel.
    pub async fn tcp_connect(&self, remote: SocketAddr) -> Result<TcpStream, Error> {
        Ok(self.netstack().tcp_connect(remote).await?)
    }

    /// (inbound, outbound) packets dropped inside the network stack.
    pub fn netstack_drops(&self) -> (u64, u64) {
        let netstack = self.netstack();
        (netstack.dropped_inbound(), netstack.dropped_outbound())
    }

    /// Shuts down the network stack, then the tunnel, and removes the session from its client.
    pub async fn disconnect(mut self) -> Result<(), Error> {
        if let Some(netstack) = self.netstack.take() {
            netstack.shutdown().await;
        }
        let result = match self.tunnel.take() {
            Some(tunnel) => tunnel.disconnect().await.map_err(Error::from),
            None => Ok(()),
        };
        lock(&self.registry).remove(&self.id);
        result
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        lock(&self.registry).remove(&self.id);
    }
}

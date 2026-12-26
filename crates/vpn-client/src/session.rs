//! One established tunnel with its per-generation userspace network stack.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use vpn_core::{
    Capabilities, GenerationHandler, LegacyMechanism, NetstackPackets, SessionEvent, SessionId,
    SessionState, TunnelConfig, TunnelSession, VpnError,
};
use vpn_netstack::{NetStack, NetStackConfig, NetStackError, TcpStream, UdpSocket};

use crate::client::{Registry, lock};
use crate::{DnsError, Error};

/// A tunnel generation's stack and the configuration it was built from. Kept together so a
/// lookup never asks one generation's DNS servers through another's stack.
#[derive(Clone)]
pub(crate) struct Generation {
    pub(crate) stack: Arc<NetStack>,
    pub(crate) config: Arc<TunnelConfig>,
}

/// Internal per-session generation state guarded by a short sync mutex (never held across `.await`).
struct SlotState {
    current: Option<Generation>,
    /// Kept visible while stopping so `netstack_drops()` stays monotonic during retirement.
    retiring: Option<Arc<NetStack>>,
    /// Set synchronously once final teardown begins; blocks any late generation install.
    closing: bool,
    retired_drops_in: u64,
    retired_drops_out: u64,
}

/// Manages the active [`NetStack`] generation of one [`Session`] and cumulative drop counts.
pub(crate) struct SessionSlot {
    state: Mutex<SlotState>,
    /// Parent cancellation token so parent cancellation blocks admissions and installs
    /// immediately without waiting for the supervisor task to wake.
    cancel: CancellationToken,
}

impl SessionSlot {
    pub(crate) fn new_empty(cancel: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SlotState {
                current: None,
                retiring: None,
                closing: false,
                retired_drops_in: 0,
                retired_drops_out: 0,
            }),
            cancel,
        })
    }

    pub(crate) fn with_initial(
        netstack: NetStack,
        config: &TunnelConfig,
        cancel: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SlotState {
                current: Some(Generation {
                    stack: Arc::new(netstack),
                    config: Arc::new(config.clone()),
                }),
                retiring: None,
                closing: false,
                retired_drops_in: 0,
                retired_drops_out: 0,
            }),
            cancel,
        })
    }

    fn lock_state(&self) -> MutexGuard<'_, SlotState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns a cloned handle to the currently active generation, or `Closed`.
    pub(crate) fn current(&self) -> Result<Generation, Error> {
        let guard = self.lock_state();
        if guard.closing || self.cancel.is_cancelled() {
            return Err(NetStackError::Closed.into());
        }
        guard
            .current
            .clone()
            .ok_or_else(|| NetStackError::Closed.into())
    }

    /// The stack of the currently active generation, or `Closed`.
    pub(crate) fn current_stack(&self) -> Result<Arc<NetStack>, Error> {
        Ok(self.current()?.stack)
    }

    /// Checks that a lookup's pinned generation is still active at successful return.
    fn is_current(&self, stack: &Arc<NetStack>) -> bool {
        let guard = self.lock_state();
        !guard.closing
            && guard
                .current
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(&current.stack, stack))
            && !self.cancel.is_cancelled()
    }

    /// Synchronously fences new socket admissions and blocks future generation installs.
    pub(crate) fn fence_for_shutdown(&self) {
        let mut guard = self.lock_state();
        guard.closing = true;
        if let Some(Generation { ref stack, .. }) = guard.current {
            stack.fence_admissions();
        }
    }

    /// Fences admissions on the active generation, stops and joins its stack task, and
    /// folds its drop counters into the cumulative totals.
    pub(crate) async fn retire(&self) {
        let old = {
            let mut guard = self.lock_state();
            let old = guard.current.take().map(|generation| generation.stack);
            if let Some(ref stack) = old {
                stack.fence_admissions();
            }
            guard.retiring = old.clone();
            old
        };
        if let Some(old) = old {
            old.stop().await;
            let mut guard = self.lock_state();
            guard.retired_drops_in = guard.retired_drops_in.saturating_add(old.dropped_inbound());
            guard.retired_drops_out = guard
                .retired_drops_out
                .saturating_add(old.dropped_outbound());
            guard.retiring = None;
        }
    }

    /// Installs a newly established generation if the session is not shutting down.
    fn install(&self, config: &TunnelConfig, packets: NetstackPackets) -> vpn_core::Result<()> {
        let mut guard = self.lock_state();
        if guard.closing || self.cancel.is_cancelled() {
            return Err(VpnError::Cancelled);
        }
        let candidate = NetStack::spawn_with_admission_cancel(
            NetStackConfig::from_tunnel(config),
            packets,
            self.cancel.clone(),
        )
        .map_err(|e| VpnError::Engine(e.to_string()))?;
        // Publish without suspending; core retires this generation if shutdown wins the commit.
        debug_assert!(guard.current.is_none());
        guard.current = Some(Generation {
            stack: Arc::new(candidate),
            config: Arc::new(config.clone()),
        });
        Ok(())
    }

    /// Cumulative (inbound, outbound) packets dropped inside the network stack across generations.
    pub(crate) fn netstack_drops(&self) -> (u64, u64) {
        let guard = self.lock_state();
        let mut inbound = guard.retired_drops_in;
        let mut outbound = guard.retired_drops_out;
        if let Some(Generation { ref stack, .. }) = guard.current {
            inbound = inbound.saturating_add(stack.dropped_inbound());
            outbound = outbound.saturating_add(stack.dropped_outbound());
        }
        if let Some(ref stack) = guard.retiring {
            inbound = inbound.saturating_add(stack.dropped_inbound());
            outbound = outbound.saturating_add(stack.dropped_outbound());
        }
        (inbound, outbound)
    }

    pub(crate) fn handler(self: &Arc<Self>) -> Arc<dyn GenerationHandler> {
        Arc::new(SlotHandler(Arc::clone(self)))
    }
}

struct SlotHandler(Arc<SessionSlot>);

#[async_trait::async_trait]
impl GenerationHandler for SlotHandler {
    async fn install(
        &self,
        config: &TunnelConfig,
        packets: NetstackPackets,
    ) -> vpn_core::Result<()> {
        self.0.install(config, packets)
    }

    async fn retire(&self) {
        self.0.retire().await;
    }
}

/// A connected VPN session. Connections opened through it use only its tunnel.
///
/// Dropping the session fences admissions and cancels its tunnel without waiting;
/// [`Session::disconnect`] shuts both down in order.
pub struct Session {
    id: SessionId,
    slot: Arc<SessionSlot>,
    tunnel: Option<TunnelSession>,
    registry: Registry,
}

impl Session {
    pub(crate) fn new(
        id: SessionId,
        tunnel: TunnelSession,
        slot: Arc<SessionSlot>,
        registry: Registry,
    ) -> Self {
        Self {
            id,
            slot,
            tunnel: Some(tunnel),
            registry,
        }
    }

    fn tunnel(&self) -> &TunnelSession {
        self.tunnel
            .as_ref()
            .expect("tunnel present until disconnect")
    }

    #[cfg(test)]
    pub(crate) fn active_stack_for_test(&self) -> Result<Arc<NetStack>, Error> {
        self.slot.current_stack()
    }

    /// Session identifier.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Addresses, DNS servers, MTU and routes negotiated by the first connect. They never
    /// change on this session, except that a rebinding session with
    /// [`SessionOptions::accept_new_tunnel_config`](vpn_core::SessionOptions::accept_new_tunnel_config)
    /// may have replaced them since: see [`Self::current_tunnel_config`].
    pub fn tunnel_config(&self) -> &TunnelConfig {
        self.tunnel().tunnel_config()
    }

    /// Addresses, DNS servers, MTU and routes of the tunnel in use or, while reconnecting
    /// and after the session ended, of the last one.
    pub fn current_tunnel_config(&self) -> Arc<TunnelConfig> {
        self.tunnel().current_tunnel_config()
    }

    /// The legacy mechanisms this session has used since it started, also in attempts that
    /// failed: what the [`SessionEvent::SecurityWarning`] events announced, whether or not
    /// they were read. Empty unless the connection's security policy allows some.
    pub fn legacy_mechanisms(&self) -> Vec<LegacyMechanism> {
        self.tunnel().legacy_mechanisms()
    }

    /// Protocol and features of the engine behind this session.
    pub fn capabilities(&self) -> &Capabilities {
        self.tunnel().capabilities()
    }

    /// Current tunnel state.
    pub fn state(&self) -> SessionState {
        self.tunnel().state()
    }

    /// Receiver that observes session state transitions.
    pub fn watch_state(&self) -> watch::Receiver<SessionState> {
        self.tunnel().watch_state()
    }

    /// Takes the event receiver; returns `None` after the first call, or if the
    /// caller already owns it via [`crate::VpnClient::connect_with_events`].
    pub fn take_events(&mut self) -> Option<mpsc::Receiver<SessionEvent>> {
        self.tunnel
            .as_mut()
            .expect("tunnel present until disconnect")
            .take_events()
    }

    /// Opens a TCP connection to `remote` through the tunnel.
    pub async fn tcp_connect(&self, remote: SocketAddr) -> Result<TcpStream, Error> {
        let stack = self.slot.current_stack()?;
        Ok(stack.tcp_connect(remote).await?)
    }

    /// Binds a session-scoped UDP socket on the tunnel's network stack.
    pub fn udp_bind(&self, local: SocketAddr) -> Result<UdpSocket, Error> {
        let stack = self.slot.current_stack()?;
        Ok(stack.udp_bind(local)?)
    }

    /// Resolves `name` to IPv4/IPv6 addresses using only this session's configured tunnel
    /// DNS servers over the session's userspace UDP/TCP stack.
    ///
    /// A lookup is pinned to the tunnel generation active when `resolve` begins and
    /// fails closed if shutdown or retirement wins before it can return addresses.
    pub async fn resolve(&self, name: &str) -> Result<Vec<IpAddr>, Error> {
        let Generation { stack, config } = self.slot.current()?;
        let addresses = crate::dns::resolve_on_stack(&stack, &config, name).await?;
        if !self.slot.is_current(&stack) {
            return Err(DnsError::Net(NetStackError::Closed).into());
        }
        Ok(addresses)
    }

    /// Cumulative (inbound, outbound) packets dropped inside the network stack.
    pub fn netstack_drops(&self) -> (u64, u64) {
        self.slot.netstack_drops()
    }

    /// Shuts down the network stack, then the tunnel, and removes the session from its client.
    pub async fn disconnect(mut self) -> Result<(), Error> {
        // Submit explicit shutdown intent and fence admissions BEFORE the first .await.
        self.slot.fence_for_shutdown();
        let tunnel = self.tunnel.take();
        let managed = tunnel.as_ref().is_some_and(TunnelSession::is_managed);
        if let Some(ref t) = tunnel
            && managed
        {
            t.initiate_shutdown();
        }
        if !managed {
            self.slot.retire().await;
        }
        let result = match tunnel {
            Some(t) => t.disconnect().await.map_err(Error::from),
            None => Ok(()),
        };
        if managed {
            self.slot.retire().await;
        }
        lock(&self.registry).remove(&self.id);
        result
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.slot.fence_for_shutdown();
        drop(self.tunnel.take());
        lock(&self.registry).remove(&self.id);
    }
}

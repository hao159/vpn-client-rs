//! Tunnel session lifecycle: connect with retry, monitoring and shutdown.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::capabilities::Capabilities;
use crate::engine::{EngineContext, VpnEngine};
use crate::error::{Result, VpnError};
use crate::packet::{DEFAULT_PACKET_CAPACITY, NetstackPackets};
use crate::state::{SessionEvent, SessionState};
use crate::tunnel::TunnelConfig;

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Process-unique session identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(u64);

impl SessionId {
    fn next() -> Self {
        SessionId(NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session-{}", self.0)
    }
}

/// Engine contract scope: retry/backoff in `TunnelSession::connect` applies to the initial connect only. Once `Connected`, a driver exit ends the session (`Failed`); mid-session rebind/re-establishment is unsupported.
#[derive(Debug, Clone)]
pub struct ReconnectPolicy {
    /// Total number of connect attempts.
    pub max_attempts: u32,
    /// Delay after the first failed attempt.
    pub initial_backoff: Duration,
    /// Upper bound for the delay.
    pub max_backoff: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(8),
        }
    }
}

impl ReconnectPolicy {
    /// Delay after failed attempt `attempt` (1-based): initial, doubling, capped at max.
    pub fn backoff(&self, attempt: u32) -> Duration {
        let shift = attempt.saturating_sub(1).min(31);
        self.initial_backoff
            .saturating_mul(1u32 << shift)
            .min(self.max_backoff)
    }
}

/// Options for [`TunnelSession::connect`].
#[derive(Debug, Clone)]
pub struct SessionOptions {
    /// Time limit for each connect attempt.
    pub connect_timeout: Duration,
    /// Time limit for the driver to stop on disconnect.
    pub shutdown_timeout: Duration,
    /// Retry policy for the initial connect.
    pub reconnect: ReconnectPolicy,
    /// Capacity of each direction of the packet channel.
    pub packet_capacity: usize,
    /// Capacity of the event channel.
    pub event_capacity: usize,
    /// Parent cancellation token; cancelling it ends the session.
    pub cancel: CancellationToken,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(15),
            shutdown_timeout: Duration::from_secs(5),
            reconnect: ReconnectPolicy::default(),
            packet_capacity: DEFAULT_PACKET_CAPACITY,
            event_capacity: 64,
            cancel: CancellationToken::new(),
        }
    }
}

/// An established tunnel session.
pub struct TunnelSession {
    id: SessionId,
    config: TunnelConfig,
    capabilities: Capabilities,
    state_tx: watch::Sender<SessionState>,
    events_tx: mpsc::Sender<SessionEvent>,
    events_rx: Option<mpsc::Receiver<SessionEvent>>,
    packets: Option<NetstackPackets>,
    session_cancel: CancellationToken,
    shutdown_timeout: Duration,
    monitor: Option<JoinHandle<()>>,
    driver_abort: Option<AbortHandle>,
}

fn set_state(
    state_tx: &watch::Sender<SessionState>,
    events_tx: &mpsc::Sender<SessionEvent>,
    next: SessionState,
) -> bool {
    let mut same = false;
    let changed = state_tx.send_if_modified(|cur| {
        if *cur == next {
            same = true;
            false
        } else if cur.can_transition_to(next) {
            *cur = next;
            true
        } else {
            false
        }
    });
    if changed {
        if let Err(e) = events_tx.try_send(SessionEvent::StateChanged(next)) {
            tracing::debug!(?next, error = %e, "state event not delivered");
        }
    } else if !same {
        tracing::warn!(?next, "illegal session state transition ignored");
    }
    changed
}

impl TunnelSession {
    /// Connects through `engine`, retrying per `opts.reconnect`, and starts monitoring the tunnel.
    pub async fn connect(
        engine: Arc<dyn VpnEngine>,
        opts: SessionOptions,
    ) -> Result<TunnelSession> {
        if opts.event_capacity == 0 || opts.packet_capacity == 0 {
            return Err(VpnError::Config(
                "event_capacity and packet_capacity must be at least 1".into(),
            ));
        }
        let (state_tx, _) = watch::channel(SessionState::Connecting);
        let (events_tx, events_rx) = mpsc::channel(opts.event_capacity);
        let session_cancel = opts.cancel.child_token();
        let max_attempts = opts.reconnect.max_attempts.max(1);
        let mut last_err = VpnError::Engine("no connect attempt made".into());

        for attempt in 1..=max_attempts {
            let attempt_cancel = session_cancel.child_token();
            let ctx = EngineContext {
                cancel: attempt_cancel.clone(),
                events: events_tx.clone(),
                packet_capacity: opts.packet_capacity,
                connect_timeout: opts.connect_timeout,
            };
            let result = tokio::select! {
                biased;
                _ = session_cancel.cancelled() => Err(VpnError::Cancelled),
                r = tokio::time::timeout(opts.connect_timeout, engine.connect(ctx)) => r
                    .map_err(|_| VpnError::Timeout { operation: "connect", after: opts.connect_timeout })
                    .and_then(|x| x),
            };
            let result = result.and_then(|tunnel| match tunnel.config.validate() {
                Ok(()) => Ok(tunnel),
                Err(e) => {
                    attempt_cancel.cancel();
                    Err(e)
                }
            });

            match result {
                Ok(tunnel) => {
                    set_state(&state_tx, &events_tx, SessionState::Connected);
                    let driver_abort = tunnel.driver.abort_handle();
                    let monitor = tokio::spawn(monitor(
                        tunnel.driver,
                        session_cancel.clone(),
                        state_tx.clone(),
                        events_tx.clone(),
                    ));
                    return Ok(TunnelSession {
                        id: SessionId::next(),
                        config: tunnel.config,
                        capabilities: engine.capabilities(),
                        state_tx,
                        events_tx,
                        events_rx: Some(events_rx),
                        packets: Some(tunnel.packets),
                        session_cancel,
                        shutdown_timeout: opts.shutdown_timeout,
                        monitor: Some(monitor),
                        driver_abort: Some(driver_abort),
                    });
                }
                Err(VpnError::Cancelled) => {
                    set_state(&state_tx, &events_tx, SessionState::Disconnected);
                    return Err(VpnError::Cancelled);
                }
                Err(e) => {
                    tracing::debug!(attempt, error = %e, "connect attempt failed");
                    last_err = e;
                    if attempt < max_attempts {
                        set_state(
                            &state_tx,
                            &events_tx,
                            SessionState::Reconnecting { attempt },
                        );
                        tokio::select! {
                            biased;
                            _ = session_cancel.cancelled() => {
                                set_state(&state_tx, &events_tx, SessionState::Disconnected);
                                return Err(VpnError::Cancelled);
                            }
                            _ = tokio::time::sleep(opts.reconnect.backoff(attempt)) => {}
                        }
                        set_state(&state_tx, &events_tx, SessionState::Connecting);
                    }
                }
            }
        }

        set_state(&state_tx, &events_tx, SessionState::Failed);
        Err(last_err)
    }

    /// Session identifier.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Negotiated tunnel configuration.
    pub fn tunnel_config(&self) -> &TunnelConfig {
        &self.config
    }

    /// Capabilities of the engine that created the session.
    pub fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }

    /// Current state.
    pub fn state(&self) -> SessionState {
        *self.state_tx.borrow()
    }

    /// Receiver that observes state changes.
    pub fn watch_state(&self) -> watch::Receiver<SessionState> {
        self.state_tx.subscribe()
    }

    /// Takes the event receiver; returns `None` after the first call.
    pub fn take_events(&mut self) -> Option<mpsc::Receiver<SessionEvent>> {
        self.events_rx.take()
    }

    /// Takes the netstack side of the packet channel; returns `None` after the first call.
    pub fn take_packets(&mut self) -> Option<NetstackPackets> {
        self.packets.take()
    }

    /// Stops the tunnel, waiting up to the shutdown timeout before aborting the driver.
    pub async fn disconnect(mut self) -> Result<()> {
        if self.state() != SessionState::Failed {
            set_state(&self.state_tx, &self.events_tx, SessionState::Disconnecting);
        }
        self.session_cancel.cancel();
        if let Some(mut monitor) = self.monitor.take() {
            let driver_abort = self.driver_abort.take();
            if tokio::time::timeout(self.shutdown_timeout, &mut monitor)
                .await
                .is_err()
            {
                if let Some(abort) = driver_abort {
                    abort.abort();
                }
                monitor.abort();
                tracing::warn!("driver did not stop within shutdown timeout; aborted");
            }
        }
        set_state(&self.state_tx, &self.events_tx, SessionState::Disconnected);
        Ok(())
    }
}

impl Drop for TunnelSession {
    fn drop(&mut self) {
        self.session_cancel.cancel();
    }
}

async fn monitor(
    driver: JoinHandle<Result<()>>,
    session_cancel: CancellationToken,
    state_tx: watch::Sender<SessionState>,
    events_tx: mpsc::Sender<SessionEvent>,
) {
    let outcome = driver.await;
    if session_cancel.is_cancelled() {
        set_state(&state_tx, &events_tx, SessionState::Disconnecting);
        set_state(&state_tx, &events_tx, SessionState::Disconnected);
        return;
    }
    set_state(&state_tx, &events_tx, SessionState::Failed);
    let reason = match outcome {
        Ok(Ok(())) => "driver exited".to_owned(),
        Ok(Err(e)) => e.to_string(),
        Err(_) => "driver panicked".to_owned(),
    };
    let _ = events_tx.try_send(SessionEvent::Warning(format!(
        "tunnel driver stopped: {reason}"
    )));
}

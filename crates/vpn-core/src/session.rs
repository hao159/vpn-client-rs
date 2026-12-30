//! Tunnel session lifecycle: connect with retry, monitoring, managed rebinding and shutdown.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::capabilities::Capabilities;
use crate::deadline::ConnectDeadline;
use crate::engine::{EngineContext, EstablishedTunnel, VpnEngine};
use crate::error::{Result, VpnError};
use crate::packet::{DEFAULT_PACKET_CAPACITY, NetstackPackets};
use crate::prompt::Prompter;
use crate::recovery::{Recovery, RecoveryPolicy, RecoveryStop};
use crate::security::{LegacyMechanism, LegacyReporter};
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

/// Retry and backoff policy for connect attempts (initial connect, and per recoverable
/// tunnel loss on managed rebinding sessions).
///
/// On a managed session, a tunnel lost less than `max_backoff` after it came up counts as
/// a failed attempt: the reconnect waits [`backoff`](Self::backoff) of the number of such
/// short-lived tunnels in a row, so a peer that ends every tunnel right after it connects
/// cannot drive handshakes faster than about one per `max_backoff`. A tunnel that stayed
/// up at least `max_backoff` reconnects at once and resets the count.
///
/// Later versions may add fields; [`ReconnectPolicy::new`] sets the present ones.
#[derive(Debug, Clone)]
#[non_exhaustive]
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
    /// At most `max_attempts` attempts, `initial_backoff` after the first failed one,
    /// doubling up to `max_backoff`.
    pub fn new(max_attempts: u32, initial_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            max_attempts,
            initial_backoff,
            max_backoff,
        }
    }

    /// Delay after failed attempt `attempt` (1-based): initial, doubling, capped at max.
    pub fn backoff(&self, attempt: u32) -> Duration {
        let shift = attempt.saturating_sub(1).min(31);
        self.initial_backoff
            .saturating_mul(1u32 << shift)
            .min(self.max_backoff)
    }
}

/// Options for [`TunnelSession::connect`] and [`TunnelSession::connect_managed`].
///
/// Start from [`SessionOptions::default`] and set fields; later versions may add some.
#[derive(Clone)]
#[non_exhaustive]
pub struct SessionOptions {
    /// Time limit for each connect attempt, not counting time spent waiting on the user.
    pub connect_timeout: Duration,
    /// Total time each connect attempt may spend waiting on the user (prompts and
    /// browser logins).
    pub interactive_timeout: Duration,
    /// Answers the engine's prompts. A profile that needs one fails before the first
    /// attempt without it.
    pub prompter: Option<Arc<dyn Prompter>>,
    /// Time limit for the driver to stop on disconnect or rejection.
    pub shutdown_timeout: Duration,
    /// Retry policy for connect attempts.
    pub reconnect: ReconnectPolicy,
    /// Lets a managed rebinding session take another tunnel configuration (addresses,
    /// routes, DNS servers, MTU) when it reconnects, as from a server that leases
    /// addresses from a pool. Off by default: such a reconnect then ends the session as
    /// [`SessionState::Failed`].
    ///
    /// The replacement goes through the same authentication and validation as a first
    /// connect, and is taken as a whole. Before the session is `Connected` again it emits
    /// [`SessionEvent::TunnelConfigChanged`]. Like every event it is dropped when nobody
    /// reads the queue; [`TunnelSession::current_tunnel_config`] always has the current one.
    pub accept_new_tunnel_config: bool,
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
            interactive_timeout: Duration::from_secs(300),
            prompter: None,
            shutdown_timeout: Duration::from_secs(5),
            reconnect: ReconnectPolicy::default(),
            accept_new_tunnel_config: false,
            packet_capacity: DEFAULT_PACKET_CAPACITY,
            event_capacity: 64,
            cancel: CancellationToken::new(),
        }
    }
}

impl fmt::Debug for SessionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionOptions")
            .field("connect_timeout", &self.connect_timeout)
            .field("interactive_timeout", &self.interactive_timeout)
            .field("prompter", &self.prompter.as_ref().map(|_| "set"))
            .field("shutdown_timeout", &self.shutdown_timeout)
            .field("reconnect", &self.reconnect)
            .field("accept_new_tunnel_config", &self.accept_new_tunnel_config)
            .field("packet_capacity", &self.packet_capacity)
            .field("event_capacity", &self.event_capacity)
            .field("cancel", &self.cancel)
            .finish()
    }
}

/// Callback used by [`TunnelSession::connect_managed`] to install each established
/// tunnel generation's packet channel and retire the previous generation before rebind
/// or shutdown.
#[async_trait::async_trait]
pub trait GenerationHandler: Send + Sync + 'static {
    /// Installs a newly established generation before transitioning to `Connected`.
    /// The supervisor may drop this future on shutdown. Keep staged resources either
    /// owned by the future (so dropping it releases them) or accessible to `retire`.
    /// If installation fails, is cancelled, or cannot be published, the supervisor
    /// calls `retire` before cancelling and joining the candidate driver.
    async fn install(&self, config: &TunnelConfig, packets: NetstackPackets) -> Result<()>;

    /// Fences socket admissions and stops/joins any active or partially installed
    /// generation's stack. Must also tolerate having no stack to retire.
    async fn retire(&self);
}

/// An established tunnel session.
pub struct TunnelSession {
    id: SessionId,
    config: TunnelConfig,
    current_config: CurrentConfig,
    legacy: LegacyReporter,
    capabilities: Capabilities,
    state_tx: watch::Sender<SessionState>,
    events_tx: mpsc::Sender<SessionEvent>,
    events_rx: Option<mpsc::Receiver<SessionEvent>>,
    packets: Option<NetstackPackets>,
    session_cancel: CancellationToken,
    shutdown_timeout: Duration,
    monitor: Option<JoinHandle<()>>,
    driver_abort: Option<AbortHandle>,
    managed: bool,
}

/// Configuration of the tunnel generation that was published last. Replaced under the
/// state's write lock, so whoever sees `Connected` reads the configuration it came with.
/// The lock is internal and never held while taking another one.
#[derive(Clone)]
struct CurrentConfig(Arc<Mutex<Arc<TunnelConfig>>>);

impl CurrentConfig {
    fn new(config: &TunnelConfig) -> Self {
        Self(Arc::new(Mutex::new(Arc::new(config.clone()))))
    }

    fn get(&self) -> Arc<TunnelConfig> {
        Arc::clone(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn set(&self, config: Arc<TunnelConfig>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = config;
    }
}

/// What a reconnect may bring up in place of the generation it replaces.
struct Rebind<'a> {
    current: &'a CurrentConfig,
    accept_new: bool,
    /// When the tunnel was lost.
    lost_at: Instant,
}

/// The attempts one connect or recovery may still make.
struct Budget<'a> {
    rules: &'a Recovery,
    /// Attempts that failed so far.
    failed: u32,
    /// End of the recovery.
    until: Option<Instant>,
}

/// Why no tunnel came up.
struct Failure {
    error: VpnError,
    cause: RecoveryStop,
}

impl Failure {
    /// An error another attempt would not change.
    fn terminal(error: VpnError) -> Self {
        let cause = Self::cause_of(&error);
        Self { error, cause }
    }

    fn cause_of(error: &VpnError) -> RecoveryStop {
        match error {
            VpnError::Rejected(_) | VpnError::AuthenticationFailed(_) => RecoveryStop::Refused,
            // Without a shutdown request it comes from the engine: a dismissed prompt.
            VpnError::Cancelled => RecoveryStop::PromptDismissed,
            _ => RecoveryStop::Internal,
        }
    }
}

async fn sleep_until_some(until: Option<Instant>) {
    match until {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

fn set_state(
    state_tx: &watch::Sender<SessionState>,
    events_tx: &mpsc::Sender<SessionEvent>,
    next: SessionState,
) {
    let mut illegal = false;
    let changed = state_tx.send_if_modified(state_update(next, None, &mut illegal));
    report_state(events_tx, next, changed, illegal);
}

fn report_state(
    events_tx: &mpsc::Sender<SessionEvent>,
    next: SessionState,
    changed: bool,
    illegal: bool,
) {
    if changed {
        if let Err(e) = events_tx.try_send(SessionEvent::StateChanged(next)) {
            tracing::debug!(?next, error = %e, "state event not delivered");
        }
    } else if illegal {
        tracing::warn!(?next, "illegal session state transition ignored");
    }
}

/// Moves to `Connected` unless shutdown was requested first. On a rebind, the generation's
/// configuration becomes the current one in the same step, and a changed one is announced
/// before the state event. Nothing is published when this returns false.
fn publish_connected(
    state_tx: &watch::Sender<SessionState>,
    events_tx: &mpsc::Sender<SessionEvent>,
    shutdown_intent: &CancellationToken,
    rebind: Option<&Rebind<'_>>,
    attempts: u32,
    config: &TunnelConfig,
) -> bool {
    let mut replaced = rebind.and_then(|rebind| {
        let previous = rebind.current.get();
        (*previous != *config).then(|| (rebind.current, previous, Arc::new(config.clone())))
    });
    let next = SessionState::Connected;
    let mut illegal = false;
    let update = state_update(next, Some(shutdown_intent), &mut illegal);
    let mut announced = None;
    let changed = state_tx.send_if_modified(|state| {
        let changed = update(state);
        // Both before any watcher of the state can see `Connected`.
        if changed && let Some((slot, previous, current)) = replaced.take() {
            slot.set(Arc::clone(&current));
            let event = SessionEvent::TunnelConfigChanged {
                previous: Arc::clone(&previous),
                current: Arc::clone(&current),
            };
            announced = Some((previous, current, events_tx.try_send(event)));
        }
        if changed && let Some(rebind) = rebind {
            let _ = events_tx.try_send(SessionEvent::Reconnected {
                attempts,
                downtime: rebind.lost_at.elapsed(),
            });
        }
        changed
    });
    // Outside the closure, which holds the state's lock: a log subscriber may read the state.
    if let Some((previous, current, sent)) = announced {
        tracing::info!(
            previous = ?previous.addresses,
            current = ?current.addresses,
            "the reconnected tunnel has another configuration"
        );
        if let Err(e) = sent {
            tracing::debug!(error = %e, "tunnel configuration event not delivered");
        }
    }
    report_state(events_tx, next, changed, illegal);
    changed
}

fn state_update<'a>(
    next: SessionState,
    shutdown_intent: Option<&'a CancellationToken>,
    illegal: &'a mut bool,
) -> impl FnOnce(&mut SessionState) -> bool + 'a {
    // Evaluate shutdown intent only once the watch write lock has been acquired.
    move |cur| {
        if shutdown_intent.is_some_and(CancellationToken::is_cancelled) || *cur == next {
            false
        } else if cur.can_transition_to(next) {
            *cur = next;
            true
        } else {
            *illegal = true;
            false
        }
    }
}

/// Cancels a driver and waits up to `shutdown_timeout` for it to exit, then aborts and
/// observes termination before returning.
async fn stop_driver(
    mut driver: JoinHandle<Result<()>>,
    cancel: CancellationToken,
    shutdown_timeout: Duration,
) {
    let mut guard = DriverGuard::new(cancel.clone(), driver.abort_handle());
    cancel.cancel();
    if tokio::time::timeout(shutdown_timeout, &mut driver)
        .await
        .is_err()
    {
        driver.abort();
        let _ = driver.await;
        tracing::warn!("driver did not stop within shutdown timeout; aborted");
    }
    guard.disarm();
}

/// Ensures a spawned candidate driver is cancelled and aborted if the enclosing
/// connect/install/stop future is dropped before handing off the `JoinHandle`.
struct DriverGuard {
    cancel: CancellationToken,
    abort: AbortHandle,
    armed: bool,
}

impl DriverGuard {
    fn new(cancel: CancellationToken, abort: AbortHandle) -> Self {
        Self {
            cancel,
            abort,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for DriverGuard {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.cancel();
            self.abort.abort();
        }
    }
}

/// Outcome of a single engine connect attempt.
enum OneAttemptOutcome {
    Established(EstablishedTunnel, CancellationToken),
    Terminal(Failure),
    Retryable(VpnError),
}

/// Runs one `engine.connect` attempt bounded by a fresh [`ConnectDeadline`] and
/// `shutdown_intent`. Interactive waits inside the engine pause that deadline.
///
/// The attempt uses an independent `attempt_cancel` token so once a managed generation is
/// established, `shutdown_intent` can retire the stack first before cancelling the driver.
async fn run_one_attempt(
    engine: &Arc<dyn VpnEngine>,
    opts: &SessionOptions,
    events_tx: &mpsc::Sender<SessionEvent>,
    legacy: &LegacyReporter,
    shutdown_intent: &CancellationToken,
    rebind: Option<&Rebind<'_>>,
    budget: Option<&Budget<'_>>,
) -> OneAttemptOutcome {
    if shutdown_intent.is_cancelled() {
        return OneAttemptOutcome::Terminal(Failure::terminal(VpnError::Cancelled));
    }
    let attempt_cancel = CancellationToken::new();
    let deadline = ConnectDeadline::new(opts.connect_timeout, opts.interactive_timeout);
    let ctx = EngineContext {
        cancel: attempt_cancel.clone(),
        events: events_tx.clone(),
        legacy: legacy.next_attempt(),
        packet_capacity: opts.packet_capacity,
        deadline: deadline.clone(),
        prompter: opts.prompter.clone(),
    };
    let result = tokio::select! {
        biased;
        _ = shutdown_intent.cancelled() => {
            attempt_cancel.cancel();
            return OneAttemptOutcome::Terminal(Failure::terminal(VpnError::Cancelled));
        }
        r = engine.connect(ctx) => r,
        // The caller sees that the time is up; what the attempt reached is dropped.
        () = sleep_until_some(budget.and_then(|b| b.until)) => {
            attempt_cancel.cancel();
            Err(VpnError::Timeout {
                operation: "recovery",
                after: budget
                    .and_then(|b| b.rules.policy.timeout)
                    .unwrap_or(opts.connect_timeout),
            })
        }
        _ = deadline.sleep_until() => {
            attempt_cancel.cancel();
            Err(VpnError::Timeout {
                operation: "connect",
                after: opts.connect_timeout,
            })
        }
    };

    match result {
        Ok(tunnel) => {
            if shutdown_intent.is_cancelled() {
                stop_driver(tunnel.driver, attempt_cancel, opts.shutdown_timeout).await;
                return OneAttemptOutcome::Terminal(Failure::terminal(VpnError::Cancelled));
            }
            // Without the option to take a new one, a rebind must match the configuration
            // the session already has. Then even an invalid replacement is a terminal
            // mismatch, not a retry.
            if let Some(rebind) = rebind
                && !rebind.accept_new
            {
                if tunnel.config != *rebind.current.get() {
                    stop_driver(tunnel.driver, attempt_cancel, opts.shutdown_timeout).await;
                    return OneAttemptOutcome::Terminal(Failure {
                        error: VpnError::Config(
                            "rebind rejected: negotiated tunnel configuration changed".into(),
                        ),
                        cause: RecoveryStop::ConfigurationChanged,
                    });
                }
            } else if let Err(e) = tunnel.config.validate() {
                stop_driver(tunnel.driver, attempt_cancel, opts.shutdown_timeout).await;
                return OneAttemptOutcome::Retryable(e);
            }
            OneAttemptOutcome::Established(tunnel, attempt_cancel)
        }
        Err(e @ (VpnError::Cancelled | VpnError::Rejected(_))) => {
            OneAttemptOutcome::Terminal(Failure::terminal(e))
        }
        Err(e @ VpnError::AuthenticationFailed(_)) if budget.is_some_and(|b| b.rules.bounded) => {
            OneAttemptOutcome::Terminal(Failure::terminal(e))
        }
        Err(e) => OneAttemptOutcome::Retryable(e),
    }
}

/// Why the attempts of one connect failed, when they ended with `last`. A gateway may stop
/// answering a client that it saw fail a few times, so a refused proof of identity in an
/// earlier attempt says more than the timeout of the last one.
fn overall_error(last: VpnError, refused: Option<String>) -> VpnError {
    match (last, refused) {
        (VpnError::Timeout { .. }, Some(why)) => VpnError::AuthenticationFailed(why),
        (last, _) => last,
    }
}

/// Shared retry loop for raw `TunnelSession::connect`.
async fn connect_attempts_raw(
    engine: &Arc<dyn VpnEngine>,
    opts: &SessionOptions,
    state_tx: &watch::Sender<SessionState>,
    events_tx: &mpsc::Sender<SessionEvent>,
    legacy: &LegacyReporter,
    session_cancel: &CancellationToken,
) -> Result<(EstablishedTunnel, CancellationToken)> {
    let max_attempts = opts.reconnect.max_attempts.max(1);
    let mut last_err = VpnError::Engine("no connect attempt made".into());
    let mut refused = None;

    for attempt in 1..=max_attempts {
        match run_one_attempt(engine, opts, events_tx, legacy, session_cancel, None, None).await {
            OneAttemptOutcome::Established(tunnel, attempt_cancel) => {
                return Ok((tunnel, attempt_cancel));
            }
            OneAttemptOutcome::Terminal(f) => return Err(f.error),
            OneAttemptOutcome::Retryable(e) => {
                tracing::debug!(attempt, error = %e, "connect attempt failed");
                if let VpnError::AuthenticationFailed(why) = &e {
                    refused = Some(why.clone());
                }
                last_err = e;
                if attempt < max_attempts {
                    set_state(state_tx, events_tx, SessionState::Reconnecting { attempt });
                    tokio::select! {
                        biased;
                        _ = session_cancel.cancelled() => return Err(VpnError::Cancelled),
                        _ = tokio::time::sleep(opts.reconnect.backoff(attempt)) => {}
                    }
                    set_state(state_tx, events_tx, SessionState::Connecting);
                }
            }
        }
    }

    Err(overall_error(last_err, refused))
}

/// Shared retry loop for managed connect and rebind generations.
///
/// Installs and publishes each generation before returning its driver and cancel token.
/// Any rejected candidate driver is cancelled and joined (or aborted on timeout).
#[allow(clippy::too_many_arguments)]
async fn connect_attempts_managed(
    engine: &Arc<dyn VpnEngine>,
    opts: &SessionOptions,
    state_tx: &watch::Sender<SessionState>,
    events_tx: &mpsc::Sender<SessionEvent>,
    legacy: &LegacyReporter,
    shutdown_intent: &CancellationToken,
    rebind: Option<&Rebind<'_>>,
    budget: &mut Budget<'_>,
    handler: &Arc<dyn GenerationHandler>,
) -> Result<(TunnelConfig, JoinHandle<Result<()>>, CancellationToken), Failure> {
    let max_attempts = budget.rules.policy.max_attempts.max(1);
    let mut refused = None;
    loop {
        let outcome = run_one_attempt(
            engine,
            opts,
            events_tx,
            legacy,
            shutdown_intent,
            rebind,
            Some(&*budget),
        )
        .await;
        let attempt = budget.failed.saturating_add(1);
        let error = match outcome {
            OneAttemptOutcome::Established(tunnel, gen_cancel) => {
                let EstablishedTunnel {
                    config,
                    packets,
                    driver,
                } = tunnel;
                let mut guard = DriverGuard::new(gen_cancel.clone(), driver.abort_handle());
                let install_result = tokio::select! {
                    biased;
                    _ = shutdown_intent.cancelled() => Err(VpnError::Cancelled),
                    result = handler.install(&config, packets) => result,
                };
                if install_result.is_ok()
                    && publish_connected(
                        state_tx,
                        events_tx,
                        shutdown_intent,
                        rebind,
                        attempt,
                        &config,
                    )
                {
                    guard.disarm();
                    return Ok((config, driver, gen_cancel));
                }
                handler.retire().await;
                guard.disarm();
                stop_driver(driver, gen_cancel, opts.shutdown_timeout).await;
                return Err(Failure::terminal(if shutdown_intent.is_cancelled() {
                    VpnError::Cancelled
                } else {
                    install_result.err().unwrap_or(VpnError::Cancelled)
                }));
            }
            OneAttemptOutcome::Terminal(failure) => return Err(failure),
            OneAttemptOutcome::Retryable(e) => e,
        };
        tracing::debug!(attempt, %error, "managed connect attempt failed");
        if let VpnError::AuthenticationFailed(why) = &error {
            refused = Some(why.clone());
        }
        budget.failed = attempt;
        let delay = budget.rules.delay(attempt);
        let left = budget
            .until
            .map(|t| t.saturating_duration_since(Instant::now()));
        let stop = if left == Some(Duration::ZERO) {
            Some(RecoveryStop::TimedOut)
        } else if attempt >= max_attempts {
            Some(RecoveryStop::AttemptsExhausted)
        } else if left.is_some_and(|left| delay >= left) {
            Some(RecoveryStop::TimedOut)
        } else {
            None
        };
        if let Some(cause) = stop {
            return Err(Failure {
                error: overall_error(error, refused),
                cause,
            });
        }
        if rebind.is_some() {
            let _ = events_tx.try_send(SessionEvent::ReconnectAttemptFailed {
                attempt,
                reason: error.to_string(),
                retry_in: delay,
            });
        }
        set_state(state_tx, events_tx, SessionState::Reconnecting { attempt });
        tokio::select! {
            biased;
            _ = shutdown_intent.cancelled() => return Err(Failure::terminal(VpnError::Cancelled)),
            _ = tokio::time::sleep(delay) => {}
        }
        set_state(state_tx, events_tx, SessionState::Connecting);
    }
}

impl TunnelSession {
    /// Connects through `engine`, retrying per `opts.reconnect`, and starts monitoring the tunnel.
    pub async fn connect(
        engine: Arc<dyn VpnEngine>,
        opts: SessionOptions,
    ) -> Result<TunnelSession> {
        Self::connect_with_events(engine, opts, None).await
    }

    /// As [`Self::connect`], but optionally routes events to an application-owned
    /// receiver from the first attempt through shutdown. With an external sender,
    /// [`Self::take_events`] returns `None`; there is no second queue or relay task.
    /// Drain it concurrently with connect: sends are best effort, not backpressure.
    pub async fn connect_with_events(
        engine: Arc<dyn VpnEngine>,
        opts: SessionOptions,
        events: Option<mpsc::Sender<SessionEvent>>,
    ) -> Result<TunnelSession> {
        if (events.is_none() && opts.event_capacity == 0) || opts.packet_capacity == 0 {
            return Err(VpnError::Config(
                "event_capacity and packet_capacity must be at least 1".into(),
            ));
        }
        let (state_tx, _) = watch::channel(SessionState::Connecting);
        let (events_tx, events_rx) = match events {
            Some(tx) => (tx, None),
            None => {
                let (tx, rx) = mpsc::channel(opts.event_capacity);
                (tx, Some(rx))
            }
        };
        let session_cancel = opts.cancel.child_token();
        let legacy = LegacyReporter::new(events_tx.clone());

        match connect_attempts_raw(
            &engine,
            &opts,
            &state_tx,
            &events_tx,
            &legacy,
            &session_cancel,
        )
        .await
        {
            Ok((tunnel, gen_cancel)) => {
                set_state(&state_tx, &events_tx, SessionState::Connected);
                let driver_abort = tunnel.driver.abort_handle();
                let monitor = tokio::spawn(monitor_raw(
                    tunnel.driver,
                    gen_cancel,
                    session_cancel.clone(),
                    state_tx.clone(),
                    events_tx.clone(),
                ));
                Ok(TunnelSession {
                    id: SessionId::next(),
                    current_config: CurrentConfig::new(&tunnel.config),
                    config: tunnel.config,
                    legacy,
                    capabilities: engine.capabilities(),
                    state_tx,
                    events_tx,
                    events_rx,
                    packets: Some(tunnel.packets),
                    session_cancel,
                    shutdown_timeout: opts.shutdown_timeout,
                    monitor: Some(monitor),
                    driver_abort: Some(driver_abort),
                    managed: false,
                })
            }
            Err(VpnError::Cancelled) => {
                set_state(&state_tx, &events_tx, SessionState::Disconnected);
                Err(VpnError::Cancelled)
            }
            Err(e) => {
                set_state(&state_tx, &events_tx, SessionState::Failed);
                Err(e)
            }
        }
    }

    /// Connects through `engine` with managed stack installation/retirement and automatic
    /// rebinding on typed [`VpnError::TunnelLost`] exits. A tunnel lost soon after it came
    /// up delays the next rebind, as described on [`ReconnectPolicy`].
    pub async fn connect_managed(
        engine: Arc<dyn VpnEngine>,
        opts: SessionOptions,
        handler: Arc<dyn GenerationHandler>,
    ) -> Result<TunnelSession> {
        let rules = Recovery::from(&opts.reconnect);
        Self::connect_supervised(engine, opts, handler, rules).await
    }

    /// As [`Self::connect_managed`], with rules of its own for tunnels lost later:
    /// `opts.reconnect` governs only the first connect, and `recovery` every reconnect.
    pub async fn connect_managed_with(
        engine: Arc<dyn VpnEngine>,
        opts: SessionOptions,
        handler: Arc<dyn GenerationHandler>,
        recovery: RecoveryPolicy,
    ) -> Result<TunnelSession> {
        recovery.validate()?;
        Self::connect_supervised(engine, opts, handler, recovery.into()).await
    }

    async fn connect_supervised(
        engine: Arc<dyn VpnEngine>,
        opts: SessionOptions,
        handler: Arc<dyn GenerationHandler>,
        rules: Recovery,
    ) -> Result<TunnelSession> {
        if opts.event_capacity == 0 || opts.packet_capacity == 0 {
            return Err(VpnError::Config(
                "event_capacity and packet_capacity must be at least 1".into(),
            ));
        }
        let (state_tx, _) = watch::channel(SessionState::Connecting);
        let (events_tx, events_rx) = mpsc::channel(opts.event_capacity);
        let shutdown_intent = opts.cancel.child_token();
        let legacy = LegacyReporter::new(events_tx.clone());
        // `opts.reconnect` limits the first connect, but the policy already decides what is
        // worth another attempt.
        let mut first = Recovery::from(&opts.reconnect);
        first.bounded = rules.bounded;

        match connect_attempts_managed(
            &engine,
            &opts,
            &state_tx,
            &events_tx,
            &legacy,
            &shutdown_intent,
            None,
            &mut Budget {
                rules: &first,
                failed: 0,
                until: None,
            },
            &handler,
        )
        .await
        {
            Ok((config, driver, gen_cancel)) => {
                let shutdown_timeout = opts.shutdown_timeout;
                let current_config = CurrentConfig::new(&config);
                let monitor = tokio::spawn(supervise_managed(
                    Arc::clone(&engine),
                    opts,
                    rules,
                    current_config.clone(),
                    legacy.clone(),
                    handler,
                    shutdown_intent.clone(),
                    state_tx.clone(),
                    events_tx.clone(),
                    driver,
                    gen_cancel,
                ));
                Ok(TunnelSession {
                    id: SessionId::next(),
                    config,
                    current_config,
                    legacy,
                    capabilities: engine.capabilities(),
                    state_tx,
                    events_tx,
                    events_rx: Some(events_rx),
                    packets: None,
                    session_cancel: shutdown_intent,
                    shutdown_timeout,
                    monitor: Some(monitor),
                    driver_abort: None,
                    managed: true,
                })
            }
            Err(Failure {
                error: VpnError::Cancelled,
                ..
            }) => {
                set_state(&state_tx, &events_tx, SessionState::Disconnected);
                Err(VpnError::Cancelled)
            }
            Err(Failure { error, .. }) => {
                set_state(&state_tx, &events_tx, SessionState::Failed);
                Err(error)
            }
        }
    }

    /// Returns `true` if this session uses managed generation supervision.
    pub fn is_managed(&self) -> bool {
        self.managed
    }

    /// Synchronously submits explicit shutdown intent so cancellation takes priority
    /// before any `.await`.
    pub fn initiate_shutdown(&self) {
        self.session_cancel.cancel();
    }

    /// Session identifier.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Tunnel configuration negotiated by the first connect. It never changes; a managed
    /// session with [`SessionOptions::accept_new_tunnel_config`] may have replaced it
    /// since: see [`Self::current_tunnel_config`].
    pub fn tunnel_config(&self) -> &TunnelConfig {
        &self.config
    }

    /// Configuration of the tunnel in use, or, while reconnecting and after the session
    /// ended, of the last one. Whoever has seen [`SessionState::Connected`] after a
    /// reconnect gets the configuration of that tunnel.
    pub fn current_tunnel_config(&self) -> Arc<TunnelConfig> {
        self.current_config.get()
    }

    /// The legacy mechanisms the session has used since it started, in declaration order:
    /// those of the tunnel in use, of earlier ones, and of attempts that failed. Complete
    /// even when [`SessionEvent::SecurityWarning`] events were dropped.
    pub fn legacy_mechanisms(&self) -> Vec<LegacyMechanism> {
        self.legacy.used()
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

    /// Takes the event receiver; returns `None` after the first call, or if
    /// [`Self::connect_with_events`] was given an external sender.
    pub fn take_events(&mut self) -> Option<mpsc::Receiver<SessionEvent>> {
        self.events_rx.take()
    }

    /// Takes the netstack side of the packet channel; returns `None` after the first call
    /// or on managed sessions.
    pub fn take_packets(&mut self) -> Option<NetstackPackets> {
        self.packets.take()
    }

    /// Stops the tunnel, waiting up to the shutdown timeout before aborting the driver.
    pub async fn disconnect(mut self) -> Result<()> {
        if self.managed {
            self.session_cancel.cancel();
            if let Some(monitor) = self.monitor.take() {
                let _ = monitor.await;
            }
            set_state(&self.state_tx, &self.events_tx, SessionState::Disconnected);
            return Ok(());
        }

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
                // Observe driver termination through monitor_raw (which awaits driver.await)
                // rather than aborting monitor before the driver has exited.
                let _ = monitor.await;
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

async fn monitor_raw(
    mut driver: JoinHandle<Result<()>>,
    gen_cancel: CancellationToken,
    session_cancel: CancellationToken,
    state_tx: watch::Sender<SessionState>,
    events_tx: mpsc::Sender<SessionEvent>,
) {
    let outcome = tokio::select! {
        biased;
        _ = session_cancel.cancelled() => {
            gen_cancel.cancel();
            driver.await
        }
        outcome = &mut driver => outcome,
    };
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

/// Ends a managed session whose tunnel cannot be replaced, and waits for its owner to
/// close it.
async fn give_up(
    state_tx: &watch::Sender<SessionState>,
    events_tx: &mpsc::Sender<SessionEvent>,
    shutdown_intent: &CancellationToken,
    what: &str,
    cause: RecoveryStop,
    reason: String,
) {
    set_state(state_tx, events_tx, SessionState::Failed);
    let _ = events_tx.try_send(SessionEvent::Warning(format!("{what}: {reason}")));
    let _ = events_tx.try_send(SessionEvent::ReconnectStopped { cause, reason });
    shutdown_intent.cancelled().await;
    set_state(state_tx, events_tx, SessionState::Disconnected);
}

#[allow(clippy::too_many_arguments)]
async fn supervise_managed(
    engine: Arc<dyn VpnEngine>,
    opts: SessionOptions,
    rules: Recovery,
    current_config: CurrentConfig,
    legacy: LegacyReporter,
    handler: Arc<dyn GenerationHandler>,
    shutdown_intent: CancellationToken,
    state_tx: watch::Sender<SessionState>,
    events_tx: mpsc::Sender<SessionEvent>,
    mut current_driver: JoinHandle<Result<()>>,
    mut current_cancel: CancellationToken,
) {
    let stopped = || {
        set_state(&state_tx, &events_tx, SessionState::Disconnecting);
        set_state(&state_tx, &events_tx, SessionState::Disconnected);
    };
    let mut connected_at = Instant::now();
    // The recovery in progress: attempts that failed, counting tunnels lost before
    // `rules.lasting()` had passed since they came up, and its end.
    let mut failed: u32 = 0;
    let mut until = None;
    // Whether the current tunnel replaced a lost one.
    let mut recovered = false;
    loop {
        let outcome = tokio::select! {
            biased;
            _ = shutdown_intent.cancelled() => {
                set_state(&state_tx, &events_tx, SessionState::Disconnecting);
                // Retire the active stack while the driver is still alive so final
                // TCP RSTs can be flushed into the tunnel before cancelling the driver.
                handler.retire().await;
                stop_driver(current_driver, current_cancel, opts.shutdown_timeout).await;
                set_state(&state_tx, &events_tx, SessionState::Disconnected);
                return;
            }
            outcome = &mut current_driver => outcome,
        };

        if shutdown_intent.is_cancelled() {
            set_state(&state_tx, &events_tx, SessionState::Disconnecting);
            handler.retire().await;
            set_state(&state_tx, &events_tx, SessionState::Disconnected);
            return;
        }

        let lost_at = Instant::now();
        let loss = match outcome {
            Ok(Err(VpnError::TunnelLost(reason))) => Ok(reason),
            Ok(Err(VpnError::AuthenticationFailed(reason))) if !rules.bounded => Ok(reason),
            // The network of an established tunnel, as when a firewall refuses its packets
            // for a moment. The limits of the recovery apply.
            Ok(Err(VpnError::Io(e))) if rules.bounded => Ok(e.to_string()),
            Ok(Err(e @ VpnError::ServerClosed(_))) if rules.policy.after_server_close => {
                Ok(e.to_string())
            }
            Ok(Err(e @ VpnError::ServerClosed(_))) => {
                Err((RecoveryStop::ServerClosed, e.to_string()))
            }
            Ok(Err(e)) => Err((Failure::cause_of(&e), e.to_string())),
            Ok(Ok(())) => Err((RecoveryStop::Internal, "driver exited".to_owned())),
            Err(_) => Err((RecoveryStop::Internal, "driver panicked".to_owned())),
        };
        handler.retire().await;
        if shutdown_intent.is_cancelled() {
            stopped();
            return;
        }
        let reason = match loss {
            Ok(reason) => reason,
            Err((cause, reason)) => {
                let what = "tunnel driver stopped";
                give_up(&state_tx, &events_tx, &shutdown_intent, what, cause, reason).await;
                return;
            }
        };
        tracing::info!(%reason, "recoverable tunnel loss; rebinding");
        let _ = events_tx.try_send(SessionEvent::TunnelLost {
            reason: reason.clone(),
        });

        let lived = lost_at.saturating_duration_since(connected_at);
        if lived < rules.lasting() {
            // The very first tunnel is no attempt of a recovery.
            if recovered || !rules.bounded {
                failed = failed.saturating_add(1);
            }
            // The time limit counts only the time without a tunnel.
            until = until.and_then(|t: Instant| t.checked_add(lived));
        } else {
            failed = 0;
            until = None;
        }
        until = until.or_else(|| lost_at.checked_add(rules.policy.timeout?));
        let delay = rules.delay(failed);
        let exhausted = if !rules.bounded {
            None
        } else if until.is_some_and(|t| Instant::now() + delay >= t) {
            Some(RecoveryStop::TimedOut)
        } else if failed >= rules.policy.max_attempts.max(1) {
            Some(RecoveryStop::AttemptsExhausted)
        } else {
            None
        };
        if let Some(cause) = exhausted {
            let what = "tunnel rebind failed";
            let reason = format!("lost again too soon: {reason}");
            give_up(&state_tx, &events_tx, &shutdown_intent, what, cause, reason).await;
            return;
        }

        set_state(
            &state_tx,
            &events_tx,
            SessionState::Reconnecting { attempt: 0 },
        );
        if !delay.is_zero() {
            tracing::debug!(
                failed,
                delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                "waiting before the first attempt"
            );
            tokio::select! {
                biased;
                _ = shutdown_intent.cancelled() => {}
                _ = tokio::time::sleep(delay) => {}
            }
        }
        if shutdown_intent.is_cancelled() {
            stopped();
            return;
        }
        set_state(&state_tx, &events_tx, SessionState::Connecting);

        let mut budget = Budget {
            rules: &rules,
            failed: if rules.bounded { failed } else { 0 },
            until,
        };
        let connected = connect_attempts_managed(
            &engine,
            &opts,
            &state_tx,
            &events_tx,
            &legacy,
            &shutdown_intent,
            Some(&Rebind {
                current: &current_config,
                accept_new: opts.accept_new_tunnel_config,
                lost_at,
            }),
            &mut budget,
            &handler,
        )
        .await;
        match connected {
            Ok((_config, new_driver, new_cancel)) => {
                if rules.bounded {
                    failed = budget.failed;
                }
                current_driver = new_driver;
                current_cancel = new_cancel;
                connected_at = Instant::now();
                recovered = true;
            }
            Err(Failure { error, cause }) => {
                if shutdown_intent.is_cancelled() {
                    stopped();
                    return;
                }
                // Without shutdown intent, `Cancelled` comes from the engine itself: the
                // user dismissed a prompt the reconnect needed. The application did not
                // ask for the session to end, so it fails with that reason.
                let reason = match error {
                    VpnError::Cancelled => "a prompt was dismissed".to_owned(),
                    e => e.to_string(),
                };
                let what = "tunnel rebind failed";
                give_up(&state_tx, &events_tx, &shutdown_intent, what, cause, reason).await;
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_publication_checks_shutdown_after_watch_reader_releases() {
        let (state_tx, state_rx) = watch::channel(SessionState::Connecting);
        let reader = state_rx.borrow();
        let shutdown_intent = CancellationToken::new();
        let mut illegal = false;
        let publish = state_update(
            SessionState::Connected,
            Some(&shutdown_intent),
            &mut illegal,
        );

        std::thread::scope(|scope| {
            let writer = scope.spawn(|| state_tx.send_if_modified(publish));
            shutdown_intent.cancel();
            drop(reader);
            assert!(!writer.join().unwrap());
        });

        assert_eq!(*state_rx.borrow(), SessionState::Connecting);
    }
}

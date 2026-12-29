//! Session lifecycle tests driven by the mock engine.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc::error::{TryRecvError, TrySendError};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::AbortHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use vpn_core::{
    Capabilities, EngineContext, EstablishedTunnel, GenerationHandler, LegacyMechanism,
    MockBehavior, MockEngine, NetstackPackets, PromptAnswer, PromptId, PromptRequest, Prompter,
    ReconnectPolicy, RecoveryPolicy, RecoveryStop, Result, SessionEvent, SessionOptions,
    SessionState, TunnelConfig, TunnelSession, VpnEngine, VpnError, packet_channel,
};

const LIMIT: Duration = Duration::from_secs(5);

fn tunnel() -> TunnelConfig {
    TunnelConfig {
        addresses: vec!["10.0.0.2/24".parse().unwrap()],
        dns: Vec::new(),
        mtu: 1420,
        routes: Vec::new(),
    }
}

fn mock(fail_first: u32, connect_delay: Duration) -> (Arc<MockEngine>, vpn_core::MockPeers) {
    let (engine, peers) = MockEngine::new(MockBehavior {
        fail_first,
        connect_delay,
        tunnel: tunnel(),
        prompts: vec![],
    });
    (Arc::new(engine), peers)
}

fn drain(rx: &mut mpsc::Receiver<SessionEvent>) -> Vec<SessionEvent> {
    let mut out = Vec::new();
    while let Ok(e) = rx.try_recv() {
        out.push(e);
    }
    out
}

enum ProbeMode {
    FailAfter(Duration),
    UntilCancelled(Arc<Notify>),
    IgnoreCancel,
}

struct ProbeEngine {
    mode: ProbeMode,
    last_driver: Arc<Mutex<Option<AbortHandle>>>,
    last_cancel: Mutex<Option<CancellationToken>>,
}

impl ProbeEngine {
    fn new(mode: ProbeMode) -> Self {
        Self {
            mode,
            last_driver: Arc::new(Mutex::new(None)),
            last_cancel: Mutex::new(None),
        }
    }

    fn driver_cancelled(&self) -> bool {
        let cancel = self.last_cancel.lock().unwrap();
        cancel.as_ref().unwrap().is_cancelled()
    }

    fn driver_finished(&self) -> bool {
        let driver = self.last_driver.lock().unwrap();
        driver.as_ref().unwrap().is_finished()
    }
}

#[async_trait::async_trait]
impl VpnEngine for ProbeEngine {
    fn capabilities(&self) -> Capabilities {
        MockEngine::static_capabilities()
    }

    async fn connect(&self, ctx: EngineContext) -> Result<EstablishedTunnel> {
        let (netstack, engine_side) = packet_channel(ctx.packet_capacity);
        let cancel = ctx.cancel;
        *self.last_cancel.lock().unwrap() = Some(cancel.clone());
        let handle = match &self.mode {
            ProbeMode::FailAfter(d) => {
                let d = *d;
                tokio::spawn(async move {
                    let _keep = engine_side;
                    tokio::time::sleep(d).await;
                    Err(VpnError::Engine("boom".into()))
                })
            }
            ProbeMode::UntilCancelled(n) => {
                let n = n.clone();
                tokio::spawn(async move {
                    let _keep = engine_side;
                    cancel.cancelled().await;
                    n.notify_one();
                    Ok(())
                })
            }
            ProbeMode::IgnoreCancel => tokio::spawn(async move {
                let _keep = engine_side;
                std::future::pending::<()>().await;
                Ok(())
            }),
        };
        *self.last_driver.lock().unwrap() = Some(handle.abort_handle());
        Ok(EstablishedTunnel {
            config: tunnel(),
            packets: netstack,
            driver: handle,
        })
    }
}

async fn connect(engine: Arc<dyn VpnEngine>, opts: SessionOptions) -> Result<TunnelSession> {
    timeout(LIMIT, TunnelSession::connect(engine, opts))
        .await
        .expect("connect hung")
}

#[tokio::test]
async fn connect_then_disconnect() {
    let (engine, _peers) = mock(0, Duration::ZERO);
    let session = connect(engine, SessionOptions::default()).await.unwrap();
    assert_eq!(session.state(), SessionState::Connected);
    let rx = session.watch_state();
    timeout(LIMIT, session.disconnect())
        .await
        .expect("disconnect hung")
        .unwrap();
    assert_eq!(*rx.borrow(), SessionState::Disconnected);
}

#[tokio::test]
async fn cancel_during_connect() {
    let (engine, _peers) = mock(0, Duration::from_secs(10));
    let cancel = CancellationToken::new();
    let opts = SessionOptions {
        cancel: cancel.clone(),
        ..SessionOptions::default()
    };
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel.cancel();
    });
    let start = Instant::now();
    let result = connect(engine.clone(), opts).await;
    assert!(matches!(result, Err(VpnError::Cancelled)));
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(engine.attempts(), 1);
}

fn fast_policy(max_attempts: u32) -> ReconnectPolicy {
    ReconnectPolicy {
        max_attempts,
        initial_backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(40),
    }
}

#[tokio::test]
async fn retries_then_succeeds() {
    let (engine, _peers) = mock(2, Duration::ZERO);
    let opts = SessionOptions {
        reconnect: fast_policy(3),
        ..SessionOptions::default()
    };
    let mut session = connect(engine.clone(), opts).await.unwrap();
    assert_eq!(engine.attempts(), 3);
    let events = drain(&mut session.take_events().unwrap());
    let pos = |e: SessionEvent| events.iter().position(|x| *x == e).expect("event missing");
    let r1 = pos(SessionEvent::StateChanged(SessionState::Reconnecting {
        attempt: 1,
    }));
    let r2 = pos(SessionEvent::StateChanged(SessionState::Reconnecting {
        attempt: 2,
    }));
    let c = pos(SessionEvent::StateChanged(SessionState::Connected));
    assert!(r1 < r2 && r2 < c, "{events:?}");
}

/// Fails every connect with a server refusal and counts the attempts.
struct RejectingEngine(std::sync::atomic::AtomicU32);

#[async_trait::async_trait]
impl VpnEngine for RejectingEngine {
    fn capabilities(&self) -> Capabilities {
        MockEngine::static_capabilities()
    }

    async fn connect(&self, _ctx: EngineContext) -> Result<EstablishedTunnel> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(VpnError::Rejected("server: AUTH_FAILED".into()))
    }
}

#[tokio::test]
async fn rejected_connect_is_not_retried() {
    let engine = Arc::new(RejectingEngine(Default::default()));
    let opts = SessionOptions {
        reconnect: fast_policy(5),
        ..SessionOptions::default()
    };
    let result = connect(engine.clone(), opts).await;
    assert!(matches!(result, Err(VpnError::Rejected(_))));
    assert_eq!(engine.0.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// Refuses the identity of the server once, then stops answering or fails in another way.
struct SilentAfterRefusal {
    attempts: std::sync::atomic::AtomicU32,
    then_silent: bool,
}

#[async_trait::async_trait]
impl VpnEngine for SilentAfterRefusal {
    fn capabilities(&self) -> Capabilities {
        MockEngine::static_capabilities()
    }

    async fn connect(&self, _ctx: EngineContext) -> Result<EstablishedTunnel> {
        let earlier = self
            .attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(match (earlier, self.then_silent) {
            (0, _) => VpnError::AuthenticationFailed("untrusted certificate".into()),
            (_, true) => VpnError::Timeout {
                operation: "handshake",
                after: Duration::from_millis(1),
            },
            (_, false) => VpnError::Handshake("no route".into()),
        })
    }
}

/// A server may stop answering a client that failed a few times. The caller still learns
/// that the server did not prove its identity, after the same number of attempts.
#[tokio::test]
async fn a_refused_identity_is_reported_when_later_attempts_time_out() {
    for managed in [false, true] {
        for then_silent in [true, false] {
            let engine = Arc::new(SilentAfterRefusal {
                attempts: Default::default(),
                then_silent,
            });
            let opts = SessionOptions {
                reconnect: fast_policy(3),
                ..SessionOptions::default()
            };
            let error = if managed {
                let handler = Arc::new(KeepPackets::default());
                TunnelSession::connect_managed(engine.clone(), opts, handler).await
            } else {
                connect(engine.clone(), opts).await
            }
            .err()
            .expect("no server");
            match error {
                VpnError::AuthenticationFailed(why) if then_silent => {
                    assert_eq!(why, "untrusted certificate")
                }
                VpnError::Handshake(_) if !then_silent => {}
                other => panic!("managed {managed}, silent {then_silent}: {other}"),
            }
            let attempts = engine.attempts.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(attempts, 3);
        }
    }
}

#[tokio::test]
async fn retries_exhausted() {
    let (engine, _peers) = mock(5, Duration::ZERO);
    let opts = SessionOptions {
        reconnect: fast_policy(3),
        ..SessionOptions::default()
    };
    let result = connect(engine.clone(), opts).await;
    assert!(matches!(result, Err(VpnError::Handshake(_))));
    assert_eq!(engine.attempts(), 3);
}

#[tokio::test]
async fn connect_timeout_applies() {
    let (engine, _peers) = mock(0, Duration::from_secs(2));
    let opts = SessionOptions {
        connect_timeout: Duration::from_millis(100),
        reconnect: fast_policy(1),
        ..SessionOptions::default()
    };
    let result = connect(engine, opts).await;
    assert!(matches!(
        result,
        Err(VpnError::Timeout {
            operation: "connect",
            ..
        })
    ));
}

#[tokio::test]
async fn driver_exit_marks_failed() {
    let engine = Arc::new(ProbeEngine::new(ProbeMode::FailAfter(
        Duration::from_millis(20),
    )));
    let mut session = connect(engine, SessionOptions::default()).await.unwrap();
    let mut events = session.take_events().unwrap();
    let mut rx = session.watch_state();
    timeout(
        Duration::from_secs(1),
        rx.wait_for(|s| *s == SessionState::Failed),
    )
    .await
    .expect("not failed in time")
    .unwrap();
    let warning = timeout(LIMIT, async {
        loop {
            match events.recv().await {
                Some(SessionEvent::Warning(w)) => break w,
                Some(_) => continue,
                None => panic!("events closed without warning"),
            }
        }
    })
    .await
    .expect("no warning");
    assert!(warning.contains("boom"), "{warning}");
}

#[tokio::test]
async fn packet_channel_is_bounded() {
    let (engine, mut peers) = mock(0, Duration::ZERO);
    let opts = SessionOptions {
        packet_capacity: 4,
        ..SessionOptions::default()
    };
    let mut session = connect(engine, opts).await.unwrap();
    let _peer = timeout(LIMIT, peers.rx.recv()).await.unwrap().unwrap();
    let packets = session.take_packets().unwrap();
    for _ in 0..4 {
        packets.tx.try_send(Bytes::from_static(b"p")).unwrap();
    }
    assert!(matches!(
        packets.tx.try_send(Bytes::from_static(b"p")),
        Err(TrySendError::Full(_))
    ));
}

#[tokio::test]
async fn sessions_are_isolated() {
    let (engine_a, mut peers_a) = mock(0, Duration::ZERO);
    let (engine_b, mut peers_b) = mock(0, Duration::ZERO);
    let mut a = connect(engine_a, SessionOptions::default()).await.unwrap();
    let _b = connect(engine_b, SessionOptions::default()).await.unwrap();
    let mut peer_a = timeout(LIMIT, peers_a.rx.recv()).await.unwrap().unwrap();
    let mut peer_b = timeout(LIMIT, peers_b.rx.recv()).await.unwrap().unwrap();
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[1] = b'A';
    let packet = Bytes::from(packet);
    a.take_packets()
        .unwrap()
        .tx
        .try_send(packet.clone())
        .unwrap();
    let got = timeout(LIMIT, peer_a.from_netstack.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, packet);
    assert!(matches!(
        peer_b.from_netstack.try_recv(),
        Err(TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn drop_cancels_driver() {
    let notify = Arc::new(Notify::new());
    let engine = Arc::new(ProbeEngine::new(ProbeMode::UntilCancelled(notify.clone())));
    let session = connect(engine, SessionOptions::default()).await.unwrap();
    drop(session);
    timeout(Duration::from_secs(1), notify.notified())
        .await
        .expect("driver not cancelled");
}

#[tokio::test]
async fn parent_cancel_marks_disconnected() {
    let (engine, _peers) = mock(0, Duration::ZERO);
    let cancel = CancellationToken::new();
    let opts = SessionOptions {
        cancel: cancel.clone(),
        ..SessionOptions::default()
    };
    let mut session = connect(engine, opts).await.unwrap();
    let mut events = session.take_events().unwrap();
    let mut rx = session.watch_state();
    cancel.cancel();
    timeout(
        Duration::from_secs(1),
        rx.wait_for(|s| *s == SessionState::Disconnected),
    )
    .await
    .expect("not disconnected in time")
    .unwrap();
    let events = drain(&mut events);
    let i = events
        .iter()
        .position(|e| *e == SessionEvent::StateChanged(SessionState::Disconnected))
        .expect("no Disconnected event");
    assert!(i > 0, "{events:?}");
    assert_eq!(
        events[i - 1],
        SessionEvent::StateChanged(SessionState::Disconnecting)
    );
}

#[tokio::test]
async fn drop_marks_disconnected() {
    let (engine, _peers) = mock(0, Duration::ZERO);
    let session = connect(engine, SessionOptions::default()).await.unwrap();
    let mut rx = session.watch_state();
    drop(session);
    timeout(
        Duration::from_secs(1),
        rx.wait_for(|s| *s == SessionState::Disconnected),
    )
    .await
    .expect("not disconnected in time")
    .unwrap();
}

#[tokio::test]
async fn shutdown_timeout_aborts_driver() {
    let engine = Arc::new(ProbeEngine::new(ProbeMode::IgnoreCancel));
    let last_driver = engine.last_driver.clone();
    let opts = SessionOptions {
        shutdown_timeout: Duration::from_millis(200),
        ..SessionOptions::default()
    };
    let session = connect(engine, opts).await.unwrap();
    let rx = session.watch_state();
    let start = Instant::now();
    timeout(LIMIT, session.disconnect())
        .await
        .expect("disconnect hung")
        .unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
    let mut finished = false;
    for _ in 0..100 {
        if last_driver.lock().unwrap().as_ref().unwrap().is_finished() {
            finished = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(finished, "driver still running");
    assert_eq!(*rx.borrow(), SessionState::Disconnected);
}

struct InstallProbe {
    engine: Arc<ProbeEngine>,
    staged_packets: Mutex<Option<NetstackPackets>>,
    install_gate: Mutex<Option<oneshot::Receiver<()>>>,
    install_started: Notify,
}

impl InstallProbe {
    fn new(engine: Arc<ProbeEngine>, install_gate: Option<oneshot::Receiver<()>>) -> Self {
        Self {
            engine,
            staged_packets: Mutex::new(None),
            install_gate: Mutex::new(install_gate),
            install_started: Notify::new(),
        }
    }
}

#[async_trait::async_trait]
impl GenerationHandler for InstallProbe {
    async fn install(&self, _config: &TunnelConfig, packets: NetstackPackets) -> Result<()> {
        *self.staged_packets.lock().unwrap() = Some(packets);
        let gate = self.install_gate.lock().unwrap().take();
        self.install_started.notify_one();
        if let Some(gate) = gate {
            gate.await.expect("install gate sender dropped");
        }
        Ok(())
    }

    async fn retire(&self) {
        assert!(
            !self.engine.driver_cancelled(),
            "retire() must run before signalling driver cancellation so final TCP RSTs can flush"
        );
        drop(self.staged_packets.lock().unwrap().take());
    }
}

#[tokio::test]
async fn managed_disconnect_retires_stack_before_stopping_driver() {
    let driver_exited = Arc::new(Notify::new());
    let engine = Arc::new(ProbeEngine::new(ProbeMode::UntilCancelled(
        driver_exited.clone(),
    )));
    let handler = Arc::new(InstallProbe::new(engine.clone(), None));
    let session = timeout(
        LIMIT,
        TunnelSession::connect_managed(engine.clone(), SessionOptions::default(), handler.clone()),
    )
    .await
    .expect("connect_managed hung")
    .expect("connect_managed ok");

    timeout(LIMIT, session.disconnect())
        .await
        .expect("disconnect hung")
        .expect("disconnect ok");
    assert!(handler.staged_packets.lock().unwrap().is_none());
    assert!(engine.driver_finished());
    timeout(LIMIT, driver_exited.notified())
        .await
        .expect("driver did not exit on cancellation");
}

#[tokio::test]
async fn managed_shutdown_cancels_pending_install_and_retires_candidate() {
    let engine = Arc::new(ProbeEngine::new(ProbeMode::UntilCancelled(Arc::new(
        Notify::new(),
    ))));
    let (release_install, install_gate) = oneshot::channel();
    let handler = Arc::new(InstallProbe::new(engine.clone(), Some(install_gate)));
    let cancel = CancellationToken::new();
    let opts = SessionOptions {
        cancel: cancel.clone(),
        ..SessionOptions::default()
    };
    let (result, ()) = timeout(LIMIT, async {
        tokio::join!(
            TunnelSession::connect_managed(engine.clone(), opts, handler.clone()),
            async {
                handler.install_started.notified().await;
                cancel.cancel();
            },
        )
    })
    .await
    .expect("shutdown did not interrupt pending install");

    assert!(matches!(result, Err(VpnError::Cancelled)));
    assert!(
        release_install.is_closed(),
        "install future was not dropped"
    );
    assert!(handler.staged_packets.lock().unwrap().is_none());
    assert!(engine.driver_cancelled());
    assert!(engine.driver_finished());
}

/// The mock engine, with prompts at every attempt, whose established tunnel ends with
/// `TunnelLost` when the test notifies `lose`.
struct LosingMock {
    inner: MockEngine,
    _peers: vpn_core::MockPeers,
    lose: Arc<Notify>,
}

impl LosingMock {
    fn new(prompts: Vec<PromptRequest>) -> Arc<Self> {
        let (inner, peers) = MockEngine::new(MockBehavior {
            fail_first: 0,
            connect_delay: Duration::ZERO,
            tunnel: tunnel(),
            prompts,
        });
        Arc::new(Self {
            inner,
            _peers: peers,
            lose: Arc::new(Notify::new()),
        })
    }
}

#[async_trait::async_trait]
impl VpnEngine for LosingMock {
    fn capabilities(&self) -> Capabilities {
        MockEngine::static_capabilities()
    }

    async fn connect(&self, ctx: EngineContext) -> Result<EstablishedTunnel> {
        let cancel = ctx.cancel.clone();
        let mut tunnel = self.inner.connect(ctx).await?;
        let mut inner_driver = tunnel.driver;
        let lose = Arc::clone(&self.lose);
        tunnel.driver = tokio::spawn(async move {
            tokio::select! {
                r = &mut inner_driver => r.unwrap_or(Ok(())),
                () = lose.notified() => {
                    cancel.cancel();
                    let _ = inner_driver.await;
                    Err(VpnError::TunnelLost("test lost the tunnel".into()))
                }
            }
        });
        Ok(tunnel)
    }
}

/// Answers the first `answered` prompts; then dismisses each prompt, or never answers
/// it when `hold` is set.
struct FirstOnlyPrompter {
    answered: usize,
    hold: bool,
    asked: Mutex<usize>,
}

impl FirstOnlyPrompter {
    fn new(answered: usize, hold: bool) -> Self {
        Self {
            answered,
            hold,
            asked: Mutex::new(0),
        }
    }
}

#[async_trait::async_trait]
impl Prompter for FirstOnlyPrompter {
    async fn prompt(&self, _id: PromptId, _request: PromptRequest) -> PromptAnswer {
        let n = {
            let mut asked = self.asked.lock().unwrap();
            *asked += 1;
            *asked
        };
        if n <= self.answered {
            PromptAnswer::Text("123456".to_owned().into())
        } else if self.hold {
            std::future::pending().await
        } else {
            PromptAnswer::Dismissed
        }
    }

    fn cancel(&self, _id: PromptId) {}
}

/// Keeps the installed generation's packets, as a session's stack would.
#[derive(Default)]
struct KeepPackets(Mutex<Option<NetstackPackets>>);

#[async_trait::async_trait]
impl GenerationHandler for KeepPackets {
    async fn install(&self, _config: &TunnelConfig, packets: NetstackPackets) -> Result<()> {
        *self.0.lock().unwrap() = Some(packets);
        Ok(())
    }

    async fn retire(&self) {
        self.0.lock().unwrap().take();
    }
}

fn otp() -> PromptRequest {
    PromptRequest::Otp {
        message: "Enter the code".into(),
    }
}

async fn connect_losing(engine: &Arc<LosingMock>, prompter: FirstOnlyPrompter) -> TunnelSession {
    let opts = SessionOptions {
        prompter: Some(Arc::new(prompter)),
        reconnect: fast_policy(3),
        ..SessionOptions::default()
    };
    timeout(
        LIMIT,
        TunnelSession::connect_managed(
            Arc::clone(engine) as Arc<dyn VpnEngine>,
            opts,
            Arc::new(KeepPackets::default()),
        ),
    )
    .await
    .expect("connect_managed hung")
    .expect("connect_managed ok")
}

async fn wait_for(rx: &mut watch::Receiver<SessionState>, want: SessionState) {
    timeout(LIMIT, rx.wait_for(|s| *s == want))
        .await
        .unwrap_or_else(|_| panic!("never reached {want:?}"))
        .expect("state sender dropped");
}

#[tokio::test]
async fn a_rebind_whose_prompt_is_dismissed_fails_with_the_reason() {
    let engine = LosingMock::new(vec![otp()]);
    let mut session = connect_losing(&engine, FirstOnlyPrompter::new(1, false)).await;
    let mut events = session.take_events().unwrap();
    let mut rx = session.watch_state();
    drain(&mut events);

    engine.lose.notify_one();
    wait_for(&mut rx, SessionState::Failed).await;
    let seen = drain(&mut events);
    assert!(
        seen.contains(&SessionEvent::StateChanged(SessionState::Reconnecting {
            attempt: 0
        })),
        "{seen:?}"
    );
    assert!(
        seen.iter().any(|e| matches!(
            e,
            SessionEvent::Warning(w) if w.contains("a prompt was dismissed")
        )),
        "{seen:?}"
    );
    // A dismissed prompt is not retried.
    assert_eq!(engine.inner.attempts(), 2);
    timeout(LIMIT, session.disconnect())
        .await
        .expect("disconnect hung")
        .unwrap();
    assert_eq!(*rx.borrow(), SessionState::Disconnected);
}

#[tokio::test]
async fn shutdown_during_a_rebind_prompt_still_disconnects() {
    let engine = LosingMock::new(vec![otp()]);
    let mut session = connect_losing(&engine, FirstOnlyPrompter::new(1, true)).await;
    let mut events = session.take_events().unwrap();
    let rx = session.watch_state();

    engine.lose.notify_one();
    timeout(LIMIT, async {
        while engine.inner.attempts() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the rebind never prompted");
    timeout(LIMIT, session.disconnect())
        .await
        .expect("disconnect hung")
        .unwrap();
    assert_eq!(*rx.borrow(), SessionState::Disconnected);
    let seen = drain(&mut events);
    assert!(
        !seen.contains(&SessionEvent::StateChanged(SessionState::Failed)),
        "{seen:?}"
    );
    assert!(
        !seen.iter().any(|e| matches!(e, SessionEvent::Warning(_))),
        "{seen:?}"
    );
}

/// Connects a managed session through `engine` and returns it with the virtual time each
/// tunnel generation came up, read from the engine's peers until `generations` arrived.
async fn generation_times(
    engine: MockEngine,
    mut peers: vpn_core::MockPeers,
    generations: usize,
) -> (TunnelSession, Vec<tokio::time::Instant>) {
    let session = TunnelSession::connect_managed(
        Arc::new(engine),
        SessionOptions::default(),
        Arc::new(KeepPackets::default()),
    )
    .await
    .expect("connect_managed ok");
    let mut times = Vec::new();
    let mut kept = Vec::new();
    while times.len() < generations {
        let peer = timeout(Duration::from_secs(60), peers.rx.recv())
            .await
            .expect("no next generation")
            .expect("engine dropped");
        times.push(tokio::time::Instant::now());
        kept.push(peer);
    }
    (session, times)
}

fn gaps(times: &[tokio::time::Instant]) -> Vec<Duration> {
    times.windows(2).map(|w| w[1] - w[0]).collect()
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_lost_right_after_each_reconnect_backs_off() {
    let (engine, peers) = mock(0, Duration::ZERO);
    let lived = Duration::from_secs(1);
    let engine = Arc::into_inner(engine).unwrap().rebinding(5, lived);
    let (session, times) = generation_times(engine, peers, 6).await;
    // Each tunnel lives a second, then the reconnect waits the default backoff of the
    // short-lived tunnels so far: 0.5 s doubling, capped at 8 s.
    let policy = ReconnectPolicy::default();
    let want: Vec<Duration> = (1..=5).map(|n| lived + policy.backoff(n)).collect();
    assert_eq!(gaps(&times), want);
    assert_eq!(session.state(), SessionState::Connected);
    session.disconnect().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_that_stayed_up_reconnects_at_once() {
    let (engine, peers) = mock(0, Duration::ZERO);
    let lived = ReconnectPolicy::default().max_backoff;
    let engine = Arc::into_inner(engine).unwrap().rebinding(3, lived);
    let (session, times) = generation_times(engine, peers, 4).await;
    assert_eq!(gaps(&times), vec![lived; 3]);
    session.disconnect().await.unwrap();
}

/// Loses the current tunnel of `engine` once it has been up `lived`, and returns how long
/// the next one took to come up.
async fn lose_after(
    engine: &LosingMock,
    events: &mut mpsc::Receiver<SessionEvent>,
    lived: Duration,
) -> Duration {
    tokio::time::sleep(lived).await;
    let lost = tokio::time::Instant::now();
    engine.lose.notify_one();
    loop {
        let event = timeout(Duration::from_secs(60), events.recv())
            .await
            .expect("no reconnect")
            .expect("events closed");
        if event == SessionEvent::StateChanged(SessionState::Connected) {
            return lost.elapsed();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_that_stayed_up_resets_the_backoff() {
    let engine = LosingMock::new(Vec::new());
    let mut session = TunnelSession::connect_managed(
        Arc::clone(&engine) as Arc<dyn VpnEngine>,
        SessionOptions::default(),
        Arc::new(KeepPackets::default()),
    )
    .await
    .expect("connect_managed ok");
    let mut events = session.take_events().unwrap();
    drain(&mut events);
    let policy = ReconnectPolicy::default();
    let quick = Duration::ZERO;
    assert_eq!(
        lose_after(&engine, &mut events, quick).await,
        policy.backoff(1)
    );
    assert_eq!(
        lose_after(&engine, &mut events, quick).await,
        policy.backoff(2)
    );
    let long = policy.max_backoff;
    assert_eq!(lose_after(&engine, &mut events, long).await, Duration::ZERO);
    assert_eq!(
        lose_after(&engine, &mut events, quick).await,
        policy.backoff(1)
    );
    session.disconnect().await.unwrap();
}

/// Loses its first tunnel, then hands out one with another address.
struct MovingMock {
    first: Arc<LosingMock>,
    connects: std::sync::atomic::AtomicU32,
}

fn moved_tunnel() -> TunnelConfig {
    TunnelConfig {
        addresses: vec!["10.0.0.3/24".parse().unwrap()],
        ..tunnel()
    }
}

#[async_trait::async_trait]
impl VpnEngine for MovingMock {
    fn capabilities(&self) -> Capabilities {
        MockEngine::static_capabilities()
    }

    async fn connect(&self, ctx: EngineContext) -> Result<EstablishedTunnel> {
        let mut tunnel = self.first.connect(ctx).await?;
        let connects = &self.connects;
        if connects.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
            tunnel.config = moved_tunnel();
        }
        Ok(tunnel)
    }
}

/// Ends the session while it installs the second generation.
struct ShutdownOnSecondInstall {
    packets: KeepPackets,
    installs: Mutex<u32>,
    shutdown: CancellationToken,
}

#[async_trait::async_trait]
impl GenerationHandler for ShutdownOnSecondInstall {
    async fn install(&self, config: &TunnelConfig, packets: NetstackPackets) -> Result<()> {
        let installs = {
            let mut installs = self.installs.lock().unwrap();
            *installs += 1;
            *installs
        };
        if installs == 2 {
            self.shutdown.cancel();
        }
        self.packets.install(config, packets).await
    }

    async fn retire(&self) {
        self.packets.retire().await;
    }
}

/// A shutdown that wins over the new tunnel leaves the last configuration in place and
/// announces nothing, although the new one was already installed.
#[tokio::test]
async fn a_shutdown_during_the_install_does_not_publish_the_new_address() {
    let losing = LosingMock::new(Vec::new());
    let engine = Arc::new(MovingMock {
        first: Arc::clone(&losing),
        connects: std::sync::atomic::AtomicU32::new(0),
    });
    let shutdown = CancellationToken::new();
    let handler = Arc::new(ShutdownOnSecondInstall {
        packets: KeepPackets::default(),
        installs: Mutex::new(0),
        shutdown: shutdown.clone(),
    });
    let opts = SessionOptions {
        accept_new_tunnel_config: true,
        reconnect: fast_policy(3),
        cancel: shutdown,
        ..SessionOptions::default()
    };
    let mut session = TunnelSession::connect_managed(
        engine as Arc<dyn VpnEngine>,
        opts,
        Arc::clone(&handler) as Arc<dyn GenerationHandler>,
    )
    .await
    .expect("connect_managed ok");
    let mut events = session.take_events().unwrap();
    losing.lose.notify_one();
    let mut state = session.watch_state();
    timeout(LIMIT, state.wait_for(|s| *s == SessionState::Disconnected))
        .await
        .expect("the session did not end")
        .unwrap();
    assert_eq!(*handler.installs.lock().unwrap(), 2);
    assert!(handler.packets.0.lock().unwrap().is_none(), "not retired");
    assert_eq!(*session.current_tunnel_config(), tunnel());
    let seen = drain(&mut events);
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, SessionEvent::TunnelConfigChanged { .. })),
        "{seen:?}"
    );
}

/// Every attempt announces what it used, also one that fails, and the session keeps the
/// set for an application that read no event.
#[tokio::test(start_paused = true)]
async fn legacy_mechanisms_are_announced_per_attempt_and_kept_by_the_session() {
    let used = [LegacyMechanism::IkeV1, LegacyMechanism::PppMschapv2];
    let engine = |fail_first| {
        let (engine, peers) = MockEngine::new(MockBehavior {
            fail_first,
            connect_delay: Duration::ZERO,
            tunnel: tunnel(),
            prompts: vec![],
        });
        (Arc::new(engine.using_legacy(&used)), peers)
    };
    let (failing_once, _peers) = engine(1);
    let mut session = TunnelSession::connect(failing_once, SessionOptions::default())
        .await
        .unwrap();
    let announced: Vec<_> = drain(&mut session.take_events().unwrap())
        .into_iter()
        .filter_map(|e| match e {
            SessionEvent::SecurityWarning(w) => Some(w.mechanism),
            _ => None,
        })
        .collect();
    assert_eq!(announced, [used, used].concat(), "two attempts");
    assert_eq!(session.legacy_mechanisms(), used);

    let (engine, _peers) = engine(0);
    let options = SessionOptions {
        event_capacity: 1,
        ..Default::default()
    };
    let session = TunnelSession::connect(engine, options).await.unwrap();
    assert_eq!(session.legacy_mechanisms(), used, "the queue had no room");

    let (engine, _peers) = mock(0, Duration::ZERO);
    let session = TunnelSession::connect(engine, SessionOptions::default())
        .await
        .unwrap();
    assert!(session.legacy_mechanisms().is_empty());
}

/// What one connect attempt of [`ScriptedMock`] does.
#[derive(Clone, Copy)]
enum Step {
    /// The tunnel comes up and ends after this time with [`Loss`].
    Up(Duration, Loss),
    Fail,
    Refuse,
    /// Neither side could prove itself, which someone on the path can also cause.
    Unproven,
    /// The attempt never completes.
    Hang,
}

#[derive(Clone, Copy)]
enum Loss {
    Network,
    ServerClosed,
    Refused,
    Password,
    Socket,
}

/// Runs one [`Step`] per attempt; attempts after the last one get a tunnel that stays up.
struct ScriptedMock {
    inner: MockEngine,
    _peers: Mutex<vpn_core::MockPeers>,
    steps: Mutex<std::collections::VecDeque<Step>>,
}

impl ScriptedMock {
    fn new(steps: impl IntoIterator<Item = Step>) -> Arc<Self> {
        let (inner, peers) = MockEngine::new(MockBehavior {
            fail_first: 0,
            connect_delay: Duration::ZERO,
            tunnel: tunnel(),
            prompts: vec![],
        });
        Arc::new(Self {
            inner,
            _peers: Mutex::new(peers),
            steps: Mutex::new(steps.into_iter().collect()),
        })
    }
}

#[async_trait::async_trait]
impl VpnEngine for ScriptedMock {
    fn capabilities(&self) -> Capabilities {
        MockEngine::static_capabilities()
    }

    async fn connect(&self, ctx: EngineContext) -> Result<EstablishedTunnel> {
        let step = self.steps.lock().unwrap().pop_front();
        let (lived, loss) = match step {
            None => return self.inner.connect(ctx).await,
            Some(Step::Up(lived, loss)) => (lived, loss),
            Some(Step::Fail) => return Err(VpnError::Handshake("no answer".into())),
            Some(Step::Refuse) => return Err(VpnError::Rejected("bad password".into())),
            Some(Step::Unproven) => {
                return Err(VpnError::AuthenticationFailed("no proof".into()));
            }
            Some(Step::Hang) => std::future::pending().await,
        };
        let mut tunnel = self.inner.connect(ctx).await?;
        let mut inner_driver = tunnel.driver;
        tunnel.driver = tokio::spawn(async move {
            tokio::select! {
                r = &mut inner_driver => r.unwrap_or(Ok(())),
                () = tokio::time::sleep(lived) => {
                    inner_driver.abort();
                    Err(match loss {
                        Loss::Network => VpnError::TunnelLost("link down".into()),
                        Loss::ServerClosed => VpnError::ServerClosed("bye".into()),
                        Loss::Refused => VpnError::Rejected("access revoked".into()),
                        Loss::Password => VpnError::AuthenticationFailed("changed".into()),
                        Loss::Socket => std::io::Error::from(
                            std::io::ErrorKind::PermissionDenied,
                        )
                        .into(),
                    })
                }
            }
        });
        Ok(tunnel)
    }
}

const LONG: Duration = Duration::from_secs(3600);

fn exact_policy() -> RecoveryPolicy {
    let mut p = RecoveryPolicy::default();
    p.max_attempts = 3;
    p.jitter_percent = 0;
    p
}

/// Runs `steps` under `policy` until the session has a lasting tunnel or fails. Returns
/// its events after the first connect, and the time from then on.
async fn recover(
    steps: impl IntoIterator<Item = Step>,
    policy: RecoveryPolicy,
) -> (Vec<SessionEvent>, Duration, SessionState) {
    let engine = ScriptedMock::new(steps);
    let handler = Arc::new(KeepPackets::default());
    let mut session = TunnelSession::connect_managed_with(
        Arc::clone(&engine) as Arc<dyn VpnEngine>,
        SessionOptions::default(),
        Arc::clone(&handler) as Arc<dyn GenerationHandler>,
        policy,
    )
    .await
    .expect("first connect");
    let started = tokio::time::Instant::now();
    let mut events = session.take_events().unwrap();
    drain(&mut events);
    let mut state = session.watch_state();
    let mut last = started;
    loop {
        // Nothing for longer than any delay or tunnel of a test: it has settled.
        match timeout(LONG * 3, state.changed()).await {
            Ok(r) => r.expect("supervisor gone"),
            Err(_) => break,
        }
        last = tokio::time::Instant::now();
    }
    let end = session.state();
    assert_eq!(
        handler.0.lock().unwrap().is_some(),
        end == SessionState::Connected,
        "a failed session keeps no tunnel"
    );
    let seen = drain(&mut events);
    session.disconnect().await.unwrap();
    assert!(handler.0.lock().unwrap().is_none());
    (seen, last - started, end)
}

fn stop_cause(events: &[SessionEvent]) -> Option<RecoveryStop> {
    events.iter().find_map(|e| match e {
        SessionEvent::ReconnectStopped { cause, .. } => Some(*cause),
        _ => None,
    })
}

#[tokio::test(start_paused = true)]
async fn a_recovery_reports_the_loss_each_failure_and_the_new_tunnel() {
    let (events, took, end) = recover(
        [Step::Up(LONG, Loss::Network), Step::Fail, Step::Fail],
        exact_policy(),
    )
    .await;
    assert_eq!(end, SessionState::Connected);
    assert_eq!(took, LONG + Duration::from_secs(1 + 2));
    let told: Vec<_> = events
        .into_iter()
        .filter(|e| !matches!(e, SessionEvent::StateChanged(_)))
        .collect();
    let failed = |attempt, secs| SessionEvent::ReconnectAttemptFailed {
        attempt,
        reason: VpnError::Handshake("no answer".into()).to_string(),
        retry_in: Duration::from_secs(secs),
    };
    assert_eq!(
        told,
        [
            SessionEvent::TunnelLost {
                reason: "link down".into()
            },
            failed(1, 1),
            failed(2, 2),
            SessionEvent::Reconnected {
                attempts: 3,
                downtime: Duration::from_secs(3)
            },
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_recovery_stops_for_each_reason_and_names_it() {
    let lost = Step::Up(LONG, Loss::Network);
    let mut short = exact_policy();
    short.timeout = Some(Duration::from_secs(20));
    let cases = [
        (vec![lost, Step::Refuse], RecoveryStop::Refused, 0),
        (
            vec![Step::Up(LONG, Loss::Refused)],
            RecoveryStop::Refused,
            0,
        ),
        (
            vec![Step::Up(LONG, Loss::ServerClosed)],
            RecoveryStop::ServerClosed,
            0,
        ),
        (vec![lost, Step::Unproven], RecoveryStop::Refused, 0),
        (
            vec![Step::Up(LONG, Loss::Password)],
            RecoveryStop::Refused,
            0,
        ),
        (
            vec![lost, Step::Fail, Step::Fail, Step::Fail],
            RecoveryStop::AttemptsExhausted,
            1 + 2,
        ),
        (
            vec![lost, Step::Hang, Step::Hang],
            RecoveryStop::TimedOut,
            20,
        ),
    ];
    for (steps, cause, after) in cases {
        let (events, took, end) = recover(steps, short.clone()).await;
        assert_eq!(end, SessionState::Failed, "{cause:?}");
        assert_eq!(stop_cause(&events), Some(cause), "{events:?}");
        assert_eq!(took, LONG + Duration::from_secs(after), "{cause:?}");
    }
}

/// A server that accepts the client and drops it at once must not keep it reconnecting
/// for ever.
#[tokio::test(start_paused = true)]
async fn tunnels_lost_at_once_use_up_the_attempts() {
    let flap = Step::Up(Duration::from_secs(1), Loss::Network);
    let (events, _, end) = recover([flap; 20], exact_policy()).await;
    assert_eq!(end, SessionState::Failed);
    assert_eq!(stop_cause(&events), Some(RecoveryStop::AttemptsExhausted));
    let tunnels = events
        .iter()
        .filter(|e| matches!(e, SessionEvent::Reconnected { .. }))
        .count();
    assert_eq!(tunnels, 3);

    // Tunnels that lasted start a new recovery each time.
    let lasting = Step::Up(LONG, Loss::Network);
    let (events, _, end) = recover([lasting; 6], exact_policy()).await;
    assert_eq!((end, stop_cause(&events)), (SessionState::Connected, None));
}

#[tokio::test(start_paused = true)]
async fn a_policy_without_delays_still_gives_up() {
    let mut policy = exact_policy();
    policy.initial_backoff = Duration::ZERO;
    policy.max_backoff = Duration::ZERO;
    let flap = Step::Up(Duration::from_millis(10), Loss::Network);
    let (events, _, end) = recover([flap; 50], policy).await;
    assert_eq!(end, SessionState::Failed);
    assert_eq!(stop_cause(&events), Some(RecoveryStop::AttemptsExhausted));
}

#[tokio::test(start_paused = true)]
async fn an_endless_time_limit_is_no_limit() {
    let mut policy = exact_policy();
    policy.timeout = Some(Duration::MAX);
    let (events, _, end) = recover([Step::Up(LONG, Loss::Network), Step::Fail], policy).await;
    assert_eq!((end, stop_cause(&events)), (SessionState::Connected, None));
}

#[tokio::test(start_paused = true)]
async fn a_socket_error_of_an_established_tunnel_is_a_loss() {
    let (events, _, end) = recover([Step::Up(LONG, Loss::Socket)], exact_policy()).await;
    assert_eq!((end, stop_cause(&events)), (SessionState::Connected, None));
}

/// The recovery is not over while its tunnel is young, but its time limit then stands still.
#[tokio::test(start_paused = true)]
async fn time_with_a_tunnel_does_not_count_against_the_limit() {
    let mut policy = exact_policy();
    policy.max_attempts = 9;
    policy.timeout = Some(Duration::from_secs(15));
    let young = Step::Up(Duration::from_secs(20), Loss::Network);
    let lost = Step::Up(LONG, Loss::Network);
    let (events, _, end) = recover([lost, young, young], policy.clone()).await;
    assert_eq!((end, stop_cause(&events)), (SessionState::Connected, None));
    // Time without one still adds up over the losses: 1 + 2 s, then 4 + 8 s.
    let steps = [lost, Step::Fail, Step::Fail, young, Step::Fail, Step::Fail];
    let (events, _, end) = recover(steps, policy).await;
    assert_eq!(end, SessionState::Failed);
    assert_eq!(stop_cause(&events), Some(RecoveryStop::TimedOut));
}

#[tokio::test(start_paused = true)]
async fn a_recovery_policy_does_not_retry_an_unproven_peer_in_the_first_connect() {
    let engine = ScriptedMock::new([Step::Unproven]);
    let first = TunnelSession::connect_managed_with(
        Arc::clone(&engine) as Arc<dyn VpnEngine>,
        SessionOptions::default(),
        Arc::new(KeepPackets::default()),
        exact_policy(),
    )
    .await;
    assert!(matches!(first, Err(VpnError::AuthenticationFailed(_))));
    assert!(engine.steps.lock().unwrap().is_empty());
    assert_eq!(engine.inner.attempts(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_socket_error_ends_a_session_without_a_recovery_policy() {
    let engine = ScriptedMock::new([Step::Up(LONG, Loss::Socket)]);
    let session = TunnelSession::connect_managed(
        Arc::clone(&engine) as Arc<dyn VpnEngine>,
        SessionOptions::default(),
        Arc::new(KeepPackets::default()),
    )
    .await
    .unwrap();
    tokio::time::sleep(LONG * 2).await;
    assert_eq!(session.state(), SessionState::Failed);
    session.disconnect().await.unwrap();
}

/// Sessions with only a `ReconnectPolicy` keep retrying what may be forged.
#[tokio::test(start_paused = true)]
async fn an_unproven_peer_is_retried_without_a_recovery_policy() {
    let steps = [
        Step::Unproven,
        Step::Up(LONG, Loss::Password),
        Step::Unproven,
    ];
    let engine = ScriptedMock::new(steps);
    let mut opts = SessionOptions::default();
    opts.reconnect.max_attempts = 3;
    let session = TunnelSession::connect_managed(
        Arc::clone(&engine) as Arc<dyn VpnEngine>,
        opts,
        Arc::new(KeepPackets::default()),
    )
    .await
    .unwrap();
    tokio::time::sleep(LONG * 2).await;
    assert_eq!(session.state(), SessionState::Connected);
    session.disconnect().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_orderly_server_close_reconnects_only_when_asked() {
    let mut policy = exact_policy();
    policy.after_server_close = true;
    let closed = Step::Up(LONG, Loss::ServerClosed);
    let (events, _, end) = recover([closed], policy.clone()).await;
    assert_eq!((end, stop_cause(&events)), (SessionState::Connected, None));
    // The user lost access: the next authentication says so and nothing more is tried.
    let (events, took, end) = recover([closed, Step::Refuse], policy).await;
    assert_eq!(end, SessionState::Failed);
    assert_eq!(stop_cause(&events), Some(RecoveryStop::Refused));
    assert_eq!(took, LONG);
}

#[tokio::test(start_paused = true)]
async fn a_disconnect_ends_a_running_recovery_and_drops_its_attempt() {
    for steps in [
        vec![Step::Up(LONG, Loss::Network), Step::Hang],
        vec![Step::Up(LONG, Loss::Network), Step::Fail, Step::Fail],
    ] {
        let engine = ScriptedMock::new(steps);
        let mut policy = exact_policy();
        policy.initial_backoff = Duration::from_secs(20);
        let session = TunnelSession::connect_managed_with(
            Arc::clone(&engine) as Arc<dyn VpnEngine>,
            SessionOptions::default(),
            Arc::new(KeepPackets::default()),
            policy,
        )
        .await
        .unwrap();
        tokio::time::sleep(LONG + Duration::from_secs(10)).await;
        assert_ne!(session.state(), SessionState::Connected);
        let asked = tokio::time::Instant::now();
        session.disconnect().await.unwrap();
        assert_eq!(asked.elapsed(), Duration::ZERO);
        assert_eq!(Arc::strong_count(&engine), 1, "a task still runs");
    }
}

#[tokio::test]
async fn a_meaningless_recovery_policy_is_refused_before_any_attempt() {
    let engine = ScriptedMock::new([]);
    let mut policy = RecoveryPolicy::default();
    policy.jitter_percent = 101;
    let refused = TunnelSession::connect_managed_with(
        Arc::clone(&engine) as Arc<dyn VpnEngine>,
        SessionOptions::default(),
        Arc::new(KeepPackets::default()),
        policy,
    )
    .await;
    assert!(matches!(refused, Err(VpnError::Config(_))));
    assert_eq!(engine.inner.attempts(), 0);
}

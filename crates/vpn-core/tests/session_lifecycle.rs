//! Session lifecycle tests driven by the mock engine.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc::error::{TryRecvError, TrySendError};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use vpn_core::{
    Capabilities, EngineContext, EstablishedTunnel, GenerationHandler, MockBehavior, MockEngine,
    NetstackPackets, ReconnectPolicy, Result, SessionEvent, SessionOptions, SessionState,
    TunnelConfig, TunnelSession, VpnEngine, VpnError, packet_channel,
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

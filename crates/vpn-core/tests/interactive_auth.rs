//! Interactive authentication through the session: prompts, the pausable connect
//! deadline and no replay across attempts, driven by the mock engine.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpn_core::{
    MockBehavior, MockEngine, MockPeers, PromptAnswer, PromptId, PromptRequest, Prompter,
    ReconnectPolicy, SessionOptions, TunnelConfig, TunnelSession, VpnError, prompt_channel,
};

fn tunnel() -> TunnelConfig {
    TunnelConfig {
        addresses: vec!["10.0.0.2/24".parse().unwrap()],
        dns: Vec::new(),
        mtu: 1420,
        routes: Vec::new(),
    }
}

fn otp() -> PromptRequest {
    PromptRequest::Otp {
        message: "Enter the code".into(),
    }
}

fn mock(
    fail_first: u32,
    connect_delay: Duration,
    prompts: Vec<PromptRequest>,
) -> (Arc<MockEngine>, MockPeers) {
    let (engine, peers) = MockEngine::new(MockBehavior {
        fail_first,
        connect_delay,
        tunnel: tunnel(),
        prompts,
    });
    (Arc::new(engine), peers)
}

/// Answers every prompt after `delay` and records what it saw.
#[derive(Default)]
struct ScriptedPrompter {
    delay: Duration,
    asked: Mutex<Vec<PromptId>>,
    cancelled: Mutex<Vec<PromptId>>,
}

#[async_trait::async_trait]
impl Prompter for ScriptedPrompter {
    async fn prompt(&self, id: PromptId, _request: PromptRequest) -> PromptAnswer {
        self.asked.lock().unwrap().push(id);
        tokio::time::sleep(self.delay).await;
        PromptAnswer::Text("123456".to_owned().into())
    }

    fn cancel(&self, id: PromptId) {
        self.cancelled.lock().unwrap().push(id);
    }
}

fn prompter(delay: Duration) -> Arc<ScriptedPrompter> {
    Arc::new(ScriptedPrompter {
        delay,
        ..Default::default()
    })
}

fn options(p: &Arc<ScriptedPrompter>) -> SessionOptions {
    SessionOptions {
        prompter: Some(Arc::clone(p) as Arc<dyn Prompter>),
        reconnect: ReconnectPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(10),
        },
        ..SessionOptions::default()
    }
}

#[tokio::test(start_paused = true)]
async fn a_prompt_longer_than_the_connect_timeout_still_connects() {
    let p = prompter(Duration::from_secs(60));
    // The engine still needs 10 s of its 15 s budget after the prompt.
    let (engine, _peers) = mock(0, Duration::from_secs(10), vec![otp()]);
    let start = Instant::now();
    let session = TunnelSession::connect(engine.clone(), options(&p))
        .await
        .unwrap();
    assert_eq!(Instant::now() - start, Duration::from_secs(70));
    assert_eq!(engine.attempts(), 1);
    assert_eq!(p.asked.lock().unwrap().len(), 1);
    assert!(p.cancelled.lock().unwrap().is_empty());
    session.disconnect().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_connect_timeout_still_bounds_the_rest_of_the_attempt() {
    let p = prompter(Duration::from_secs(60));
    let (engine, _peers) = mock(0, Duration::from_secs(20), vec![otp()]);
    let mut opts = options(&p);
    opts.reconnect.max_attempts = 1;
    let start = Instant::now();
    let r = TunnelSession::connect(engine, opts).await;
    assert!(
        matches!(
            r,
            Err(VpnError::Timeout {
                operation: "connect",
                ..
            })
        ),
        "{:?}",
        r.err()
    );
    assert_eq!(Instant::now() - start, Duration::from_secs(75));
}

#[tokio::test(start_paused = true)]
async fn interactive_time_beyond_the_budget_fails() {
    let p = prompter(Duration::from_secs(400));
    let (engine, _peers) = mock(0, Duration::ZERO, vec![otp()]);
    let mut opts = options(&p);
    opts.reconnect.max_attempts = 1;
    let r = TunnelSession::connect(engine, opts).await;
    assert!(
        matches!(
            r,
            Err(VpnError::Timeout {
                operation: "interactive authentication",
                ..
            })
        ),
        "{:?}",
        r.err()
    );
    let asked = p.asked.lock().unwrap().clone();
    assert_eq!(
        *p.cancelled.lock().unwrap(),
        asked,
        "the open prompt is cancelled"
    );
}

#[tokio::test(start_paused = true)]
async fn cancelling_mid_prompt_cancels_the_prompt() {
    let p = prompter(Duration::from_secs(3600));
    let (engine, _peers) = mock(0, Duration::ZERO, vec![otp()]);
    let cancel = CancellationToken::new();
    let mut opts = options(&p);
    opts.cancel = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        cancel.cancel();
    });
    let r = TunnelSession::connect(engine.clone(), opts).await;
    assert!(matches!(r, Err(VpnError::Cancelled)), "{:?}", r.err());
    assert_eq!(engine.attempts(), 1);
    let asked = p.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(*p.cancelled.lock().unwrap(), asked);
}

#[tokio::test(start_paused = true)]
async fn a_retry_prompts_again_with_a_new_id() {
    let p = prompter(Duration::from_secs(1));
    let (engine, _peers) = mock(1, Duration::ZERO, vec![otp()]);
    let session = TunnelSession::connect(engine.clone(), options(&p))
        .await
        .unwrap();
    assert_eq!(engine.attempts(), 2);
    let asked = p.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2, "one prompt per attempt, never a replay");
    assert_ne!(asked[0], asked[1]);
    session.disconnect().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_dismissed_prompt_cancels_the_attempt_without_retry() {
    let (prompter, mut app) = prompt_channel(4);
    let (engine, _peers) = mock(0, Duration::ZERO, vec![otp()]);
    let opts = SessionOptions {
        prompter: Some(Arc::new(prompter)),
        ..SessionOptions::default()
    };
    let user = tokio::spawn(async move {
        let pending = app.requests.recv().await.unwrap();
        assert_eq!(pending.request, otp());
        assert!(app.answer(pending.id, PromptAnswer::Dismissed));
    });
    let r = TunnelSession::connect(engine.clone(), opts).await;
    user.await.unwrap();
    assert!(matches!(r, Err(VpnError::Cancelled)), "{:?}", r.err());
    assert_eq!(engine.attempts(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_late_answer_for_an_old_prompt_is_discarded() {
    let (prompter, mut app) = prompt_channel(4);
    let (engine, _peers) = mock(0, Duration::ZERO, vec![otp()]);
    let opts = SessionOptions {
        prompter: Some(Arc::new(prompter)),
        interactive_timeout: Duration::from_secs(10),
        reconnect: ReconnectPolicy {
            max_attempts: 2,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(10),
        },
        ..SessionOptions::default()
    };
    let connect = tokio::spawn(TunnelSession::connect(engine.clone(), opts));
    // The first prompt goes unanswered until its attempt has timed out.
    let first = app.requests.recv().await.unwrap();
    let second = app.requests.recv().await.unwrap();
    assert_ne!(first.id, second.id);
    assert!(!app.is_open(first.id));
    assert!(!app.answer(first.id, PromptAnswer::Text("111111".to_owned().into())));
    assert!(app.answer(second.id, PromptAnswer::Text("222222".to_owned().into())));
    let session = connect.await.unwrap().unwrap();
    assert_eq!(engine.attempts(), 2);
    session.disconnect().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_prompt_without_a_prompter_is_rejected_once() {
    let (engine, _peers) = mock(0, Duration::ZERO, vec![otp()]);
    let r = TunnelSession::connect(engine.clone(), SessionOptions::default()).await;
    assert!(
        matches!(&r, Err(VpnError::Rejected(m)) if m.contains("interactive auth required")),
        "{:?}",
        r.err()
    );
    assert_eq!(engine.attempts(), 1);
}

#[test]
fn debug_of_options_shows_no_secret() {
    let p = prompter(Duration::ZERO);
    let opts = options(&p);
    let shown = format!("{opts:?}");
    assert!(shown.contains("prompter: Some(\"set\")"), "{shown}");
}

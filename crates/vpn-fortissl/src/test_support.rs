//! Helpers shared by this crate's tests.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use secrecy::SecretString;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use vpn_core::{
    ConnectDeadline, EngineContext, PromptAnswer, PromptId, PromptRequest, Prompter, SessionEvent,
};

/// The session's default connect timeout.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Answers prompts from a script, after `delay`, and records what was asked.
#[derive(Default)]
pub(crate) struct Scripted {
    answers: Mutex<VecDeque<Option<String>>>,
    pub(crate) asked: Mutex<Vec<PromptRequest>>,
    delay: Duration,
}

impl Scripted {
    /// Answers in order; `None` dismisses the prompt.
    pub(crate) fn new(answers: &[Option<&str>], delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.iter().map(|a| a.map(str::to_owned)).collect()),
            asked: Mutex::default(),
            delay,
        })
    }

    pub(crate) fn asked(&self) -> Vec<PromptRequest> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl Prompter for Scripted {
    async fn prompt(&self, _id: PromptId, request: PromptRequest) -> PromptAnswer {
        self.asked.lock().unwrap().push(request);
        tokio::time::sleep(self.delay).await;
        match self.answers.lock().unwrap().pop_front().flatten() {
            Some(text) => PromptAnswer::Text(SecretString::from(text)),
            None => PromptAnswer::Dismissed,
        }
    }
}

/// An engine context with the default timeouts and `prompter`.
pub(crate) fn context(
    prompter: Option<Arc<dyn Prompter>>,
) -> (
    EngineContext,
    mpsc::Receiver<SessionEvent>,
    CancellationToken,
) {
    context_with(prompter, CONNECT_TIMEOUT)
}

/// An engine context with a `connect` timeout, for tests that run in real time: with
/// paused time, the clock can jump to the deadline while a loopback socket is still
/// delivering (seen on macOS).
pub(crate) fn context_with(
    prompter: Option<Arc<dyn Prompter>>,
    connect: Duration,
) -> (
    EngineContext,
    mpsc::Receiver<SessionEvent>,
    CancellationToken,
) {
    let cancel = CancellationToken::new();
    let (events, rx) = mpsc::channel(64);
    (
        EngineContext {
            cancel: cancel.clone(),
            legacy: vpn_core::LegacyReporter::new(events.clone()),
            events,
            packet_capacity: 64,
            deadline: ConnectDeadline::new(connect, Duration::from_secs(300)),
            prompter,
        },
        rx,
        cancel,
    )
}

/// Every event already queued.
pub(crate) fn drain(rx: &mut mpsc::Receiver<SessionEvent>) -> Vec<SessionEvent> {
    let mut out = Vec::new();
    while let Ok(e) = rx.try_recv() {
        out.push(e);
    }
    out
}

/// A loopback port that was free a moment ago.
pub(crate) fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

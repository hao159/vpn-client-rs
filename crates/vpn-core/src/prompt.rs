//! Interactive authentication: an engine asks the application for a secret or an OTP.
//!
//! Browser logins and push approvals are not prompts. They are reported as
//! [`SessionEvent::OpenBrowser`](crate::SessionEvent::OpenBrowser) and
//! [`SessionEvent::PushPending`](crate::SessionEvent::PushPending), and the engine
//! waits for its own result.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use secrecy::SecretString;
use tokio::sync::{mpsc, oneshot};

static NEXT_PROMPT_ID: AtomicU64 = AtomicU64::new(1);

/// Process-unique identifier of one prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PromptId(u64);

impl PromptId {
    pub(crate) fn next() -> Self {
        PromptId(NEXT_PROMPT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

/// What an engine asks the user for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PromptRequest {
    /// A secret such as a password or a pasted login id.
    Secret {
        /// What to ask for.
        label: String,
    },
    /// A one-time code.
    Otp {
        /// The challenge text from the gateway, sanitized, or a generic request.
        message: String,
    },
}

/// The user's answer to a [`PromptRequest`].
#[derive(Debug)]
pub enum PromptAnswer {
    /// The text the user entered.
    Text(SecretString),
    /// The user closed the prompt; the connect attempt ends as cancelled.
    Dismissed,
}

/// How a one-time code reaches the gateway.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OtpMode {
    /// No one-time code.
    #[default]
    None,
    /// Prompt for a code and append it to the password.
    Append,
}

/// Answers prompts on behalf of the user.
///
/// The session calls [`prompt`](Self::prompt) once per request and never reuses an
/// answer: a retried attempt prompts again with a new [`PromptId`]. When an attempt ends
/// with a prompt still open, the session calls [`cancel`](Self::cancel) so the
/// application can close its dialog.
#[async_trait::async_trait]
pub trait Prompter: Send + Sync {
    /// Asks the user and waits for the answer.
    async fn prompt(&self, id: PromptId, request: PromptRequest) -> PromptAnswer;

    /// The prompt `id` is no longer wanted.
    fn cancel(&self, id: PromptId) {
        let _ = id;
    }
}

/// A prompt waiting for the application, delivered by [`ChannelPrompter`].
#[derive(Debug)]
pub struct PendingPrompt {
    /// Pass this to [`PromptAnswers::answer`].
    pub id: PromptId,
    /// What to ask.
    pub request: PromptRequest,
}

/// A [`Prompter`] that hands each prompt to the application over a channel.
pub struct ChannelPrompter {
    requests: mpsc::Sender<PendingPrompt>,
    open: std::sync::Arc<Mutex<HashMap<PromptId, oneshot::Sender<PromptAnswer>>>>,
}

/// The application side of a [`ChannelPrompter`].
pub struct PromptAnswers {
    /// Prompts waiting for an answer.
    pub requests: mpsc::Receiver<PendingPrompt>,
    open: std::sync::Arc<Mutex<HashMap<PromptId, oneshot::Sender<PromptAnswer>>>>,
}

impl std::fmt::Debug for ChannelPrompter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelPrompter").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PromptAnswers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptAnswers").finish_non_exhaustive()
    }
}

/// Creates a channel prompter and the receiver the application answers from.
pub fn prompt_channel(capacity: usize) -> (ChannelPrompter, PromptAnswers) {
    let (tx, rx) = mpsc::channel(capacity.max(1));
    let open = std::sync::Arc::default();
    (
        ChannelPrompter {
            requests: tx,
            open: std::sync::Arc::clone(&open),
        },
        PromptAnswers { requests: rx, open },
    )
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl PromptAnswers {
    /// Answers the prompt `id`. Returns false, dropping the answer, when that prompt is no
    /// longer open: answered before, cancelled, or from an earlier attempt.
    pub fn answer(&self, id: PromptId, answer: PromptAnswer) -> bool {
        match lock(&self.open).remove(&id) {
            Some(tx) => tx.send(answer).is_ok(),
            None => false,
        }
    }

    /// True while the prompt `id` waits for an answer.
    pub fn is_open(&self, id: PromptId) -> bool {
        lock(&self.open).contains_key(&id)
    }
}

#[async_trait::async_trait]
impl Prompter for ChannelPrompter {
    async fn prompt(&self, id: PromptId, request: PromptRequest) -> PromptAnswer {
        let (tx, rx) = oneshot::channel();
        lock(&self.open).insert(id, tx);
        if self
            .requests
            .send(PendingPrompt { id, request })
            .await
            .is_err()
        {
            lock(&self.open).remove(&id);
            return PromptAnswer::Dismissed;
        }
        rx.await.unwrap_or(PromptAnswer::Dismissed)
    }

    fn cancel(&self, id: PromptId) {
        lock(&self.open).remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[tokio::test]
    async fn answers_reach_only_the_open_prompt() {
        let (prompter, mut app) = prompt_channel(4);
        let id = PromptId::next();
        let ask = tokio::spawn(async move {
            prompter
                .prompt(
                    id,
                    PromptRequest::Otp {
                        message: "code".into(),
                    },
                )
                .await
        });
        let pending = app.requests.recv().await.unwrap();
        assert_eq!(pending.id, id);
        assert!(!app.answer(PromptId::next(), PromptAnswer::Dismissed));
        assert!(app.answer(id, PromptAnswer::Text("123456".to_owned().into())));
        match ask.await.unwrap() {
            PromptAnswer::Text(t) => assert_eq!(t.expose_secret(), "123456"),
            PromptAnswer::Dismissed => panic!("dismissed"),
        }
        assert!(
            !app.answer(id, PromptAnswer::Dismissed),
            "a prompt is answered once"
        );
    }

    #[test]
    fn debug_shows_no_secret() {
        let answer = PromptAnswer::Text("hunter2-otp".to_owned().into());
        assert!(!format!("{answer:?}").contains("hunter2"));
    }
}

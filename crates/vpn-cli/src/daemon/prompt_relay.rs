//! The prompt relay (ADR 0011): engine prompts reach the client whose `connect` or
//! `proxy` started the session, and its answers come back.
//!
//! - [`Conversation`] owns that client's stream for the request: a reader task feeds the
//!   client's [`PromptReply`] frames to the handler, which writes the prompt frames and
//!   answers a [`ChannelPrompter`].
//! - [`SessionPrompter`] is the session's prompter for its whole life. It relays while
//!   the issuing stream is attached, keeps each password it relayed and answers a later
//!   prompt with the same label (a reconnect's) with it, and dismisses any other prompt
//!   once the stream is gone, which ends the session as needing reauthentication.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use vpn_client::{
    ChannelPrompter, PendingPrompt, PromptAnswer, PromptAnswers, PromptId, PromptRequest, Prompter,
    prompt_channel, sanitize_text,
};

use super::lock;
use super::protocol::{
    FrameError, PromptKind, PromptReply, Response, VERSION, read_first_byte, read_frame_rest,
    write_frame,
};

/// How long after its final response the daemon still reads and discards late prompt
/// replies, before an attached proxy counts any byte from the client as a detach.
pub(super) const LATE_REPLY_DRAIN: Duration = Duration::from_millis(500);
/// Longest prompt label relayed, after sanitizing.
const MAX_LABEL: usize = 200;

/// The last error of a session that needs a one-time code (or a password it does not
/// hold) after the command that connected it has exited.
pub(super) fn reauth_message(profile: &str) -> String {
    format!("reauthentication needed: run vpn-client connect --profile {profile}")
}

/// Why a session failed, as `status` reports it.
#[derive(Debug, Default)]
pub(super) struct Notes {
    /// The last error, and whether it is settled (no later warning replaces it).
    last_error: Mutex<(Option<String>, bool)>,
}

impl Notes {
    /// Records `message` unless a settled error is already recorded.
    pub(super) fn record(&self, message: String) {
        let mut last = lock(&self.last_error);
        if !last.1 {
            last.0 = Some(message);
        }
    }

    /// Records `message` as the error no later warning replaces.
    fn settle(&self, message: String) {
        *lock(&self.last_error) = (Some(message), true);
    }

    pub(super) fn last_error(&self) -> Option<String> {
        lock(&self.last_error).0.clone()
    }
}

/// The issuing client's side of a [`SessionPrompter`]: prompts sent here reach that
/// client through its [`Conversation`].
pub(super) struct Relay {
    prompter: ChannelPrompter,
    cancels: mpsc::UnboundedSender<PromptId>,
    /// The server named in the prompt frames, set when a session prompter attaches.
    remote: Mutex<String>,
}

/// The prompter of one daemon session.
pub(super) struct SessionPrompter {
    profile: String,
    relay: Mutex<Option<Arc<Relay>>>,
    /// The passwords relayed for this session, by prompt label: a reconnect asks with
    /// the same label, and a different secret prompt is relayed rather than answered.
    passwords: Mutex<HashMap<String, SecretString>>,
    notes: Arc<Notes>,
}

impl fmt::Debug for SessionPrompter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionPrompter")
            .field("profile", &self.profile)
            .field("attached", &lock(&self.relay).is_some())
            .field(
                "passwords",
                &lock(&self.passwords)
                    .keys()
                    .map(|label| (label.clone(), "<redacted>"))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl SessionPrompter {
    /// A prompter for `profile` whose server is described as `remote`, relaying to
    /// `relay` until [`detach`](Self::detach).
    pub(super) fn new(
        profile: &str,
        remote: String,
        relay: Option<Arc<Relay>>,
        notes: Arc<Notes>,
    ) -> Self {
        if let Some(relay) = &relay {
            *lock(&relay.remote) = remote;
        }
        SessionPrompter {
            profile: profile.to_owned(),
            relay: Mutex::new(relay),
            passwords: Mutex::new(HashMap::new()),
            notes,
        }
    }

    /// The issuing command is done: later prompts are no longer relayed.
    pub(super) fn detach(&self) {
        lock(&self.relay).take();
    }

    async fn ask(&self, id: PromptId, request: PromptRequest) -> PromptAnswer {
        let label = match &request {
            PromptRequest::Secret { label } => Some(label.clone()),
            _ => None,
        };
        if let Some(label) = &label {
            let kept = lock(&self.passwords).get(label).cloned();
            if let Some(password) = kept {
                tracing::info!(
                    profile = %self.profile,
                    "answered a password prompt with the password kept for the session"
                );
                return PromptAnswer::Text(password);
            }
        }
        let relay = lock(&self.relay).clone();
        let Some(relay) = relay else {
            tracing::warn!(
                profile = %self.profile,
                "the session asks for a new answer and no command is attached to give it"
            );
            self.notes.settle(reauth_message(&self.profile));
            return PromptAnswer::Dismissed;
        };
        let answer = relay.prompter.prompt(id, request).await;
        if let (Some(label), PromptAnswer::Text(text)) = (label, &answer) {
            lock(&self.passwords)
                .entry(label)
                .or_insert_with(|| text.clone());
        }
        answer
    }
}

impl Prompter for SessionPrompter {
    fn prompt<'life0, 'async_trait>(
        &'life0 self,
        id: PromptId,
        request: PromptRequest,
    ) -> Pin<Box<dyn Future<Output = PromptAnswer> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(self.ask(id, request))
    }

    fn cancel(&self, id: PromptId) {
        if let Some(relay) = lock(&self.relay).as_ref() {
            relay.prompter.cancel(id);
            let _ = relay.cancels.send(id);
        }
    }
}

/// The issuing client's stream while its `Connect` or `ProxyAttach` request runs.
pub(super) struct Conversation<S> {
    profile: String,
    writer: WriteHalf<S>,
    replies: mpsc::Receiver<PromptReply>,
    reader: JoinHandle<()>,
    detach_after: Arc<Mutex<Option<Instant>>>,
    relay: Arc<Relay>,
    answers: PromptAnswers,
    cancels: mpsc::UnboundedReceiver<PromptId>,
    /// Prompts sent and not yet answered, by their id on this stream.
    open: HashMap<u64, PromptId>,
    next_id: u64,
    /// False once the client has closed the stream or a write to it failed.
    attached: bool,
}

impl<S> Conversation<S>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    /// Takes the stream of a request for `profile` and starts reading its replies.
    pub(super) fn new(stream: S, profile: &str) -> Self {
        let (read, writer) = tokio::io::split(stream);
        let (replies_tx, replies) = mpsc::channel(8);
        let detach_after = Arc::new(Mutex::new(None));
        let reader = tokio::spawn(read_replies(read, replies_tx, Arc::clone(&detach_after)));
        let (prompter, answers) = prompt_channel(4);
        let (cancels_tx, cancels) = mpsc::unbounded_channel();
        Conversation {
            profile: profile.to_owned(),
            writer,
            replies,
            reader,
            detach_after,
            relay: Arc::new(Relay {
                prompter,
                cancels: cancels_tx,
                remote: Mutex::new(String::new()),
            }),
            answers,
            cancels,
            open: HashMap::new(),
            next_id: 0,
            attached: true,
        }
    }

    /// Where a session prompter sends the prompts of this request.
    pub(super) fn relay(&self) -> Arc<Relay> {
        Arc::clone(&self.relay)
    }

    /// Runs `work`, relaying its prompts to the client and the client's replies back.
    pub(super) async fn relay_while<F: Future>(&mut self, work: F) -> F::Output {
        tokio::pin!(work);
        loop {
            tokio::select! {
                out = &mut work => return out,
                Some(pending) = self.answers.requests.recv() => self.forward(pending).await,
                Some(id) = self.cancels.recv() => self.cancel(id).await,
                reply = self.replies.recv(), if self.attached => match reply {
                    Some(reply) => self.answer(reply),
                    None => self.client_left(),
                },
            }
        }
    }

    /// Sends the final response. Late replies are discarded from now on, and after
    /// [`LATE_REPLY_DRAIN`] any byte from the client ends [`closed`](Self::closed).
    /// Prompts still open are cancelled on the stream first, so the client never waits on
    /// a prompt after the request is over.
    pub(super) async fn respond(&mut self, response: &Response) -> io::Result<()> {
        while let Ok(prompt) = self.cancels.try_recv() {
            self.cancel(prompt).await;
        }
        let mut open: Vec<u64> = self.open.keys().copied().collect();
        open.sort_unstable();
        for id in open {
            if let Some(prompt) = self.open.get(&id).copied() {
                self.cancel(prompt).await;
                self.answers.answer(prompt, PromptAnswer::Dismissed);
            }
        }
        self.replies.close();
        *lock(&self.detach_after) = Some(Instant::now() + LATE_REPLY_DRAIN);
        write_frame(&mut self.writer, response).await
    }

    /// Waits until the client closes the stream, or sends anything once the late
    /// replies are drained.
    pub(super) async fn closed(&mut self) {
        let _ = (&mut self.reader).await;
    }

    async fn forward(&mut self, pending: PendingPrompt) {
        let (kind, label) = match &pending.request {
            PromptRequest::Secret { label } => (PromptKind::Secret, label.as_str()),
            PromptRequest::Otp { message } => (PromptKind::Otp, message.as_str()),
            _ => {
                tracing::warn!(profile = %self.profile, "dismissed a prompt of an unknown kind");
                self.answers.answer(pending.id, PromptAnswer::Dismissed);
                return;
            }
        };
        // Cancelled while it waited in the queue: the client never sees it.
        if !self.answers.is_open(pending.id) {
            return;
        }
        if !self.attached {
            self.answers.answer(pending.id, PromptAnswer::Dismissed);
            return;
        }
        let label = sanitize_text(label.as_bytes(), MAX_LABEL);
        self.next_id += 1;
        let id = self.next_id;
        self.open.insert(id, pending.id);
        tracing::info!(profile = %self.profile, id, ?kind, %label, "relaying a prompt to the client");
        let frame = Response::Prompt {
            id,
            kind,
            profile: self.profile.clone(),
            remote: lock(&self.relay.remote).clone(),
            label,
        };
        if write_frame(&mut self.writer, &frame).await.is_err() {
            self.client_left();
        }
    }

    async fn cancel(&mut self, prompt: PromptId) {
        let Some(id) = self
            .open
            .iter()
            .find_map(|(id, open)| (*open == prompt).then_some(*id))
        else {
            return;
        };
        self.open.remove(&id);
        tracing::info!(profile = %self.profile, id, "prompt no longer wanted");
        if self.attached
            && write_frame(&mut self.writer, &Response::PromptCancel { id })
                .await
                .is_err()
        {
            self.client_left();
        }
    }

    fn answer(&mut self, reply: PromptReply) {
        let (id, answer) = match &reply {
            PromptReply::PromptAnswer { id, text } => (*id, PromptAnswer::Text(text.to_secret())),
            PromptReply::PromptDismiss { id } => (*id, PromptAnswer::Dismissed),
        };
        let dismissed = matches!(answer, PromptAnswer::Dismissed);
        match self.open.remove(&id) {
            Some(prompt) => {
                tracing::info!(profile = %self.profile, id, dismissed, "prompt answered");
                self.answers.answer(prompt, answer);
            }
            None => tracing::info!(
                profile = %self.profile,
                id,
                "discarded a reply to a prompt that is not open"
            ),
        }
    }

    /// The client is gone: its open prompts are dismissed, and so is every later one.
    fn client_left(&mut self) {
        if self.attached {
            tracing::info!(profile = %self.profile, "the client left during the request");
        }
        self.attached = false;
        self.client_left_open_prompts();
    }

    fn client_left_open_prompts(&mut self) {
        for (_, prompt) in self.open.drain() {
            self.answers.answer(prompt, PromptAnswer::Dismissed);
        }
    }
}

impl<S> Drop for Conversation<S> {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Reads the client's frames: prompt replies go to `replies` while it is open, malformed
/// frames are logged without their contents, and the task ends when the stream does,
/// on a framing error, or at the first byte after `detach_after`.
async fn read_replies<S>(
    mut read: ReadHalf<S>,
    replies: mpsc::Sender<PromptReply>,
    detach_after: Arc<Mutex<Option<Instant>>>,
) where
    S: AsyncRead,
{
    loop {
        let first = match read_first_byte(&mut read).await {
            Ok(Some(first)) => first,
            Ok(None) | Err(_) => return,
        };
        if lock(&detach_after).is_some_and(|after| Instant::now() >= after) {
            return;
        }
        match read_frame_rest::<_, PromptReply>(first, &mut read, VERSION).await {
            Ok(reply) => {
                if replies.try_send(reply).is_err() {
                    tracing::debug!("discarded a prompt reply that arrived after the response");
                }
            }
            // The message may quote the frame; only the fact is logged.
            Err(FrameError::Malformed(_)) => tracing::info!("ignored a malformed frame"),
            Err(_) => return,
        }
    }
}

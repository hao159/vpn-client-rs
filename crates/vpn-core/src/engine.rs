//! Protocol engine contract.

use std::future::Future;
use std::sync::Arc;

use secrecy::SecretString;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::capabilities::Capabilities;
use crate::deadline::ConnectDeadline;
use crate::error::{Result, VpnError};
use crate::packet::NetstackPackets;
use crate::prompt::{PromptAnswer, PromptId, PromptRequest, Prompter};
use crate::security::{LegacyMechanism, SecurityWarning};
use crate::state::SessionEvent;
use crate::tunnel::TunnelConfig;

/// Inputs handed to [`VpnEngine::connect`] for one connect attempt.
pub struct EngineContext {
    /// Cancelled when the attempt or the established tunnel must stop.
    pub cancel: CancellationToken,
    /// Channel for engine events.
    pub events: mpsc::Sender<SessionEvent>,
    /// Capacity for each direction of the packet channel.
    pub packet_capacity: usize,
    /// Deadline of the connect attempt. Read it on every wait: interactive waits move it.
    pub deadline: ConnectDeadline,
    /// Answers [`prompt`](Self::prompt) requests; `None` when the application gave none.
    pub prompter: Option<Arc<dyn Prompter>>,
}

impl EngineContext {
    /// Reports that this attempt uses `mechanism`, to the application and the log.
    pub fn warn_legacy(&self, mechanism: LegacyMechanism) {
        let warning = SecurityWarning::new(mechanism);
        tracing::warn!(mechanism = mechanism.name(), "{warning}");
        let _ = self.events.try_send(SessionEvent::SecurityWarning(warning));
    }

    /// Runs `fut`, which waits on the user, with the connect deadline paused. Fails with
    /// [`VpnError::Cancelled`] when the attempt is cancelled and with
    /// [`VpnError::Timeout`] when the attempt's interactive budget runs out.
    pub async fn interactive<F: Future>(&self, fut: F) -> Result<F::Output> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(VpnError::Cancelled),
            r = self.deadline.interactive(fut) => r,
        }
    }

    /// Asks the user through the application's [`Prompter`], with the deadline paused.
    ///
    /// Fails with [`VpnError::Rejected`] when there is no prompter and with
    /// [`VpnError::Cancelled`] when the user dismisses the prompt. Every call is a new
    /// prompt: never cache the answer for another attempt.
    pub async fn prompt(&self, request: PromptRequest) -> Result<SecretString> {
        let Some(prompter) = self.prompter.as_ref() else {
            return Err(VpnError::Rejected("interactive auth required".into()));
        };
        let id = PromptId::next();
        let mut open = OpenPrompt {
            prompter: prompter.as_ref(),
            id,
            answered: false,
        };
        let answer = self.interactive(prompter.prompt(id, request)).await?;
        open.answered = true;
        match answer {
            PromptAnswer::Text(text) => Ok(text),
            PromptAnswer::Dismissed => Err(VpnError::Cancelled),
        }
    }
}

/// Tells the prompter when a prompt ends without an answer.
struct OpenPrompt<'a> {
    prompter: &'a dyn Prompter,
    id: PromptId,
    answered: bool,
}

impl Drop for OpenPrompt<'_> {
    fn drop(&mut self) {
        if !self.answered {
            self.prompter.cancel(self.id);
        }
    }
}

/// A tunnel returned by a successful [`VpnEngine::connect`].
pub struct EstablishedTunnel {
    /// Negotiated interface configuration.
    pub config: TunnelConfig,
    /// Netstack side of the packet channel.
    pub packets: NetstackPackets,
    /// Task driving the tunnel; it finishes when the tunnel stops.
    pub driver: JoinHandle<Result<()>>,
}

/// Protocol engine contract for establishing one tunnel generation.
///
/// Raw [`TunnelSession::connect`](crate::TunnelSession::connect) applies retry/backoff to
/// the initial connect only. Managed rebinding sessions
/// ([`TunnelSession::connect_managed`](crate::TunnelSession::connect_managed)) invoke
/// `connect` again after a typed [`VpnError::TunnelLost`]
/// exit to establish a fresh generation.
#[async_trait::async_trait]
pub trait VpnEngine: Send + Sync + 'static {
    /// Returns the engine's static capabilities.
    fn capabilities(&self) -> Capabilities;
    /// Authenticate and establish one tunnel. Dropping the future must release every resource.
    /// The driver must stop when `ctx.cancel` is cancelled.
    async fn connect(&self, ctx: EngineContext) -> Result<EstablishedTunnel>;
}

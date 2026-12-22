//! In-process mock engine for tests.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::capabilities::{Capabilities, OperatingMode, ProtocolKind};
use crate::engine::{EngineContext, EstablishedTunnel, VpnEngine};
use crate::error::{Result, VpnError};
use crate::packet::{EnginePackets, packet_channel};
use crate::prompt::PromptRequest;
use crate::security::LegacyMechanism;
use crate::tunnel::TunnelConfig;

/// Behaviour of a [`MockEngine`].
#[derive(Debug, Clone)]
pub struct MockBehavior {
    /// Number of initial connect attempts that fail with a handshake error.
    pub fail_first: u32,
    /// Delay before each connect attempt completes.
    pub connect_delay: Duration,
    /// Tunnel configuration returned on success.
    pub tunnel: TunnelConfig,
    /// Prompts asked, in order, at the start of every connect attempt.
    pub prompts: Vec<PromptRequest>,
}

/// Engine that hands the far end of each tunnel to the test through [`MockPeers`].
pub struct MockEngine {
    behavior: MockBehavior,
    attempts: AtomicU32,
    peers: mpsc::Sender<EnginePackets>,
    /// Set by [`MockEngine::rebinding`].
    rebinding: Option<Rebinding>,
    /// Set by [`MockEngine::using_legacy`].
    legacy: Vec<LegacyMechanism>,
}

/// Tunnels a rebinding [`MockEngine`] loses.
struct Rebinding {
    /// Tunnels still to lose; each established tunnel takes one.
    lost: std::sync::Mutex<u32>,
    /// How long a lost tunnel stays up.
    after: Duration,
}

/// Receives the engine side of every tunnel a [`MockEngine`] establishes.
pub struct MockPeers {
    /// Engine-side packet channels, one per established tunnel.
    pub rx: mpsc::Receiver<EnginePackets>,
}

impl MockEngine {
    /// Creates an engine and the receiver of its tunnel peers.
    pub fn new(behavior: MockBehavior) -> (MockEngine, MockPeers) {
        let (peers, rx) = mpsc::channel(8);
        (
            MockEngine {
                behavior,
                attempts: AtomicU32::new(0),
                peers,
                rebinding: None,
                legacy: Vec::new(),
            },
            MockPeers { rx },
        )
    }

    /// Makes the engine one a session may rebind (the client's `connect_rebinding`), and
    /// ends each of its first `lost` established tunnels with [`VpnError::TunnelLost`]
    /// `after` it is up, so the session reconnects through the same engine.
    pub fn rebinding(mut self, lost: u32, after: Duration) -> Self {
        self.rebinding = Some(Rebinding {
            lost: std::sync::Mutex::new(lost),
            after,
        });
        self
    }

    /// Reports `mechanisms` on every attempt, before it succeeds or fails.
    pub fn using_legacy(mut self, mechanisms: &[LegacyMechanism]) -> Self {
        self.legacy = mechanisms.to_vec();
        self
    }

    /// True when built with [`rebinding`](Self::rebinding).
    pub fn rebinds(&self) -> bool {
        self.rebinding.is_some()
    }

    /// Number of connect attempts so far.
    pub fn attempts(&self) -> u32 {
        self.attempts.load(Ordering::SeqCst)
    }

    /// True when a connect attempt prompts the user.
    pub fn needs_prompter(&self) -> bool {
        !self.behavior.prompts.is_empty()
    }

    /// Capabilities of every mock engine.
    pub fn static_capabilities() -> Capabilities {
        Capabilities {
            protocol: ProtocolKind::Mock,
            modes: vec![OperatingMode::Userspace],
            ipv4: true,
            ipv6: true,
            interactive_auth: false,
        }
    }
}

#[async_trait::async_trait]
impl VpnEngine for MockEngine {
    fn capabilities(&self) -> Capabilities {
        Self::static_capabilities()
    }

    async fn connect(&self, ctx: EngineContext) -> Result<EstablishedTunnel> {
        let attempts = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
        for request in &self.behavior.prompts {
            ctx.prompt(request.clone()).await?;
        }
        tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            _ = tokio::time::sleep(self.behavior.connect_delay) => {}
        }
        for mechanism in &self.legacy {
            ctx.warn_legacy(*mechanism);
        }
        if attempts <= self.behavior.fail_first {
            return Err(VpnError::Handshake("mock failure".into()));
        }
        let (netstack, engine) = packet_channel(ctx.packet_capacity);
        if self.peers.try_send(engine).is_err() {
            return Err(VpnError::Engine("mock peer receiver dropped".into()));
        }
        let cancel = ctx.cancel;
        let lose_after = self.rebinding.as_ref().and_then(|rebinding| {
            let mut lost = rebinding
                .lost
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *lost = lost.checked_sub(1)?;
            Some(rebinding.after)
        });
        let driver = tokio::spawn(async move {
            match lose_after {
                Some(after) => tokio::select! {
                    () = cancel.cancelled() => Ok(()),
                    () = tokio::time::sleep(after) => {
                        Err(VpnError::TunnelLost("mock tunnel lost".into()))
                    }
                },
                None => {
                    cancel.cancelled().await;
                    Ok(())
                }
            }
        });
        Ok(EstablishedTunnel {
            config: self.behavior.tunnel.clone(),
            packets: netstack,
            driver,
        })
    }
}

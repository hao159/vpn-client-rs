//! A short-lived, sans-I/O L2TP control exchange. This path does not turn a
//! completed call into a network interface. PPP requires a separate opt-in.

use std::time::Duration;

use tokio::time::Instant;
use vpn_core::VpnError;
use vpn_l2tp::{Ids, Incoming, Phase, ProtectedCall, ProtectedError};

use super::ReviewTransport;
use crate::esp::{EspSa, transport::Transport};
use crate::handshake::ChildSa;
use crate::keys::{Role, derive_child_keys};

#[cfg(feature = "l2tp-eap-tls")]
pub(in crate::handshake) mod ppp;

#[cfg(feature = "l2tp-rekey")]
use ppp::ipv4::renewal::{Provider, Slot};
#[cfg(not(feature = "l2tp-rekey"))]
type Provider = Transport;

const BUDGET: Duration = Duration::from_secs(30);
const FIRST_RETRY: Duration = Duration::from_secs(1);

fn expired() -> VpnError {
    VpnError::Timeout {
        operation: "L2TP protected call setup",
        after: BUDGET,
    }
}

/// Own the only ESP sequence space for this confirmation. Exclusively borrow
/// its parent until cancellation/drop, so IKE cleanup cannot race the child.
pub(in crate::handshake) struct Control<'a> {
    parent: &'a mut ReviewTransport,
    call: ProtectedCall<Provider>,
    window: Window,
}

// One common deadline for both stages: negotiation never renews the child.
struct Window {
    #[cfg(feature = "l2tp-rekey")]
    child: Option<Slot>,
    deadline: Instant,
    retry_at: Instant,
    backoff: Duration,
}

impl Window {
    fn reset_retry(&mut self, now: Instant) {
        self.backoff = FIRST_RETRY;
        self.retry_at = now + FIRST_RETRY;
    }

    fn due(&mut self, now: Instant) -> bool {
        if now < self.retry_at {
            return false;
        }
        self.backoff = (self.backoff * 2).min(BUDGET);
        self.retry_at = now + self.backoff;
        true
    }
}

impl<'a> Control<'a> {
    pub(super) fn start(
        parent: &'a mut ReviewTransport,
        ids: Ids,
        serial: u32,
        speed: u32,
    ) -> Result<(Self, Vec<u8>), VpnError> {
        let (agreement, confirmed_at) = parent.confirmed.take().ok_or_else(|| {
            VpnError::Rejected("L2TP requires a fresh authenticated transport child".into())
        })?;
        let deadline = confirmed_at + BUDGET;
        let now = Instant::now();
        if now >= deadline {
            return Err(expired());
        }

        // First child only (RFC 7296 §2.17). No additional DH exchange.
        // Both the negotiated cipher and the IKE transcript are ours; the
        // caller can supply neither key material nor replacement selectors.
        let init = &parent.auth.init;
        let cipher = agreement.esp.cipher;
        let keys = derive_child_keys(
            init.suite.prf,
            cipher,
            &init.keys.sk_d,
            None,
            &init.ni,
            &init.nr,
        )
        .map_err(|err| VpnError::Engine(err.to_string()))?;
        let esp = EspSa::new(&ChildSa {
            inbound_spi: agreement.inbound_spi,
            outbound_spi: agreement.esp.peer_spi,
            cipher,
            keys,
            role: Role::Initiator,
        })
        .map_err(|err| VpnError::Engine(err.to_string()))?;
        let provider = Transport::new(esp, &agreement);
        #[cfg(feature = "l2tp-rekey")]
        let (provider, child) = Provider::bind(provider, agreement);
        let (call, packet) = ProtectedCall::start(provider, ids, serial, speed)
            .map_err(|_| VpnError::Engine("cannot protect L2TP start".into()))?;
        Ok((
            Self {
                parent,
                call,
                window: Window {
                    #[cfg(feature = "l2tp-rekey")]
                    child: Some(child),
                    deadline,
                    retry_at: now + FIRST_RETRY,
                    backoff: FIRST_RETRY,
                },
            },
            packet,
        ))
    }

    pub(in crate::handshake) fn phase(&self) -> Phase {
        self.call.phase()
    }

    fn check(&mut self) -> Result<Instant, VpnError> {
        let now = Instant::now();
        if self.phase() == Phase::Closed {
            return Err(VpnError::SessionClosed);
        }
        if now >= self.window.deadline {
            self.cancel();
            return Err(expired());
        }
        Ok(now)
    }

    /// Process only protected UDP for this child. There is no route to
    /// application data, even after ICCN. An attempted PPP handoff is terminal
    /// until an authenticated PPP implementation is bound to this same call.
    pub(in crate::handshake) fn receive(
        &mut self,
        packet: &[u8],
    ) -> Result<Option<Vec<u8>>, VpnError> {
        let now = self.check()?;
        let prior = self.phase();
        let result = match self.call.receive(packet) {
            Ok(Incoming::Dropped | Incoming::Consumed) => None,
            Ok(Incoming::Reply(reply)) => Some(reply),
            Ok(Incoming::Ppp(_)) => {
                self.cancel();
                return Err(VpnError::Unsupported(
                    "L2TP PPP authentication not attached",
                ));
            }
            Err(ProtectedError::ProtectionLost(_)) => return Err(lost()),
            Err(ProtectedError::Call(_)) => {
                self.cancel();
                return Err(VpnError::Rejected("invalid protected L2TP control".into()));
            }
        };
        if prior != self.phase() {
            self.window.reset_retry(now);
        }
        Ok(result)
    }

    /// A single fresh seal per due tick, not a burst after a stalled event
    /// loop. Advancing the flight resets the backoff but never the deadline.
    pub(in crate::handshake) fn tick(&mut self) -> Result<Option<Vec<u8>>, VpnError> {
        let now = self.check()?;
        if !self.window.due(now) {
            return Ok(None);
        }
        self.call.retransmit().map_err(|_| lost())
    }

    /// Finish the pending call request but never admit PPP on this call.
    pub(in crate::handshake) fn stop_before_ppp(&mut self) -> Result<(), VpnError> {
        self.check()?;
        self.call
            .stop_before_ppp()
            .map_err(|_| VpnError::Handshake("no pending L2TP request".into()))
    }

    /// Stop after the last control flight is acknowledged.
    pub(in crate::handshake) fn stop(&mut self) -> Result<Vec<u8>, VpnError> {
        let now = self.check()?;
        let packet = self.call.request_stop().map_err(|error| match error {
            ProtectedError::ProtectionLost(_) => lost(),
            ProtectedError::Call(_) => VpnError::Handshake("L2TP call not ready to stop".into()),
        })?;
        self.window.reset_retry(now);
        Ok(packet)
    }

    /// Also required on parent loss or a rekey request. There is no SA
    /// replacement, cleartext retry, or tunnel-mode fallback.
    pub(in crate::handshake) fn cancel(&mut self) {
        self.call.close();
    }
}

fn lost() -> VpnError {
    VpnError::TunnelLost("L2TP ESP protection lost".into())
}

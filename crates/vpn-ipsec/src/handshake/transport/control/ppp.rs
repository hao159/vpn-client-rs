//! Move the very same protected call through PPP setup. No IP forwarding:
//! on success the sole handoff is to protected teardown and diagnostics.

use super::{Control, ReviewTransport, Transport, Window, expired, lost};
use tokio::time::Instant;
use vpn_core::VpnError;
use vpn_l2tp::{EapTls, Phase, PppError, PppLink, PppSetup, ProtectedError};

pub(in crate::handshake) struct Ppp<'a> {
    parent: &'a mut ReviewTransport,
    setup: PppSetup<Transport>,
    window: Window,
    pending: bool,
}

fn failure<E>(error: PppError<E>) -> VpnError {
    match error {
        PppError::Protected(ProtectedError::ProtectionLost(_)) => lost(),
        PppError::Authentication => VpnError::Rejected("L2TP PPP authentication failed".into()),
        _ => VpnError::Rejected("L2TP PPP setup failed".into()),
    }
}

impl<'a> Control<'a> {
    /// The security association, counters, replay window, IKE borrow and
    /// original deadline move with the call. No replacement provider.
    pub(in crate::handshake) fn into_ppp(
        mut self,
        auth: EapTls,
    ) -> Result<(Ppp<'a>, Vec<u8>), VpnError> {
        let now = self.check()?;
        let (setup, packet) = PppSetup::start(self.call, auth).map_err(failure)?;
        self.window.reset_retry(now);
        Ok((
            Ppp {
                parent: self._parent,
                setup,
                window: self.window,
                pending: true,
            },
            packet,
        ))
    }
}

impl<'a> Ppp<'a> {
    fn check(&mut self, sending: bool) -> Result<Instant, VpnError> {
        let now = Instant::now();
        if self.setup.phase() == Phase::Closed {
            return Err(VpnError::SessionClosed);
        }
        if now >= self.window.deadline {
            self.cancel();
            return Err(expired());
        }
        if self.pending != sending {
            self.cancel();
            return Err(VpnError::Handshake("L2TP PPP send out of order".into()));
        }
        Ok(now)
    }

    /// Acknowledge submission of each sealed packet (including the first LCP
    /// and the last IPCP ACK) before progressing. On send failure cancel instead.
    pub(in crate::handshake) fn sent(&mut self) -> Result<(), VpnError> {
        self.check(true)?;
        self.pending = false;
        Ok(())
    }

    pub(in crate::handshake) fn receive(
        &mut self,
        packet: &[u8],
    ) -> Result<Option<Vec<u8>>, VpnError> {
        let now = self.check(false)?;
        let reply = self.setup.receive(packet).map_err(failure)?;
        if reply.is_some() {
            self.pending = true;
            self.window.reset_retry(now);
        }
        Ok(reply)
    }

    pub(in crate::handshake) fn tick(&mut self) -> Result<Option<Vec<u8>>, VpnError> {
        let now = self.check(false)?;
        if self.setup.phase() != Phase::Ppp || !self.window.due(now) {
            return Ok(None);
        }
        let packet = self.setup.retransmit().map_err(failure)?;
        self.pending = packet.is_some();
        Ok(packet)
    }

    pub(in crate::handshake) fn cancel(&mut self) {
        self.setup.close();
    }

    /// Acknowledged address negotiation only; no live engine or routing.
    pub(in crate::handshake) fn complete(&self) -> bool {
        !self.pending && Instant::now() < self.window.deadline && self.setup.link().is_some()
    }

    pub(in crate::handshake) fn finish_and_stop(
        mut self,
    ) -> Result<(PppLink, Control<'a>, Vec<u8>), VpnError> {
        self.check(false)?;
        let (call, link) = self
            .setup
            .finish()
            .ok_or_else(|| VpnError::Handshake("incomplete L2TP PPP negotiation".into()))?;
        let mut control = Control {
            _parent: self.parent,
            call,
            window: self.window,
        };
        let stop = control.stop()?;
        Ok((link, control, stop))
    }
}

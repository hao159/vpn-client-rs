//! Explicit, socket-free first-child opt-in for review. Only the private
//! protected control path can consume a confirmation. The optional socket
//! adapter drives these steps without exporting a tunnel or key material.

use super::*;
use crate::l2tp_policy::{Agreement, FinalAnswer, Offer, Refusal};
use std::net::SocketAddrV4;
use std::num::NonZeroU16;

#[cfg(any(test, feature = "l2tp-transport"))]
pub(super) mod control;

#[cfg(feature = "l2tp-transport")]
pub(super) mod socket;

pub(super) struct ReviewTransport {
    auth: AuthSession,
    offer: Option<Offer>,
    confirmed: Option<(Agreement, Instant)>,
}

pub(super) enum Step {
    Ignore,
    Send(Vec<u8>),
    Confirmed,
}

impl ReviewTransport {
    /// Take a fresh session by value so an in-flight tunnel cannot change
    /// modes. The caller supplies the local IPv4 address and L2TP port, and
    /// the same fixed destination used for IKE_SA_INIT. No address rewriting.
    pub(super) fn start(
        mut auth: AuthSession,
        local: SocketAddrV4,
        gateway: SocketAddrV4,
    ) -> Result<(Self, Vec<u8>), Failure> {
        let invalid = || Failure::Final(VpnError::Config("invalid L2TP review profile".into()));
        if auth.phase != Phase::GatewayAuth
            || auth.next_id != 1
            || auth.compat
            || !matches!(auth.init.suite.cipher, Cipher::Gcm { .. })
        {
            return Err(invalid());
        }
        let (_, init) = wire::decode_message(&auth.init.request).map_err(|_| invalid())?;
        // A local consistency check against our own request, not peer authentication.
        let destination = nat_hash(&auth.init.spi_i, &[0; 8], gateway.into());
        if !init.iter().any(|p| {
            matches!(p, Payload::Notify(n)
            if n.kind == notify::NAT_DETECTION_DESTINATION_IP && n.data == destination)
        }) {
            return Err(invalid());
        }
        let offer = Offer::new(
            *local.ip(),
            *gateway.ip(),
            NonZeroU16::new(local.port()).ok_or_else(invalid)?,
            auth.inbound_spi,
        )
        .map_err(|_| invalid())?;
        let mut payloads = auth.identity_payloads();
        payloads.extend(offer.payloads());
        let first = auth.seal(&payloads)?;
        Ok((
            Self {
                auth,
                offer: Some(offer),
                confirmed: None,
            },
            first,
        ))
    }

    /// The ordinary gateway certificate, signature, identity and EAP checks
    /// run unchanged. Only the unfragmented final child response is different.
    pub(super) fn receive(&mut self, msg: &[u8]) -> Result<Step, Failure> {
        let auth = &mut self.auth;
        if auth.phase != Phase::Final {
            return match auth.on_response(msg) {
                AuthStep::Ignore => Ok(Step::Ignore),
                AuthStep::Send(next) => Ok(Step::Send(next)),
                AuthStep::Failed(failure) => Err(failure),
                AuthStep::Done(_) => Err(Failure::Final(VpnError::Engine(
                    "unexpected tunnel result for transport".into(),
                ))),
            };
        }
        let (Some(idr), Some(msk)) = (&auth.idr, &auth.msk) else {
            return Err(Failure::Final(VpnError::Engine(
                "missing IKE_AUTH state".into(),
            )));
        };
        let request = Header {
            spi_i: auth.init.spi_i,
            spi_r: auth.init.spi_r,
            exchange: exchange::IKE_AUTH,
            flags: flags::INITIATOR,
            message_id: auth.next_id - 1,
        };
        let answer = FinalAnswer::open(
            &auth.crypto,
            &request,
            auth.init.suite.prf,
            msk,
            &auth.responder_octets(idr),
            msg,
        );
        if matches!(answer, Err(Refusal::Protection | Refusal::Exchange)) {
            return Ok(Step::Ignore);
        }
        auth.phase = Phase::Done;
        let offer = self.offer.take().ok_or_else(|| {
            Failure::Final(VpnError::Engine("transport offer already consumed".into()))
        })?;
        let agreement = answer
            .and_then(|reply| offer.confirm(reply))
            .map_err(|reason| Failure::Final(rejected(format!("L2TP child: {reason:?}"))))?;
        self.confirmed = Some((agreement, Instant::now()));
        Ok(Step::Confirmed)
    }

    #[cfg(test)]
    pub(super) fn agreement(&self) -> Option<&Agreement> {
        self.confirmed.as_ref().map(|(agreement, _)| agreement)
    }

    /// Consume the confirmation exactly once. No shared SA can restart its
    /// ESP sequence by starting another control call on this transcript.
    #[cfg(any(test, feature = "l2tp-transport"))]
    pub(super) fn start_call(
        &mut self,
        ids: vpn_l2tp::Ids,
        serial: u32,
        speed: u32,
    ) -> Result<(control::Control<'_>, Vec<u8>), VpnError> {
        control::Control::start(self, ids, serial, speed)
    }

    /// Return the session only for an authenticated IKE DELETE.
    /// Consuming this adapter prevents another request or a tunnel fallback.
    pub(super) fn into_cleanup(self) -> Option<SaContextOwner> {
        self.auth
            .gateway_authenticated()
            .then_some(SaContextOwner(self.auth))
    }
}

/// The owner can lend the existing protected context, never a tunnel SA.
pub(super) struct SaContextOwner(AuthSession);

impl SaContextOwner {
    pub(super) fn context(&mut self) -> SaContext<'_> {
        self.0.sa_context()
    }
}

#[cfg(feature = "l2tp-lab")]
pub use socket::{L2tpLabControl, L2tpLabEngine};

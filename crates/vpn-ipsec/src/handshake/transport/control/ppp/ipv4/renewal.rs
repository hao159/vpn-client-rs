//! One client-initiated transport CHILD_SA rekey, without I/O. Stop data
//! while the encrypted exchange and old-SA DELETE are outstanding. No
//! overlap, collision handling, IKE rotation, or extension of the parent.

use super::PointToPoint;
use crate::esp::{EspSa, transport::Transport};
use crate::handshake::AuthSession;
use crate::l2tp_policy::{Agreement, USE_TRANSPORT_MODE, selector};
use crate::rekey::{self, ChildOffer};
use crate::wire::{Delete, Header, Notify, Payload, exchange, flags, protocol, transform_type};
use ring::rand::SystemRandom;
use std::sync::{Arc, Mutex, Weak};
use vpn_core::VpnError;
use vpn_l2tp::{EspTransport, Phase};

// The opaque ProtectedCall retains sole strong ownership. On terminal loss
// its provider is dropped; even the pending exchange cannot resurrect it.
pub(in crate::handshake::transport::control) struct Provider(Arc<Mutex<Transport>>);

pub(in crate::handshake::transport::control) struct Slot {
    provider: Weak<Mutex<Transport>>,
    agreed: Agreement,
}

impl Provider {
    pub(in crate::handshake::transport::control) fn bind(
        provider: Transport,
        agreed: Agreement,
    ) -> (Self, Slot) {
        let owner = Arc::new(Mutex::new(provider));
        let slot = Slot {
            provider: Arc::downgrade(&owner),
            agreed,
        };
        (Self(owner), slot)
    }
}

impl EspTransport for Provider {
    type Packet = Vec<u8>;
    type Failure = ();

    fn seal(&mut self, frame: &[u8]) -> Result<Vec<u8>, ()> {
        self.0.lock().map_err(|_| ())?.seal(frame).map_err(|_| ())
    }

    fn open(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        self.0.lock().map_err(|_| ())?.open(packet).map_err(|_| ())
    }
}

enum Stage {
    Offer(Box<ChildOffer>),
    Delete(EspSa),
    Complete,
    Failed,
}

pub(in crate::handshake) struct Renewal<'a> {
    session: PointToPoint<'a>,
    slot: Slot,
    stage: Stage,
    expected: Header,
    request: Vec<u8>,
}

fn reject() -> VpnError {
    VpnError::Rejected("L2TP transport CHILD_SA renewal declined".into())
}

fn mode() -> Payload {
    Payload::Notify(Notify::new(USE_TRANSPORT_MODE, vec![]))
}

fn delete(spi: [u8; 4]) -> Payload {
    Payload::Delete(Delete {
        protocol: protocol::ESP,
        spis: vec![spi.to_vec()],
    })
}

fn seal(
    auth: &mut AuthSession,
    exchange: u8,
    payloads: &[Payload],
) -> Result<(Header, Vec<u8>), VpnError> {
    let header = Header {
        spi_i: auth.init.spi_i,
        spi_r: auth.init.spi_r,
        exchange,
        flags: flags::INITIATOR,
        message_id: auth.next_id,
    };
    let next = auth.next_id.checked_add(1).ok_or_else(reject)?;
    let packet = auth.crypto.seal(&header, payloads).map_err(|_| reject())?;
    auth.next_id = next;
    Ok((
        Header {
            flags: flags::RESPONSE,
            ..header
        },
        packet,
    ))
}

impl<'a> PointToPoint<'a> {
    /// Consume the data handle. There is no path back on refusal, expiry,
    /// failed protection or incomplete deletion. The owner can still remove IKE.
    pub(in crate::handshake) fn renew(mut self) -> Result<(Renewal<'a>, Vec<u8>), VpnError> {
        let now = self.control.check()?;
        if self.control.phase() != Phase::Ppp {
            return Err(VpnError::SessionClosed);
        }
        let slot = self.control.window.child.take().ok_or_else(reject)?;
        let old = &slot.agreed;
        let auth = &mut self.control.parent.auth;
        let group = auth.init.suite.group;
        let (mut payloads, offer) = rekey::offer_child(
            old.inbound_spi,
            old.esp.cipher,
            group,
            (&[selector(old.local)], &[selector(old.peer)]),
            |spi| spi == old.inbound_spi || spi == old.esp.peer_spi,
            &SystemRandom::new(),
        )
        .map_err(|_| reject())?;
        // The normal tunnel profile can propose a second, non-PFS option.
        // This narrower profile requires the KE actually sent in this flight.
        for payload in &mut payloads {
            if let Payload::Sa(proposals) = payload {
                proposals.retain(|p| p.number == 1);
                for proposal in proposals {
                    proposal
                        .transforms
                        .retain(|t| t.kind != transform_type::KE || t.id == group.id());
                }
            }
        }
        payloads.push(mode());
        let (expected, request) = seal(auth, exchange::CREATE_CHILD_SA, &payloads)?;
        self.control.window.reset_retry(now);
        Ok((
            Renewal {
                session: self,
                slot,
                stage: Stage::Offer(Box::new(offer)),
                expected,
                request: request.clone(),
            },
            request,
        ))
    }
}

fn replacement(
    auth: &AuthSession,
    offer: &mut ChildOffer,
    old: &Agreement,
    reply: &[Payload],
) -> Result<EspSa, VpnError> {
    // Only SA, nonce, KE, exact TSi and TSr and explicit transport mode.
    // The generic tunnel helper checks KE and KDF, not these selectors.
    if reply.len() != 6
        || !reply.contains(&mode())
        || !reply.contains(&Payload::TsI(vec![selector(old.local)]))
        || !reply.contains(&Payload::TsR(vec![selector(old.peer)]))
    {
        return Err(reject());
    }
    let suite = auth.init.suite;
    let sa = reply
        .iter()
        .find_map(|p| match p {
            Payload::Sa(sa) => Some(sa),
            _ => None,
        })
        .ok_or_else(reject)?;
    let selection = crate::proposal::select_child_rekey_reply(sa, old.esp.cipher, suite.group)
        .map_err(|_| reject())?;
    if selection.group != Some(suite.group)
        || [offer.spi, old.inbound_spi, old.esp.peer_spi].contains(&selection.peer_spi)
    {
        return Err(reject());
    }
    let ctx = rekey::Context {
        suite,
        sk_d: &auth.init.keys.sk_d,
        compat: false,
    };
    let (child, _) = rekey::complete_child(offer, ctx, reply).map_err(|_| reject())?;
    EspSa::new(&child).map_err(|_| reject())
}

impl<'a> Renewal<'a> {
    /// A retry of an IKE exchange is byte-identical (not a fresh ESP seal).
    pub(in crate::handshake) fn tick(&mut self) -> Result<Option<Vec<u8>>, VpnError> {
        let now = self.session.control.check()?;
        if !matches!(self.stage, Stage::Offer(_) | Stage::Delete(_)) {
            return Ok(None);
        }
        Ok(self
            .session
            .control
            .window
            .due(now)
            .then(|| self.request.clone()))
    }

    /// Ignore unauthenticated or unrelated input. An authenticated refusal
    /// consumes the offer and cannot be repaired by a later response.
    pub(in crate::handshake) fn receive(
        &mut self,
        packet: &[u8],
    ) -> Result<Option<Vec<u8>>, VpnError> {
        let now = self.session.control.check()?;
        let auth = &mut self.session.control.parent.auth;
        let Ok((header, payloads)) = auth.crypto.open(packet) else {
            return Ok(None);
        };
        if header != self.expected || matches!(self.stage, Stage::Complete | Stage::Failed) {
            return Ok(None);
        }
        let old = &self.slot.agreed;
        match std::mem::replace(&mut self.stage, Stage::Failed) {
            Stage::Offer(mut offer) => {
                let next = replacement(auth, &mut offer, old, &payloads)?;
                let (expected, request) =
                    seal(auth, exchange::INFORMATIONAL, &[delete(old.inbound_spi)])?;
                self.request = request.clone();
                self.expected = expected;
                self.stage = Stage::Delete(next);
                self.session.control.window.reset_retry(now);
                Ok(Some(request))
            }
            Stage::Delete(next) => {
                if payloads != [delete(old.esp.peer_spi)] {
                    return Err(reject());
                }
                let owner = self
                    .slot
                    .provider
                    .upgrade()
                    .ok_or(VpnError::SessionClosed)?;
                *owner.lock().map_err(|_| VpnError::SessionClosed)? = Transport::new(next, old);
                self.stage = Stage::Complete;
                Ok(None)
            }
            _ => Err(reject()),
        }
    }

    pub(in crate::handshake) fn complete(&self) -> bool {
        matches!(self.stage, Stage::Complete)
            && self.session.control.phase() == Phase::Ppp
            && tokio::time::Instant::now() < self.session.control.window.deadline
    }

    pub(in crate::handshake) fn resume(mut self) -> Result<PointToPoint<'a>, VpnError> {
        self.session.control.check()?;
        if !self.complete() {
            return Err(reject());
        }
        Ok(self.session)
    }
}

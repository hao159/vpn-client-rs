//! The child policy for L2TP/IPsec: the first child, and the selectors its rekeys must
//! keep. Not an IKE engine; virtual-address profiles never use this.
//! The caller must first verify the gateway certificate and signature, run
//! EAP, and retain the authenticated transcript. Addresses may differ from ours only on
//! a side NAT detection found translated; no port migration.

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::num::NonZeroU16;

use crate::auth;
use crate::eap::Msk;
use crate::keys::Prf;
use crate::proposal::{self, EspSuite};
use crate::sk::IkeSaCrypto;
use crate::wire::{Header, Notify, Payload, TrafficSelector, exchange, flags};

// RFC 7296 §§1.3.1, 3.10.1. This status has no protocol, SPI or data.
pub(crate) const USE_TRANSPORT_MODE: u16 = 16391;
/// The IP protocol number of UDP.
const UDP: u8 = 17;

pub(crate) fn selector(endpoint: SocketAddrV4) -> TrafficSelector {
    TrafficSelector {
        ip_protocol: UDP,
        start_port: endpoint.port(),
        end_port: endpoint.port(),
        start: (*endpoint.ip()).into(),
        end: (*endpoint.ip()).into(),
    }
}

/// Which ends of the IKE exchange an address translator rewrites, from NAT detection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Nat {
    /// The gateway sees another address or port than our own.
    pub(crate) local: bool,
    /// The gateway's own address is not the one we send to.
    pub(crate) peer: bool,
}

impl Nat {
    pub(crate) fn any(self) -> bool {
        self.local || self.peer
    }
}

/// Whether `found` names exactly the UDP endpoint `ours`. With `translated`, the gateway
/// knows that host by another address (RFC 7296 §2.23.1): any single IPv4 host then
/// matches, still with this protocol and port only, and `ours` stays the one we use.
pub(crate) fn names(found: &[TrafficSelector], ours: SocketAddrV4, translated: bool) -> bool {
    let [ts] = found else { return false };
    *ts == selector(ours)
        || (translated
            && ts.start.is_ipv4()
            && *ts
                == TrafficSelector {
                    start: ts.start,
                    end: ts.start,
                    ..selector(ours)
                })
}

/// The selector of the UDP endpoint `ours` as the gateway names it, when one of `offered`
/// covers it; what else it offers is left out (RFC 7296 §2.9). strongSwan rekeys with the
/// selectors of its configuration, such as every UDP port of the client, rather than the
/// negotiated ones. With `translated` the gateway may name that host by another address,
/// as in [`names`]. Then only a single host counts, and only one: neither a range nor a
/// choice of hosts says which address the gateway means.
pub(crate) fn narrow(
    offered: &[TrafficSelector],
    ours: SocketAddrV4,
    translated: bool,
) -> Option<TrafficSelector> {
    let udp = |ts: &&TrafficSelector| {
        matches!(ts.ip_protocol, 0 | UDP) && (ts.start_port..=ts.end_port).contains(&ours.port())
    };
    let ip = IpAddr::V4(*ours.ip());
    let mut offered = offered
        .iter()
        .filter(udp)
        .filter(|ts| ts.start.is_ipv4() && ts.end.is_ipv4());
    if !translated {
        return offered
            .any(|ts| ts.start <= ip && ip <= ts.end)
            .then(|| selector(ours));
    }
    let mut hosts = offered.filter(|ts| ts.start == ts.end).map(|ts| ts.start);
    let host = hosts.next()?;
    hosts.all(|h| h == host).then(|| TrafficSelector {
        start: host,
        end: host,
        ..selector(ours)
    })
}

/// One fixed pair of IPv4 hosts, with the responder on UDP/1701 (RFC 3193).
/// Neither endpoint is the eventual PPP address or the outer NAT-T port.
pub(crate) struct Offer {
    local: SocketAddrV4,
    peer: SocketAddrV4,
    inbound_spi: [u8; 4],
    nat: Nat,
}

/// Confirmed transport parameters only, not a tunnel, key set or installed SA.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Agreement {
    pub(crate) local: SocketAddrV4,
    pub(crate) peer: SocketAddrV4,
    pub(crate) inbound_spi: [u8; 4],
    pub(crate) esp: EspSuite,
}

/// An authenticated final IKE_AUTH answer, prior to child-policy checks.
/// No public constructor from unverified payloads.
pub(crate) struct FinalAnswer(Vec<Payload>);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Endpoint,
    Spi,
    Protection,
    Exchange,
    Authentication,
    Peer,
    Reauthentication,
    Mode,
    Selectors,
    Proposal,
}

impl FinalAnswer {
    /// Bind the unfragmented answer to the outstanding final request. Use the
    /// same gateway signed octets as its earlier certificate AUTH check.
    pub(crate) fn open(
        crypto: &IkeSaCrypto,
        request: &Header,
        prf: Prf,
        msk: &Msk,
        gateway_octets: &[u8],
        response: &[u8],
    ) -> Result<Self, Refusal> {
        let (header, payloads) = crypto.open(response).map_err(|_| Refusal::Protection)?;
        if request.exchange != exchange::IKE_AUTH
            || request.flags != flags::INITIATOR
            || request.message_id == 0
            || header
                != (Header {
                    flags: flags::RESPONSE,
                    ..*request
                })
        {
            return Err(Refusal::Exchange);
        }
        let mut proofs = payloads.iter().filter_map(|p| match p {
            Payload::Auth { method, data } => Some((*method, data)),
            _ => None,
        });
        let Some((auth::METHOD_SHARED_KEY, received)) = proofs.next() else {
            return Err(Refusal::Authentication);
        };
        if proofs.next().is_some()
            || !auth::shared_key_auth_matches(prf, msk.as_bytes(), gateway_octets, received)
        {
            return Err(Refusal::Authentication);
        }
        Ok(Self(payloads))
    }
}

impl Offer {
    /// Use the actual local and remote addresses of the IKE exchange. The
    /// source port is for protected L2TP, independent of the IKE socket.
    pub(crate) fn new(
        ike_local: Ipv4Addr,
        ike_peer: Ipv4Addr,
        source_port: NonZeroU16,
        inbound_spi: [u8; 4],
    ) -> Result<Self, Refusal> {
        if ike_local == ike_peer
            || [ike_local, ike_peer]
                .iter()
                .any(|ip| !(1..224).contains(&ip.octets()[0]) || ip.is_loopback())
        {
            return Err(Refusal::Endpoint);
        }
        if u32::from_be_bytes(inbound_spi) <= 255 {
            return Err(Refusal::Spi);
        }
        Ok(Self {
            local: SocketAddrV4::new(ike_local, source_port.get()),
            peer: SocketAddrV4::new(ike_peer, 1701),
            inbound_spi,
            nat: Nat::default(),
        })
    }

    /// The same offer over a path with the address translation `nat`.
    pub(crate) fn translated(self, nat: Nat) -> Self {
        Self { nat, ..self }
    }

    pub(crate) fn nat(&self) -> Nat {
        self.nat
    }

    /// Append to the first encrypted IKE_AUTH request, instead of tunnel CP
    /// and wildcard selectors. Deliberately do not offer legacy suites.
    pub(crate) fn payloads(&self) -> [Payload; 4] {
        [
            Payload::Notify(Notify::new(USE_TRANSPORT_MODE, vec![])),
            Payload::Sa(proposal::esp_offer(self.inbound_spi)),
            Payload::TsI(vec![selector(self.local)]),
            Payload::TsR(vec![selector(self.peer)]),
        ]
    }

    /// Require explicit agreement in the authenticated final response. On
    /// refusal the owner must delete any child created, not run tunnel mode.
    pub(crate) fn confirm(self, answer: FinalAnswer) -> Result<Agreement, Refusal> {
        // This short-lived control profile cannot renew authentication.
        let first = answer.0.iter().find_map(|p| match p {
            Payload::Notify(n) if n.is_error() => Some(Refusal::Peer),
            Payload::Notify(n) if n.kind == crate::wire::notify::AUTH_LIFETIME => {
                Some(Refusal::Reauthentication)
            }
            _ => None,
        });
        if let Some(refusal) = first {
            return Err(refusal);
        }
        self.accept(&answer.0)
    }

    /// The same agreement check on the payloads of a final IKE_AUTH response whose
    /// gateway AUTH the caller already verified. An `AUTH_LIFETIME` is left to the
    /// caller, which ends the tunnel when it runs out.
    pub(crate) fn accept(&self, payloads: &[Payload]) -> Result<Agreement, Refusal> {
        let (mut confirmed, mut local, mut peer) = (false, false, false);
        let mut esp = None;
        for payload in payloads {
            match payload {
                Payload::Notify(n) if n.is_error() => return Err(Refusal::Peer),
                Payload::Notify(n) if n.kind == USE_TRANSPORT_MODE => {
                    if confirmed || *n != Notify::new(USE_TRANSPORT_MODE, vec![]) {
                        return Err(Refusal::Mode);
                    }
                    confirmed = true;
                }
                Payload::Sa(proposals) if esp.is_none() => {
                    esp = Some(proposal::select_esp(proposals).map_err(|_| Refusal::Proposal)?);
                }
                Payload::Sa(_) => return Err(Refusal::Proposal),
                Payload::TsI(ts) if !local && names(ts, self.local, self.nat.local) => local = true,
                Payload::TsR(ts) if !peer && names(ts, self.peer, self.nat.peer) => peer = true,
                Payload::TsI(_) | Payload::TsR(_) | Payload::Cp(_) => {
                    return Err(Refusal::Selectors);
                }
                _ => {}
            }
        }
        if !confirmed {
            return Err(Refusal::Mode);
        }
        if !local || !peer {
            return Err(Refusal::Selectors);
        }
        Ok(Agreement {
            local: self.local,
            peer: self.peer,
            inbound_spi: self.inbound_spi,
            esp: esp.ok_or(Refusal::Proposal)?,
        })
    }
}

#[cfg(test)]
mod tests;

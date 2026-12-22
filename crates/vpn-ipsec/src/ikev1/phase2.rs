//! IKEv1 quick mode (RFC 2409 §5.5) for one UDP-encapsulated transport-mode ESP SA pair
//! over L2TP's UDP flow, as the initiator and, when the gateway rekeys, the responder.
//!
//! The offer has no second key exchange (PFS): the keys come from the ISAKMP SA, which is
//! itself replaced within the hour. Everything here is authenticated by SKEYID_a.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use ring::rand::SecureRandom;
use vpn_core::VpnError;
use zeroize::Zeroizing;

use super::phase1::{self, IsakmpSa, Iv, notify};
use super::wire::{self, Proposal, Raw, Transform, exchange, payload};
use super::{Lifetimes, PROTO_ESP, notify_name};
use crate::cbc_hmac::Integ;
use crate::handshake::{ChildSa, inbound_spi, random};
use crate::keys::{ChildKeys, Role, Secret};
use crate::l2tp_policy::Nat;
use crate::proposal::Cipher;

const NONCE_LEN: usize = 32;
/// ESP transform ids: AES-CBC (RFC 3602) and AES-GCM with a 16-byte ICV (RFC 4106).
const ESP_AES_CBC: u8 = 12;
const ESP_AES_GCM_16: u8 = 20;
/// UDP-Encapsulated-Transport (RFC 3947 §5.1).
const ENCAPSULATION: u64 = 4;
const ID_IPV4_ADDR: u8 = 1;
const UDP: u8 = 17;
/// Phase 2 attribute types (RFC 2407 §4.5).
mod attribute {
    pub(super) const LIFE_TYPE: u16 = 1;
    pub(super) const LIFE_DURATION: u16 = 2;
    pub(super) const GROUP: u16 = 3;
    pub(super) const ENCAPSULATION: u16 = 4;
    pub(super) const AUTHENTICATION: u16 = 5;
    pub(super) const KEY_LENGTH: u16 = 6;
}

/// The ESP suites of the offer, in our order of preference.
const SUITES: [Cipher; 6] = [
    Cipher::Gcm { key_len: 32 },
    Cipher::Gcm { key_len: 16 },
    Cipher::Cbc {
        key_len: 32,
        integ: Integ::Sha256,
    },
    Cipher::Cbc {
        key_len: 32,
        integ: Integ::Sha384,
    },
    Cipher::Cbc {
        key_len: 32,
        integ: Integ::Sha512,
    },
    Cipher::Cbc {
        key_len: 16,
        integ: Integ::Sha256,
    },
];

/// The authentication algorithm of `integ` (RFC 4868 §4).
fn authentication(integ: Integ) -> u64 {
    match integ {
        Integ::Sha256 => 5,
        Integ::Sha384 => 6,
        Integ::Sha512 => 7,
    }
}

/// The UDP flow the SA pair protects, from our side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Flow {
    pub(super) local: SocketAddrV4,
    pub(super) remote: SocketAddrV4,
    pub(super) nat: Nat,
}

fn id_body(end: SocketAddrV4) -> Vec<u8> {
    let port = end.port().to_be_bytes();
    [&[ID_IPV4_ADDR, UDP][..], &port, &end.ip().octets()].concat()
}

/// Whether the identity `body` names `end`: this port over UDP, and this address unless a
/// translator stands before that side.
fn names(body: &[u8], end: SocketAddrV4, translated: bool) -> bool {
    let ours = id_body(end);
    body == ours || (translated && body.len() == ours.len() && body[..4] == ours[..4])
}

fn original_address(ip: &Ipv4Addr) -> Raw {
    Raw::new(
        payload::NAT_OA,
        [&[ID_IPV4_ADDR, 0, 0, 0][..], &ip.octets()].concat(),
    )
}

fn transform(number: u8, cipher: Cipher, lifetime: Duration) -> Transform {
    let mut attributes = vec![
        (attribute::ENCAPSULATION, ENCAPSULATION),
        (attribute::LIFE_TYPE, 1),
        (attribute::LIFE_DURATION, lifetime.as_secs()),
    ];
    let bits = |len: usize| 8 * len as u64;
    let id = match cipher {
        Cipher::Gcm { key_len } => {
            attributes.push((attribute::KEY_LENGTH, bits(key_len)));
            ESP_AES_GCM_16
        }
        Cipher::Cbc { key_len, integ } => {
            attributes.push((attribute::KEY_LENGTH, bits(key_len)));
            attributes.push((attribute::AUTHENTICATION, authentication(integ)));
            ESP_AES_CBC
        }
    };
    Transform {
        number,
        id,
        attributes,
    }
}

fn proposal(number: u8, spi: [u8; 4], transforms: Vec<Transform>) -> Proposal {
    Proposal {
        number,
        protocol: PROTO_ESP,
        spi: spi.to_vec(),
        transforms,
    }
}

/// The offered suite `t` names, without PFS and in UDP-encapsulated transport mode.
fn suite(t: &Transform) -> Option<Cipher> {
    let same = |cipher: &Cipher| {
        let ours = transform(0, *cipher, Duration::ZERO);
        ours.id == t.id
            && [attribute::KEY_LENGTH, attribute::AUTHENTICATION]
                .iter()
                .all(|a| ours.get(*a) == t.get(*a))
    };
    let plain = t.get(attribute::ENCAPSULATION) == Some(ENCAPSULATION)
        && t.attributes.iter().all(|(k, _)| *k != attribute::GROUP);
    SUITES.into_iter().find(|c| plain && same(c))
}

/// What the peer's SA payload settles: its SPI, the suite and the lifetime.
struct Selected {
    number: u8,
    /// As the peer sent it.
    transform: Transform,
    spi: [u8; 4],
    cipher: Cipher,
    lifetime: Duration,
}

/// The first usable transform of the first ESP proposal that has one. An answer (`only`)
/// must consist of just that.
fn select(body: &[u8], only: bool, longest: Duration) -> Option<Selected> {
    let proposals = wire::decode_sa(body).ok()?;
    if only && (proposals.len() != 1 || proposals[0].transforms.len() != 1) {
        return None;
    }
    // Proposals that share a number are one bundle (ESP with AH, say); never accept half.
    let alone = |p: &&Proposal| proposals.iter().filter(|q| q.number == p.number).count() == 1;
    proposals
        .iter()
        .filter(|p| p.protocol == PROTO_ESP)
        .filter(alone)
        .find_map(|p| {
            let spi: [u8; 4] = p.spi.as_slice().try_into().ok()?;
            if u32::from_be_bytes(spi) <= 255 {
                return None;
            }
            let (t, cipher) = p.transforms.iter().find_map(|t| Some((t, suite(t)?)))?;
            let lifetime = t.seconds(attribute::LIFE_TYPE).map(Duration::from_secs);
            Some(Selected {
                number: p.number,
                transform: t.clone(),
                spi,
                cipher,
                lifetime: lifetime.map_or(longest, |l| l.min(longest)),
            })
        })
}

/// The payloads one side adds to its SA payload: nonce, both identities and the addresses
/// the translators hide, all initiator first.
fn payloads(sa: Vec<u8>, nonce: &[u8], [ci, cr]: [Vec<u8>; 2], oa: [Ipv4Addr; 2]) -> Vec<Raw> {
    vec![
        Raw::new(payload::SA, sa),
        Raw::new(payload::NONCE, nonce),
        Raw::new(payload::ID, ci),
        Raw::new(payload::ID, cr),
        original_address(&oa[0]),
        original_address(&oa[1]),
    ]
}

/// KEYMAT of one direction (RFC 2409 §5.5): encryption key, then integrity key. The SPI is
/// the receiver's.
fn keymat(sa: &IsakmpSa, cipher: Cipher, spi: [u8; 4], nonces: &[u8]) -> (Secret, Secret) {
    let seed = [&[PROTO_ESP][..], &spi, nonces].concat();
    let len = cipher.encr_len() + cipher.integ_len();
    let mut out = Zeroizing::new(Vec::with_capacity(len + 64));
    let mut block: Secret = Zeroizing::new(Vec::new());
    while out.len() < len {
        let input = Zeroizing::new([&block[..], &seed].concat());
        block = sa.prf.prf(&sa.skeyid_d, &input);
        out.extend_from_slice(&block);
    }
    let (encr, rest) = out.split_at(cipher.encr_len());
    let integ = &rest[..cipher.integ_len()];
    (
        Zeroizing::new(encr.to_vec()),
        Zeroizing::new(integ.to_vec()),
    )
}

/// The SA pair, whose `_i` keys protect what the quick mode's initiator sends.
fn child(
    sa: &IsakmpSa,
    cipher: Cipher,
    role: Role,
    (inbound_spi, outbound_spi): ([u8; 4], [u8; 4]),
    nonces: &[u8],
) -> ChildSa {
    let (inbound, outbound) = (
        keymat(sa, cipher, inbound_spi, nonces),
        keymat(sa, cipher, outbound_spi, nonces),
    );
    let (i, r) = match role {
        Role::Initiator => (outbound, inbound),
        Role::Responder => (inbound, outbound),
    };
    ChildSa {
        inbound_spi,
        outbound_spi,
        cipher,
        keys: ChildKeys {
            encr_i: i.0,
            integ_i: i.1,
            encr_r: r.0,
            integ_r: r.1,
        },
        role,
    }
}

/// An agreed SA pair and when it expires.
pub(super) struct Agreement {
    pub(super) child: ChildSa,
    pub(super) lifetime: Duration,
}

/// Our quick mode, waiting for the gateway's answer.
pub(super) struct Offer {
    pub(super) message_id: u32,
    pub(super) spi: [u8; 4],
    flow: Flow,
    lifetime: Duration,
    nonce: [u8; NONCE_LEN],
    iv: Iv,
    request: Vec<u8>,
}

/// What a message on our quick mode means.
pub(super) enum Answer {
    /// Not authentic, and why; keep waiting.
    Ignore(&'static str),
    /// The agreement and the final message, to send once and again for a repeated answer.
    Done(Box<Agreement>, Vec<u8>),
    /// The gateway authentically answered something we cannot use.
    Refused(String),
}

impl Offer {
    pub(super) fn new(
        sa: &IsakmpSa,
        flow: Flow,
        lifetime: Duration,
        rng: &dyn SecureRandom,
    ) -> Result<Self, VpnError> {
        let message_id = phase1::message_id(rng)?;
        let spi = inbound_spi(rng)?;
        let nonce = random::<NONCE_LEN>(rng)?;
        let transforms = (1..)
            .zip(SUITES)
            .map(|(n, cipher)| transform(n, cipher, lifetime))
            .collect();
        let offered = payloads(
            wire::encode_sa(&proposal(1, spi, transforms)),
            &nonce,
            [id_body(flow.local), id_body(flow.remote)],
            [*flow.local.ip(), *flow.remote.ip()],
        );
        let prefix = message_id.to_be_bytes();
        let (request, iv) = sa.seal(
            exchange::QUICK,
            message_id,
            &sa.iv(message_id),
            &[&prefix],
            &offered,
        );
        Ok(Self {
            message_id,
            spi,
            flow,
            lifetime,
            nonce,
            iv,
            request,
        })
    }

    pub(super) fn request(&self) -> &[u8] {
        &self.request
    }

    /// The IV and nonce the gateway's answer is protected with.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn expectation(&self) -> (&Iv, &[u8]) {
        (&self.iv, &self.nonce)
    }

    /// Reads a message of this message id.
    pub(super) fn on_message(&self, sa: &IsakmpSa, first: u8, body: &[u8]) -> Answer {
        let id = self.message_id.to_be_bytes();
        let Ok(opened) = sa.open(first, body, &self.iv) else {
            return Answer::Ignore("gateway's answer cannot be decrypted");
        };
        if !opened.verify(sa, &[&id, &self.nonce]) {
            return Answer::Ignore("gateway's answer does not match its authentication hash");
        }
        let p = &opened.payloads;
        let (Some(body), Some(nr)) = (
            wire::only(p, payload::SA),
            wire::only(p, payload::NONCE).filter(|n| (8..=256).contains(&n.len())),
        ) else {
            return Answer::Refused("quick mode answer lacks SA or nonce".into());
        };
        let Some(selected) = select(body, true, self.lifetime) else {
            return Answer::Refused("gateway selected no offered ESP proposal".into());
        };
        if selected.spi == self.spi {
            // KEYMAT differs between the directions only by the SPI (RFC 2409 §5.5).
            return Answer::Refused("gateway chose our own SPI for its side".into());
        }
        if wire::all(p, payload::KE).next().is_some() {
            return Answer::Refused("gateway wants a key exchange nobody offered".into());
        }
        let ids: Vec<&[u8]> = wire::all(p, payload::ID).collect();
        let flow = &self.flow;
        if !matches!(ids[..], [ci, cr]
            if names(ci, flow.local, flow.nat.local) && names(cr, flow.remote, flow.nat.peer))
        {
            return Answer::Refused("gateway changed the protected UDP flow".into());
        }
        let nonces = [&self.nonce[..], nr].concat();
        let lifetime = phase1::responder_lifetime(p, PROTO_ESP, attribute::LIFE_TYPE)
            .map_or(selected.lifetime, |l| l.min(selected.lifetime));
        // HASH(3) has a zero byte before the message id and no payloads.
        let (last, _) = sa.seal(
            exchange::QUICK,
            self.message_id,
            &opened.next_iv,
            &[&[0], &id, &nonces],
            &[],
        );
        let spis = (self.spi, selected.spi);
        Answer::Done(
            Box::new(Agreement {
                child: child(sa, selected.cipher, Role::Initiator, spis, &nonces),
                lifetime,
            }),
            last,
        )
    }
}

/// The gateway's quick mode, answered and waiting for its confirmation.
pub(super) struct Accepted {
    pub(super) message_id: u32,
    pub(super) agreement: Agreement,
    /// Our answer, sent again for a repeated request.
    pub(super) reply: Vec<u8>,
    nonces: Vec<u8>,
    iv: Iv,
}

impl Accepted {
    /// Answers an authentic request for the flow we have. `Err` holds the notify payload to
    /// send instead; `None` means the message is not authentic.
    pub(super) fn new(
        sa: &IsakmpSa,
        flow: Flow,
        message_id: u32,
        (first, body): (u8, &[u8]),
        rng: &dyn SecureRandom,
    ) -> Result<Option<Result<Self, Raw>>, VpnError> {
        let id = message_id.to_be_bytes();
        let Ok(opened) = sa.open(first, body, &sa.iv(message_id)) else {
            return Ok(None);
        };
        if !opened.verify(sa, &[&id]) {
            return Ok(None);
        }
        let p = &opened.payloads;
        let ids: Vec<&[u8]> = wire::all(p, payload::ID).collect();
        // The gateway is the initiator here, so its end comes first.
        let same_flow = matches!(ids[..], [ci, cr]
            if names(ci, flow.remote, flow.nat.peer) && names(cr, flow.local, flow.nat.local));
        let nonce = wire::only(p, payload::NONCE).filter(|n| (8..=256).contains(&n.len()));
        let selected = wire::only(p, payload::SA)
            .filter(|_| same_flow && wire::all(p, payload::KE).next().is_none())
            .and_then(|body| select(body, false, Lifetimes::default().esp));
        let (Some(ni), Some(selected)) = (nonce, selected) else {
            tracing::debug!("gateway quick mode offers no SA for our flow; refused");
            let refusal = phase1::encode_notify(PROTO_ESP, &[], notify::NO_PROPOSAL_CHOSEN, &[]);
            return Ok(Some(Err(refusal)));
        };
        // KEYMAT differs between the directions only by the SPI (RFC 2409 §5.5).
        let spi = loop {
            let spi = inbound_spi(rng)?;
            if spi != selected.spi {
                break spi;
            }
        };
        let nr = random::<NONCE_LEN>(rng)?;
        // The transform goes back unchanged (RFC 2408 §4.2); we just renew it sooner.
        let answer = payloads(
            wire::encode_sa(&proposal(selected.number, spi, vec![selected.transform])),
            &nr,
            [ids[0].to_vec(), ids[1].to_vec()],
            [*flow.remote.ip(), *flow.local.ip()],
        );
        let (reply, iv) = sa.seal(
            exchange::QUICK,
            message_id,
            &opened.next_iv,
            &[&id, ni],
            &answer,
        );
        let nonces = [ni, &nr].concat();
        Ok(Some(Ok(Self {
            message_id,
            agreement: Agreement {
                child: child(
                    sa,
                    selected.cipher,
                    Role::Responder,
                    (spi, selected.spi),
                    &nonces,
                ),
                lifetime: selected.lifetime,
            },
            reply,
            nonces,
            iv,
        })))
    }

    /// Whether a message is the gateway's confirmation, HASH(3).
    pub(super) fn confirmed_by(&self, sa: &IsakmpSa, first: u8, body: &[u8]) -> bool {
        let id = self.message_id.to_be_bytes();
        sa.open(first, body, &self.iv)
            .is_ok_and(|o| o.verify(sa, &[&[0], &id, &self.nonces]))
    }
}

/// The error an authenticated INFORMATIONAL message reports, if any.
pub(super) fn refusal(payloads: &[Raw]) -> Option<String> {
    wire::all(payloads, payload::NOTIFY)
        .filter_map(phase1::decode_notify)
        .find(|(_, kind, _)| *kind < notify::FIRST_STATUS)
        .map(|(_, kind, _)| notify_name(kind))
}

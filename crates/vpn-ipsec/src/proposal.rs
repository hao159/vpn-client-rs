//! The fixed proposals this client offers (ADR 0007) and the check of the responder's
//! choice.
//!
//! IKE: `aes256gcm16-aes128gcm16-prfsha256-prfsha384-prfsha512-ecp256-x25519-ecp384`.
//! ESP: `aes256gcm16-aes128gcm16`, no extended sequence numbers. ring has no
//! AES-192-GCM and no ECP-521, so neither is offered.
//!
//! With `fortigate_compat` a second proposal follows each of these, for gateways whose
//! policy has no AES-GCM: `aes256-aes128` with `sha256-sha384-sha512` integrity, and the
//! same PRFs and groups. Proposal 1 is the GCM one either way, so a gateway that can
//! choose GCM does; without the opt-in the offer is exactly proposal 1.
//!
//! When the gateway starts a rekey the roles turn: it offers and we choose
//! ([`select_child_rekey`], [`select_ike_rekey`]). We accept only what our own offer
//! held, prefer the algorithms in use, and keep the PRF of the IKE SA. When we start one
//! ([`child_rekey_offer`], [`ike_rekey_offer`]) we offer only the algorithms in use and
//! check the gateway's choice against that offer.

use crate::cbc_hmac::{ENCR_AES_CBC, Integ};
use crate::keys::{DhGroup, GCM_SALT_LEN, Prf};
use crate::wire::{Proposal, Transform, protocol, transform_type};

/// `ENCR_AES_GCM_16` (RFC 5282).
pub(crate) const ENCR_AES_GCM_16: u16 = 20;
/// ESN transform id for "no extended sequence numbers".
pub(crate) const ESN_NONE: u16 = 0;
/// AES-GCM key sizes offered, in bits, in order of preference.
const GCM_KEY_BITS: [u16; 2] = [256, 128];
/// AES-CBC key sizes offered with `fortigate_compat`, in bits, in order of preference.
const CBC_KEY_BITS: [u16; 2] = [256, 128];
/// The number of the GCM proposal.
const GCM_PROPOSAL: u8 = 1;
/// The number of the AES-CBC/HMAC proposal, offered only with `fortigate_compat`.
const CBC_PROPOSAL: u8 = 2;
/// PRFs offered, in order of preference.
const PRFS: [Prf; 3] = [Prf::HmacSha256, Prf::HmacSha384, Prf::HmacSha512];
/// KE groups offered, in order of preference; the first is the one the initial KE uses.
pub(crate) const GROUPS: [DhGroup; 3] = [DhGroup::Ecp256, DhGroup::Curve25519, DhGroup::Ecp384];

/// Why the responder's SA payload is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ProposalError {
    /// The SA payload does not hold exactly one proposal.
    #[error("expected one proposal, got {0}")]
    ProposalCount(usize),
    /// The proposal is for another protocol or has the wrong number.
    #[error("unexpected protocol {protocol} or proposal number {number}")]
    WrongProposal {
        /// Protocol id received.
        protocol: u8,
        /// Proposal number received.
        number: u8,
    },
    /// The SPI has the wrong size.
    #[error("SPI of {0} bytes")]
    SpiSize(usize),
    /// An ESP SPI in the reserved range 0..=255 (RFC 4303 §2.1), or an IKE SPI of zero.
    #[error("reserved SPI {0}")]
    ReservedSpi(u32),
    /// A transform type appears more than once, or a required one is missing.
    #[error("transform type {0} missing or repeated")]
    TransformCount(u8),
    /// A transform that was not offered.
    #[error("transform {kind}/{id} was not offered")]
    NotOffered {
        /// Transform type.
        kind: u8,
        /// Transform id.
        id: u16,
    },
}

/// The protection the responder selected for an SA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cipher {
    /// AES-GCM-16 with a `key_len`-byte key (16 or 32).
    Gcm {
        /// Key length in bytes.
        key_len: usize,
    },
    /// AES-CBC with a `key_len`-byte key (16 or 32) and HMAC-SHA2 integrity.
    Cbc {
        /// Key length in bytes.
        key_len: usize,
        /// The integrity transform.
        integ: Integ,
    },
}

impl Cipher {
    /// Encryption key material per direction: the key, and for GCM its salt.
    pub(crate) fn encr_len(self) -> usize {
        match self {
            Cipher::Gcm { key_len } => key_len + GCM_SALT_LEN,
            Cipher::Cbc { key_len, .. } => key_len,
        }
    }

    /// Integrity key length per direction; GCM has none.
    pub(crate) fn integ_len(self) -> usize {
        match self {
            Cipher::Gcm { .. } => 0,
            Cipher::Cbc { integ, .. } => integ.key_len(),
        }
    }
}

/// The IKE SA algorithms the responder selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IkeSuite {
    /// Encryption and integrity.
    pub(crate) cipher: Cipher,
    /// PRF.
    pub(crate) prf: Prf,
    /// KE group.
    pub(crate) group: DhGroup,
}

/// The ESP SA the responder selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EspSuite {
    /// Encryption and integrity.
    pub(crate) cipher: Cipher,
    /// The responder's inbound SPI: the SPI our outbound ESP packets carry.
    pub(crate) peer_spi: [u8; 4],
}

fn gcm(bits: u16) -> Transform {
    Transform {
        kind: transform_type::ENCR,
        id: ENCR_AES_GCM_16,
        key_len: Some(bits),
    }
}

fn cbc(bits: u16) -> Transform {
    Transform {
        kind: transform_type::ENCR,
        id: ENCR_AES_CBC,
        key_len: Some(bits),
    }
}

fn plain(kind: u8, id: u16) -> Transform {
    Transform {
        kind,
        id,
        key_len: None,
    }
}

fn integs() -> impl Iterator<Item = Transform> {
    Integ::ALL
        .into_iter()
        .map(|i| plain(transform_type::INTEG, i.transform_id()))
}

/// Our IKE proposals for `IKE_SA_INIT`: GCM, then AES-CBC/HMAC with `compat`.
pub(crate) fn ike_offer(compat: bool) -> Vec<Proposal> {
    let tail = || {
        PRFS.iter()
            .map(|p| plain(transform_type::PRF, p.transform_id()))
            .chain(GROUPS.iter().map(|g| plain(transform_type::KE, g.id())))
    };
    let mut offer = vec![Proposal {
        number: GCM_PROPOSAL,
        protocol: protocol::IKE,
        spi: Vec::new(),
        transforms: GCM_KEY_BITS.iter().map(|b| gcm(*b)).chain(tail()).collect(),
    }];
    if compat {
        offer.push(Proposal {
            number: CBC_PROPOSAL,
            protocol: protocol::IKE,
            spi: Vec::new(),
            transforms: CBC_KEY_BITS
                .iter()
                .map(|b| cbc(*b))
                .chain(integs())
                .chain(tail())
                .collect(),
        });
    }
    offer
}

/// Our ESP proposals for `IKE_AUTH`, carrying our inbound SPI: GCM, then AES-CBC/HMAC
/// with `compat`.
pub(crate) fn esp_offer(our_spi: [u8; 4], compat: bool) -> Vec<Proposal> {
    let esn = plain(transform_type::ESN, ESN_NONE);
    let mut offer = vec![Proposal {
        number: GCM_PROPOSAL,
        protocol: protocol::ESP,
        spi: our_spi.to_vec(),
        transforms: GCM_KEY_BITS.iter().map(|b| gcm(*b)).chain([esn]).collect(),
    }];
    if compat {
        offer.push(Proposal {
            number: CBC_PROPOSAL,
            protocol: protocol::ESP,
            spi: our_spi.to_vec(),
            transforms: CBC_KEY_BITS
                .iter()
                .map(|b| cbc(*b))
                .chain(integs())
                .chain([esn])
                .collect(),
        });
    }
    offer
}

/// The single proposal of a responder SA payload, checked against protocol, number (2
/// only with `compat`) and SPI size.
fn single(
    sa: &[Proposal],
    proto: u8,
    spi_len: usize,
    compat: bool,
) -> Result<&Proposal, ProposalError> {
    let [p] = sa else {
        return Err(ProposalError::ProposalCount(sa.len()));
    };
    let numbered = p.number == GCM_PROPOSAL || (compat && p.number == CBC_PROPOSAL);
    if p.protocol != proto || !numbered {
        return Err(ProposalError::WrongProposal {
            protocol: p.protocol,
            number: p.number,
        });
    }
    if p.spi.len() != spi_len {
        return Err(ProposalError::SpiSize(p.spi.len()));
    }
    Ok(p)
}

/// The one transform of `kind` in a proposal; `None` if absent; an error if repeated.
fn one_of(p: &Proposal, kind: u8) -> Result<Option<Transform>, ProposalError> {
    let mut found = p.transforms.iter().filter(|t| t.kind == kind);
    let first = found.next().copied();
    if found.next().is_some() {
        return Err(ProposalError::TransformCount(kind));
    }
    Ok(first)
}

fn required(p: &Proposal, kind: u8) -> Result<Transform, ProposalError> {
    one_of(p, kind)?.ok_or(ProposalError::TransformCount(kind))
}

/// The encryption (and for proposal 2, integrity) the responder chose in `p`. Each
/// proposal admits only its own transforms: GCM has no integrity transform, CBC exactly
/// one.
fn cipher(p: &Proposal) -> Result<Cipher, ProposalError> {
    let t = required(p, transform_type::ENCR)?;
    let not_offered = |t: Transform| ProposalError::NotOffered {
        kind: t.kind,
        id: t.id,
    };
    let integ = one_of(p, transform_type::INTEG)?;
    match (p.number, t.id, t.key_len) {
        (GCM_PROPOSAL, ENCR_AES_GCM_16, Some(bits)) if GCM_KEY_BITS.contains(&bits) => {
            match integ {
                Some(i) => Err(not_offered(i)),
                None => Ok(Cipher::Gcm {
                    key_len: usize::from(bits) / 8,
                }),
            }
        }
        (CBC_PROPOSAL, ENCR_AES_CBC, Some(bits)) if CBC_KEY_BITS.contains(&bits) => {
            let i = integ.ok_or(ProposalError::TransformCount(transform_type::INTEG))?;
            let integ = Integ::from_transform_id(i.id)
                .filter(|_| i.key_len.is_none())
                .ok_or(not_offered(i))?;
            Ok(Cipher::Cbc {
                key_len: usize::from(bits) / 8,
                integ,
            })
        }
        _ => Err(not_offered(t)),
    }
}

/// Rejects transform types outside `allowed`.
fn only_types(p: &Proposal, allowed: &[u8]) -> Result<(), ProposalError> {
    match p.transforms.iter().find(|t| !allowed.contains(&t.kind)) {
        Some(t) => Err(ProposalError::NotOffered {
            kind: t.kind,
            id: t.id,
        }),
        None => Ok(()),
    }
}

/// Checks the responder's IKE SA payload: one proposal, one transform per type, each
/// from that proposal of our offer (`compat` says whether proposal 2 was offered), and
/// no ESN transform.
pub(crate) fn select_ike(sa: &[Proposal], compat: bool) -> Result<IkeSuite, ProposalError> {
    let p = single(sa, protocol::IKE, 0, compat)?;
    only_types(
        p,
        &[
            transform_type::ENCR,
            transform_type::INTEG,
            transform_type::PRF,
            transform_type::KE,
        ],
    )?;
    let cipher = cipher(p)?;
    let prf_t = required(p, transform_type::PRF)?;
    let prf = Prf::from_transform_id(prf_t.id)
        .filter(|p| PRFS.contains(p))
        .ok_or(ProposalError::NotOffered {
            kind: prf_t.kind,
            id: prf_t.id,
        })?;
    let ke_t = required(p, transform_type::KE)?;
    let group = DhGroup::from_id(ke_t.id)
        .filter(|g| GROUPS.contains(g))
        .ok_or(ProposalError::NotOffered {
            kind: ke_t.kind,
            id: ke_t.id,
        })?;
    if let Some(t) = [prf_t, ke_t].into_iter().find(|t| t.key_len.is_some()) {
        return Err(ProposalError::NotOffered {
            kind: t.kind,
            id: t.id,
        });
    }
    Ok(IkeSuite { cipher, prf, group })
}

/// Checks the responder's ESP SA payload: one proposal with a 4-byte SPI, the
/// encryption (and integrity) of that proposal of our offer, and exactly one ESN
/// transform, `NO_ESN`.
pub(crate) fn select_esp(sa: &[Proposal], compat: bool) -> Result<EspSuite, ProposalError> {
    let p = single(sa, protocol::ESP, 4, compat)?;
    only_types(
        p,
        &[
            transform_type::ENCR,
            transform_type::INTEG,
            transform_type::ESN,
        ],
    )?;
    let cipher = cipher(p)?;
    let esn = required(p, transform_type::ESN)?;
    if esn.id != ESN_NONE || esn.key_len.is_some() {
        return Err(ProposalError::NotOffered {
            kind: esn.kind,
            id: esn.id,
        });
    }
    let mut peer_spi = [0u8; 4];
    peer_spi.copy_from_slice(&p.spi);
    if !usable_esp_spi(peer_spi) {
        return Err(ProposalError::ReservedSpi(u32::from_be_bytes(peer_spi)));
    }
    Ok(EspSuite { cipher, peer_spi })
}

/// An ESP SPI outside the reserved range 0..=255 (RFC 4303 §2.1); 0 would also read as
/// the non-ESP marker on port 4500.
fn usable_esp_spi(spi: [u8; 4]) -> bool {
    u32::from_be_bytes(spi) > 255
}

/// Why no proposal of a gateway's rekey request is acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RekeyRefusal {
    /// Nothing we offered ourselves: answer `NO_PROPOSAL_CHOSEN`.
    NoProposal,
    /// A proposal is acceptable with a key exchange in this group, but the request's KE
    /// payload is for another: answer `INVALID_KE_PAYLOAD` naming it.
    InvalidKe(DhGroup),
}

/// The ESP proposal chosen from a gateway's CHILD SA rekey request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChildChoice {
    /// Number of the chosen proposal, echoed in the reply.
    pub(crate) number: u8,
    /// Encryption and integrity.
    pub(crate) cipher: Cipher,
    /// The gateway's inbound SPI for the new SA: the SPI our outbound packets carry.
    pub(crate) peer_spi: [u8; 4],
    /// The key exchange group, or `None` without PFS.
    pub(crate) group: Option<DhGroup>,
}

impl ChildChoice {
    /// The reply's single proposal, carrying our new inbound SPI.
    pub(crate) fn reply(&self, our_spi: [u8; 4]) -> Proposal {
        let mut transforms = cipher_transforms(self.cipher);
        transforms.extend(self.group.map(|g| plain(transform_type::KE, g.id())));
        transforms.push(plain(transform_type::ESN, ESN_NONE));
        Proposal {
            number: self.number,
            protocol: protocol::ESP,
            spi: our_spi.to_vec(),
            transforms,
        }
    }
}

/// The IKE proposal chosen from a gateway's IKE SA rekey request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IkeChoice {
    /// Number of the chosen proposal, echoed in the reply.
    pub(crate) number: u8,
    /// The new IKE SA's algorithms.
    pub(crate) suite: IkeSuite,
    /// The gateway's SPI for the new IKE SA, whose initiator it is.
    pub(crate) peer_spi: [u8; 8],
}

impl IkeChoice {
    /// The reply's single proposal, carrying our SPI for the new IKE SA.
    pub(crate) fn reply(&self, our_spi: [u8; 8]) -> Proposal {
        let mut transforms = cipher_transforms(self.suite.cipher);
        transforms.push(plain(transform_type::PRF, self.suite.prf.transform_id()));
        transforms.push(plain(transform_type::KE, self.suite.group.id()));
        Proposal {
            number: self.number,
            protocol: protocol::IKE,
            spi: our_spi.to_vec(),
            transforms,
        }
    }
}

/// The ENCR (and for AES-CBC the INTEG) transforms that name `cipher`.
pub(crate) fn cipher_transforms(cipher: Cipher) -> Vec<Transform> {
    let bits = |key_len: usize| u16::try_from(key_len * 8).expect("16 or 32 bytes");
    match cipher {
        Cipher::Gcm { key_len } => vec![gcm(bits(key_len))],
        Cipher::Cbc { key_len, integ } => vec![
            cbc(bits(key_len)),
            plain(transform_type::INTEG, integ.transform_id()),
        ],
    }
}

/// The ciphers of our own offer that proposal `p` allows, in its order: AES-GCM when it
/// lists no integrity other than NONE, AES-CBC (only with `compat`) with each HMAC it
/// lists.
fn offered_ciphers(p: &Proposal, compat: bool) -> Vec<Cipher> {
    let integs: Vec<&Transform> = p
        .transforms
        .iter()
        .filter(|t| t.kind == transform_type::INTEG)
        .collect();
    let mut out = Vec::new();
    for t in p
        .transforms
        .iter()
        .filter(|t| t.kind == transform_type::ENCR)
    {
        let Some(bits) = t.key_len else { continue };
        let key_len = usize::from(bits) / 8;
        if t.id == ENCR_AES_GCM_16
            && GCM_KEY_BITS.contains(&bits)
            && integs.iter().all(|i| i.id == 0)
        {
            out.push(Cipher::Gcm { key_len });
        } else if compat && t.id == ENCR_AES_CBC && CBC_KEY_BITS.contains(&bits) {
            out.extend(integs.iter().filter_map(|i| {
                let integ = Integ::from_transform_id(i.id).filter(|_| i.key_len.is_none())?;
                Some(Cipher::Cbc { key_len, integ })
            }));
        }
    }
    out
}

/// The cipher to choose from `p`: the one in use if `p` allows it, else the first.
fn pick_cipher(p: &Proposal, current: Cipher, compat: bool) -> Option<Cipher> {
    let ciphers = offered_ciphers(p, compat);
    if ciphers.contains(&current) {
        return Some(current);
    }
    ciphers.first().copied()
}

/// What a proposal's KE transforms allow, given the group of the request's KE payload.
enum KeFit {
    /// The request's group, which we support.
    Group(DhGroup),
    /// No key exchange: no KE transform, or NONE among them.
    NoKe,
    /// Only with a group we support but the request did not use.
    Other(DhGroup),
    /// Nothing we support.
    Unsupported,
}

fn ke_fit(p: &Proposal, ke: Option<u16>) -> KeFit {
    let groups: Vec<u16> = p
        .transforms
        .iter()
        .filter(|t| t.kind == transform_type::KE && t.key_len.is_none())
        .map(|t| t.id)
        .collect();
    let supported = |id: u16| DhGroup::from_id(id).filter(|g| GROUPS.contains(g));
    if let Some(g) = ke.filter(|id| groups.contains(id)).and_then(supported) {
        return KeFit::Group(g);
    }
    let listed = p.transforms.iter().any(|t| t.kind == transform_type::KE);
    if !listed || groups.contains(&0) {
        return KeFit::NoKe;
    }
    match groups.iter().find_map(|id| supported(*id)) {
        Some(g) => KeFit::Other(g),
        None => KeFit::Unsupported,
    }
}

/// Chooses from the ESP proposals of a gateway's CHILD SA rekey request, in the gateway's
/// order: a cipher of our offer (the one in use first), no extended sequence numbers, and
/// a key exchange in the group of the request's KE payload (`ke`), or none. A proposal
/// that needs another group we support makes the answer `INVALID_KE_PAYLOAD` when nothing
/// else fits. RFC 7296 §1.3, §3.3.6.
pub(crate) fn select_child_rekey(
    offer: &[Proposal],
    current: Cipher,
    compat: bool,
    ke: Option<u16>,
) -> Result<ChildChoice, RekeyRefusal> {
    let mut other_group = None;
    for p in offer {
        let shape = p.protocol == protocol::ESP
            && <[u8; 4]>::try_from(p.spi.as_slice()).is_ok_and(usable_esp_spi)
            && only_types(
                p,
                &[
                    transform_type::ENCR,
                    transform_type::INTEG,
                    transform_type::KE,
                    transform_type::ESN,
                ],
            )
            .is_ok()
            && p.transforms
                .iter()
                .any(|t| t.kind == transform_type::ESN && t.id == ESN_NONE && t.key_len.is_none());
        let Some(cipher) = pick_cipher(p, current, compat).filter(|_| shape) else {
            continue;
        };
        let group = match ke_fit(p, ke) {
            KeFit::Group(g) => Some(g),
            KeFit::NoKe => None,
            KeFit::Other(g) => {
                other_group.get_or_insert(g);
                continue;
            }
            KeFit::Unsupported => continue,
        };
        let mut peer_spi = [0u8; 4];
        peer_spi.copy_from_slice(&p.spi);
        return Ok(ChildChoice {
            number: p.number,
            cipher,
            peer_spi,
            group,
        });
    }
    Err(other_group.map_or(RekeyRefusal::NoProposal, RekeyRefusal::InvalidKe))
}

/// Chooses from the IKE proposals of a gateway's IKE SA rekey request, in the gateway's
/// order: a cipher of our offer (the one in use first), the PRF in use (strongSwan derives
/// the new keys with the old PRF, so another would not interoperate), and the key
/// exchange an IKE rekey requires, in the group of the request's KE payload (`ke`).
/// RFC 7296 §1.3.2, §2.18.
pub(crate) fn select_ike_rekey(
    offer: &[Proposal],
    current: IkeSuite,
    compat: bool,
    ke: u16,
) -> Result<IkeChoice, RekeyRefusal> {
    let mut other_group = None;
    for p in offer {
        let shape = p.protocol == protocol::IKE
            && p.spi.len() == 8
            && p.spi.iter().any(|b| *b != 0)
            && only_types(
                p,
                &[
                    transform_type::ENCR,
                    transform_type::INTEG,
                    transform_type::PRF,
                    transform_type::KE,
                ],
            )
            .is_ok()
            && p.transforms.iter().any(|t| {
                t.kind == transform_type::PRF
                    && t.id == current.prf.transform_id()
                    && t.key_len.is_none()
            });
        let Some(cipher) = pick_cipher(p, current.cipher, compat).filter(|_| shape) else {
            continue;
        };
        let group = match ke_fit(p, Some(ke)) {
            KeFit::Group(g) => g,
            KeFit::Other(g) => {
                other_group.get_or_insert(g);
                continue;
            }
            KeFit::NoKe | KeFit::Unsupported => continue,
        };
        let mut peer_spi = [0u8; 8];
        peer_spi.copy_from_slice(&p.spi);
        return Ok(IkeChoice {
            number: p.number,
            suite: IkeSuite {
                cipher,
                prf: current.prf,
                group,
            },
            peer_spi,
        });
    }
    Err(other_group.map_or(RekeyRefusal::NoProposal, RekeyRefusal::InvalidKe))
}

/// Our CHILD SA rekey offer, carrying our new inbound SPI: proposal 1 is `cipher` with a
/// key exchange, proposal 2 the same cipher without one. A gateway that wants PFS takes
/// the first, one without a group in its policy the second (strongSwan treats the group
/// of an ESP proposal as optional), so one request suits both.
///
/// Proposal 1 lists `group`, the group of our KEi, first and then every other group we
/// support. A gateway whose PFS policy names another of them then answers
/// `INVALID_KE_PAYLOAD` with that group and the request is sent again in it (RFC 7296
/// §1.3.1); offering `group` alone would draw `NO_PROPOSAL_CHOSEN`, and the CHILD SA
/// could never be rekeyed.
pub(crate) fn child_rekey_offer(our_spi: [u8; 4], cipher: Cipher, group: DhGroup) -> Vec<Proposal> {
    let esn = plain(transform_type::ESN, ESN_NONE);
    let mut with_ke = cipher_transforms(cipher);
    let others = GROUPS.into_iter().filter(|g| *g != group);
    with_ke.extend(
        std::iter::once(group)
            .chain(others)
            .map(|g| plain(transform_type::KE, g.id())),
    );
    with_ke.push(esn);
    let mut without = cipher_transforms(cipher);
    without.push(esn);
    vec![
        Proposal {
            number: 1,
            protocol: protocol::ESP,
            spi: our_spi.to_vec(),
            transforms: with_ke,
        },
        Proposal {
            number: 2,
            protocol: protocol::ESP,
            spi: our_spi.to_vec(),
            transforms: without,
        },
    ]
}

/// Our IKE SA rekey offer, carrying our SPI of the new SA: the algorithms of `suite`,
/// which keep the cipher and PRF of the IKE SA in use (RFC 7296 §2.8, §2.18).
pub(crate) fn ike_rekey_offer(our_spi: [u8; 8], suite: IkeSuite) -> Vec<Proposal> {
    let mut transforms = cipher_transforms(suite.cipher);
    transforms.push(plain(transform_type::PRF, suite.prf.transform_id()));
    transforms.push(plain(transform_type::KE, suite.group.id()));
    vec![Proposal {
        number: 1,
        protocol: protocol::IKE,
        spi: our_spi.to_vec(),
        transforms,
    }]
}

/// Checks that `p` names exactly the ENCR (and for AES-CBC the INTEG) transform of
/// `cipher`.
fn names_cipher(p: &Proposal, cipher: Cipher) -> Result<(), ProposalError> {
    let expected = cipher_transforms(cipher);
    for kind in [transform_type::ENCR, transform_type::INTEG] {
        let got = one_of(p, kind)?;
        let want = expected.iter().find(|t| t.kind == kind).copied();
        match got {
            _ if got == want => {}
            Some(t) => return Err(ProposalError::NotOffered { kind, id: t.id }),
            None => return Err(ProposalError::TransformCount(kind)),
        }
    }
    Ok(())
}

/// Checks the gateway's answer to [`child_rekey_offer`]: one ESP proposal, numbered 1 or 2,
/// with a usable SPI, our cipher, no extended sequence numbers, and either our group or
/// no key exchange. A gateway may take proposal 1 without its group, as strongSwan does
/// when its policy has none; the new SA then has no PFS.
pub(crate) fn select_child_rekey_reply(
    sa: &[Proposal],
    cipher: Cipher,
    group: DhGroup,
) -> Result<ChildChoice, ProposalError> {
    let p = single(sa, protocol::ESP, 4, true)?;
    only_types(
        p,
        &[
            transform_type::ENCR,
            transform_type::INTEG,
            transform_type::KE,
            transform_type::ESN,
        ],
    )?;
    names_cipher(p, cipher)?;
    let esn = required(p, transform_type::ESN)?;
    if esn.id != ESN_NONE || esn.key_len.is_some() {
        return Err(ProposalError::NotOffered {
            kind: esn.kind,
            id: esn.id,
        });
    }
    let chosen_group = match one_of(p, transform_type::KE)? {
        None => None,
        Some(t) if p.number == 1 && t.id == group.id() && t.key_len.is_none() => Some(group),
        Some(t) => {
            return Err(ProposalError::NotOffered {
                kind: t.kind,
                id: t.id,
            });
        }
    };
    let mut peer_spi = [0u8; 4];
    peer_spi.copy_from_slice(&p.spi);
    if !usable_esp_spi(peer_spi) {
        return Err(ProposalError::ReservedSpi(u32::from_be_bytes(peer_spi)));
    }
    Ok(ChildChoice {
        number: p.number,
        cipher,
        peer_spi,
        group: chosen_group,
    })
}

/// Checks the gateway's answer to [`ike_rekey_offer`]: one IKE proposal, number 1, with a
/// nonzero 8-byte SPI and exactly the transforms of `suite`. Returns the gateway's SPI of
/// the new IKE SA.
pub(crate) fn select_ike_rekey_reply(
    sa: &[Proposal],
    suite: IkeSuite,
) -> Result<[u8; 8], ProposalError> {
    let p = single(sa, protocol::IKE, 8, false)?;
    only_types(
        p,
        &[
            transform_type::ENCR,
            transform_type::INTEG,
            transform_type::PRF,
            transform_type::KE,
        ],
    )?;
    names_cipher(p, suite.cipher)?;
    for (kind, id) in [
        (transform_type::PRF, suite.prf.transform_id()),
        (transform_type::KE, suite.group.id()),
    ] {
        let t = required(p, kind)?;
        if t.id != id || t.key_len.is_some() {
            return Err(ProposalError::NotOffered { kind, id: t.id });
        }
    }
    let mut peer_spi = [0u8; 8];
    peer_spi.copy_from_slice(&p.spi);
    if peer_spi == [0; 8] {
        return Err(ProposalError::ReservedSpi(0));
    }
    Ok(peer_spi)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Payload, decode_payloads, encode_payloads};

    fn select_ike_m3(sa: &[Proposal]) -> Result<IkeSuite, ProposalError> {
        select_ike(sa, false)
    }

    fn select_esp_m3(sa: &[Proposal]) -> Result<EspSuite, ProposalError> {
        select_esp(sa, false)
    }

    fn ike_reply(transforms: Vec<Transform>) -> Vec<Proposal> {
        vec![Proposal {
            number: 1,
            protocol: protocol::IKE,
            spi: vec![],
            transforms,
        }]
    }

    fn esp_reply(transforms: Vec<Transform>) -> Vec<Proposal> {
        vec![Proposal {
            number: 1,
            protocol: protocol::ESP,
            spi: vec![0xc0, 1, 2, 3],
            transforms,
        }]
    }

    #[test]
    fn offers_match_the_adr_and_round_trip() {
        let [ike] = &ike_offer(false)[..] else {
            panic!("one proposal without compat")
        };
        let ike = ike.clone();
        let ids: Vec<(u8, u16, Option<u16>)> = ike
            .transforms
            .iter()
            .map(|t| (t.kind, t.id, t.key_len))
            .collect();
        assert_eq!(
            ids,
            vec![
                (1, 20, Some(256)),
                (1, 20, Some(128)),
                (2, 5, None),
                (2, 6, None),
                (2, 7, None),
                (4, 19, None),
                (4, 31, None),
                (4, 20, None)
            ]
        );
        let [esp] = &esp_offer([1, 2, 3, 4], false)[..] else {
            panic!("one proposal without compat")
        };
        let esp = esp.clone();
        assert_eq!(esp.spi, vec![1, 2, 3, 4]);
        assert_eq!(
            esp.transforms.last(),
            Some(&plain(transform_type::ESN, ESN_NONE))
        );
        let payloads = vec![Payload::Sa(vec![ike]), Payload::Sa(vec![esp])];
        let (first, buf) = encode_payloads(&payloads);
        assert_eq!(decode_payloads(first, &buf).unwrap(), payloads);
    }

    #[test]
    fn accepts_each_offered_ike_choice() {
        for bits in GCM_KEY_BITS {
            for prf in PRFS {
                for group in GROUPS {
                    let reply = ike_reply(vec![
                        gcm(bits),
                        plain(transform_type::PRF, prf.transform_id()),
                        plain(transform_type::KE, group.id()),
                    ]);
                    let suite = select_ike_m3(&reply).unwrap();
                    assert_eq!(
                        suite,
                        IkeSuite {
                            cipher: Cipher::Gcm {
                                key_len: usize::from(bits) / 8
                            },
                            prf,
                            group
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_bad_ike_replies() {
        let good = vec![
            gcm(256),
            plain(transform_type::PRF, 5),
            plain(transform_type::KE, 19),
        ];
        assert!(select_ike_m3(&ike_reply(good.clone())).is_ok());

        let mut two = ike_reply(good.clone());
        two.push(two[0].clone());
        assert_eq!(select_ike_m3(&two), Err(ProposalError::ProposalCount(2)));
        assert_eq!(select_ike_m3(&[]), Err(ProposalError::ProposalCount(0)));

        let mut esp_proto = ike_reply(good.clone());
        esp_proto[0].protocol = protocol::ESP;
        assert!(matches!(
            select_ike_m3(&esp_proto),
            Err(ProposalError::WrongProposal { .. })
        ));
        let mut spi = ike_reply(good.clone());
        spi[0].spi = vec![1; 8];
        assert_eq!(select_ike_m3(&spi), Err(ProposalError::SpiSize(8)));

        let cases: Vec<Vec<Transform>> = vec![
            // Missing KE, repeated PRF.
            vec![gcm(256), plain(transform_type::PRF, 5)],
            vec![
                gcm(256),
                plain(transform_type::PRF, 5),
                plain(transform_type::PRF, 6),
                plain(transform_type::KE, 19),
            ],
            // Not offered: AES-GCM-192, AES-CBC, PRF-HMAC-SHA1, MODP-2048, ECP-521.
            vec![
                gcm(192),
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 19),
            ],
            vec![
                Transform {
                    kind: 1,
                    id: 12,
                    key_len: Some(256),
                },
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 19),
            ],
            vec![
                gcm(256),
                plain(transform_type::PRF, 2),
                plain(transform_type::KE, 19),
            ],
            vec![
                gcm(256),
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 14),
            ],
            vec![
                gcm(256),
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 21),
            ],
            // AES-GCM without a key length; an integrity or ESN transform in IKE.
            vec![
                plain(transform_type::ENCR, 20),
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 19),
            ],
            vec![
                gcm(256),
                plain(transform_type::PRF, 5),
                plain(transform_type::INTEG, 12),
                plain(transform_type::KE, 19),
            ],
            vec![
                gcm(256),
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 19),
                plain(transform_type::ESN, 0),
            ],
        ];
        for transforms in cases {
            assert!(
                select_ike_m3(&ike_reply(transforms.clone())).is_err(),
                "accepted {transforms:?}"
            );
        }
    }

    #[test]
    fn esp_selection() {
        let ok = select_esp_m3(&esp_reply(vec![
            gcm(128),
            plain(transform_type::ESN, ESN_NONE),
        ]))
        .unwrap();
        assert_eq!(
            ok,
            EspSuite {
                cipher: Cipher::Gcm { key_len: 16 },
                peer_spi: [0xc0, 1, 2, 3]
            }
        );

        let bad: Vec<Vec<Transform>> = vec![
            vec![gcm(256)],
            vec![gcm(256), plain(transform_type::ESN, 1)],
            vec![
                gcm(256),
                plain(transform_type::ESN, 0),
                plain(transform_type::ESN, 0),
            ],
            vec![
                gcm(256),
                plain(transform_type::INTEG, 12),
                plain(transform_type::ESN, 0),
            ],
            vec![
                gcm(256),
                plain(transform_type::KE, 19),
                plain(transform_type::ESN, 0),
            ],
        ];
        for transforms in bad {
            assert!(
                select_esp_m3(&esp_reply(transforms.clone())).is_err(),
                "accepted {transforms:?}"
            );
        }
        let mut short_spi = esp_reply(vec![gcm(256), plain(transform_type::ESN, 0)]);
        short_spi[0].spi = vec![1, 2];
        assert_eq!(select_esp_m3(&short_spi), Err(ProposalError::SpiSize(2)));
    }

    fn numbered(mut sa: Vec<Proposal>, number: u8) -> Vec<Proposal> {
        sa[0].number = number;
        sa
    }

    #[test]
    fn compat_adds_a_second_cbc_proposal_after_gcm() {
        let ike = ike_offer(true);
        assert_eq!(ike.len(), 2);
        assert_eq!(ike[0], ike_offer(false)[0]);
        let ids: Vec<(u8, u16, Option<u16>)> = ike[1]
            .transforms
            .iter()
            .map(|t| (t.kind, t.id, t.key_len))
            .collect();
        assert_eq!(ike[1].number, 2);
        assert_eq!(
            ids,
            vec![
                (1, 12, Some(256)),
                (1, 12, Some(128)),
                (3, 12, None),
                (3, 13, None),
                (3, 14, None),
                (2, 5, None),
                (2, 6, None),
                (2, 7, None),
                (4, 19, None),
                (4, 31, None),
                (4, 20, None)
            ]
        );
        let esp = esp_offer([1, 2, 3, 4], true);
        assert_eq!(esp.len(), 2);
        assert_eq!(esp[0], esp_offer([1, 2, 3, 4], false)[0]);
        assert_eq!(esp[1].spi, vec![1, 2, 3, 4]);
        let payloads = vec![Payload::Sa(ike), Payload::Sa(esp)];
        let (first, buf) = encode_payloads(&payloads);
        assert_eq!(decode_payloads(first, &buf).unwrap(), payloads);
    }

    #[test]
    fn cbc_is_selected_only_from_proposal_two_with_compat() {
        let ike = vec![
            cbc(128),
            plain(transform_type::INTEG, 13),
            plain(transform_type::PRF, 5),
            plain(transform_type::KE, 19),
        ];
        let suite = select_ike(&numbered(ike_reply(ike.clone()), 2), true).unwrap();
        assert_eq!(
            suite.cipher,
            Cipher::Cbc {
                key_len: 16,
                integ: Integ::Sha384
            }
        );
        assert_eq!(suite.cipher.encr_len(), 16);
        assert_eq!(suite.cipher.integ_len(), 48);
        // Without the opt-in proposal 2 was never offered.
        assert!(matches!(
            select_ike(&numbered(ike_reply(ike.clone()), 2), false),
            Err(ProposalError::WrongProposal { number: 2, .. })
        ));
        // CBC under the GCM proposal's number, and GCM under the CBC one, are refused.
        assert!(select_ike(&ike_reply(ike.clone()), true).is_err());
        let gcm_ike = vec![
            gcm(256),
            plain(transform_type::PRF, 5),
            plain(transform_type::KE, 19),
        ];
        assert!(select_ike(&numbered(ike_reply(gcm_ike), 2), true).is_err());
        let bad: Vec<Vec<Transform>> = vec![
            // No integrity, two integrities, SHA-1 integrity, AES-192, a keyed integrity.
            vec![
                cbc(256),
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 19),
            ],
            vec![
                cbc(256),
                plain(transform_type::INTEG, 12),
                plain(transform_type::INTEG, 14),
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 19),
            ],
            vec![
                cbc(256),
                plain(transform_type::INTEG, 2),
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 19),
            ],
            vec![
                cbc(192),
                plain(transform_type::INTEG, 12),
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 19),
            ],
            vec![
                cbc(256),
                Transform {
                    kind: transform_type::INTEG,
                    id: 12,
                    key_len: Some(256),
                },
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 19),
            ],
            // MODP-2048 stays refused with compat.
            vec![
                cbc(256),
                plain(transform_type::INTEG, 12),
                plain(transform_type::PRF, 5),
                plain(transform_type::KE, 14),
            ],
        ];
        for transforms in bad {
            assert!(
                select_ike(&numbered(ike_reply(transforms.clone()), 2), true).is_err(),
                "accepted {transforms:?}"
            );
        }
        let esp = vec![
            cbc(256),
            plain(transform_type::INTEG, 12),
            plain(transform_type::ESN, ESN_NONE),
        ];
        assert_eq!(
            select_esp(&numbered(esp_reply(esp.clone()), 2), true)
                .unwrap()
                .cipher,
            Cipher::Cbc {
                key_len: 32,
                integ: Integ::Sha256
            }
        );
        assert!(select_esp(&numbered(esp_reply(esp), 2), false).is_err());
        assert!(
            select_esp(
                &numbered(
                    esp_reply(vec![cbc(256), plain(transform_type::ESN, ESN_NONE)]),
                    2
                ),
                true
            )
            .is_err()
        );
    }
    fn child_offer(number: u8, transforms: Vec<Transform>) -> Proposal {
        Proposal {
            number,
            protocol: protocol::ESP,
            spi: vec![0xc5, 6, 7, 8],
            transforms,
        }
    }

    fn esn() -> Transform {
        plain(transform_type::ESN, ESN_NONE)
    }

    fn ke(group: u16) -> Transform {
        plain(transform_type::KE, group)
    }

    const GCM256: Cipher = Cipher::Gcm { key_len: 32 };

    #[test]
    fn child_rekey_prefers_the_cipher_in_use_and_follows_the_ke_payload() {
        // strongSwan's `esp_proposals = default`: no KE transform, no KE payload.
        let plain_offer = [child_offer(1, vec![gcm(128), gcm(256), esn()])];
        let choice = select_child_rekey(&plain_offer, GCM256, false, None).unwrap();
        assert_eq!(
            choice,
            ChildChoice {
                number: 1,
                cipher: GCM256,
                peer_spi: [0xc5, 6, 7, 8],
                group: None
            }
        );
        let other = select_child_rekey(&plain_offer, Cipher::Gcm { key_len: 24 }, false, None);
        assert_eq!(other.unwrap().cipher, Cipher::Gcm { key_len: 16 });

        // `aes256gcm16-ecp256`: KE transform and KEi in group 19.
        let pfs = [child_offer(3, vec![gcm(256), ke(19), esn()])];
        let choice = select_child_rekey(&pfs, GCM256, false, Some(19)).unwrap();
        assert_eq!((choice.number, choice.group), (3, Some(DhGroup::Ecp256)));
        // KE payload in another group we support: INVALID_KE_PAYLOAD names the proposal's.
        assert_eq!(
            select_child_rekey(&pfs, GCM256, false, Some(31)),
            Err(RekeyRefusal::InvalidKe(DhGroup::Ecp256))
        );
        assert_eq!(
            select_child_rekey(&pfs, GCM256, false, None),
            Err(RekeyRefusal::InvalidKe(DhGroup::Ecp256))
        );
        // A KE payload with a proposal that allows NONE: the KE payload is ignored.
        let optional = [child_offer(1, vec![gcm(256), ke(31), ke(0), esn()])];
        assert_eq!(
            select_child_rekey(&optional, GCM256, false, Some(19))
                .unwrap()
                .group,
            None
        );
        assert_eq!(
            select_child_rekey(&optional, GCM256, false, Some(31))
                .unwrap()
                .group,
            Some(DhGroup::Curve25519)
        );
        // A later proposal that fits wins over INVALID_KE_PAYLOAD.
        let mixed = [pfs[0].clone(), child_offer(4, vec![gcm(256), esn()])];
        assert_eq!(
            select_child_rekey(&mixed, GCM256, false, Some(31))
                .unwrap()
                .number,
            4
        );
    }

    #[test]
    fn child_rekey_refuses_what_we_never_offered() {
        let refused: Vec<Vec<Proposal>> = vec![
            vec![],
            // 3DES, AES-GCM-192, MODP-2048 only, ESN only, no ESN transform.
            vec![child_offer(1, vec![plain(transform_type::ENCR, 3), esn()])],
            vec![child_offer(1, vec![gcm(192), esn()])],
            vec![child_offer(1, vec![gcm(256), ke(14), esn()])],
            vec![child_offer(
                1,
                vec![gcm(256), plain(transform_type::ESN, 1)],
            )],
            vec![child_offer(1, vec![gcm(256)])],
            // An integrity algorithm with AES-GCM, a PRF in an ESP proposal.
            vec![child_offer(
                1,
                vec![gcm(256), plain(transform_type::INTEG, 12), esn()],
            )],
            vec![child_offer(
                1,
                vec![gcm(256), plain(transform_type::PRF, 5), esn()],
            )],
            // Wrong protocol or SPI size.
            vec![Proposal {
                protocol: protocol::IKE,
                ..child_offer(1, vec![gcm(256), esn()])
            }],
            vec![Proposal {
                spi: vec![1, 2],
                ..child_offer(1, vec![gcm(256), esn()])
            }],
        ];
        for offer in refused {
            assert_eq!(
                select_child_rekey(&offer, GCM256, false, Some(19)),
                Err(RekeyRefusal::NoProposal),
                "accepted {offer:?}"
            );
        }
        // AES-CBC only with the opt-in, and then with the HMAC the proposal names.
        let cbc_offer = [child_offer(
            2,
            vec![cbc(128), plain(transform_type::INTEG, 13), esn()],
        )];
        assert_eq!(
            select_child_rekey(&cbc_offer, GCM256, false, None),
            Err(RekeyRefusal::NoProposal)
        );
        let cbc = Cipher::Cbc {
            key_len: 16,
            integ: Integ::Sha384,
        };
        assert_eq!(
            select_child_rekey(&cbc_offer, GCM256, true, None)
                .unwrap()
                .cipher,
            cbc
        );
    }

    #[test]
    fn rekey_replies_name_one_transform_per_type_and_decode() {
        let child = ChildChoice {
            number: 2,
            cipher: Cipher::Cbc {
                key_len: 32,
                integ: Integ::Sha256,
            },
            peer_spi: [1; 4],
            group: Some(DhGroup::Curve25519),
        };
        let reply = child.reply([9, 9, 9, 9]);
        assert_eq!(reply.number, 2);
        assert_eq!(reply.spi, vec![9, 9, 9, 9]);
        assert_eq!(
            reply.transforms,
            vec![cbc(256), plain(transform_type::INTEG, 12), ke(31), esn()]
        );
        let ike = IkeChoice {
            number: 1,
            suite: IkeSuite {
                cipher: GCM256,
                prf: Prf::HmacSha384,
                group: DhGroup::Ecp384,
            },
            peer_spi: [2; 8],
        };
        let reply = ike.reply([3; 8]);
        assert_eq!(
            reply.transforms,
            vec![gcm(256), plain(transform_type::PRF, 6), ke(20)]
        );
        let sa = vec![Payload::Sa(vec![child.reply([9; 4]), reply])];
        let (first, buf) = encode_payloads(&sa);
        assert_eq!(decode_payloads(first, &buf).unwrap(), sa);
    }

    fn ike_offer_rekey(transforms: Vec<Transform>) -> Proposal {
        Proposal {
            number: 1,
            protocol: protocol::IKE,
            spi: vec![0xa1; 8],
            transforms,
        }
    }

    #[test]
    fn ike_rekey_keeps_the_prf_and_requires_a_key_exchange() {
        let current = IkeSuite {
            cipher: GCM256,
            prf: Prf::HmacSha256,
            group: DhGroup::Ecp256,
        };
        let full = ike_offer_rekey(vec![
            gcm(256),
            plain(transform_type::PRF, 7),
            plain(transform_type::PRF, 5),
            ke(31),
            ke(19),
        ]);
        let choice = select_ike_rekey(std::slice::from_ref(&full), current, false, 31).unwrap();
        assert_eq!(choice.peer_spi, [0xa1; 8]);
        assert_eq!(
            choice.suite,
            IkeSuite {
                cipher: GCM256,
                prf: Prf::HmacSha256,
                group: DhGroup::Curve25519
            }
        );
        assert_eq!(
            select_ike_rekey(std::slice::from_ref(&full), current, false, 20),
            Err(RekeyRefusal::InvalidKe(DhGroup::Curve25519))
        );
        let refused = [
            // Another PRF, no KE, KE NONE, a zero SPI, a 4-byte SPI, an ESN transform.
            ike_offer_rekey(vec![gcm(256), plain(transform_type::PRF, 6), ke(19)]),
            ike_offer_rekey(vec![gcm(256), plain(transform_type::PRF, 5)]),
            ike_offer_rekey(vec![gcm(256), plain(transform_type::PRF, 5), ke(0)]),
            Proposal {
                spi: vec![0; 8],
                ..full.clone()
            },
            Proposal {
                spi: vec![1; 4],
                ..full.clone()
            },
            ike_offer_rekey(vec![gcm(256), plain(transform_type::PRF, 5), ke(19), esn()]),
        ];
        for p in refused {
            assert_eq!(
                select_ike_rekey(std::slice::from_ref(&p), current, false, 19),
                Err(RekeyRefusal::NoProposal),
                "accepted {p:?}"
            );
        }
    }

    #[test]
    fn reserved_esp_spis_are_refused() {
        for spi in [[0u8, 0, 0, 0], [0, 0, 0, 255]] {
            let mut reply = esp_reply(vec![gcm(256), esn()]);
            reply[0].spi = spi.to_vec();
            assert_eq!(
                select_esp_m3(&reply),
                Err(ProposalError::ReservedSpi(u32::from(spi[3])))
            );
            let offer = [Proposal {
                spi: spi.to_vec(),
                ..child_offer(1, vec![gcm(256), esn()])
            }];
            assert_eq!(
                select_child_rekey(&offer, GCM256, false, None),
                Err(RekeyRefusal::NoProposal)
            );
        }
        let mut lowest = esp_reply(vec![gcm(256), esn()]);
        lowest[0].spi = vec![0, 0, 1, 0];
        assert!(select_esp_m3(&lowest).is_ok());
    }

    /// A gateway whose PFS policy wants another group than our KEi's must find that group
    /// in our offer, so it can answer INVALID_KE_PAYLOAD instead of NO_PROPOSAL_CHOSEN
    /// (strongSwan 6.0.1 with an ECP-384-only ESP policy did the latter while the offer
    /// held the IKE SA's ECP-256 alone).
    #[test]
    fn the_child_rekey_offer_lists_every_group_with_the_key_share_group_first() {
        for group in GROUPS {
            let offer = child_rekey_offer([0xc7, 0, 0, 1], GCM256, group);
            let offered: Vec<u16> = offer[0]
                .transforms
                .iter()
                .filter(|t| t.kind == transform_type::KE)
                .map(|t| t.id)
                .collect();
            assert_eq!(offered.len(), GROUPS.len(), "{group:?}");
            assert_eq!(offered[0], group.id(), "the KEi group leads");
            for g in GROUPS {
                assert!(offered.contains(&g.id()), "{g:?} offered");
            }
            // Our own responder logic, given a KE payload in another offered group,
            // would accept it as offered; the gateway's answer to a share in a group it
            // does not want names one of these groups.
            let other = GROUPS.into_iter().find(|g| *g != group).unwrap();
            let choice = select_child_rekey(&offer, GCM256, false, Some(other.id())).unwrap();
            assert_eq!(choice.group, Some(other));
        }
    }

    /// Our CHILD SA rekey offer, and the gateway's choice of either proposal checked
    /// against it.
    #[test]
    fn client_child_rekey_offer_and_the_gateways_choice() {
        let cbc = Cipher::Cbc {
            key_len: 32,
            integ: Integ::Sha384,
        };
        for cipher in [GCM256, cbc] {
            let offer = child_rekey_offer([0xc7, 0, 0, 1], cipher, DhGroup::Curve25519);
            assert_eq!(offer.len(), 2);
            assert_eq!((offer[0].number, offer[1].number), (1, 2));
            assert!(offer.iter().all(|p| p.spi == [0xc7, 0, 0, 1]));
            assert!(offer[0].transforms.contains(&ke(31)));
            assert!(
                !offer[1]
                    .transforms
                    .iter()
                    .any(|t| t.kind == transform_type::KE)
            );
            // The gateway's own responder logic picks proposal 1 with a KE payload, and
            // proposal 2 without one.
            for (ke_payload, number, group) in
                [(Some(31), 1, Some(DhGroup::Curve25519)), (None, 2, None)]
            {
                let choice = select_child_rekey(&offer, cipher, true, ke_payload).unwrap();
                assert_eq!((choice.number, choice.group), (number, group));
                let reply = [choice.reply([0xc8, 0, 0, 2])];
                let back = select_child_rekey_reply(&reply, cipher, DhGroup::Curve25519).unwrap();
                assert_eq!(back.peer_spi, [0xc8, 0, 0, 2]);
                assert_eq!(
                    (back.number, back.group, back.cipher),
                    (number, group, cipher)
                );
            }
        }
        // Proposal 1 without its group: accepted, without PFS.
        let reply = [child_offer(1, vec![gcm(256), esn()])];
        let choice = select_child_rekey_reply(&reply, GCM256, DhGroup::Ecp256).unwrap();
        assert_eq!(choice.group, None);
        // Anything we did not offer is refused.
        let refused = [
            vec![child_offer(2, vec![gcm(256), ke(19), esn()])],
            vec![child_offer(1, vec![gcm(256), ke(20), esn()])],
            vec![child_offer(1, vec![gcm(128), esn()])],
            vec![child_offer(1, vec![gcm(256)])],
            vec![child_offer(
                1,
                vec![gcm(256), plain(transform_type::ESN, 1)],
            )],
            vec![child_offer(3, vec![gcm(256), esn()])],
            vec![Proposal {
                spi: vec![0, 0, 0, 9],
                ..child_offer(1, vec![gcm(256), esn()])
            }],
            vec![
                child_offer(1, vec![gcm(256), esn()]),
                child_offer(2, vec![gcm(256), esn()]),
            ],
        ];
        for reply in refused {
            assert!(
                select_child_rekey_reply(&reply, GCM256, DhGroup::Ecp256).is_err(),
                "accepted {reply:?}"
            );
        }
    }

    #[test]
    fn client_ike_rekey_offer_and_the_gateways_choice() {
        let suite = IkeSuite {
            cipher: GCM256,
            prf: Prf::HmacSha384,
            group: DhGroup::Ecp384,
        };
        let offer = ike_rekey_offer([0xa1; 8], suite);
        let choice = select_ike_rekey(&offer, suite, false, 20).unwrap();
        assert_eq!(choice.suite, suite);
        let reply = [choice.reply([0xb2; 8])];
        assert_eq!(select_ike_rekey_reply(&reply, suite), Ok([0xb2; 8]));
        let other = |transforms: Vec<Transform>, spi: Vec<u8>| {
            vec![Proposal {
                number: 1,
                protocol: protocol::IKE,
                spi,
                transforms,
            }]
        };
        let prf = |id| plain(transform_type::PRF, id);
        for reply in [
            other(vec![gcm(256), prf(5), ke(20)], vec![0xb2; 8]),
            other(vec![gcm(256), prf(6), ke(19)], vec![0xb2; 8]),
            other(vec![gcm(128), prf(6), ke(20)], vec![0xb2; 8]),
            other(vec![gcm(256), prf(6)], vec![0xb2; 8]),
            other(vec![gcm(256), prf(6), ke(20)], vec![0; 8]),
            other(vec![gcm(256), prf(6), ke(20)], vec![0xb2; 4]),
        ] {
            assert!(
                select_ike_rekey_reply(&reply, suite).is_err(),
                "accepted {reply:?}"
            );
        }
    }
}

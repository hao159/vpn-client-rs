//! The fixed proposals this client offers (ADR 0007) and the check of the responder's
//! choice.
//!
//! IKE: `aes256gcm16-aes128gcm16-prfsha256-prfsha384-prfsha512-ecp256-x25519-ecp384`.
//! ESP: `aes256gcm16-aes128gcm16`, no extended sequence numbers. ring has no
//! AES-192-GCM and no ECP-521, so neither is offered.

use crate::keys::{DhGroup, Prf};
use crate::wire::{Proposal, Transform, protocol, transform_type};

/// `ENCR_AES_GCM_16` (RFC 5282).
pub(crate) const ENCR_AES_GCM_16: u16 = 20;
/// ESN transform id for "no extended sequence numbers".
pub(crate) const ESN_NONE: u16 = 0;
/// AES-GCM key sizes offered, in bits, in order of preference.
const GCM_KEY_BITS: [u16; 2] = [256, 128];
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

/// The IKE SA algorithms the responder selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IkeSuite {
    /// AES-GCM key length in bytes (16 or 32).
    pub(crate) encr_key_len: usize,
    /// PRF.
    pub(crate) prf: Prf,
    /// KE group.
    pub(crate) group: DhGroup,
}

/// The ESP SA the responder selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EspSuite {
    /// AES-GCM key length in bytes (16 or 32).
    pub(crate) encr_key_len: usize,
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

fn plain(kind: u8, id: u16) -> Transform {
    Transform {
        kind,
        id,
        key_len: None,
    }
}

/// Our IKE proposal for `IKE_SA_INIT`.
pub(crate) fn ike_offer() -> Proposal {
    let mut transforms: Vec<Transform> = GCM_KEY_BITS.iter().map(|b| gcm(*b)).collect();
    transforms.extend(
        PRFS.iter()
            .map(|p| plain(transform_type::PRF, p.transform_id())),
    );
    transforms.extend(GROUPS.iter().map(|g| plain(transform_type::KE, g.id())));
    Proposal {
        number: 1,
        protocol: protocol::IKE,
        spi: Vec::new(),
        transforms,
    }
}

/// Our ESP proposal for `IKE_AUTH`, carrying our inbound SPI.
pub(crate) fn esp_offer(our_spi: [u8; 4]) -> Proposal {
    let mut transforms: Vec<Transform> = GCM_KEY_BITS.iter().map(|b| gcm(*b)).collect();
    transforms.push(plain(transform_type::ESN, ESN_NONE));
    Proposal {
        number: 1,
        protocol: protocol::ESP,
        spi: our_spi.to_vec(),
        transforms,
    }
}

/// The single proposal of a responder SA payload, checked against protocol, number and
/// SPI size.
fn single(sa: &[Proposal], proto: u8, spi_len: usize) -> Result<&Proposal, ProposalError> {
    let [p] = sa else {
        return Err(ProposalError::ProposalCount(sa.len()));
    };
    if p.protocol != proto || p.number != 1 {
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

fn gcm_key_len(t: Transform) -> Result<usize, ProposalError> {
    match (t.id, t.key_len) {
        (ENCR_AES_GCM_16, Some(bits)) if GCM_KEY_BITS.contains(&bits) => Ok(usize::from(bits) / 8),
        _ => Err(ProposalError::NotOffered {
            kind: t.kind,
            id: t.id,
        }),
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
/// from our offer, and no integrity or ESN transform.
pub(crate) fn select_ike(sa: &[Proposal]) -> Result<IkeSuite, ProposalError> {
    let p = single(sa, protocol::IKE, 0)?;
    only_types(
        p,
        &[
            transform_type::ENCR,
            transform_type::PRF,
            transform_type::KE,
        ],
    )?;
    let encr_key_len = gcm_key_len(required(p, transform_type::ENCR)?)?;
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
    Ok(IkeSuite {
        encr_key_len,
        prf,
        group,
    })
}

/// Checks the responder's ESP SA payload: one proposal with a 4-byte SPI, one AES-GCM
/// transform from our offer and exactly one ESN transform, `NO_ESN`.
pub(crate) fn select_esp(sa: &[Proposal]) -> Result<EspSuite, ProposalError> {
    let p = single(sa, protocol::ESP, 4)?;
    only_types(p, &[transform_type::ENCR, transform_type::ESN])?;
    let encr_key_len = gcm_key_len(required(p, transform_type::ENCR)?)?;
    let esn = required(p, transform_type::ESN)?;
    if esn.id != ESN_NONE || esn.key_len.is_some() {
        return Err(ProposalError::NotOffered {
            kind: esn.kind,
            id: esn.id,
        });
    }
    let mut peer_spi = [0u8; 4];
    peer_spi.copy_from_slice(&p.spi);
    Ok(EspSuite {
        encr_key_len,
        peer_spi,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Payload, decode_payloads, encode_payloads};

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
        let ike = ike_offer();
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
        let esp = esp_offer([1, 2, 3, 4]);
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
                    let suite = select_ike(&reply).unwrap();
                    assert_eq!(
                        suite,
                        IkeSuite {
                            encr_key_len: usize::from(bits) / 8,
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
        assert!(select_ike(&ike_reply(good.clone())).is_ok());

        let mut two = ike_reply(good.clone());
        two.push(two[0].clone());
        assert_eq!(select_ike(&two), Err(ProposalError::ProposalCount(2)));
        assert_eq!(select_ike(&[]), Err(ProposalError::ProposalCount(0)));

        let mut esp_proto = ike_reply(good.clone());
        esp_proto[0].protocol = protocol::ESP;
        assert!(matches!(
            select_ike(&esp_proto),
            Err(ProposalError::WrongProposal { .. })
        ));
        let mut spi = ike_reply(good.clone());
        spi[0].spi = vec![1; 8];
        assert_eq!(select_ike(&spi), Err(ProposalError::SpiSize(8)));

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
                select_ike(&ike_reply(transforms.clone())).is_err(),
                "accepted {transforms:?}"
            );
        }
    }

    #[test]
    fn esp_selection() {
        let ok = select_esp(&esp_reply(vec![
            gcm(128),
            plain(transform_type::ESN, ESN_NONE),
        ]))
        .unwrap();
        assert_eq!(
            ok,
            EspSuite {
                encr_key_len: 16,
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
                select_esp(&esp_reply(transforms.clone())).is_err(),
                "accepted {transforms:?}"
            );
        }
        let mut short_spi = esp_reply(vec![gcm(256), plain(transform_type::ESN, 0)]);
        short_spi[0].spi = vec![1, 2];
        assert_eq!(select_esp(&short_spi), Err(ProposalError::SpiSize(2)));
    }
}

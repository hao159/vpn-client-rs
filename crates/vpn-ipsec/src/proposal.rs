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
    Ok(EspSuite { cipher, peer_spi })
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
}

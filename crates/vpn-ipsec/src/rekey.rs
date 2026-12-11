//! The gateway's `CREATE_CHILD_SA` requests (RFC 7296 §1.3) and our answers, without I/O.
//!
//! [`parse`] classifies an authenticated request: a CHILD SA rekey carries
//! `N(REKEY_SA)`, an IKE SA rekey an SA payload with IKE proposals, and anything else asks
//! for an additional CHILD SA, which this client refuses. [`answer_child`] and
//! [`answer_ike`] choose a proposal, run the key exchange when there is one, derive the
//! keys of the new SA as the exchange responder and build the response. The caller
//! installs the new SA before it sends the response, and retires the old SA when the
//! gateway deletes it.
//!
//! A refusal ([`Refusal`]) leaves every SA in place: the gateway keeps using the current
//! one until it deletes it or it expires.

use ring::rand::SecureRandom;

use crate::handshake::{ChildSa, NONCE_LEN, inbound_spi, random};
use crate::keys::{self, DhGroup, IkeKeys, KeyShare, Role, Secret};
use crate::proposal::{self, Cipher, IkeSuite, RekeyRefusal};
use crate::sk::IkeSaCrypto;
use crate::wire::{Notify, Payload, Proposal, TrafficSelector, notify, protocol};

/// Shortest and longest nonce a peer may send (RFC 7296 §2.10, §3.9).
const NONCE_LEN_RANGE: std::ops::RangeInclusive<usize> = 16..=256;

/// A KE payload of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KePayload {
    /// The group number.
    pub(crate) group: u16,
    /// The public value.
    pub(crate) data: Vec<u8>,
}

/// A request to rekey the CHILD SA the gateway receives on `spi`:
/// `SK{N(REKEY_SA), SA, Ni, [KEi], TSi, TSr}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChildRekey {
    /// The SPI of the `REKEY_SA` notify: the gateway's inbound SPI of the old SA, which
    /// is our outbound SPI.
    pub(crate) spi: [u8; 4],
    /// The proposals, carrying the gateway's inbound SPI of the new SA.
    pub(crate) proposals: Vec<Proposal>,
    /// The gateway's nonce.
    pub(crate) ni: Vec<u8>,
    /// The gateway's key exchange, for PFS.
    pub(crate) ke: Option<KePayload>,
    /// The traffic selectors, echoed in the response. TSi is the gateway's side.
    pub(crate) tsi: Vec<TrafficSelector>,
    /// The traffic selectors of our side.
    pub(crate) tsr: Vec<TrafficSelector>,
}

/// A request to rekey the IKE SA it arrived on: `SK{SA, Ni, KEi}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IkeRekey {
    /// The proposals, carrying the gateway's SPI of the new IKE SA.
    pub(crate) proposals: Vec<Proposal>,
    /// The gateway's nonce.
    pub(crate) ni: Vec<u8>,
    /// The gateway's key exchange; an IKE rekey always has one.
    pub(crate) ke: KePayload,
}

/// What a `CREATE_CHILD_SA` request asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Request {
    /// A CHILD SA rekey.
    Child(ChildRekey),
    /// An IKE SA rekey.
    Ike(IkeRekey),
    /// An additional CHILD SA.
    NewChild,
}

/// Why a request is refused; each maps to the error notify of the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// `NO_PROPOSAL_CHOSEN`: nothing offered is acceptable, or the KE public value is not
    /// a valid point of its group.
    NoProposal,
    /// `INVALID_KE_PAYLOAD`: acceptable with a key exchange in this group.
    InvalidKe(DhGroup),
    /// `INVALID_SYNTAX`: a payload is missing, repeated or malformed.
    Syntax,
    /// `CHILD_SA_NOT_FOUND`: no CHILD SA has this SPI.
    ChildNotFound([u8; 4]),
    /// `TEMPORARY_FAILURE`: the SA is being deleted, or a local failure (the random
    /// generator) prevents the answer now.
    TemporaryFailure,
    /// `NO_ADDITIONAL_SAS`: this client keeps one CHILD SA.
    NoAdditionalSas,
}

impl Refusal {
    /// The response payload that carries the refusal.
    pub(crate) fn notify(self) -> Payload {
        let kind = |kind| Payload::Notify(Notify::new(kind, Vec::new()));
        match self {
            Refusal::NoProposal => kind(notify::NO_PROPOSAL_CHOSEN),
            Refusal::InvalidKe(group) => Payload::Notify(Notify::new(
                notify::INVALID_KE_PAYLOAD,
                group.id().to_be_bytes().to_vec(),
            )),
            Refusal::Syntax => kind(notify::INVALID_SYNTAX),
            Refusal::ChildNotFound(spi) => Payload::Notify(Notify {
                protocol: protocol::ESP,
                spi: spi.to_vec(),
                kind: notify::CHILD_SA_NOT_FOUND,
                data: Vec::new(),
            }),
            Refusal::TemporaryFailure => kind(notify::TEMPORARY_FAILURE),
            Refusal::NoAdditionalSas => kind(notify::NO_ADDITIONAL_SAS),
        }
    }
}

impl From<RekeyRefusal> for Refusal {
    fn from(r: RekeyRefusal) -> Self {
        match r {
            RekeyRefusal::NoProposal => Refusal::NoProposal,
            RekeyRefusal::InvalidKe(group) => Refusal::InvalidKe(group),
        }
    }
}

/// The payloads of a request, each kind at most once.
#[derive(Default)]
struct Parts {
    rekey_sa: Option<Notify>,
    sa: Option<Vec<Proposal>>,
    nonce: Option<Vec<u8>>,
    ke: Option<KePayload>,
    tsi: Option<Vec<TrafficSelector>>,
    tsr: Option<Vec<TrafficSelector>>,
}

/// Stores `value` in an empty slot; a second one is a syntax error.
fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), Refusal> {
    if slot.replace(value).is_some() {
        return Err(Refusal::Syntax);
    }
    Ok(())
}

/// Classifies an authenticated `CREATE_CHILD_SA` request and checks that it holds what
/// its kind needs. Status notifies other than `REKEY_SA` and unknown payloads are
/// ignored.
pub(crate) fn parse(payloads: &[Payload]) -> Result<Request, Refusal> {
    let mut parts = Parts::default();
    for p in payloads {
        match p {
            Payload::Notify(n) if n.kind == notify::REKEY_SA => {
                once(&mut parts.rekey_sa, n.clone())?;
            }
            Payload::Sa(proposals) => once(&mut parts.sa, proposals.clone())?,
            Payload::Nonce(n) => once(&mut parts.nonce, n.clone())?,
            Payload::Ke { group, data } => once(
                &mut parts.ke,
                KePayload {
                    group: *group,
                    data: data.clone(),
                },
            )?,
            Payload::TsI(ts) => once(&mut parts.tsi, ts.clone())?,
            Payload::TsR(ts) => once(&mut parts.tsr, ts.clone())?,
            _ => {}
        }
    }
    let proposals = parts.sa.ok_or(Refusal::Syntax)?;
    let ni = parts
        .nonce
        .filter(|n| NONCE_LEN_RANGE.contains(&n.len()))
        .ok_or(Refusal::Syntax)?;
    if let Some(n) = parts.rekey_sa {
        let spi = <[u8; 4]>::try_from(n.spi.as_slice()).map_err(|_| Refusal::Syntax)?;
        if n.protocol != protocol::ESP {
            return Err(Refusal::Syntax);
        }
        return Ok(Request::Child(ChildRekey {
            spi,
            proposals,
            ni,
            ke: parts.ke,
            tsi: parts.tsi.ok_or(Refusal::Syntax)?,
            tsr: parts.tsr.ok_or(Refusal::Syntax)?,
        }));
    }
    if proposals
        .first()
        .is_some_and(|p| p.protocol == protocol::IKE)
    {
        if parts.tsi.is_some() || parts.tsr.is_some() {
            return Err(Refusal::Syntax);
        }
        return Ok(Request::Ike(IkeRekey {
            proposals,
            ni,
            ke: parts.ke.ok_or(Refusal::Syntax)?,
        }));
    }
    Ok(Request::NewChild)
}

/// The IKE SA state a rekey derives from.
#[derive(Clone, Copy)]
pub(crate) struct Context<'a> {
    /// The IKE SA's algorithms; its PRF derives every new key.
    pub(crate) suite: IkeSuite,
    /// The IKE SA's `SK_d`.
    pub(crate) sk_d: &'a [u8],
    /// Our offers included AES-CBC/HMAC.
    pub(crate) compat: bool,
}

impl Context<'_> {
    /// Refuses a nonce shorter than half the PRF's key size, or 16 bytes (RFC 7296 §2.10).
    fn check_nonce(&self, nonce: &[u8]) -> Result<(), Refusal> {
        let min = (self.suite.prf.output_len() / 2).max(*NONCE_LEN_RANGE.start());
        if nonce.len() < min {
            return Err(Refusal::Syntax);
        }
        Ok(())
    }
}

/// Our key share for `group`, and the shared secret with the gateway's public value.
fn exchange(
    group: DhGroup,
    peer: &KePayload,
    rng: &dyn SecureRandom,
) -> Result<(Vec<u8>, Secret), Refusal> {
    let share = KeyShare::generate(group, rng).map_err(|_| Refusal::TemporaryFailure)?;
    let public = share.public_value().to_vec();
    let shared = share.agree(&peer.data).map_err(|_| Refusal::NoProposal)?;
    Ok((public, shared))
}

/// Answers a CHILD SA rekey of the SA that uses `current`, as the exchange responder:
/// chooses a proposal, generates the nonce, the key share for PFS and a new inbound SPI
/// for which `spi_taken` is false, and derives `KEYMAT = prf+(SK_d, [g^ir] | Ni | Nr)`.
/// Returns the response payloads, with the traffic selectors echoed as received, and the
/// new SA. The caller checks that `req.spi` names the current SA.
pub(crate) fn answer_child(
    req: &ChildRekey,
    ctx: Context<'_>,
    current: Cipher,
    spi_taken: impl Fn([u8; 4]) -> bool,
    rng: &dyn SecureRandom,
) -> Result<(Vec<Payload>, ChildSa), Refusal> {
    let ke_group = req.ke.as_ref().map(|ke| ke.group);
    ctx.check_nonce(&req.ni)?;
    let choice = proposal::select_child_rekey(&req.proposals, current, ctx.compat, ke_group)?;
    let nr = random::<NONCE_LEN>(rng).map_err(|_| Refusal::TemporaryFailure)?;
    let exchanged = match (choice.group, &req.ke) {
        (Some(group), Some(ke)) => Some(exchange(group, ke, rng)?),
        (Some(_), None) => return Err(Refusal::Syntax),
        (None, _) => None,
    };
    let shared = exchanged.as_ref().map(|(_, s)| s.as_slice());
    let keys =
        keys::derive_child_keys(ctx.suite.prf, choice.cipher, ctx.sk_d, shared, &req.ni, &nr)
            .map_err(|_| Refusal::TemporaryFailure)?;
    let our_spi = loop {
        let spi = inbound_spi(rng).map_err(|_| Refusal::TemporaryFailure)?;
        if !spi_taken(spi) && spi != choice.peer_spi {
            break spi;
        }
    };
    let mut reply = vec![
        Payload::Sa(vec![choice.reply(our_spi)]),
        Payload::Nonce(nr.to_vec()),
    ];
    if let (Some(group), Some((public, _))) = (choice.group, exchanged) {
        reply.push(Payload::Ke {
            group: group.id(),
            data: public,
        });
    }
    reply.push(Payload::TsI(req.tsi.clone()));
    reply.push(Payload::TsR(req.tsr.clone()));
    let child = ChildSa {
        inbound_spi: our_spi,
        outbound_spi: choice.peer_spi,
        cipher: choice.cipher,
        keys,
        role: Role::Responder,
    };
    Ok((reply, child))
}

/// An IKE SA that replaces another.
pub(crate) struct NewIkeSa {
    /// The SPI of the new SA's original initiator.
    pub(crate) spi_i: [u8; 8],
    /// The SPI of the new SA's original responder.
    pub(crate) spi_r: [u8; 8],
    /// The new SA's algorithms; the PRF is the old SA's.
    pub(crate) suite: IkeSuite,
    /// SK payload protection for our side.
    pub(crate) crypto: IkeSaCrypto,
    /// Our side in the rekey, which made the initiator the new SA's original initiator.
    pub(crate) role: Role,
    /// The new `SK_d`.
    pub(crate) sk_d: Secret,
}

/// SK payload protection for our side of an IKE SA: the original initiator seals with
/// `SK_ei`/`SK_ai`, the original responder with `SK_er`/`SK_ar`.
pub(crate) fn ike_crypto(
    cipher: Cipher,
    keys: &IkeKeys,
    role: Role,
) -> Result<IkeSaCrypto, crate::sk::SkError> {
    let i = (keys.sk_ei.as_slice(), keys.sk_ai.as_slice());
    let r = (keys.sk_er.as_slice(), keys.sk_ar.as_slice());
    match role {
        Role::Initiator => IkeSaCrypto::for_cipher(cipher, i, r),
        Role::Responder => IkeSaCrypto::for_cipher(cipher, r, i),
    }
}

/// The keys of an IKE SA that rekeys the one `ctx` describes (RFC 7296 §2.18): SKEYSEED
/// from the old `SK_d` and PRF, then the seven keys from the new nonces and SPIs.
pub(crate) fn rekeyed_ike_keys(
    ctx: Context<'_>,
    cipher: Cipher,
    shared: &[u8],
    ni: &[u8],
    nr: &[u8],
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
) -> Result<IkeKeys, keys::KeyError> {
    let prf = ctx.suite.prf;
    let seed = keys::rekey_skeyseed(prf, ctx.sk_d, shared, ni, nr);
    keys::derive_ike_keys(prf, cipher, &seed, ni, nr, spi_i, spi_r)
}

/// Answers an IKE SA rekey of the SA `ctx` describes, as the exchange responder: chooses
/// a proposal with the same PRF, runs the key exchange, picks our SPI and derives the new
/// SA's keys. The gateway becomes the new SA's original initiator. Returns the response
/// payloads and the new SA.
pub(crate) fn answer_ike(
    req: &IkeRekey,
    ctx: Context<'_>,
    rng: &dyn SecureRandom,
) -> Result<(Vec<Payload>, NewIkeSa), Refusal> {
    ctx.check_nonce(&req.ni)?;
    let choice = proposal::select_ike_rekey(&req.proposals, ctx.suite, ctx.compat, req.ke.group)?;
    let nr = random::<NONCE_LEN>(rng).map_err(|_| Refusal::TemporaryFailure)?;
    let (public, shared) = exchange(choice.suite.group, &req.ke, rng)?;
    let our_spi = loop {
        let spi = random::<8>(rng).map_err(|_| Refusal::TemporaryFailure)?;
        if spi != [0; 8] {
            break spi;
        }
    };
    let keys = rekeyed_ike_keys(
        ctx,
        choice.suite.cipher,
        &shared,
        &req.ni,
        &nr,
        &choice.peer_spi,
        &our_spi,
    )
    .map_err(|_| Refusal::TemporaryFailure)?;
    let crypto = ike_crypto(choice.suite.cipher, &keys, Role::Responder)
        .map_err(|_| Refusal::TemporaryFailure)?;
    let reply = vec![
        Payload::Sa(vec![choice.reply(our_spi)]),
        Payload::Nonce(nr.to_vec()),
        Payload::Ke {
            group: choice.suite.group.id(),
            data: public,
        },
    ];
    let mut keys = keys;
    let sa = NewIkeSa {
        spi_i: choice.peer_spi,
        spi_r: our_spi,
        suite: choice.suite,
        crypto,
        role: Role::Responder,
        sk_d: std::mem::take(&mut keys.sk_d),
    };
    Ok((reply, sa))
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;

    use super::*;
    use crate::esp::{EspInbound, EspSa};
    use crate::keys::Prf;
    use crate::testing::{any_ipv4, child_rekey_request, ike_rekey_request, ipv4};
    use crate::wire::{Header, exchange, flags};

    const SUITE: IkeSuite = IkeSuite {
        cipher: Cipher::Gcm { key_len: 32 },
        prf: Prf::HmacSha256,
        group: DhGroup::Ecp256,
    };
    const SK_D: [u8; 32] = [0x0d; 32];
    const OLD_SPI: [u8; 4] = [0xc1, 2, 3, 4];
    const NEW_SPI: [u8; 4] = [0xd1, 2, 3, 4];

    fn ctx() -> Context<'static> {
        Context {
            suite: SUITE,
            sk_d: &SK_D,
            compat: false,
        }
    }

    fn child_request(ke: Option<(DhGroup, &[u8])>) -> ChildRekey {
        let payloads = child_rekey_request(OLD_SPI, NEW_SPI, &[0x61; 32], ke, SUITE.cipher);
        match parse(&payloads).unwrap() {
            Request::Child(req) => req,
            other => panic!("not a child rekey: {other:?}"),
        }
    }

    /// The response's proposal, nonce and KE public value.
    fn parts(reply: &[Payload]) -> (Proposal, Vec<u8>, Option<Vec<u8>>) {
        let sa = reply.iter().find_map(|p| match p {
            Payload::Sa(s) => s.first().cloned(),
            _ => None,
        });
        let nr = reply.iter().find_map(|p| match p {
            Payload::Nonce(n) => Some(n.clone()),
            _ => None,
        });
        let ke = reply.iter().find_map(|p| match p {
            Payload::Ke { data, .. } => Some(data.clone()),
            _ => None,
        });
        (sa.unwrap(), nr.unwrap(), ke)
    }

    #[test]
    fn requests_are_classified_and_checked() {
        let rng = SystemRandom::new();
        let share = KeyShare::generate(DhGroup::Ecp256, &rng).unwrap();
        let req = child_request(Some((DhGroup::Ecp256, share.public_value())));
        assert_eq!(req.spi, OLD_SPI);
        assert_eq!(req.ke.as_ref().map(|k| k.group), Some(19));
        assert_eq!(req.tsi, vec![any_ipv4()]);
        let ike = ike_rekey_request([7; 8], &[1; 32], (DhGroup::Ecp256, &[2; 64]), SUITE);
        assert!(matches!(parse(&ike), Ok(Request::Ike(r)) if r.ke.group == 19));
        let mut additional = child_rekey_request(OLD_SPI, NEW_SPI, &[1; 32], None, SUITE.cipher);
        additional.remove(0);
        assert_eq!(parse(&additional), Ok(Request::NewChild));

        let base = child_rekey_request(OLD_SPI, NEW_SPI, &[1; 32], None, SUITE.cipher);
        let mut broken: Vec<Vec<Payload>> = Vec::new();
        // No SA, a second nonce, a short and a long nonce, no TSr, a REKEY_SA for IKE or
        // with a short SPI, an IKE rekey without KE or with traffic selectors.
        broken.push(
            base.iter()
                .filter(|p| !matches!(p, Payload::Sa(_)))
                .cloned()
                .collect(),
        );
        broken.push([base.clone(), vec![Payload::Nonce(vec![1; 32])]].concat());
        for len in [15, 257] {
            broken.push(
                base.iter()
                    .map(|p| match p {
                        Payload::Nonce(_) => Payload::Nonce(vec![1; len]),
                        p => p.clone(),
                    })
                    .collect(),
            );
        }
        broken.push(
            base.iter()
                .filter(|p| !matches!(p, Payload::TsR(_)))
                .cloned()
                .collect(),
        );
        for (protocol, spi) in [(protocol::IKE, vec![1; 4]), (protocol::ESP, vec![1; 2])] {
            let mut b = base.clone();
            b[0] = Payload::Notify(Notify {
                protocol,
                spi,
                kind: notify::REKEY_SA,
                data: vec![],
            });
            broken.push(b);
        }
        broken.push(ike[..2].to_vec());
        broken.push([ike.clone(), vec![Payload::TsI(vec![any_ipv4()])]].concat());
        for payloads in broken {
            assert_eq!(parse(&payloads), Err(Refusal::Syntax), "{payloads:?}");
        }
    }

    #[test]
    fn refusals_carry_their_notify() {
        let cases = [
            (
                Refusal::NoProposal,
                notify::NO_PROPOSAL_CHOSEN,
                vec![],
                vec![],
            ),
            (
                Refusal::InvalidKe(DhGroup::Curve25519),
                notify::INVALID_KE_PAYLOAD,
                vec![],
                vec![0, 31],
            ),
            (Refusal::Syntax, notify::INVALID_SYNTAX, vec![], vec![]),
            (
                Refusal::ChildNotFound([9; 4]),
                notify::CHILD_SA_NOT_FOUND,
                vec![9; 4],
                vec![],
            ),
            (
                Refusal::TemporaryFailure,
                notify::TEMPORARY_FAILURE,
                vec![],
                vec![],
            ),
            (
                Refusal::NoAdditionalSas,
                notify::NO_ADDITIONAL_SAS,
                vec![],
                vec![],
            ),
        ];
        for (refusal, kind, spi, data) in cases {
            let Payload::Notify(n) = refusal.notify() else {
                panic!("a notify")
            };
            assert_eq!((n.kind, n.spi, n.data), (kind, spi, data), "{refusal:?}");
        }
    }

    /// The responder's keys reproduce RFC 7296 §2.17 from the exchanged values, the new SA
    /// seals with the responder keys, and the gateway's mirror image opens what it seals.
    #[test]
    fn child_rekey_answers_with_and_without_pfs() {
        let rng = SystemRandom::new();
        for group in [None, Some(DhGroup::Ecp256), Some(DhGroup::Ecp384)] {
            let share = group.map(|g| KeyShare::generate(g, &rng).unwrap());
            let req = child_request(share.as_ref().map(|s| (s.group(), s.public_value())));
            let (reply, child) =
                answer_child(&req, ctx(), SUITE.cipher, |s| s == [0xc0, 0, 0, 1], &rng).unwrap();
            let (proposal, nr, ker) = parts(&reply);
            assert_eq!(proposal.spi, child.inbound_spi.to_vec());
            assert_eq!(child.outbound_spi, NEW_SPI);
            assert_eq!(child.role, Role::Responder);
            assert_eq!(nr.len(), NONCE_LEN);
            assert_eq!(ker.is_some(), group.is_some());
            assert_eq!(
                &reply[reply.len() - 2..],
                [Payload::TsI(req.tsi.clone()), Payload::TsR(req.tsr.clone())]
            );
            let shared = share.map(|s| s.agree(&ker.unwrap()).unwrap());
            let expected = keys::derive_child_keys(
                SUITE.prf,
                SUITE.cipher,
                &SK_D,
                shared.as_deref().map(|s| s.as_slice()),
                &req.ni,
                &nr,
            )
            .unwrap();
            assert_eq!(child.keys.encr_i, expected.encr_i);
            assert_eq!(child.keys.encr_r, expected.encr_r);
            let gateway_child = ChildSa {
                inbound_spi: NEW_SPI,
                outbound_spi: child.inbound_spi,
                cipher: SUITE.cipher,
                keys: expected,
                role: Role::Initiator,
            };
            let mut ours = EspSa::new(&child).unwrap();
            let mut gateway = EspSa::new(&gateway_child).unwrap();
            let mut out = Vec::new();
            ours.seal(&ipv4(40), &mut out).unwrap();
            let now = std::time::Instant::now();
            assert_eq!(gateway.open(&out, now), Ok(EspInbound::Packet(ipv4(40))));
            gateway.seal(&ipv4(41), &mut out).unwrap();
            assert_eq!(ours.open(&out, now), Ok(EspInbound::Packet(ipv4(41))));
        }
    }

    /// RFC 7296 §2.10: a nonce has at least 16 bytes and half the PRF's key size.
    #[test]
    fn nonces_shorter_than_half_the_prf_key_are_refused() {
        let rng = SystemRandom::new();
        for (prf, min) in [
            (Prf::HmacSha256, 16),
            (Prf::HmacSha384, 24),
            (Prf::HmacSha512, 32),
        ] {
            let ctx = Context {
                suite: IkeSuite { prf, ..SUITE },
                ..ctx()
            };
            for (len, ok) in [(min - 1, false), (min, true)] {
                let payloads =
                    child_rekey_request(OLD_SPI, NEW_SPI, &vec![1; len], None, SUITE.cipher);
                let result = match parse(&payloads) {
                    Ok(Request::Child(req)) => {
                        answer_child(&req, ctx, SUITE.cipher, |_| false, &rng).map(|_| ())
                    }
                    Ok(other) => panic!("not a child rekey: {other:?}"),
                    Err(e) => Err(e),
                };
                assert_eq!(result.is_ok(), ok, "{prf:?} nonce of {len}");
                if !ok {
                    assert_eq!(result, Err(Refusal::Syntax));
                }
                let share = KeyShare::generate(DhGroup::Ecp256, &rng).unwrap();
                let ike = ike_rekey_request(
                    [7; 8],
                    &vec![1; len],
                    (DhGroup::Ecp256, share.public_value()),
                    IkeSuite { prf, ..SUITE },
                );
                let result = match parse(&ike) {
                    Ok(Request::Ike(req)) => answer_ike(&req, ctx, &rng).map(|_| ()),
                    Ok(other) => panic!("not an IKE rekey: {other:?}"),
                    Err(e) => Err(e),
                };
                assert_eq!(result.is_ok(), ok, "{prf:?} IKE nonce of {len}");
            }
        }
    }

    #[test]
    fn child_rekey_refusals() {
        let rng = SystemRandom::new();
        let req = child_request(None);
        let cbc = Cipher::Cbc {
            key_len: 32,
            integ: crate::cbc_hmac::Integ::Sha256,
        };
        // A proposal that needs a key exchange but a request without KE payload.
        let mut needs_ke = req.clone();
        needs_ke.proposals[0].transforms.insert(
            1,
            crate::wire::Transform {
                kind: crate::wire::transform_type::KE,
                id: 19,
                key_len: None,
            },
        );
        assert_eq!(
            answer_child(&needs_ke, ctx(), SUITE.cipher, |_| false, &rng).err(),
            Some(Refusal::InvalidKe(DhGroup::Ecp256))
        );
        // A KE public value that is not a point.
        let bad_point = child_request(Some((DhGroup::Ecp256, &[0x11; 64])));
        assert_eq!(
            answer_child(&bad_point, ctx(), SUITE.cipher, |_| false, &rng).err(),
            Some(Refusal::NoProposal)
        );
        // AES-CBC in use but the gateway proposes only AES-GCM: still our offer.
        let (_, child) = answer_child(&req, ctx(), cbc, |_| false, &rng).unwrap();
        assert_eq!(child.cipher, SUITE.cipher);
    }

    /// RFC 7296 §2.18 from the old `SK_d`, the new SPIs in the proposal, and the gateway
    /// as original initiator: it seals with `SK_ei`, which we open.
    #[test]
    fn ike_rekey_answer_derives_from_the_old_sk_d() {
        let rng = SystemRandom::new();
        let share = KeyShare::generate(DhGroup::Curve25519, &rng).unwrap();
        let gateway_spi = [0xe1; 8];
        let ni = [0x71; 32];
        let payloads = ike_rekey_request(
            gateway_spi,
            &ni,
            (DhGroup::Curve25519, share.public_value()),
            SUITE,
        );
        let Ok(Request::Ike(req)) = parse(&payloads) else {
            panic!("an IKE rekey")
        };
        let (reply, sa) = answer_ike(&req, ctx(), &rng).unwrap();
        let (proposal, nr, ker) = parts(&reply);
        assert_eq!(proposal.protocol, protocol::IKE);
        assert_eq!(proposal.spi, sa.spi_r.to_vec());
        assert_eq!(sa.spi_i, gateway_spi);
        assert_eq!(sa.role, Role::Responder);
        assert_eq!(sa.suite.group, DhGroup::Curve25519);
        let shared = share.agree(&ker.unwrap()).unwrap();
        let seed = keys::rekey_skeyseed(SUITE.prf, &SK_D, &shared, &ni, &nr);
        let k = keys::derive_ike_keys(
            SUITE.prf,
            SUITE.cipher,
            &seed,
            &ni,
            &nr,
            &sa.spi_i,
            &sa.spi_r,
        )
        .unwrap();
        assert_eq!(sa.sk_d, k.sk_d);
        let mut gateway = ike_crypto(SUITE.cipher, &k, Role::Initiator).unwrap();
        let header = Header {
            spi_i: sa.spi_i,
            spi_r: sa.spi_r,
            exchange: exchange::INFORMATIONAL,
            flags: flags::INITIATOR,
            message_id: 0,
        };
        let msg = gateway.seal(&header, &[]).unwrap();
        assert!(sa.crypto.open(&msg).is_ok());
        let mut ours = sa.crypto;
        let back = ours
            .seal(
                &Header {
                    flags: flags::RESPONSE,
                    ..header
                },
                &[],
            )
            .unwrap();
        assert!(gateway.open(&back).is_ok());

        // Another PRF than the IKE SA's is refused.
        let other = ike_rekey_request(
            gateway_spi,
            &ni,
            (DhGroup::Curve25519, &[1; 32]),
            IkeSuite {
                prf: Prf::HmacSha512,
                ..SUITE
            },
        );
        let Ok(Request::Ike(req)) = parse(&other) else {
            panic!("an IKE rekey")
        };
        assert_eq!(
            answer_ike(&req, ctx(), &rng).err(),
            Some(Refusal::NoProposal)
        );
    }
}

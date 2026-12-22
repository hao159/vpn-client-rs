//! IKEv1 main mode with a pre-shared key (RFC 2409 §5.4), as the initiator: six messages
//! to an ISAKMP SA, with NAT detection (RFC 3947) and dead peer detection (RFC 3706).
//!
//! Nothing before the gateway's HASH_R is authenticated, so an unusable message is ignored
//! and only explains a later timeout. The one exception is a key exchange value outside its
//! group: our secret is used up by then, so the attempt ends and another one may follow. Aggressive mode, which hands a passive listener a
//! hash of the key to guess against, is not implemented.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ring::digest;
use ring::rand::SecureRandom;
use subtle::ConstantTimeEq;
use vpn_core::VpnError;

use super::Lifetimes;
use super::dh::{Group, Share};
use super::wire::{self, Header, Malformed, Proposal, Raw, Transform, exchange, payload};
use crate::cbc_hmac::{self, BLOCK_LEN};
use crate::config::IkePresharedKey;
use crate::handshake::random;
use crate::keys::{Prf, Secret};
use crate::l2tp_policy::Nat;
use crate::verifier::GatewayId;
use crate::wire::Identification;

/// MD5("RFC 3947"): NAT traversal with the final payload and port numbers.
pub(super) const VENDOR_NAT_T: [u8; 16] = [
    0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45, 0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f,
];
/// RFC 3706 §5.1: dead peer detection, version 1.0.
pub(super) const VENDOR_DPD: [u8; 16] = [
    0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9, 0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00,
];
const NONCE_LEN: usize = 32;
/// Phase 1 values: the ISAKMP protocol, KEY_IKE, AES-CBC and pre-shared key.
const PROTO_ISAKMP: u8 = 1;
const KEY_IKE: u8 = 1;
const ENCR_AES_CBC: u64 = 7;
const AUTH_PSK: u64 = 1;
/// Phase 1 attribute types (RFC 2409 appendix A).
pub(super) mod attribute {
    pub(crate) const ENCRYPTION: u16 = 1;
    pub(crate) const HASH: u16 = 2;
    pub(crate) const AUTHENTICATION: u16 = 3;
    pub(crate) const GROUP: u16 = 4;
    pub(crate) const LIFE_TYPE: u16 = 11;
    pub(crate) const LIFE_DURATION: u16 = 12;
    pub(crate) const KEY_LENGTH: u16 = 14;
}

/// Notify types.
pub(super) mod notify {
    pub(crate) const NO_PROPOSAL_CHOSEN: u16 = 14;
    /// The first status type; what lies below reports an error.
    pub(crate) const FIRST_STATUS: u16 = 16384;
    pub(crate) const RESPONDER_LIFETIME: u16 = 24576;
    pub(crate) const R_U_THERE: u16 = 36136;
    pub(crate) const R_U_THERE_ACK: u16 = 36137;
}

/// The hash of the SA. IKEv1 has no other PRF than its HMAC.
fn hash_id(prf: Prf) -> u64 {
    match prf {
        Prf::HmacSha256 => 4,
        Prf::HmacSha384 => 5,
        Prf::HmacSha512 => 6,
    }
}

const HASHES: [Prf; 3] = [Prf::HmacSha256, Prf::HmacSha384, Prf::HmacSha512];

/// The plain hash of the concatenated `parts`.
fn digest(prf: Prf, parts: &[&[u8]]) -> digest::Digest {
    let mut ctx = digest::Context::new(match prf {
        Prf::HmacSha256 => &digest::SHA256,
        Prf::HmacSha384 => &digest::SHA384,
        Prf::HmacSha512 => &digest::SHA512,
    });
    for part in parts {
        ctx.update(part);
    }
    ctx.finish()
}

fn first_block(digest: &digest::Digest) -> [u8; BLOCK_LEN] {
    *digest
        .as_ref()
        .first_chunk()
        .expect("a SHA-2 hash is longer than a block")
}

/// An IV and, after each message, the last ciphertext block that is the next one's IV.
pub(super) type Iv = [u8; BLOCK_LEN];

/// The keys and identity of an established ISAKMP SA.
pub(super) struct IsakmpSa {
    pub(super) cookie_i: [u8; 8],
    pub(super) cookie_r: [u8; 8],
    pub(super) prf: Prf,
    pub(super) skeyid_d: Secret,
    pub(super) skeyid_a: Secret,
    pub(super) encryption_key: Secret,
    /// The last ciphertext block of phase 1, from which each later exchange derives an IV.
    pub(super) phase1_iv: Iv,
    /// The gateway answers `R-U-THERE`.
    pub(super) dpd: bool,
    pub(super) nat: Nat,
    pub(super) lifetime: Duration,
}

impl fmt::Debug for IsakmpSa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IsakmpSa")
            .field("prf", &self.prf)
            .field("dpd", &self.dpd)
            .field("nat", &self.nat)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// A decrypted message whose HASH payload came first: what the hash claims and covers.
pub(super) struct Opened {
    pub(super) payloads: Vec<Raw>,
    hash: Vec<u8>,
    /// Everything after the HASH payload, without the padding.
    covered: Vec<u8>,
    pub(super) next_iv: Iv,
}

impl Opened {
    /// Whether the hash is `prf(SKEYID_a, prefix | covered)`.
    pub(super) fn verify(&self, sa: &IsakmpSa, prefix: &[&[u8]]) -> bool {
        let expected = sa.hash(prefix, &self.covered);
        bool::from(expected.ct_eq(&self.hash))
    }
}

impl IsakmpSa {
    /// The IV of the exchange `message_id` (RFC 2409 appendix B).
    pub(super) fn iv(&self, message_id: u32) -> Iv {
        let id = message_id.to_be_bytes();
        first_block(&digest(self.prf, &[&self.phase1_iv, &id]))
    }

    pub(super) fn hash(&self, prefix: &[&[u8]], covered: &[u8]) -> Secret {
        let input = [&prefix.concat(), covered].concat();
        self.prf.prf(&self.skeyid_a, &input)
    }

    fn header(&self, exchange: u8, message_id: u32) -> Header {
        Header {
            cookie_i: self.cookie_i,
            cookie_r: self.cookie_r,
            exchange,
            encrypted: true,
            message_id,
        }
    }

    /// Encrypts `HASH, payloads`, the hash covering `prefix` and the payloads; returns the
    /// message and the IV of the next one.
    pub(super) fn seal(
        &self,
        exchange: u8,
        message_id: u32,
        iv: &Iv,
        prefix: &[&[u8]],
        payloads: &[Raw],
    ) -> (Vec<u8>, Iv) {
        let hash = self.hash(prefix, &wire::encode_chain(payloads));
        let mut chain = vec![Raw::new(payload::HASH, hash.to_vec())];
        chain.extend_from_slice(payloads);
        let header = self.header(exchange, message_id);
        encrypt(&self.encryption_key, iv, &header, &chain)
    }

    /// An INFORMATIONAL message with one payload, under a fresh message id.
    pub(super) fn informational(
        &self,
        payload: Raw,
        rng: &dyn SecureRandom,
    ) -> Result<Vec<u8>, VpnError> {
        let id = message_id(rng)?;
        let prefix = id.to_be_bytes();
        Ok(self
            .seal(
                exchange::INFORMATIONAL,
                id,
                &self.iv(id),
                &[&prefix],
                &[payload],
            )
            .0)
    }

    /// Whether `header` names this SA.
    pub(super) fn owns(&self, header: &Header) -> bool {
        (header.cookie_i, header.cookie_r) == (self.cookie_i, self.cookie_r)
    }

    /// Decrypts the body of a message whose first payload is a HASH. Nothing in it is
    /// authentic until [`Opened::verify`].
    pub(super) fn open(&self, first: u8, body: &[u8], iv: &Iv) -> Result<Opened, Malformed> {
        let (plain, next_iv) = decrypt(&self.encryption_key, iv, body)?;
        let (mut payloads, len) = wire::decode_chain(first, &plain)?;
        if payloads.first().is_none_or(|p| p.kind != payload::HASH) {
            return Err(Malformed);
        }
        let hash = payloads.remove(0).body;
        Ok(Opened {
            covered: plain[4 + hash.len()..len].to_vec(),
            payloads,
            hash,
            next_iv,
        })
    }

    /// A Delete payload for our inbound ESP `spi`, or for this SA itself.
    pub(super) fn delete(&self, spi: Option<[u8; 4]>) -> Raw {
        let cookies = [self.cookie_i, self.cookie_r].concat();
        let (protocol, spi) = match &spi {
            Some(spi) => (super::PROTO_ESP, spi.as_slice()),
            None => (PROTO_ISAKMP, cookies.as_slice()),
        };
        let spi_len = u8::try_from(spi.len()).expect("4 or 16");
        Raw::new(
            payload::DELETE,
            [&wire::DOI[..], &[protocol, spi_len, 0, 1], spi].concat(),
        )
    }

    /// The payloads of an authentic INFORMATIONAL message.
    pub(super) fn open_informational(
        &self,
        header: &Header,
        first: u8,
        body: &[u8],
    ) -> Option<Vec<Raw>> {
        let opened = self.open(first, body, &self.iv(header.message_id)).ok()?;
        opened
            .verify(self, &[&header.message_id.to_be_bytes()])
            .then_some(opened.payloads)
    }

    /// Whether a Delete payload names this SA.
    pub(super) fn is_deleted_by(&self, delete: &[u8]) -> bool {
        let cookies = [self.cookie_i, self.cookie_r].concat();
        Self::deleted(PROTO_ISAKMP, delete).is_some_and(|spis| spis.contains(&&cookies[..]))
    }

    /// The SPIs a Delete payload for `protocol` names.
    pub(super) fn deleted(protocol: u8, body: &[u8]) -> Option<Vec<&[u8]>> {
        let rest = body.strip_prefix(&wire::DOI)?;
        let [found, spi_len, hi, lo, spis @ ..] = rest else {
            return None;
        };
        let (len, count) = (usize::from(*spi_len), u16::from_be_bytes([*hi, *lo]));
        (*found == protocol && len > 0 && spis.len() == len * usize::from(count))
            .then(|| spis.chunks(len).collect())
    }

    /// A Notify payload about this SA, such as `R-U-THERE`.
    pub(super) fn notify(&self, kind: u16, data: &[u8]) -> Raw {
        let spi = [self.cookie_i, self.cookie_r].concat();
        encode_notify(PROTO_ISAKMP, &spi, kind, data)
    }
}

pub(super) fn encode_notify(protocol: u8, spi: &[u8], kind: u16, data: &[u8]) -> Raw {
    let spi_len = u8::try_from(spi.len()).expect("at most 16");
    Raw::new(
        payload::NOTIFY,
        [
            &wire::DOI[..],
            &[protocol, spi_len],
            &kind.to_be_bytes(),
            spi,
            data,
        ]
        .concat(),
    )
}

/// The protocol, type and data of a Notify payload.
pub(super) fn decode_notify(body: &[u8]) -> Option<(u8, u16, &[u8])> {
    let [protocol, spi_len, hi, lo, rest @ ..] = body.strip_prefix(&wire::DOI)? else {
        return None;
    };
    let (_, data) = rest.split_at_checked(usize::from(*spi_len))?;
    Some((*protocol, u16::from_be_bytes([*hi, *lo]), data))
}

/// The lifetime in seconds a RESPONDER-LIFETIME notify gives an SA of `protocol`, whose
/// life type attribute is `kind`.
pub(super) fn responder_lifetime(payloads: &[Raw], protocol: u8, kind: u16) -> Option<Duration> {
    let (_, _, data) = wire::all(payloads, payload::NOTIFY)
        .filter_map(decode_notify)
        .find(|(p, k, _)| (*p, *k) == (protocol, notify::RESPONDER_LIFETIME))?;
    wire::decode_attributes(data)
        .ok()?
        .seconds(kind)
        .map(Duration::from_secs)
}

/// The lifetime the gateway announces for the ISAKMP SA, if it does.
pub(super) fn isakmp_lifetime(payloads: &[Raw]) -> Option<Duration> {
    responder_lifetime(payloads, PROTO_ISAKMP, attribute::LIFE_TYPE)
}

/// A random nonzero message id.
pub(super) fn message_id(rng: &dyn SecureRandom) -> Result<u32, VpnError> {
    loop {
        let id = u32::from_be_bytes(random::<4>(rng)?);
        if id != 0 {
            return Ok(id);
        }
    }
}

pub(super) fn encrypt(key: &[u8], iv: &Iv, header: &Header, payloads: &[Raw]) -> (Vec<u8>, Iv) {
    let mut body = wire::encode_chain(payloads);
    body.resize(body.len().next_multiple_of(BLOCK_LEN), 0);
    cbc_hmac::encrypt(key, iv, &mut body).expect("whole blocks and a derived AES key");
    let next = *body.last_chunk().expect("at least one payload");
    let first = payloads.first().map_or(0, |p| p.kind);
    (wire::encode(header, first, &body), next)
}

pub(super) fn decrypt(key: &[u8], iv: &Iv, body: &[u8]) -> Result<(Vec<u8>, Iv), Malformed> {
    let next = *body.last_chunk().ok_or(Malformed)?;
    let mut plain = body.to_vec();
    cbc_hmac::decrypt(key, iv, &mut plain).map_err(|_| Malformed)?;
    Ok((plain, next))
}

/// What a main mode message means.
pub(super) enum Step {
    /// Not the awaited message; the text, if any, explains a later timeout.
    Ignore(Option<String>),
    /// The next request is ready.
    Send,
    /// The gateway proved the key.
    Done(Box<IsakmpSa>),
    /// The gateway proved the key but is not the configured one ([`VpnError::Rejected`]),
    /// or the exchange cannot go on.
    Failed(VpnError),
}

/// Keys agreed after the fourth message, not yet authenticated.
struct Agreed {
    sa: IsakmpSa,
    skeyid: Secret,
    public_i: Vec<u8>,
    public_r: Vec<u8>,
}

struct KeyExchange {
    /// Of the selection; the rest of the exchange must keep it.
    cookie_r: [u8; 8],
    suite: Suite,
    share: Share,
    nonce: [u8; NONCE_LEN],
    dpd: bool,
}

enum State {
    /// Sent the offer.
    Offered,
    /// Sent our public value and nonce in the selected suite.
    KeyExchange(KeyExchange),
    /// Sent our identity and proof.
    Identity(Box<Agreed>),
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Suite {
    key_len: usize,
    prf: Prf,
    group: Group,
    lifetime: Duration,
}

/// Who takes part in a main mode.
#[derive(Clone)]
pub(super) struct Parties {
    pub(super) psk: IkePresharedKey,
    /// Our identity.
    pub(super) idi: Identification,
    /// The identity the gateway must prove.
    pub(super) gateway_id: GatewayId,
    /// Our address and the gateway's, for NAT detection.
    pub(super) local: SocketAddr,
    pub(super) gateway: SocketAddr,
    pub(super) lifetimes: Lifetimes,
}

/// One main mode exchange.
pub(super) struct MainMode {
    parties: Parties,
    cookie_i: [u8; 8],
    sa_body: Vec<u8>,
    request: Vec<u8>,
    state: State,
}

fn offer(lifetime: Duration) -> Proposal {
    let mut transforms = Vec::new();
    for key_bits in [256, 128] {
        for prf in HASHES {
            for group in Group::ALL {
                transforms.push(Transform {
                    number: u8::try_from(transforms.len() + 1).expect("18 transforms"),
                    id: KEY_IKE,
                    attributes: vec![
                        (attribute::ENCRYPTION, ENCR_AES_CBC),
                        (attribute::KEY_LENGTH, key_bits),
                        (attribute::HASH, hash_id(prf)),
                        (attribute::GROUP, u64::from(group.id())),
                        (attribute::AUTHENTICATION, AUTH_PSK),
                        (attribute::LIFE_TYPE, 1),
                        (attribute::LIFE_DURATION, lifetime.as_secs()),
                    ],
                });
            }
        }
    }
    Proposal {
        number: 1,
        protocol: PROTO_ISAKMP,
        spi: Vec::new(),
        transforms,
    }
}

/// The one offered suite the gateway's SA payload selects, for `longest` or less.
fn select(body: &[u8], longest: Duration) -> Option<Suite> {
    let proposals = wire::decode_sa(body).ok()?;
    let [proposal] = proposals.as_slice() else {
        return None;
    };
    let [t] = proposal.transforms.as_slice() else {
        return None;
    };
    if proposal.protocol != PROTO_ISAKMP
        || t.id != KEY_IKE
        || t.get(attribute::ENCRYPTION) != Some(ENCR_AES_CBC)
        || t.get(attribute::AUTHENTICATION) != Some(AUTH_PSK)
    {
        return None;
    }
    let hash = t.get(attribute::HASH)?;
    let group = t.get(attribute::GROUP)?;
    let lifetime = t.seconds(attribute::LIFE_TYPE).map(Duration::from_secs);
    Some(Suite {
        key_len: match t.get(attribute::KEY_LENGTH)? {
            128 => 16,
            256 => 32,
            _ => return None,
        },
        prf: HASHES.into_iter().find(|p| hash_id(*p) == hash)?,
        group: Group::ALL
            .into_iter()
            .find(|g| u64::from(g.id()) == group)?,
        lifetime: lifetime.map_or(longest, |l| l.min(longest)),
    })
}

/// RFC 3947 §3.2: the hash of the cookies, an address and its port.
pub(super) fn nat_hash(prf: Prf, cookies: [&[u8; 8]; 2], addr: SocketAddr) -> Vec<u8> {
    let ip = match addr.ip() {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    let port = addr.port().to_be_bytes();
    digest(prf, &[cookies[0], cookies[1], &ip, &port])
        .as_ref()
        .to_vec()
}

fn id_body(id: &Identification) -> Vec<u8> {
    // Protocol and port 0: the identity is not tied to a port, which a translator changes.
    [&[id.id_type, 0, 0, 0][..], &id.data].concat()
}

impl MainMode {
    /// Offers our suites; [`request`](Self::request) is the first message.
    pub(super) fn new(parties: Parties, rng: &dyn SecureRandom) -> Result<Self, VpnError> {
        let cookie_i = loop {
            let cookie = random::<8>(rng)?;
            if cookie != [0; 8] {
                break cookie;
            }
        };
        let sa_body = wire::encode_sa(&offer(parties.lifetimes.isakmp));
        let mut mode = Self {
            parties,
            cookie_i,
            sa_body: sa_body.clone(),
            request: Vec::new(),
            state: State::Offered,
        };
        mode.request = mode.plain(
            [0; 8],
            &[
                Raw::new(payload::SA, sa_body),
                Raw::new(payload::VENDOR, VENDOR_NAT_T),
                Raw::new(payload::VENDOR, VENDOR_DPD),
            ],
        );
        Ok(mode)
    }

    /// The message to send, and to resend until it is answered.
    pub(super) fn request(&self) -> &[u8] {
        &self.request
    }

    /// Whether our proof of the key is the message waiting for an answer.
    pub(super) fn awaiting_proof(&self) -> bool {
        matches!(self.state, State::Identity(_))
    }

    /// Whether `header` answers this exchange.
    pub(super) fn owns(&self, header: &Header) -> bool {
        header.cookie_i == self.cookie_i
    }

    fn header(&self, cookie_r: [u8; 8], encrypted: bool) -> Header {
        Header {
            cookie_i: self.cookie_i,
            cookie_r,
            exchange: exchange::MAIN,
            encrypted,
            message_id: 0,
        }
    }

    fn plain(&self, cookie_r: [u8; 8], payloads: &[Raw]) -> Vec<u8> {
        let first = payloads.first().map_or(0, |p| p.kind);
        wire::encode(
            &self.header(cookie_r, false),
            first,
            &wire::encode_chain(payloads),
        )
    }

    pub(super) fn on_message(&mut self, msg: &[u8], rng: &dyn SecureRandom) -> Step {
        let Ok((header, first, body)) = wire::decode(msg) else {
            return Step::Ignore(None);
        };
        if !self.owns(&header) || header.cookie_r == [0; 8] && header.exchange == exchange::MAIN {
            return Step::Ignore(None);
        }
        if header.exchange == exchange::INFORMATIONAL && !header.encrypted {
            let refusal = wire::decode_chain(first, body)
                .ok()
                .and_then(|(p, _)| only_notify(&p));
            return Step::Ignore(
                refusal
                    .map(|kind| format!("gateway refused main mode: {}", super::notify_name(kind))),
            );
        }
        if header.exchange != exchange::MAIN || header.message_id != 0 {
            return Step::Ignore(None);
        }
        match std::mem::replace(&mut self.state, State::Done) {
            State::Offered if !header.encrypted => {
                self.on_selection(header.cookie_r, first, body, rng)
            }
            State::KeyExchange(ours) if !header.encrypted && ours.cookie_r == header.cookie_r => {
                self.on_key_exchange(first, body, ours)
            }
            State::Identity(agreed) if header.encrypted && agreed.sa.owns(&header) => {
                self.on_identity(first, body, agreed)
            }
            other => {
                self.state = other;
                Step::Ignore(None)
            }
        }
    }

    fn on_selection(
        &mut self,
        cookie_r: [u8; 8],
        first: u8,
        body: &[u8],
        rng: &dyn SecureRandom,
    ) -> Step {
        self.state = State::Offered;
        let Ok((payloads, _)) = wire::decode_chain(first, body) else {
            return Step::Ignore(None);
        };
        let Some(suite) = wire::only(&payloads, payload::SA)
            .and_then(|body| select(body, self.parties.lifetimes.isakmp))
        else {
            return Step::Ignore(Some("gateway selected no offered IKEv1 proposal".into()));
        };
        let announces = |vendor: &[u8]| wire::all(&payloads, payload::VENDOR).any(|v| v == vendor);
        if !announces(&VENDOR_NAT_T) {
            return Step::Ignore(Some(
                "gateway does not support RFC 3947 NAT traversal".into(),
            ));
        }
        let share = match Share::generate(suite.group, rng) {
            Ok(share) => share,
            Err(e) => return Step::Failed(VpnError::Engine(e.to_string())),
        };
        let nonce = match random::<NONCE_LEN>(rng) {
            Ok(nonce) => nonce,
            Err(e) => return Step::Failed(e),
        };
        let cookies = [&self.cookie_i, &cookie_r];
        // The gateway's address, then ours; an address nobody has makes the gateway detect
        // a translator, so ESP is always UDP-encapsulated and needs no raw socket.
        let unspecified = SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 0);
        self.request = self.plain(
            cookie_r,
            &[
                Raw::new(payload::KE, share.public_value()),
                Raw::new(payload::NONCE, nonce),
                Raw::new(
                    payload::NAT_D,
                    nat_hash(suite.prf, cookies, self.parties.gateway),
                ),
                Raw::new(payload::NAT_D, nat_hash(suite.prf, cookies, unspecified)),
            ],
        );
        self.state = State::KeyExchange(KeyExchange {
            cookie_r,
            suite,
            share,
            nonce,
            dpd: announces(&VENDOR_DPD),
        });
        Step::Send
    }

    fn on_key_exchange(&mut self, first: u8, body: &[u8], ours: KeyExchange) -> Step {
        let payloads = wire::decode_chain(first, body)
            .map(|(p, _)| p)
            .unwrap_or_default();
        // Our own values sent back to us are no answer.
        let (Some(public_r), Some(nr)) = (
            wire::only(&payloads, payload::KE).filter(|v| *v != ours.share.public_value()),
            wire::only(&payloads, payload::NONCE)
                .filter(|n| (8..=256).contains(&n.len()) && *n != ours.nonce),
        ) else {
            // Most likely the gateway repeating its selection; keep waiting.
            self.state = State::KeyExchange(ours);
            return Step::Ignore(None);
        };
        let detections: Vec<&[u8]> = wire::all(&payloads, payload::NAT_D).collect();
        let [seen, own @ ..] = detections.as_slice() else {
            self.state = State::KeyExchange(ours);
            return Step::Ignore(Some("gateway sent no NAT detection".into()));
        };
        let KeyExchange {
            cookie_r,
            suite,
            share,
            nonce: ni,
            dpd,
        } = ours;
        let public_i = share.public_value().to_vec();
        let shared = match share.agree(public_r) {
            Ok(shared) => shared,
            Err(e) => return Step::Failed(VpnError::Handshake(format!("IKEv1 main mode: {e}"))),
        };
        let prf = suite.prf;
        let cookies = [&self.cookie_i, &cookie_r];
        let nat = Nat {
            local: *seen != nat_hash(prf, cookies, self.parties.local),
            peer: !own.contains(&nat_hash(prf, cookies, self.parties.gateway).as_slice()),
        };
        // RFC 2409 §5: SKEYID and the three keys derived from it.
        let nonces = [&ni[..], nr].concat();
        let skeyid = prf.prf(self.parties.psk.as_bytes(), &nonces);
        let key = |previous: &[u8], n: u8| {
            let input = zeroize::Zeroizing::new(
                [previous, &shared, &self.cookie_i, &cookie_r, &[n]].concat(),
            );
            prf.prf(&skeyid, &input)
        };
        let skeyid_d = key(&[], 0);
        let skeyid_a = key(&skeyid_d, 1);
        let mut skeyid_e = key(&skeyid_a, 2);
        skeyid_e.truncate(suite.key_len);
        let sa = IsakmpSa {
            cookie_i: self.cookie_i,
            cookie_r,
            prf,
            skeyid_d,
            skeyid_a,
            encryption_key: skeyid_e,
            phase1_iv: first_block(&digest(prf, &[&public_i, public_r])),
            dpd,
            nat,
            lifetime: suite.lifetime,
        };
        // No INITIAL-CONTACT: with a key several clients share, a gateway would drop the
        // tunnel of another one that shows the same private address.
        let mut agreed = Agreed {
            sa,
            skeyid,
            public_i,
            public_r: public_r.to_vec(),
        };
        let id = id_body(&self.parties.idi);
        let proof = agreed.proof(true, &self.sa_body, &id);
        let (request, next_iv) = encrypt(
            &agreed.sa.encryption_key,
            &agreed.sa.phase1_iv,
            &self.header(cookie_r, true),
            &[
                Raw::new(payload::ID, id),
                Raw::new(payload::HASH, proof.to_vec()),
            ],
        );
        agreed.sa.phase1_iv = next_iv;
        self.request = request;
        self.state = State::Identity(Box::new(agreed));
        Step::Send
    }

    fn on_identity(&mut self, first: u8, body: &[u8], mut agreed: Box<Agreed>) -> Step {
        let opened = decrypt(&agreed.sa.encryption_key, &agreed.sa.phase1_iv, body)
            .and_then(|(plain, iv)| Ok((wire::decode_chain(first, &plain)?.0, iv)));
        let proven = opened.ok().and_then(|(payloads, iv)| {
            let id = wire::only(&payloads, payload::ID)?.to_vec();
            let received = wire::only(&payloads, payload::HASH)?;
            let expected = agreed.proof(false, &self.sa_body, &id);
            bool::from(expected.ct_eq(received)).then_some((payloads, id, iv))
        });
        let Some((payloads, id, iv)) = proven else {
            self.state = State::Identity(agreed);
            return Step::Ignore(Some(
                "gateway did not prove the pre-shared key in main mode".into(),
            ));
        };
        let [id_type, _, _, _, data @ ..] = id.as_slice() else {
            return Step::Failed(VpnError::Rejected(
                "gateway sent a malformed identity".into(),
            ));
        };
        let idr = Identification::new(*id_type, data.to_vec());
        agreed.sa.phase1_iv = iv;
        if !self.parties.gateway_id.matches(&idr) {
            return Step::Failed(VpnError::Rejected(format!(
                "gateway identifies itself as {}, not as the configured gateway_id",
                super::describe(&idr)
            )));
        }
        if let Some(l) = isakmp_lifetime(&payloads) {
            agreed.sa.lifetime = agreed.sa.lifetime.min(l);
        }
        Step::Done(Box::new(agreed.sa))
    }
}

impl Agreed {
    /// HASH_I or HASH_R (RFC 2409 §5) over the sender's identity payload body.
    fn proof(&self, initiator: bool, sa_body: &[u8], id: &[u8]) -> Secret {
        let sa = &self.sa;
        let sides = [
            (&self.public_i, &sa.cookie_i),
            (&self.public_r, &sa.cookie_r),
        ];
        let [own, other] = if initiator {
            sides
        } else {
            [sides[1], sides[0]]
        };
        let input = [&own.0[..], other.0, own.1, other.1, sa_body, id].concat();
        sa.prf.prf(&self.skeyid, &input)
    }
}

/// The error type of an unprotected notify, if the message is one.
fn only_notify(payloads: &[Raw]) -> Option<u16> {
    let (_, kind, _) = decode_notify(wire::only(payloads, payload::NOTIFY)?)?;
    (kind < notify::FIRST_STATUS).then_some(kind)
}

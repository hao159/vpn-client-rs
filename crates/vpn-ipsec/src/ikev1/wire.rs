//! The ISAKMP codec (RFC 2408 §3, RFC 2407 §4.6): the header, generic payload chains, SA
//! payloads and attributes. Payload bodies stay bytes; the exchanges read them.

/// Payload types (RFC 2408 §3.1, RFC 3947 §3.2 and §5.2).
pub(super) mod payload {
    pub(crate) const SA: u8 = 1;
    const PROPOSAL: u8 = 2;
    const TRANSFORM: u8 = 3;
    pub(crate) const KE: u8 = 4;
    pub(crate) const ID: u8 = 5;
    pub(crate) const HASH: u8 = 8;
    pub(crate) const NONCE: u8 = 10;
    pub(crate) const NOTIFY: u8 = 11;
    pub(crate) const DELETE: u8 = 12;
    pub(crate) const VENDOR: u8 = 13;
    pub(crate) const NAT_D: u8 = 20;
    pub(crate) const NAT_OA: u8 = 21;
    pub(super) const INNER: (u8, u8) = (PROPOSAL, TRANSFORM);
}

/// Exchange types.
pub(super) mod exchange {
    pub(crate) const MAIN: u8 = 2;
    pub(crate) const INFORMATIONAL: u8 = 5;
    pub(crate) const QUICK: u8 = 32;
}

pub(super) const HEADER_LEN: usize = 28;
/// The IPsec DOI, and its only situation, SIT_IDENTITY_ONLY.
pub(super) const DOI: [u8; 4] = [0, 0, 0, 1];
const SITUATION: [u8; 4] = [0, 0, 0, 1];
/// ISAKMP version 1.0.
const VERSION: u8 = 0x10;
const FLAG_ENCRYPTED: u8 = 1;
/// More payloads, proposals or transforms than any gateway sends.
pub(super) const MAX_ITEMS: usize = 64;

/// A message that does not decode; it is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed ISAKMP message")]
pub(super) struct Malformed;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Header {
    pub(super) cookie_i: [u8; 8],
    pub(super) cookie_r: [u8; 8],
    pub(super) exchange: u8,
    pub(super) encrypted: bool,
    pub(super) message_id: u32,
}

/// One payload: its type and body, without the generic header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Raw {
    pub(super) kind: u8,
    pub(super) body: Vec<u8>,
}

impl Raw {
    pub(super) fn new(kind: u8, body: impl Into<Vec<u8>>) -> Self {
        Self {
            kind,
            body: body.into(),
        }
    }
}

/// The body of the only payload of type `kind`; `None` when there is none or several.
pub(super) fn only(payloads: &[Raw], kind: u8) -> Option<&[u8]> {
    let mut found = payloads.iter().filter(|p| p.kind == kind);
    let first = found.next()?;
    found.next().is_none().then_some(first.body.as_slice())
}

/// Every body of type `kind`, in order.
pub(super) fn all(payloads: &[Raw], kind: u8) -> impl Iterator<Item = &[u8]> {
    payloads
        .iter()
        .filter(move |p| p.kind == kind)
        .map(|p| p.body.as_slice())
}

/// The payloads as a chain of generic headers and bodies.
pub(super) fn encode_chain(payloads: &[Raw]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, p) in payloads.iter().enumerate() {
        out.push(payloads.get(i + 1).map_or(0, |n| n.kind));
        out.push(0);
        out.extend_from_slice(&length(4 + p.body.len()));
        out.extend_from_slice(&p.body);
    }
    out
}

fn length(len: usize) -> [u8; 2] {
    u16::try_from(len)
        .expect("our own payloads are short")
        .to_be_bytes()
}

/// Splits a chain whose first payload has type `first`; returns the payloads and the
/// length of the chain. What follows it is the caller's to judge (encryption padding).
pub(super) fn decode_chain(first: u8, bytes: &[u8]) -> Result<(Vec<Raw>, usize), Malformed> {
    let (mut kind, mut at, mut out) = (first, 0, Vec::new());
    while kind != 0 {
        let head = bytes.get(at..at + 4).ok_or(Malformed)?;
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if len < 4 || out.len() == MAX_ITEMS {
            return Err(Malformed);
        }
        let body = bytes.get(at + 4..at + len).ok_or(Malformed)?;
        out.push(Raw::new(kind, body));
        kind = head[0];
        at += len;
    }
    Ok((out, at))
}

/// A message: the header and `body`, which starts with a payload of type `first`.
pub(super) fn encode(header: &Header, first: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&header.cookie_i);
    out.extend_from_slice(&header.cookie_r);
    out.extend_from_slice(&[
        first,
        VERSION,
        header.exchange,
        if header.encrypted { FLAG_ENCRYPTED } else { 0 },
    ]);
    out.extend_from_slice(&header.message_id.to_be_bytes());
    let len = u32::try_from(HEADER_LEN + body.len()).expect("our own messages are short");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// The header, the type of the first payload and the body.
pub(super) fn decode(msg: &[u8]) -> Result<(Header, u8, &[u8]), Malformed> {
    let head: &[u8; HEADER_LEN] = msg.first_chunk().ok_or(Malformed)?;
    let word = |at: usize| u32::from_be_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
    let eight = |at: usize| std::array::from_fn(|i| head[at + i]);
    if head[17] >> 4 != 1 || usize::try_from(word(24)) != Ok(msg.len()) {
        return Err(Malformed);
    }
    let header = Header {
        cookie_i: eight(0),
        cookie_r: eight(8),
        exchange: head[18],
        encrypted: head[19] & FLAG_ENCRYPTED != 0,
        message_id: word(20),
    };
    Ok((header, head[16], &msg[HEADER_LEN..]))
}

/// One transform and its attributes, each a type and a value of at most eight bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Transform {
    pub(super) number: u8,
    pub(super) id: u8,
    pub(super) attributes: Vec<(u16, u64)>,
}

impl Transform {
    /// The value of the attribute `kind`, given exactly once.
    pub(super) fn get(&self, kind: u16) -> Option<u64> {
        let mut found = self.attributes.iter().filter(|(k, _)| *k == kind);
        let (_, value) = found.next()?;
        found.next().is_none().then_some(*value)
    }

    /// The lifetime in seconds under the attribute pair `kind` (life type) and `kind + 1`
    /// (duration), which may repeat for a lifetime in kilobytes.
    pub(super) fn seconds(&self, kind: u16) -> Option<u64> {
        self.attributes
            .windows(2)
            .find(|w| w[0] == (kind, 1) && w[1].0 == kind + 1)
            .map(|w| w[1].1)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Proposal {
    pub(super) number: u8,
    pub(super) protocol: u8,
    pub(super) spi: Vec<u8>,
    pub(super) transforms: Vec<Transform>,
}

/// The body of an SA payload with one proposal.
pub(super) fn encode_sa(proposal: &Proposal) -> Vec<u8> {
    let transforms: Vec<Raw> = proposal
        .transforms
        .iter()
        .map(|t| {
            let mut body = vec![t.number, t.id, 0, 0];
            for (kind, value) in &t.attributes {
                match u16::try_from(*value) {
                    Ok(short) => {
                        body.extend_from_slice(&(0x8000 | kind).to_be_bytes());
                        body.extend_from_slice(&short.to_be_bytes());
                    }
                    Err(_) => {
                        body.extend_from_slice(&kind.to_be_bytes());
                        body.extend_from_slice(&length(8));
                        body.extend_from_slice(&value.to_be_bytes());
                    }
                }
            }
            Raw::new(payload::INNER.1, body)
        })
        .collect();
    let count = |n: usize| u8::try_from(n).expect("our own offers are short");
    let mut body = vec![
        proposal.number,
        proposal.protocol,
        count(proposal.spi.len()),
        count(transforms.len()),
    ];
    body.extend_from_slice(&proposal.spi);
    body.extend_from_slice(&encode_chain(&transforms));
    [
        &DOI[..],
        &SITUATION,
        &encode_chain(&[Raw::new(payload::INNER.0, body)]),
    ]
    .concat()
}

/// The proposals of an SA payload body for the IPsec DOI.
pub(super) fn decode_sa(body: &[u8]) -> Result<Vec<Proposal>, Malformed> {
    let rest = body
        .strip_prefix(&DOI)
        .and_then(|b| b.strip_prefix(&SITUATION))
        .ok_or(Malformed)?;
    let whole = |kind: u8, bytes: &[u8]| -> Result<Vec<Raw>, Malformed> {
        let (items, used) = decode_chain(kind, bytes)?;
        (used == bytes.len() && items.iter().all(|i| i.kind == kind))
            .then_some(items)
            .ok_or(Malformed)
    };
    whole(payload::INNER.0, rest)?
        .iter()
        .map(|p| {
            let [number, protocol, spi_len, count, rest @ ..] = p.body.as_slice() else {
                return Err(Malformed);
            };
            let (spi, transforms) = rest
                .split_at_checked(usize::from(*spi_len))
                .ok_or(Malformed)?;
            let transforms = whole(payload::INNER.1, transforms)?
                .iter()
                .map(|t| decode_transform(&t.body))
                .collect::<Result<Vec<_>, _>>()?;
            if transforms.len() != usize::from(*count) {
                return Err(Malformed);
            }
            Ok(Proposal {
                number: *number,
                protocol: *protocol,
                spi: spi.to_vec(),
                transforms,
            })
        })
        .collect()
}

fn decode_transform(body: &[u8]) -> Result<Transform, Malformed> {
    let [number, id, _, _, attributes @ ..] = body else {
        return Err(Malformed);
    };
    Ok(Transform {
        number: *number,
        id: *id,
        ..decode_attributes(attributes)?
    })
}

/// A bare attribute list, as a RESPONDER-LIFETIME notify carries, in a transform without
/// a number or id.
pub(super) fn decode_attributes(mut rest: &[u8]) -> Result<Transform, Malformed> {
    let mut attributes = Vec::new();
    while let Some((head, tail)) = rest.split_first_chunk::<4>() {
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let short = u16::from_be_bytes([head[2], head[3]]);
        if attributes.len() == MAX_ITEMS {
            return Err(Malformed);
        }
        if kind & 0x8000 != 0 {
            attributes.push((kind & 0x7fff, u64::from(short)));
            rest = tail;
        } else {
            let (value, tail) = tail.split_at_checked(usize::from(short)).ok_or(Malformed)?;
            if value.is_empty() || value.len() > 8 {
                return Err(Malformed);
            }
            let value = value.iter().fold(0, |v, b| v << 8 | u64::from(*b));
            attributes.push((kind, value));
            rest = tail;
        }
    }
    if !rest.is_empty() {
        return Err(Malformed);
    }
    Ok(Transform {
        number: 0,
        id: 0,
        attributes,
    })
}

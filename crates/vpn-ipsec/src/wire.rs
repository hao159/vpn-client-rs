//! IKEv2 message codec (RFC 7296 §3): the fixed header and the payloads this client
//! sends or must understand.
//!
//! Parsing is strict and bounded: every length is checked against the bytes that remain,
//! a message is at most [`MAX_MESSAGE_LEN`] bytes, payload, proposal, transform, selector
//! and attribute counts are capped, unknown non-critical payloads are skipped and an
//! unknown critical payload is an error. Parsers take `&[u8]` and return `Result`; none
//! of them panics on any input.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Largest IKE message accepted or produced.
pub(crate) const MAX_MESSAGE_LEN: usize = 64 * 1024;
/// Size of the fixed IKE header.
pub(crate) const HEADER_LEN: usize = 28;
/// Size of a generic payload header.
pub(crate) const GENERIC_HEADER_LEN: usize = 4;
/// Most payloads accepted in one message (or one SK payload's plaintext).
const MAX_PAYLOADS: usize = 64;
/// Most proposals accepted in one SA payload.
const MAX_PROPOSALS: usize = 16;
/// Most transforms accepted in one proposal.
const MAX_TRANSFORMS: usize = 64;
/// Most traffic selectors accepted in one TS payload.
const MAX_SELECTORS: usize = 16;
/// Most attributes accepted in one CP payload.
const MAX_CP_ATTRIBUTES: usize = 32;
/// Most SPIs accepted in one Delete payload.
const MAX_DELETE_SPIS: usize = 64;

/// IKE version byte: major 2, minor 0.
pub(crate) const VERSION: u8 = 0x20;

/// Exchange types (RFC 7296 §3.1).
pub(crate) mod exchange {
    /// `IKE_SA_INIT`.
    pub(crate) const IKE_SA_INIT: u8 = 34;
    /// `IKE_AUTH`.
    pub(crate) const IKE_AUTH: u8 = 35;
    /// `CREATE_CHILD_SA`.
    pub(crate) const CREATE_CHILD_SA: u8 = 36;
    /// `INFORMATIONAL`.
    pub(crate) const INFORMATIONAL: u8 = 37;
}

/// Header flags (RFC 7296 §3.1).
pub(crate) mod flags {
    /// Sent by the original initiator of the IKE SA.
    pub(crate) const INITIATOR: u8 = 0x08;
    /// Higher version supported.
    pub(crate) const VERSION: u8 = 0x10;
    /// The message is a response.
    pub(crate) const RESPONSE: u8 = 0x20;
}

/// Payload type numbers (RFC 7296 §3.2).
pub(crate) mod payload_type {
    /// No next payload.
    pub(crate) const NONE: u8 = 0;
    /// Security Association.
    pub(crate) const SA: u8 = 33;
    /// Key Exchange.
    pub(crate) const KE: u8 = 34;
    /// Identification - Initiator.
    pub(crate) const IDI: u8 = 35;
    /// Identification - Responder.
    pub(crate) const IDR: u8 = 36;
    /// Certificate.
    pub(crate) const CERT: u8 = 37;
    /// Certificate Request.
    pub(crate) const CERTREQ: u8 = 38;
    /// Authentication.
    pub(crate) const AUTH: u8 = 39;
    /// Nonce.
    pub(crate) const NONCE: u8 = 40;
    /// Notify.
    pub(crate) const NOTIFY: u8 = 41;
    /// Delete.
    pub(crate) const DELETE: u8 = 42;
    /// Vendor ID.
    pub(crate) const VENDOR: u8 = 43;
    /// Traffic Selector - Initiator.
    pub(crate) const TSI: u8 = 44;
    /// Traffic Selector - Responder.
    pub(crate) const TSR: u8 = 45;
    /// Encrypted and Authenticated.
    pub(crate) const SK: u8 = 46;
    /// Configuration.
    pub(crate) const CP: u8 = 47;
    /// Extensible Authentication.
    pub(crate) const EAP: u8 = 48;
    /// Encrypted and Authenticated Fragment (RFC 7383).
    pub(crate) const SKF: u8 = 53;
}

/// Notify message types this client sends or acts on (RFC 7296 §3.10.1, RFC 7383,
/// RFC 7427).
pub(crate) mod notify {
    /// Error: a critical payload was not understood.
    pub(crate) const UNSUPPORTED_CRITICAL_PAYLOAD: u16 = 1;
    /// Error: unknown IKE SPI.
    pub(crate) const INVALID_IKE_SPI: u16 = 4;
    /// Error: major version not supported.
    pub(crate) const INVALID_MAJOR_VERSION: u16 = 5;
    /// Error: malformed message.
    pub(crate) const INVALID_SYNTAX: u16 = 7;
    /// Error: message id out of the window.
    pub(crate) const INVALID_MESSAGE_ID: u16 = 9;
    /// Error: unknown ESP SPI.
    pub(crate) const INVALID_SPI: u16 = 11;
    /// Error: no acceptable proposal.
    pub(crate) const NO_PROPOSAL_CHOSEN: u16 = 14;
    /// Error: the KE group is not the one the responder wants; data is the wanted group.
    pub(crate) const INVALID_KE_PAYLOAD: u16 = 17;
    /// Error: authentication failed.
    pub(crate) const AUTHENTICATION_FAILED: u16 = 24;
    /// Error: only one traffic selector pair is acceptable.
    pub(crate) const SINGLE_PAIR_REQUIRED: u16 = 34;
    /// Error: no more child SAs on this IKE SA.
    pub(crate) const NO_ADDITIONAL_SAS: u16 = 35;
    /// Error: no internal address could be assigned.
    pub(crate) const INTERNAL_ADDRESS_FAILURE: u16 = 36;
    /// Error: a CP payload is required.
    pub(crate) const FAILED_CP_REQUIRED: u16 = 37;
    /// Error: traffic selectors not acceptable.
    pub(crate) const TS_UNACCEPTABLE: u16 = 38;
    /// Error: temporary failure; retry later.
    pub(crate) const TEMPORARY_FAILURE: u16 = 43;
    /// Error: child SA not found.
    pub(crate) const CHILD_SA_NOT_FOUND: u16 = 44;
    /// Status: first contact; drop state for other SAs of this identity.
    pub(crate) const INITIAL_CONTACT: u16 = 16384;
    /// Status: hash of the sender's address and port.
    pub(crate) const NAT_DETECTION_SOURCE_IP: u16 = 16388;
    /// Status: hash of the receiver's address and port.
    pub(crate) const NAT_DETECTION_DESTINATION_IP: u16 = 16389;
    /// Status: anti-clogging cookie to echo in the next `IKE_SA_INIT`.
    pub(crate) const COOKIE: u16 = 16390;
    /// Status: rekey of an existing child SA.
    pub(crate) const REKEY_SA: u16 = 16393;
    /// Status: ESP TFC padding not supported.
    pub(crate) const ESP_TFC_PADDING_NOT_SUPPORTED: u16 = 16394;
    /// Status: non-first fragments are sent too.
    pub(crate) const NON_FIRST_FRAGMENTS_ALSO: u16 = 16395;
    /// Status: MOBIKE supported.
    pub(crate) const MOBIKE_SUPPORTED: u16 = 16396;
    /// Status: EAP-only authentication supported (RFC 5998).
    pub(crate) const EAP_ONLY_AUTHENTICATION: u16 = 16417;
    /// Status: supported signature hash algorithms (RFC 7427).
    pub(crate) const SIGNATURE_HASH_ALGORITHMS: u16 = 16431;
    /// Status: the sender can receive IKE messages in Encrypted Fragments (RFC 7383).
    pub(crate) const FRAGMENTATION_SUPPORTED: u16 = 16430;
}

/// Why a message could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum WireError {
    /// A header, payload or field was cut short.
    #[error("truncated message")]
    Truncated,
    /// The message is larger than [`MAX_MESSAGE_LEN`].
    #[error("message of {0} bytes exceeds the limit")]
    TooLarge(usize),
    /// The header's length field does not match the datagram.
    #[error("header length {header} does not match {actual} received bytes")]
    LengthMismatch {
        /// Length in the header.
        header: u32,
        /// Bytes received.
        actual: usize,
    },
    /// The major version is not 2.
    #[error("unsupported IKE major version {0}")]
    UnsupportedVersion(u8),
    /// An unknown payload had the critical bit set.
    #[error("unsupported critical payload {0}")]
    UnsupportedCritical(u8),
    /// More items than the parser accepts.
    #[error("too many {0}")]
    TooMany(&'static str),
    /// A payload's content is malformed.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// The SK payload is not the last payload.
    #[error("payload after the SK payload")]
    PayloadAfterSk,
}

/// The fixed IKE header, without the next-payload and length fields, which the codec
/// derives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    /// Initiator's SPI.
    pub(crate) spi_i: [u8; 8],
    /// Responder's SPI (zero in the first `IKE_SA_INIT` request).
    pub(crate) spi_r: [u8; 8],
    /// Exchange type.
    pub(crate) exchange: u8,
    /// Flags.
    pub(crate) flags: u8,
    /// Message id.
    pub(crate) message_id: u32,
}

impl Header {
    /// True for a response.
    pub(crate) fn is_response(&self) -> bool {
        self.flags & flags::RESPONSE != 0
    }

    /// Appends the encoded header with the given first payload type and total length.
    pub(crate) fn encode_into(&self, next_payload: u8, total_len: usize, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.spi_i);
        out.extend_from_slice(&self.spi_r);
        out.push(next_payload);
        out.push(VERSION);
        out.push(self.exchange);
        out.push(self.flags);
        out.extend_from_slice(&self.message_id.to_be_bytes());
        out.extend_from_slice(&(total_len as u32).to_be_bytes());
    }

    /// Parses the header of a complete message; returns it with the first payload type.
    pub(crate) fn decode(msg: &[u8]) -> Result<(Header, u8), WireError> {
        if msg.len() > MAX_MESSAGE_LEN {
            return Err(WireError::TooLarge(msg.len()));
        }
        let mut r = Reader(msg);
        let spi_i = r.array()?;
        let spi_r = r.array()?;
        let next_payload = r.u8()?;
        let version = r.u8()?;
        if version >> 4 != 2 {
            return Err(WireError::UnsupportedVersion(version >> 4));
        }
        let exchange = r.u8()?;
        let flags = r.u8()?;
        let message_id = r.u32()?;
        let length = r.u32()?;
        if length as usize != msg.len() {
            return Err(WireError::LengthMismatch {
                header: length,
                actual: msg.len(),
            });
        }
        Ok((
            Header {
                spi_i,
                spi_r,
                exchange,
                flags,
                message_id,
            },
            next_payload,
        ))
    }
}

/// A transform in a proposal (RFC 7296 §3.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Transform {
    /// Transform type (1 ENCR, 2 PRF, 3 INTEG, 4 KE, 5 ESN).
    pub(crate) kind: u8,
    /// Transform id.
    pub(crate) id: u16,
    /// Key Length attribute in bits, if present.
    pub(crate) key_len: Option<u16>,
}

/// Transform types (RFC 7296 §3.3.2).
pub(crate) mod transform_type {
    /// Encryption algorithm.
    pub(crate) const ENCR: u8 = 1;
    /// Pseudorandom function.
    pub(crate) const PRF: u8 = 2;
    /// Integrity algorithm.
    pub(crate) const INTEG: u8 = 3;
    /// Key exchange method (Diffie-Hellman group).
    pub(crate) const KE: u8 = 4;
    /// Extended sequence numbers.
    pub(crate) const ESN: u8 = 5;
}

/// Attribute type of the Key Length attribute.
const ATTR_KEY_LENGTH: u16 = 14;
/// Attribute Format bit: TV (fixed two-byte value).
const ATTR_TV: u16 = 0x8000;

/// A proposal in an SA payload (RFC 7296 §3.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Proposal {
    /// Proposal number.
    pub(crate) number: u8,
    /// Protocol id (1 IKE, 3 ESP).
    pub(crate) protocol: u8,
    /// SPI (empty in `IKE_SA_INIT`, 4 bytes for ESP).
    pub(crate) spi: Vec<u8>,
    /// Transforms.
    pub(crate) transforms: Vec<Transform>,
}

/// Protocol ids (RFC 7296 §3.3.1).
pub(crate) mod protocol {
    /// IKE.
    pub(crate) const IKE: u8 = 1;
    /// ESP.
    pub(crate) const ESP: u8 = 3;
}

/// An identification payload body (RFC 7296 §3.5). The three reserved bytes are kept as
/// received because the AUTH payload signs the payload body verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identification {
    /// ID type (2 FQDN, 3 RFC 822 address, 9 DER ASN.1 DN, ...).
    pub(crate) id_type: u8,
    /// Reserved bytes as received (zero when sent).
    pub(crate) reserved: [u8; 3],
    /// Identification data.
    pub(crate) data: Vec<u8>,
}

/// ID types (RFC 7296 §3.5).
pub(crate) mod id_type {
    /// IPv4 address.
    pub(crate) const IPV4_ADDR: u8 = 1;
    /// Fully qualified domain name.
    pub(crate) const FQDN: u8 = 2;
    /// RFC 822 email address.
    pub(crate) const RFC822_ADDR: u8 = 3;
    /// IPv6 address.
    pub(crate) const IPV6_ADDR: u8 = 5;
    /// DER-encoded ASN.1 distinguished name.
    pub(crate) const DER_ASN1_DN: u8 = 9;
}

impl Identification {
    /// A new identification with zero reserved bytes.
    pub(crate) fn new(id_type: u8, data: Vec<u8>) -> Self {
        Self {
            id_type,
            reserved: [0; 3],
            data,
        }
    }

    /// The payload body: type, reserved bytes and data (`RestOfIDPayload` in RFC 7296 §2.15).
    pub(crate) fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.push(self.id_type);
        out.extend_from_slice(&self.reserved);
        out.extend_from_slice(&self.data);
        out
    }
}

/// A Notify payload (RFC 7296 §3.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Notify {
    /// Protocol id (0 when no SPI).
    pub(crate) protocol: u8,
    /// SPI the notification concerns, if any.
    pub(crate) spi: Vec<u8>,
    /// Notify message type.
    pub(crate) kind: u16,
    /// Notification data.
    pub(crate) data: Vec<u8>,
}

impl Notify {
    /// A notification without SPI.
    pub(crate) fn new(kind: u16, data: Vec<u8>) -> Self {
        Self {
            protocol: 0,
            spi: Vec::new(),
            kind,
            data,
        }
    }

    /// True for error types (below 16384).
    pub(crate) fn is_error(&self) -> bool {
        self.kind < 16384
    }
}

/// A Delete payload (RFC 7296 §3.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Delete {
    /// Protocol id (1 IKE, 3 ESP).
    pub(crate) protocol: u8,
    /// SPIs to delete (none for IKE).
    pub(crate) spis: Vec<Vec<u8>>,
}

/// A traffic selector (RFC 7296 §3.13.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrafficSelector {
    /// IP protocol id (0 for any).
    pub(crate) ip_protocol: u8,
    /// First port.
    pub(crate) start_port: u16,
    /// Last port.
    pub(crate) end_port: u16,
    /// First address.
    pub(crate) start: IpAddr,
    /// Last address; same family as `start`.
    pub(crate) end: IpAddr,
}

/// TS types (RFC 7296 §3.13.1).
const TS_IPV4_ADDR_RANGE: u8 = 7;
const TS_IPV6_ADDR_RANGE: u8 = 8;

/// A Configuration payload (RFC 7296 §3.15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Configuration {
    /// CFG type (1 request, 2 reply, 3 set, 4 ack).
    pub(crate) cfg_type: u8,
    /// Attributes as (type, value).
    pub(crate) attributes: Vec<(u16, Vec<u8>)>,
}

/// CFG types and configuration attribute types (RFC 7296 §3.15.1).
pub(crate) mod cfg {
    /// `CFG_REQUEST`.
    pub(crate) const REQUEST: u8 = 1;
    /// `CFG_REPLY`.
    pub(crate) const REPLY: u8 = 2;
    /// `INTERNAL_IP4_ADDRESS`.
    pub(crate) const INTERNAL_IP4_ADDRESS: u16 = 1;
    /// `INTERNAL_IP4_NETMASK`.
    pub(crate) const INTERNAL_IP4_NETMASK: u16 = 2;
    /// `INTERNAL_IP4_DNS`.
    pub(crate) const INTERNAL_IP4_DNS: u16 = 3;
    /// `INTERNAL_IP6_ADDRESS`.
    pub(crate) const INTERNAL_IP6_ADDRESS: u16 = 8;
    /// `INTERNAL_IP4_SUBNET`: an address and a netmask, 8 bytes.
    pub(crate) const INTERNAL_IP4_SUBNET: u16 = 13;
    /// `INTERNAL_IP6_DNS`.
    pub(crate) const INTERNAL_IP6_DNS: u16 = 10;
}

/// One payload of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Payload {
    /// Security Association.
    Sa(Vec<Proposal>),
    /// Key Exchange: group and public value.
    Ke {
        /// KE method (DH group) number.
        group: u16,
        /// Public value.
        data: Vec<u8>,
    },
    /// Identification of the initiator.
    IdI(Identification),
    /// Identification of the responder.
    IdR(Identification),
    /// Certificate: encoding and data.
    Cert {
        /// Certificate encoding (4 = X.509 signature).
        encoding: u8,
        /// Certificate data.
        data: Vec<u8>,
    },
    /// Certificate request: encoding and CA key hashes.
    CertReq {
        /// Certificate encoding.
        encoding: u8,
        /// Concatenated SHA-1 hashes of CA public keys.
        data: Vec<u8>,
    },
    /// Authentication: method and data.
    Auth {
        /// Auth method (2 shared key MIC, 14 digital signature, ...).
        method: u8,
        /// Authentication data.
        data: Vec<u8>,
    },
    /// Nonce.
    Nonce(Vec<u8>),
    /// Notify.
    Notify(Notify),
    /// Delete.
    Delete(Delete),
    /// Vendor ID.
    Vendor(Vec<u8>),
    /// Traffic selectors of the initiator.
    TsI(Vec<TrafficSelector>),
    /// Traffic selectors of the responder.
    TsR(Vec<TrafficSelector>),
    /// Encrypted and Authenticated payload: the first inner payload type and the body
    /// (IV, ciphertext, ICV).
    Sk {
        /// Type of the first payload inside.
        first_inner: u8,
        /// IV, ciphertext and ICV.
        body: Vec<u8>,
    },
    /// Configuration.
    Cp(Configuration),
    /// EAP message.
    Eap(Vec<u8>),
}

impl Payload {
    /// The payload type number.
    pub(crate) fn kind(&self) -> u8 {
        use payload_type as t;
        match self {
            Payload::Sa(_) => t::SA,
            Payload::Ke { .. } => t::KE,
            Payload::IdI(_) => t::IDI,
            Payload::IdR(_) => t::IDR,
            Payload::Cert { .. } => t::CERT,
            Payload::CertReq { .. } => t::CERTREQ,
            Payload::Auth { .. } => t::AUTH,
            Payload::Nonce(_) => t::NONCE,
            Payload::Notify(_) => t::NOTIFY,
            Payload::Delete(_) => t::DELETE,
            Payload::Vendor(_) => t::VENDOR,
            Payload::TsI(_) => t::TSI,
            Payload::TsR(_) => t::TSR,
            Payload::Sk { .. } => t::SK,
            Payload::Cp(_) => t::CP,
            Payload::Eap(_) => t::EAP,
        }
    }

    /// The generic header's next-payload value when this payload is last.
    fn chained_next(&self) -> u8 {
        match self {
            Payload::Sk { first_inner, .. } => *first_inner,
            _ => payload_type::NONE,
        }
    }

    fn encode_body(&self, out: &mut Vec<u8>) {
        match self {
            Payload::Sa(proposals) => encode_sa(proposals, out),
            Payload::Ke { group, data } => {
                out.extend_from_slice(&group.to_be_bytes());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(data);
            }
            Payload::IdI(id) | Payload::IdR(id) => out.extend_from_slice(&id.body()),
            Payload::Cert { encoding, data } | Payload::CertReq { encoding, data } => {
                out.push(*encoding);
                out.extend_from_slice(data);
            }
            Payload::Auth { method, data } => {
                out.push(*method);
                out.extend_from_slice(&[0, 0, 0]);
                out.extend_from_slice(data);
            }
            Payload::Nonce(data) | Payload::Vendor(data) | Payload::Eap(data) => {
                out.extend_from_slice(data)
            }
            Payload::Notify(n) => {
                out.push(n.protocol);
                out.push(n.spi.len() as u8);
                out.extend_from_slice(&n.kind.to_be_bytes());
                out.extend_from_slice(&n.spi);
                out.extend_from_slice(&n.data);
            }
            Payload::Delete(d) => {
                out.push(d.protocol);
                out.push(d.spis.first().map_or(0, |s| s.len() as u8));
                out.extend_from_slice(&(d.spis.len() as u16).to_be_bytes());
                for spi in &d.spis {
                    out.extend_from_slice(spi);
                }
            }
            Payload::TsI(ts) | Payload::TsR(ts) => encode_ts(ts, out),
            Payload::Sk { body, .. } => out.extend_from_slice(body),
            Payload::Cp(c) => {
                out.push(c.cfg_type);
                out.extend_from_slice(&[0, 0, 0]);
                for (kind, value) in &c.attributes {
                    out.extend_from_slice(&(kind & 0x7fff).to_be_bytes());
                    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                    out.extend_from_slice(value);
                }
            }
        }
    }
}

fn encode_sa(proposals: &[Proposal], out: &mut Vec<u8>) {
    for (pi, p) in proposals.iter().enumerate() {
        let start = out.len();
        out.push(if pi + 1 == proposals.len() { 0 } else { 2 });
        out.push(0);
        out.extend_from_slice(&[0, 0]);
        out.push(p.number);
        out.push(p.protocol);
        out.push(p.spi.len() as u8);
        out.push(p.transforms.len() as u8);
        out.extend_from_slice(&p.spi);
        for (ti, t) in p.transforms.iter().enumerate() {
            let t_start = out.len();
            out.push(if ti + 1 == p.transforms.len() { 0 } else { 3 });
            out.push(0);
            out.extend_from_slice(&[0, 0]);
            out.push(t.kind);
            out.push(0);
            out.extend_from_slice(&t.id.to_be_bytes());
            if let Some(bits) = t.key_len {
                out.extend_from_slice(&(ATTR_TV | ATTR_KEY_LENGTH).to_be_bytes());
                out.extend_from_slice(&bits.to_be_bytes());
            }
            let t_len = (out.len() - t_start) as u16;
            out[t_start + 2..t_start + 4].copy_from_slice(&t_len.to_be_bytes());
        }
        let p_len = (out.len() - start) as u16;
        out[start + 2..start + 4].copy_from_slice(&p_len.to_be_bytes());
    }
}

fn encode_ts(selectors: &[TrafficSelector], out: &mut Vec<u8>) {
    out.push(selectors.len() as u8);
    out.extend_from_slice(&[0, 0, 0]);
    for ts in selectors {
        let (kind, len) = match ts.start {
            IpAddr::V4(_) => (TS_IPV4_ADDR_RANGE, 16u16),
            IpAddr::V6(_) => (TS_IPV6_ADDR_RANGE, 40u16),
        };
        out.push(kind);
        out.push(ts.ip_protocol);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&ts.start_port.to_be_bytes());
        out.extend_from_slice(&ts.end_port.to_be_bytes());
        for addr in [ts.start, ts.end] {
            match addr {
                IpAddr::V4(a) => out.extend_from_slice(&a.octets()),
                IpAddr::V6(a) => out.extend_from_slice(&a.octets()),
            }
        }
    }
}

/// Encodes a payload chain; returns the first payload's type and the bytes. An SK
/// payload, if present, must be last.
pub(crate) fn encode_payloads(payloads: &[Payload]) -> (u8, Vec<u8>) {
    let mut out = Vec::new();
    for (i, p) in payloads.iter().enumerate() {
        let next = payloads
            .get(i + 1)
            .map_or_else(|| p.chained_next(), Payload::kind);
        let start = out.len();
        out.push(next);
        out.push(0);
        out.extend_from_slice(&[0, 0]);
        p.encode_body(&mut out);
        let len = (out.len() - start) as u16;
        out[start + 2..start + 4].copy_from_slice(&len.to_be_bytes());
    }
    (
        payloads.first().map_or(payload_type::NONE, Payload::kind),
        out,
    )
}

/// Encodes a complete plaintext message.
pub(crate) fn encode_message(header: &Header, payloads: &[Payload]) -> Vec<u8> {
    let (first, body) = encode_payloads(payloads);
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    header.encode_into(first, HEADER_LEN + body.len(), &mut out);
    out.extend_from_slice(&body);
    out
}

/// Parses a complete message: header and payloads. An SK payload is returned unopened.
pub(crate) fn decode_message(msg: &[u8]) -> Result<(Header, Vec<Payload>), WireError> {
    let (header, first) = Header::decode(msg)?;
    let payloads = decode_payloads(first, &msg[HEADER_LEN..])?;
    Ok((header, payloads))
}

/// Parses a payload chain starting with type `first`, which fills `buf` exactly.
pub(crate) fn decode_payloads(first: u8, buf: &[u8]) -> Result<Vec<Payload>, WireError> {
    let mut r = Reader(buf);
    let mut next = first;
    let mut out = Vec::new();
    let mut seen = 0usize;
    while next != payload_type::NONE {
        seen += 1;
        if seen > MAX_PAYLOADS {
            return Err(WireError::TooMany("payloads"));
        }
        let kind = next;
        next = r.u8()?;
        let critical = r.u8()? & 0x80 != 0;
        let len = r.u16()? as usize;
        if len < GENERIC_HEADER_LEN {
            return Err(WireError::Malformed("payload length"));
        }
        let body = r.take(len - GENERIC_HEADER_LEN)?;
        if kind == payload_type::SK {
            if !r.0.is_empty() {
                return Err(WireError::PayloadAfterSk);
            }
            out.push(Payload::Sk {
                first_inner: next,
                body: body.to_vec(),
            });
            return Ok(out);
        }
        match decode_body(kind, body)? {
            Some(p) => out.push(p),
            None if critical => return Err(WireError::UnsupportedCritical(kind)),
            None => {}
        }
    }
    if !r.0.is_empty() {
        return Err(WireError::Malformed("bytes after the last payload"));
    }
    Ok(out)
}

/// Parses one payload body; `None` for a payload type this codec does not know.
fn decode_body(kind: u8, body: &[u8]) -> Result<Option<Payload>, WireError> {
    use payload_type as t;
    let mut r = Reader(body);
    let p = match kind {
        t::SA => Payload::Sa(decode_sa(body)?),
        t::KE => {
            let group = r.u16()?;
            r.take(2)?;
            if r.0.is_empty() {
                return Err(WireError::Malformed("KE payload"));
            }
            Payload::Ke {
                group,
                data: r.0.to_vec(),
            }
        }
        t::IDI | t::IDR => {
            let id_type = r.u8()?;
            let reserved = r.array()?;
            let id = Identification {
                id_type,
                reserved,
                data: r.0.to_vec(),
            };
            if kind == t::IDI {
                Payload::IdI(id)
            } else {
                Payload::IdR(id)
            }
        }
        t::CERT | t::CERTREQ => {
            let encoding = r.u8()?;
            let data = r.0.to_vec();
            if kind == t::CERT {
                Payload::Cert { encoding, data }
            } else {
                Payload::CertReq { encoding, data }
            }
        }
        t::AUTH => {
            let method = r.u8()?;
            r.take(3)?;
            Payload::Auth {
                method,
                data: r.0.to_vec(),
            }
        }
        t::NONCE => {
            // RFC 7296 §3.9: between 16 and 256 octets.
            if !(16..=256).contains(&body.len()) {
                return Err(WireError::Malformed("nonce length"));
            }
            Payload::Nonce(body.to_vec())
        }
        t::NOTIFY => {
            let protocol = r.u8()?;
            let spi_len = r.u8()? as usize;
            let kind = r.u16()?;
            let spi = r.take(spi_len)?.to_vec();
            Payload::Notify(Notify {
                protocol,
                spi,
                kind,
                data: r.0.to_vec(),
            })
        }
        t::DELETE => {
            let protocol = r.u8()?;
            let spi_len = r.u8()? as usize;
            let count = r.u16()? as usize;
            if count > MAX_DELETE_SPIS {
                return Err(WireError::TooMany("SPIs in a Delete payload"));
            }
            if (spi_len == 0) != (count == 0) {
                return Err(WireError::Malformed("Delete payload"));
            }
            let mut spis = Vec::with_capacity(count);
            for _ in 0..count {
                spis.push(r.take(spi_len)?.to_vec());
            }
            if !r.0.is_empty() {
                return Err(WireError::Malformed("Delete payload"));
            }
            Payload::Delete(Delete { protocol, spis })
        }
        t::VENDOR => Payload::Vendor(body.to_vec()),
        t::TSI => Payload::TsI(decode_ts(body)?),
        t::TSR => Payload::TsR(decode_ts(body)?),
        t::CP => {
            let cfg_type = r.u8()?;
            r.take(3)?;
            let mut attributes = Vec::new();
            while !r.0.is_empty() {
                if attributes.len() == MAX_CP_ATTRIBUTES {
                    return Err(WireError::TooMany("CP attributes"));
                }
                let kind = r.u16()? & 0x7fff;
                let len = r.u16()? as usize;
                attributes.push((kind, r.take(len)?.to_vec()));
            }
            Payload::Cp(Configuration {
                cfg_type,
                attributes,
            })
        }
        t::EAP => {
            // RFC 3748 §4: code, identifier and a length that covers the whole message.
            if body.len() < 4 || u16::from_be_bytes([body[2], body[3]]) as usize != body.len() {
                return Err(WireError::Malformed("EAP payload"));
            }
            Payload::Eap(body.to_vec())
        }
        _ => return Ok(None),
    };
    Ok(Some(p))
}

fn decode_sa(body: &[u8]) -> Result<Vec<Proposal>, WireError> {
    let mut r = Reader(body);
    let mut proposals = Vec::new();
    loop {
        if proposals.len() == MAX_PROPOSALS {
            return Err(WireError::TooMany("proposals"));
        }
        let last = r.u8()?;
        r.u8()?;
        let len = r.u16()? as usize;
        if len < 8 {
            return Err(WireError::Malformed("proposal length"));
        }
        let mut p = Reader(r.take(len - 4)?);
        let number = p.u8()?;
        let protocol = p.u8()?;
        let spi_len = p.u8()? as usize;
        let count = p.u8()? as usize;
        if count > MAX_TRANSFORMS {
            return Err(WireError::TooMany("transforms"));
        }
        let spi = p.take(spi_len)?.to_vec();
        let mut transforms = Vec::with_capacity(count);
        for i in 0..count {
            let t_last = p.u8()?;
            p.u8()?;
            let t_len = p.u16()? as usize;
            if t_len < 8 {
                return Err(WireError::Malformed("transform length"));
            }
            let mut t = Reader(p.take(t_len - 4)?);
            let kind = t.u8()?;
            t.u8()?;
            let id = t.u16()?;
            let mut key_len = None;
            while !t.0.is_empty() {
                let attr = t.u16()?;
                if attr == ATTR_TV | ATTR_KEY_LENGTH && key_len.is_none() {
                    key_len = Some(t.u16()?);
                } else {
                    // RFC 7296 §3.3.5: Key Length is the only attribute defined.
                    return Err(WireError::Malformed("transform attribute"));
                }
            }
            let expect_last = i + 1 == count;
            if (t_last == 0) != expect_last || (t_last != 0 && t_last != 3) {
                return Err(WireError::Malformed("transform chain"));
            }
            transforms.push(Transform { kind, id, key_len });
        }
        if !p.0.is_empty() {
            return Err(WireError::Malformed("proposal length"));
        }
        proposals.push(Proposal {
            number,
            protocol,
            spi,
            transforms,
        });
        match last {
            0 if r.0.is_empty() => return Ok(proposals),
            2 if !r.0.is_empty() => {}
            _ => return Err(WireError::Malformed("proposal chain")),
        }
    }
}

fn decode_ts(body: &[u8]) -> Result<Vec<TrafficSelector>, WireError> {
    let mut r = Reader(body);
    let count = r.u8()? as usize;
    r.take(3)?;
    if count == 0 {
        return Err(WireError::Malformed("empty TS payload"));
    }
    if count > MAX_SELECTORS {
        return Err(WireError::TooMany("traffic selectors"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = r.u8()?;
        let ip_protocol = r.u8()?;
        let len = r.u16()? as usize;
        let (start, end) = match (kind, len) {
            (TS_IPV4_ADDR_RANGE, 16) => {
                let mut s = Reader(r.take(12)?);
                let (sp, ep) = (s.u16()?, s.u16()?);
                let a = IpAddr::V4(Ipv4Addr::from(s.array::<4>()?));
                let b = IpAddr::V4(Ipv4Addr::from(s.array::<4>()?));
                out.push(TrafficSelector {
                    ip_protocol,
                    start_port: sp,
                    end_port: ep,
                    start: a,
                    end: b,
                });
                continue;
            }
            (TS_IPV6_ADDR_RANGE, 40) => {
                let mut s = Reader(r.take(36)?);
                let (sp, ep) = (s.u16()?, s.u16()?);
                (
                    (sp, ep),
                    (
                        Ipv6Addr::from(s.array::<16>()?),
                        Ipv6Addr::from(s.array::<16>()?),
                    ),
                )
            }
            _ => return Err(WireError::Malformed("traffic selector")),
        };
        out.push(TrafficSelector {
            ip_protocol,
            start_port: start.0,
            end_port: start.1,
            start: IpAddr::V6(end.0),
            end: IpAddr::V6(end.1),
        });
    }
    if !r.0.is_empty() {
        return Err(WireError::Malformed("TS payload length"));
    }
    Ok(out)
}

/// Bounds-checked big-endian reader.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    /// Takes `n` bytes.
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.0.len() < n {
            return Err(WireError::Truncated);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    /// Takes one byte.
    pub(crate) fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    /// Takes a big-endian u16.
    pub(crate) fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Takes a big-endian u32.
    pub(crate) fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Takes a fixed-size array.
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(exchange: u8, flags: u8, message_id: u32) -> Header {
        Header {
            spi_i: [1; 8],
            spi_r: [2; 8],
            exchange,
            flags,
            message_id,
        }
    }

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn every_payload() -> Vec<Payload> {
        vec![
            Payload::Sa(vec![
                Proposal {
                    number: 1,
                    protocol: protocol::IKE,
                    spi: vec![],
                    transforms: vec![
                        Transform {
                            kind: transform_type::ENCR,
                            id: 20,
                            key_len: Some(256),
                        },
                        Transform {
                            kind: transform_type::PRF,
                            id: 5,
                            key_len: None,
                        },
                        Transform {
                            kind: transform_type::KE,
                            id: 19,
                            key_len: None,
                        },
                    ],
                },
                Proposal {
                    number: 2,
                    protocol: protocol::ESP,
                    spi: vec![9, 8, 7, 6],
                    transforms: vec![Transform {
                        kind: transform_type::ESN,
                        id: 0,
                        key_len: None,
                    }],
                },
            ]),
            Payload::Ke {
                group: 19,
                data: vec![7; 64],
            },
            Payload::IdI(Identification::new(
                id_type::RFC822_ADDR,
                b"user@example.test".to_vec(),
            )),
            Payload::IdR(Identification {
                id_type: id_type::FQDN,
                reserved: [1, 2, 3],
                data: b"gw.test".to_vec(),
            }),
            Payload::Cert {
                encoding: 4,
                data: vec![0x30, 0x01, 0x00],
            },
            Payload::CertReq {
                encoding: 4,
                data: vec![0xaa; 20],
            },
            Payload::Auth {
                method: 14,
                data: vec![5; 40],
            },
            Payload::Nonce(vec![3; 32]),
            Payload::Notify(Notify {
                protocol: 3,
                spi: vec![1, 2, 3, 4],
                kind: notify::REKEY_SA,
                data: vec![],
            }),
            Payload::Notify(Notify::new(notify::INVALID_KE_PAYLOAD, vec![0, 20])),
            Payload::Delete(Delete {
                protocol: 3,
                spis: vec![vec![1, 1, 1, 1], vec![2, 2, 2, 2]],
            }),
            Payload::Delete(Delete {
                protocol: 1,
                spis: vec![],
            }),
            Payload::Vendor(b"vendor".to_vec()),
            Payload::TsI(vec![TrafficSelector {
                ip_protocol: 0,
                start_port: 0,
                end_port: 65535,
                start: v4("10.209.0.2"),
                end: v4("10.209.0.2"),
            }]),
            Payload::TsR(vec![TrafficSelector {
                ip_protocol: 6,
                start_port: 7,
                end_port: 7,
                start: "fd00::1".parse().unwrap(),
                end: "fd00::ff".parse().unwrap(),
            }]),
            Payload::Cp(Configuration {
                cfg_type: cfg::REQUEST,
                attributes: vec![
                    (cfg::INTERNAL_IP4_ADDRESS, vec![]),
                    (cfg::INTERNAL_IP4_DNS, vec![10, 0, 0, 1]),
                ],
            }),
            Payload::Eap(vec![2, 7, 0, 6, 1, b'x']),
        ]
    }

    #[test]
    fn every_payload_round_trips() {
        let h = header(exchange::IKE_AUTH, flags::INITIATOR, 1);
        let msg = encode_message(&h, &every_payload());
        let (h2, payloads) = decode_message(&msg).unwrap();
        assert_eq!(h2, h);
        assert_eq!(payloads, every_payload());
    }

    #[test]
    fn sk_payload_round_trips_and_must_be_last() {
        let h = header(
            exchange::INFORMATIONAL,
            flags::INITIATOR | flags::RESPONSE,
            3,
        );
        let sk = Payload::Sk {
            first_inner: payload_type::DELETE,
            body: vec![0x55; 40],
        };
        let msg = encode_message(&h, std::slice::from_ref(&sk));
        assert_eq!(msg[16], payload_type::SK);
        assert_eq!(
            msg[HEADER_LEN],
            payload_type::DELETE,
            "SK header carries the first inner type"
        );
        assert_eq!(decode_message(&msg).unwrap().1, vec![sk.clone()]);

        let (_, mut body) = encode_payloads(&[sk]);
        body.extend_from_slice(&encode_payloads(&[Payload::Nonce(vec![0; 16])]).1);
        assert_eq!(
            decode_payloads(payload_type::SK, &body),
            Err(WireError::PayloadAfterSk)
        );
    }

    #[test]
    fn unknown_payloads_are_skipped_unless_critical() {
        // An unknown payload type 200 between a nonce and a vendor id.
        let (_, nonce) = encode_payloads(&[Payload::Nonce(vec![1; 16])]);
        let (_, vendor) = encode_payloads(&[Payload::Vendor(b"v".to_vec())]);
        for (critical, expect_ok) in [(0u8, true), (0x80, false)] {
            let mut buf = nonce.clone();
            buf[0] = 200;
            buf.extend_from_slice(&[payload_type::VENDOR, critical, 0, 6, 0xde, 0xad]);
            buf.extend_from_slice(&vendor);
            let got = decode_payloads(payload_type::NONCE, &buf);
            if expect_ok {
                assert_eq!(
                    got.unwrap(),
                    vec![Payload::Nonce(vec![1; 16]), Payload::Vendor(b"v".to_vec())]
                );
            } else {
                assert_eq!(got, Err(WireError::UnsupportedCritical(200)));
            }
        }
    }

    #[test]
    fn header_checks_version_length_and_size() {
        let h = header(exchange::IKE_SA_INIT, flags::INITIATOR, 0);
        let msg = encode_message(&h, &[Payload::Nonce(vec![0; 16])]);

        let mut bad = msg.clone();
        bad[17] = 0x30;
        assert_eq!(decode_message(&bad), Err(WireError::UnsupportedVersion(3)));
        let mut minor = msg.clone();
        minor[17] = 0x21;
        assert!(
            decode_message(&minor).is_ok(),
            "the minor version is ignored"
        );

        let mut short = msg.clone();
        short.pop();
        assert!(matches!(
            decode_message(&short),
            Err(WireError::LengthMismatch { .. })
        ));
        assert_eq!(decode_message(&msg[..20]), Err(WireError::Truncated));

        let big = vec![0u8; MAX_MESSAGE_LEN + 1];
        assert_eq!(
            decode_message(&big),
            Err(WireError::TooLarge(MAX_MESSAGE_LEN + 1))
        );
    }

    #[test]
    fn every_truncation_fails_cleanly() {
        let h = header(exchange::IKE_AUTH, 0, 1);
        let msg = encode_message(&h, &every_payload());
        for cut in 0..msg.len() {
            assert!(
                decode_message(&msg[..cut]).is_err(),
                "prefix of {cut} bytes parsed"
            );
            // Also with a header length patched to match the cut, so the payload parsers
            // see the short buffer.
            if cut >= HEADER_LEN {
                let mut patched = msg[..cut].to_vec();
                patched[24..28].copy_from_slice(&(cut as u32).to_be_bytes());
                assert!(
                    decode_message(&patched).is_err(),
                    "patched prefix of {cut} bytes parsed"
                );
            }
        }
    }

    #[test]
    fn corrupted_bytes_never_panic() {
        let h = header(exchange::IKE_AUTH, 0, 1);
        let msg = encode_message(&h, &every_payload());
        for i in HEADER_LEN..msg.len() {
            for v in [0u8, 1, 3, 0x7f, 0x80, 0xff] {
                let mut m = msg.clone();
                m[i] = v;
                let _ = decode_message(&m);
            }
        }
    }

    #[test]
    fn counts_are_bounded() {
        let many: Vec<Payload> = (0..=MAX_PAYLOADS)
            .map(|_| Payload::Vendor(vec![1]))
            .collect();
        let (first, buf) = encode_payloads(&many);
        assert_eq!(
            decode_payloads(first, &buf),
            Err(WireError::TooMany("payloads"))
        );

        let proposals: Vec<Proposal> = (0..=MAX_PROPOSALS as u8)
            .map(|n| Proposal {
                number: n,
                protocol: 1,
                spi: vec![],
                transforms: vec![],
            })
            .collect();
        let (first, buf) = encode_payloads(&[Payload::Sa(proposals)]);
        assert_eq!(
            decode_payloads(first, &buf),
            Err(WireError::TooMany("proposals"))
        );

        let selectors = vec![
            TrafficSelector {
                ip_protocol: 0,
                start_port: 0,
                end_port: 0,
                start: v4("1.1.1.1"),
                end: v4("1.1.1.1")
            };
            MAX_SELECTORS + 1
        ];
        let (first, buf) = encode_payloads(&[Payload::TsI(selectors)]);
        assert_eq!(
            decode_payloads(first, &buf),
            Err(WireError::TooMany("traffic selectors"))
        );
    }

    #[test]
    fn malformed_payload_bodies_are_rejected() {
        let cases: Vec<(u8, Vec<u8>)> = vec![
            (payload_type::NONCE, vec![0; 15]),
            (payload_type::NONCE, vec![0; 257]),
            (payload_type::KE, vec![0, 19, 0, 0]),
            (payload_type::EAP, vec![1, 1, 0, 9, 1]),
            (payload_type::TSI, vec![0, 0, 0, 0]),
            (
                payload_type::TSI,
                vec![1, 0, 0, 0, 7, 0, 0, 15, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2],
            ),
            (payload_type::DELETE, vec![3, 4, 0, 0]),
            (payload_type::DELETE, vec![3, 4, 0, 1, 1, 2, 3, 4, 5]),
        ];
        for (kind, body) in cases {
            let mut buf = vec![0, 0];
            buf.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
            buf.extend_from_slice(&body);
            assert!(
                decode_payloads(kind, &buf).is_err(),
                "type {kind} body {body:?} parsed"
            );
        }
        // A payload whose length is below its own header.
        assert_eq!(
            decode_payloads(payload_type::VENDOR, &[0, 0, 0, 3]),
            Err(WireError::Malformed("payload length"))
        );
        // Trailing bytes after the last payload.
        assert!(decode_payloads(payload_type::VENDOR, &[0, 0, 0, 5, 1, 9]).is_err());
    }

    #[test]
    fn transform_attributes_other_than_key_length_are_rejected() {
        let p = Proposal {
            number: 1,
            protocol: 1,
            spi: vec![],
            transforms: vec![Transform {
                kind: 1,
                id: 20,
                key_len: Some(256),
            }],
        };
        let (first, mut buf) = encode_payloads(&[Payload::Sa(vec![p])]);
        // The attribute type sits 4 bytes before the end; change it from 14 to 15.
        let at = buf.len() - 3;
        buf[at] = 15;
        assert_eq!(
            decode_payloads(first, &buf),
            Err(WireError::Malformed("transform attribute"))
        );
    }
}

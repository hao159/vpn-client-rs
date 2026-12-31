//! UDP-encapsulated ESP in tunnel mode (RFC 4303 §2, RFC 3948) with AES-GCM-16
//! (RFC 4106), or AES-CBC and a truncated HMAC (RFC 3602,
//! RFC 4868).
//!
//! The plaintext is `inner IP packet | padding 1, 2, 3, … | pad length | next header`.
//! With AES-GCM a packet is `SPI (4) | Seq (4) | IV (8) | ciphertext | ICV (16)`, padded
//! to a 4-byte boundary; the AAD is `SPI | Seq` (no ESN) and the nonce `salt | IV`. The
//! IV is the sequence number, so a (key, nonce) pair never repeats.
//!
//! With AES-CBC a packet is `SPI | Seq | IV (16) | ciphertext | ICV`, padded to the
//! block size, with a random IV; the ICV is the truncated HMAC of everything before it,
//! and is verified before anything is decrypted.

use std::fmt;
use std::time::Instant;

use ring::aead::{Aad, LessSafeKey, Tag};
use ring::rand::SystemRandom;
use vpn_core::ReplayWindow;

use crate::cbc_hmac::{BLOCK_LEN, CbcHmac};
use crate::handshake::ChildSa;
use crate::keys::GCM_SALT_LEN;
use crate::proposal::Cipher;
use crate::sk::{ICV_LEN, IV_LEN, SkError, nonce, split_key};

/// SPI and sequence number.
const HEADER_LEN: usize = 8;
/// RFC 4303 §3.1: the protected payload must match the SA mode.
/// Only the private L2TP transport path selects UDP.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Payload {
    TunnelIpv4 = 4,
    TunnelIpv6 = 41,
    #[cfg(any(test, feature = "l2tp"))]
    TransportUdp = 17,
}

impl Payload {
    /// The tunnel mode payload `packet` is, by its version.
    fn of(packet: &[u8]) -> Self {
        match packet.first() {
            Some(b) if b >> 4 == 6 => Self::TunnelIpv6,
            _ => Self::TunnelIpv4,
        }
    }
}

/// Next header value of a dummy packet (RFC 4303 §2.6), discarded silently.
const NEXT_HEADER_NONE: u8 = 59;
/// Most bytes ESP adds to an inner packet, over every suite: header, a 16-byte CBC IV,
/// up to 15 pad bytes, pad length, next header and the longest (HMAC-SHA-512) ICV.
pub(crate) const ESP_OVERHEAD: usize = HEADER_LEN + BLOCK_LEN + (BLOCK_LEN - 1) + 2 + 32;

/// Why an inbound ESP packet was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EspDrop {
    /// Shorter than the smallest ESP packet.
    Short,
    /// Not our inbound SPI.
    Spi,
    /// Replayed, too old or sequence number 0.
    Replay,
    /// The ICV did not verify.
    Authentication,
    /// Pad length or pad bytes are wrong.
    Padding,
    /// A protocol other than the one this mode permits.
    NextHeader(u8),
}

/// What an authenticated inbound ESP packet carried.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EspInbound {
    /// An authenticated payload for the selected mode.
    Packet(Vec<u8>),
    /// A dummy packet (next header 59).
    Dummy,
}

/// Why an outbound packet was not sealed; the packet is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SealError {
    /// The outbound sequence number would wrap; the SA must be rekeyed first.
    #[error("ESP sequence numbers exhausted")]
    SequenceExhausted,
    /// No random IV could be drawn for AES-CBC; a predictable IV is never used.
    #[error("random generator failed")]
    Random,
}

/// AES-CBC and HMAC keys for both directions.
struct CbcKeys {
    seal: CbcHmac,
    open: CbcHmac,
}

/// AES-GCM keys and salts for both directions.
struct GcmKeys {
    seal_key: LessSafeKey,
    seal_salt: [u8; GCM_SALT_LEN],
    open_key: LessSafeKey,
    open_salt: [u8; GCM_SALT_LEN],
}

/// The keys of one child SA.
enum Protection {
    // Boxed: key schedules are large, and a value of either variant moves around.
    Gcm(Box<GcmKeys>),
    Cbc(Box<CbcKeys>),
}

/// One child SA's ESP state in both directions.
pub(crate) struct EspSa {
    outbound_spi: [u8; 4],
    inbound_spi: [u8; 4],
    protection: Protection,
    /// Sequence number of the next outbound packet; starts at 1.
    next_seq: u64,
    replay: ReplayWindow,
}

impl fmt::Debug for EspSa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EspSa")
            .field("next_seq", &self.next_seq)
            .finish_non_exhaustive()
    }
}

impl EspSa {
    /// ESP state for a child SA, with fresh sequence numbers and replay window. The keys
    /// follow the child's role: the exchange initiator seals with the `_i` keys, the
    /// responder with the `_r` keys.
    pub(crate) fn new(child: &ChildSa) -> Result<Self, SkError> {
        let (seal, open) = (
            child.keys.outbound(child.role),
            child.keys.inbound(child.role),
        );
        let protection = match child.cipher {
            Cipher::Gcm { .. } => {
                let (seal_key, seal_salt) = split_key(seal.0)?;
                let (open_key, open_salt) = split_key(open.0)?;
                Protection::Gcm(Box::new(GcmKeys {
                    seal_key,
                    seal_salt,
                    open_key,
                    open_salt,
                }))
            }
            Cipher::Cbc { integ, .. } => Protection::Cbc(Box::new(CbcKeys {
                seal: CbcHmac::new(integ, seal.0, seal.1).map_err(|_| SkError::Key)?,
                open: CbcHmac::new(integ, open.0, open.1).map_err(|_| SkError::Key)?,
            })),
        };
        Ok(Self {
            outbound_spi: child.outbound_spi,
            inbound_spi: child.inbound_spi,
            protection,
            next_seq: 1,
            replay: ReplayWindow::new(None),
        })
    }

    /// Our inbound SPI, which tells ESP apart from other datagrams on the socket.
    pub(crate) fn inbound_spi(&self) -> [u8; 4] {
        self.inbound_spi
    }

    /// The gateway's inbound SPI, which our outbound packets carry.
    pub(crate) fn outbound_spi(&self) -> [u8; 4] {
        self.outbound_spi
    }

    /// How many packets this SA has sealed.
    pub(crate) fn sealed(&self) -> u64 {
        self.next_seq - 1
    }

    /// Moves the outbound sequence counter, so a test reaches the packet limits without
    /// sealing billions of packets.
    #[cfg(test)]
    pub(crate) fn skip_to_sequence(&mut self, next_seq: u64) {
        self.next_seq = next_seq;
    }

    /// Encapsulates the IP packet `inner` into `out` (cleared first). The caller seals an
    /// IPv6 packet only in a tunnel that negotiated IPv6.
    pub(crate) fn seal(&mut self, inner: &[u8], out: &mut Vec<u8>) -> Result<(), SealError> {
        self.seal_as(Payload::of(inner), inner, out)
    }

    fn seal_as(
        &mut self,
        payload: Payload,
        inner: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SealError> {
        let seq = u32::try_from(self.next_seq).map_err(|_| SealError::SequenceExhausted)?;
        self.next_seq += 1;
        out.clear();
        out.extend_from_slice(&self.outbound_spi);
        out.extend_from_slice(&seq.to_be_bytes());
        match &self.protection {
            Protection::Gcm(keys) => {
                let (seal_key, seal_salt) = (&keys.seal_key, &keys.seal_salt);
                let iv = u64::from(seq).to_be_bytes();
                out.extend_from_slice(&iv);
                let body = out.len();
                append_payload(out, inner, 4, payload);
                let (head, plaintext) = out.split_at_mut(body);
                let tag = seal_key
                    .seal_in_place_separate_tag(
                        nonce(seal_salt, &iv),
                        Aad::from(&head[..HEADER_LEN]),
                        plaintext,
                    )
                    .expect("AES-GCM sealing cannot fail for packets this size");
                out.extend_from_slice(tag.as_ref());
            }
            Protection::Cbc(keys) => {
                let seal = &keys.seal;
                let iv = CbcHmac::iv(&SystemRandom::new()).map_err(|_| SealError::Random)?;
                out.extend_from_slice(&iv);
                let body = out.len();
                append_payload(out, inner, BLOCK_LEN, payload);
                seal.encrypt(&iv, &mut out[body..])
                    .expect("the plaintext is padded to whole blocks");
                seal.append_tag(out);
            }
        }
        Ok(())
    }

    /// [`Self::open_tunnel`] for either family.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn open(&mut self, packet: &[u8], now: Instant) -> Result<EspInbound, EspDrop> {
        self.open_tunnel(true, packet, now)
    }

    /// Opens a tunnel mode packet: IPv4, or IPv6 when `ipv6` was negotiated. The next
    /// header must name the version of the inner packet.
    pub(crate) fn open_tunnel(
        &mut self,
        ipv6: bool,
        packet: &[u8],
        now: Instant,
    ) -> Result<EspInbound, EspDrop> {
        let (next_header, plaintext) = self.open_any(packet, now)?;
        match next_header {
            4 if plaintext.first().is_some_and(|b| b >> 4 == 4) => {}
            41 if ipv6 && plaintext.first().is_some_and(|b| b >> 4 == 6) => {}
            NEXT_HEADER_NONE => return Ok(EspInbound::Dummy),
            other => return Err(EspDrop::NextHeader(other)),
        }
        Ok(EspInbound::Packet(plaintext))
    }

    /// Opens a transport mode packet that carries `expected`.
    #[cfg(any(test, feature = "l2tp"))]
    fn open_as(
        &mut self,
        expected: Payload,
        packet: &[u8],
        now: Instant,
    ) -> Result<EspInbound, EspDrop> {
        match self.open_any(packet, now)? {
            (value, payload) if value == expected as u8 => Ok(EspInbound::Packet(payload)),
            (NEXT_HEADER_NONE, _) => Ok(EspInbound::Dummy),
            (other, _) => Err(EspDrop::NextHeader(other)),
        }
    }

    /// Checks the SPI and replay window, authenticates, checks the padding, and only then
    /// records the sequence number. Returns the next header and the payload.
    fn open_any(&mut self, packet: &[u8], now: Instant) -> Result<(u8, Vec<u8>), EspDrop> {
        let (iv_len, icv_len) = match &self.protection {
            Protection::Gcm(_) => (IV_LEN, ICV_LEN),
            Protection::Cbc(keys) => (BLOCK_LEN, keys.open.tag_len()),
        };
        if packet.len() < HEADER_LEN + iv_len + 2 + icv_len {
            return Err(EspDrop::Short);
        }
        if packet[..4] != self.inbound_spi {
            return Err(EspDrop::Spi);
        }
        let seq = u32::from_be_bytes(packet[4..8].try_into().expect("4 bytes"));
        if !self.replay.check(seq, now) {
            return Err(EspDrop::Replay);
        }
        let ciphertext = &packet[HEADER_LEN + iv_len..packet.len() - icv_len];
        let mut plaintext = ciphertext.to_vec();
        match &self.protection {
            Protection::Gcm(keys) => {
                let (open_key, open_salt) = (&keys.open_key, &keys.open_salt);
                let iv: [u8; IV_LEN] = packet[HEADER_LEN..HEADER_LEN + IV_LEN]
                    .try_into()
                    .expect("8 bytes");
                let tag = Tag::try_from(&packet[packet.len() - icv_len..])
                    .map_err(|_| EspDrop::Authentication)?;
                open_key
                    .open_in_place_separate_tag(
                        nonce(open_salt, &iv),
                        Aad::from(&packet[..HEADER_LEN]),
                        tag,
                        &mut plaintext,
                        0..,
                    )
                    .map_err(|_| EspDrop::Authentication)?;
            }
            Protection::Cbc(keys) => {
                let open = &keys.open;
                let (signed, tag) = packet.split_at(packet.len() - icv_len);
                if !open.verify(signed, tag) {
                    return Err(EspDrop::Authentication);
                }
                let iv: [u8; BLOCK_LEN] = packet[HEADER_LEN..HEADER_LEN + BLOCK_LEN]
                    .try_into()
                    .expect("16 bytes");
                open.decrypt(&iv, &mut plaintext)
                    .map_err(|_| EspDrop::Padding)?;
            }
        }
        let next_header = plaintext[plaintext.len() - 1];
        let pad = usize::from(plaintext[plaintext.len() - 2]);
        let inner_len = plaintext
            .len()
            .checked_sub(2 + pad)
            .ok_or(EspDrop::Padding)?;
        // RFC 4303 §2.4: pad bytes are 1, 2, 3, …
        if !plaintext[inner_len..inner_len + pad]
            .iter()
            .enumerate()
            .all(|(i, b)| usize::from(*b) == i + 1)
        {
            return Err(EspDrop::Padding);
        }
        self.replay.commit(seq, now);
        plaintext.truncate(inner_len);
        Ok((next_header, plaintext))
    }
}

/// Seals an arbitrary plaintext (inner packet, padding and trailer already appended).
#[cfg(any(test, feature = "testing"))]
pub(crate) fn seal_raw(sa: &mut EspSa, seq: u32, plaintext: &[u8]) -> Vec<u8> {
    let iv = u64::from(seq).to_be_bytes();
    let mut out = [&sa.outbound_spi[..], &seq.to_be_bytes(), &iv].concat();
    let mut body = plaintext.to_vec();
    let Protection::Gcm(keys) = &sa.protection else {
        panic!("AES-GCM keys")
    };
    let (seal_key, seal_salt) = (&keys.seal_key, &keys.seal_salt);
    let tag = seal_key
        .seal_in_place_separate_tag(
            nonce(seal_salt, &iv),
            Aad::from(&out[..HEADER_LEN]),
            &mut body,
        )
        .unwrap();
    out.extend_from_slice(&body);
    out.extend_from_slice(tag.as_ref());
    out
}

/// Appends `inner`, RFC 4303 padding (1, 2, 3, …) to a multiple of `block` with the
/// trailer, the pad length and the next header.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn push_plaintext(out: &mut Vec<u8>, inner: &[u8], block: usize) {
    append_payload(out, inner, block, Payload::of(inner));
}

fn append_payload(out: &mut Vec<u8>, inner: &[u8], block: usize, payload: Payload) {
    out.extend_from_slice(inner);
    let pad = (block - (inner.len() + 2) % block) % block;
    out.extend((1..=pad).map(|i| i as u8));
    out.push(pad as u8);
    out.push(payload as u8);
}

#[cfg(test)]
pub(crate) mod l2tp;
#[cfg(test)]
mod tests;
#[cfg(any(test, feature = "l2tp"))]
pub(crate) mod transport;

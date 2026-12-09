//! UDP-encapsulated ESP in tunnel mode with AES-GCM-16 (RFC 4303 §2, RFC 4106, RFC 3948).
//!
//! An ESP packet is `SPI (4) | Seq (4) | IV (8) | ciphertext | ICV (16)`; the plaintext is
//! `inner IP packet | padding 1, 2, 3, … | pad length | next header`, padded to a 4-byte
//! boundary. The AAD is `SPI | Seq` (no ESN) and the nonce `salt | IV`. The IV is the
//! sequence number, so a (key, nonce) pair never repeats.

use std::fmt;
use std::time::Instant;

use ring::aead::{Aad, LessSafeKey, Tag};
use vpn_core::ReplayWindow;

use crate::handshake::ChildSa;
use crate::keys::GCM_SALT_LEN;
use crate::sk::{ICV_LEN, IV_LEN, SkError, nonce, split_key};

/// SPI and sequence number.
const HEADER_LEN: usize = 8;
/// Next header value for an IPv4 inner packet (tunnel mode, IP-in-IP).
const NEXT_HEADER_IPV4: u8 = 4;
/// Next header value of a dummy packet (RFC 4303 §2.6), discarded silently.
const NEXT_HEADER_NONE: u8 = 59;
/// Most bytes ESP adds to an inner packet: header, IV, up to 3 pad bytes, pad length,
/// next header and ICV.
pub(crate) const ESP_OVERHEAD: usize = HEADER_LEN + IV_LEN + 3 + 2 + ICV_LEN;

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
    /// An inner protocol other than IPv4.
    NextHeader(u8),
}

/// What an authenticated inbound ESP packet carried.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EspInbound {
    /// An inner IPv4 packet.
    Packet(Vec<u8>),
    /// A dummy packet (next header 59).
    Dummy,
}

/// The outbound sequence number would wrap; the SA must be rekeyed, which this engine
/// does not support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("ESP sequence numbers exhausted (rekeying is not supported)")]
pub(crate) struct SequenceExhausted;

/// One child SA's ESP state in both directions.
pub(crate) struct EspSa {
    outbound_spi: [u8; 4],
    inbound_spi: [u8; 4],
    seal_key: LessSafeKey,
    seal_salt: [u8; GCM_SALT_LEN],
    open_key: LessSafeKey,
    open_salt: [u8; GCM_SALT_LEN],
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
    /// ESP state for a child SA negotiated in IKE_AUTH; keys `encr_i` seal, `encr_r` open.
    pub(crate) fn new(child: &ChildSa) -> Result<Self, SkError> {
        let (seal_key, seal_salt) = split_key(&child.keys.encr_i)?;
        let (open_key, open_salt) = split_key(&child.keys.encr_r)?;
        Ok(Self {
            outbound_spi: child.outbound_spi,
            inbound_spi: child.inbound_spi,
            seal_key,
            seal_salt,
            open_key,
            open_salt,
            next_seq: 1,
            replay: ReplayWindow::new(None),
        })
    }

    /// Our inbound SPI, which tells ESP apart from other datagrams on the socket.
    pub(crate) fn inbound_spi(&self) -> [u8; 4] {
        self.inbound_spi
    }

    /// Encapsulates `inner` into `out` (cleared first).
    pub(crate) fn seal(
        &mut self,
        inner: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SequenceExhausted> {
        let seq = u32::try_from(self.next_seq).map_err(|_| SequenceExhausted)?;
        self.next_seq += 1;
        let iv = u64::from(seq).to_be_bytes();
        out.clear();
        out.extend_from_slice(&self.outbound_spi);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&iv);
        let body = out.len();
        out.extend_from_slice(inner);
        let pad = (4 - (inner.len() + 2) % 4) % 4;
        out.extend((1..=pad).map(|i| i as u8));
        out.push(pad as u8);
        out.push(NEXT_HEADER_IPV4);
        let (head, plaintext) = out.split_at_mut(body);
        let tag = self
            .seal_key
            .seal_in_place_separate_tag(
                nonce(&self.seal_salt, &iv),
                Aad::from(&head[..HEADER_LEN]),
                plaintext,
            )
            .expect("AES-GCM sealing cannot fail for packets this size");
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// Checks the SPI and replay window, authenticates, checks the padding, and only then
    /// records the sequence number.
    pub(crate) fn open(&mut self, packet: &[u8], now: Instant) -> Result<EspInbound, EspDrop> {
        if packet.len() < HEADER_LEN + IV_LEN + 2 + ICV_LEN {
            return Err(EspDrop::Short);
        }
        if packet[..4] != self.inbound_spi {
            return Err(EspDrop::Spi);
        }
        let seq = u32::from_be_bytes(packet[4..8].try_into().expect("4 bytes"));
        if !self.replay.check(seq, now) {
            return Err(EspDrop::Replay);
        }
        let iv: [u8; IV_LEN] = packet[HEADER_LEN..HEADER_LEN + IV_LEN]
            .try_into()
            .expect("8 bytes");
        let (ciphertext, tag) =
            packet[HEADER_LEN + IV_LEN..].split_at(packet.len() - HEADER_LEN - IV_LEN - ICV_LEN);
        let tag = Tag::try_from(tag).map_err(|_| EspDrop::Authentication)?;
        let mut plaintext = ciphertext.to_vec();
        self.open_key
            .open_in_place_separate_tag(
                nonce(&self.open_salt, &iv),
                Aad::from(&packet[..HEADER_LEN]),
                tag,
                &mut plaintext,
                0..,
            )
            .map_err(|_| EspDrop::Authentication)?;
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
        match next_header {
            NEXT_HEADER_IPV4 => {
                plaintext.truncate(inner_len);
                Ok(EspInbound::Packet(plaintext))
            }
            NEXT_HEADER_NONE => Ok(EspInbound::Dummy),
            other => Err(EspDrop::NextHeader(other)),
        }
    }
}

#[cfg(test)]
mod tests;

//! The 6-byte frame that carries each PPP packet over TLS.
//!
//! | Bytes | Field |
//! | --- | --- |
//! | 0–1 | total length including this header, big-endian |
//! | 2–3 | `0x50 0x50` |
//! | 4–5 | PPP packet length, big-endian |
//!
//! There is no HDLC stuffing and no FCS. A TLS record may hold several frames and a
//! frame may span records, so the decoder buffers. The caller pushes each read (at most
//! [`READ_CHUNK`] bytes) and then takes every complete frame, so the bytes kept between
//! reads are at most one partial frame of the maximum size; a frame larger than the
//! limit is skipped as it arrives, never buffered.

use bytes::{Buf, Bytes, BytesMut};

/// Frame header length.
pub(crate) const HEADER_LEN: usize = 6;
/// Bytes a PPP packet carries beyond its information field: address, control and the
/// two-byte protocol.
pub(crate) const PPP_OVERHEAD: usize = 4;
/// Largest read pushed at once.
pub(crate) const READ_CHUNK: usize = 16 * 1024;
const MAGIC: [u8; 2] = [0x50, 0x50];

/// The stream is no longer framed; nothing after this point can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameError {
    /// Bytes 2–3 are not `0x5050`.
    BadMagic,
    /// The total length is not the PPP length plus the header.
    LengthMismatch,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            FrameError::BadMagic => "frame without the 0x5050 marker",
            FrameError::LengthMismatch => "frame lengths disagree",
        })
    }
}

/// Appends `ppp` framed to `out`.
///
/// # Panics
///
/// Panics if `ppp` is longer than a frame can describe; callers bound packets by the
/// negotiated MRU first.
pub(crate) fn encode(ppp: &[u8], out: &mut Vec<u8>) {
    let ppp_len = u16::try_from(ppp.len()).expect("ppp packet fits a frame");
    let total = ppp_len
        .checked_add(HEADER_LEN as u16)
        .expect("ppp packet fits a frame");
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&ppp_len.to_be_bytes());
    out.extend_from_slice(ppp);
}

/// Splits a byte stream into PPP packets.
#[derive(Debug)]
pub(crate) struct Decoder {
    buf: BytesMut,
    max_ppp: usize,
    /// Bytes of an oversized frame still to discard.
    skip: usize,
    /// Oversized frames dropped since the last [`take_dropped`](Self::take_dropped).
    dropped: u64,
}

impl Decoder {
    /// A decoder that accepts PPP packets of at most `max_ppp` bytes.
    pub(crate) fn new(max_ppp: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(READ_CHUNK + HEADER_LEN + max_ppp),
            max_ppp,
            skip: 0,
            dropped: 0,
        }
    }

    /// Changes the largest accepted PPP packet, after LCP agreed on the MRU.
    pub(crate) fn set_max_ppp(&mut self, max_ppp: usize) {
        self.max_ppp = max_ppp;
    }

    /// Appends bytes read from the stream.
    pub(crate) fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Oversized frames dropped so far; resets the count.
    pub(crate) fn take_dropped(&mut self) -> u64 {
        std::mem::take(&mut self.dropped)
    }

    /// The next complete PPP packet, or `None` when more bytes are needed.
    pub(crate) fn next_packet(&mut self) -> Result<Option<Bytes>, FrameError> {
        loop {
            if self.skip > 0 {
                let n = self.skip.min(self.buf.len());
                self.buf.advance(n);
                self.skip -= n;
                if self.skip > 0 {
                    return Ok(None);
                }
            }
            if self.buf.len() < HEADER_LEN {
                return Ok(None);
            }
            let total = usize::from(u16::from_be_bytes([self.buf[0], self.buf[1]]));
            if self.buf[2..4] != MAGIC {
                return Err(FrameError::BadMagic);
            }
            let ppp_len = usize::from(u16::from_be_bytes([self.buf[4], self.buf[5]]));
            if total != ppp_len + HEADER_LEN {
                return Err(FrameError::LengthMismatch);
            }
            if ppp_len > self.max_ppp {
                self.dropped += 1;
                self.skip = total;
                continue;
            }
            if self.buf.len() < total {
                return Ok(None);
            }
            let mut frame = self.buf.split_to(total);
            frame.advance(HEADER_LEN);
            return Ok(Some(frame.freeze()));
        }
    }

    /// Bytes buffered but not yet returned.
    #[cfg(test)]
    pub(crate) fn buffered(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(test)]
mod tests;

//! MS-SSTP v1, client-side call state for a verified bidirectional HTTPS channel.
//!
//! [`connect`] establishes a bounded IPv4 link over a caller-provided transport,
//! including TLS, EAP-TLS with a client certificate, binding and IPCP. [`SstpConfig`] can
//! instead use PPP MS-CHAPv2, when its security policy allows that legacy mechanism. The optional
//! [`SstpEngine`] uses a caller-selected numeric TCP endpoint and explicit IPv4
//! networks. Neither path installs a host route or touches the system resolver.
//! See `docs/research/sstp-transport.md` for the supported subset and evidence.

use ring::hmac;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

mod https;
mod link;
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;
pub use link::{
    ChapCredentials, EapTls, Gateway, PppAuth, Session, SstpConfig, SstpEngine, connect,
};

/// The largest SSTP message (12-bit length including the four-byte header).
pub const MAX_PACKET: usize = 0xfff;

/// Version 1.0, control message 1, encapsulated protocol PPP (MS-SSTP §2.2.9).
pub const CONNECT_REQUEST: [u8; 14] = [0x10, 1, 0, 14, 0, 1, 0, 1, 0, 1, 0, 6, 0, 1];

/// Framing and state errors never include the caller's PPP material.
#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    /// Invalid framing, structure, or message for this version.
    #[error("invalid SSTP packet")]
    Packet,
    /// This transition is not valid in this call state.
    #[error("unexpected SSTP transition")]
    State,
    /// Only SHA-256 crypto binding is implemented.
    #[error("SSTP SHA-256 binding not offered")]
    NoSha256,
    /// A real higher-layer authentication key is required; no zero-key mode.
    #[error("SSTP requires authenticated PPP key material")]
    NoKey,
    /// This profile requires uncompressed PPP and LCP/CHAP/EAP before binding.
    #[error("PPP protocol not permitted in this SSTP state")]
    Protocol,
    /// Gateway refused or aborted the call.
    #[error("gateway declined the SSTP call")]
    Declined,
}

/// Returns the length of the first complete frame specified by a four-byte
/// header. Read exactly this many bytes including the header; leave any further
/// bytes buffered for the next call. Reserved fields are ignored (§2.2.1).
pub fn packet_len(header: [u8; 4]) -> Result<usize, Error> {
    let n = length(header[2], header[3]);
    let minimum = if header[1] & 1 == 1 { 8 } else { 5 };
    if header[0] != 0x10 || n < minimum {
        return Err(Error::Packet);
    }
    Ok(n)
}

fn length(a: u8, b: u8) -> usize {
    usize::from(u16::from_be_bytes([a, b]) & 0x0fff)
}

/// A single action from a valid server packet. No credential-bearing debug output.
pub enum Event<'a> {
    /// The gateway acknowledged PPP and offered SHA-256. Start LCP and authentication.
    Authenticate,
    /// One PPP frame; the caller still owns PPP validation and negotiation.
    Ppp(&'a [u8]),
    /// Send the provided echo response or disconnect acknowledgement.
    Reply([u8; 8]),
    /// Peer answered our echo request.
    Echoed,
    /// Gateway acknowledged the local disconnect.
    Disconnected,
}

enum Phase {
    AwaitAck,
    Authenticating([u8; 32]),
    Bound,
    Disconnecting,
    Closed,
}

/// A single SSTP v1 call bound to one TLS channel. Never reuse on reconnect.
/// Any failed inbound parse closes the call. Discard the call on transport error.
pub struct Call {
    phase: Phase,
    leaf_sha256: [u8; 32],
}

impl Call {
    /// Start **after** verified TLS and HTTP 200. The digest is SHA-256 of the
    /// verified gateway leaf's DER on this very connection. Send [`CONNECT_REQUEST`].
    pub fn new(leaf_sha256: [u8; 32]) -> Self {
        Self {
            phase: Phase::AwaitAck,
            leaf_sha256,
        }
    }

    /// Process a single complete frame from the gateway. No event alone means
    /// that an IP tunnel is usable: only PPP can establish the network layer.
    pub fn receive<'a>(&mut self, frame: &'a [u8]) -> Result<Event<'a>, Error> {
        let result = self.process(frame);
        if result.is_err() {
            self.phase = Phase::Closed;
        }
        result
    }

    fn process<'a>(&mut self, frame: &'a [u8]) -> Result<Event<'a>, Error> {
        if matches!(self.phase, Phase::Closed) {
            return Err(Error::State);
        }
        let header = frame.first_chunk().ok_or(Error::Packet)?;
        if packet_len(*header)? != frame.len() {
            return Err(Error::Packet);
        }
        if header[1] & 1 == 0 {
            self.check_ppp(&frame[4..])?;
            return Ok(Event::Ppp(&frame[4..]));
        }
        let kind = u16::from_be_bytes([frame[4], frame[5]]);
        let count = u16::from_be_bytes([frame[6], frame[7]]);
        let attrs = &frame[8..];
        match kind {
            2 if matches!(self.phase, Phase::AwaitAck) => {
                // MS-SSTP §2.2.10: exactly one Crypto Binding Request.
                if count != 1
                    || attrs.len() != 40
                    || attrs[1] != 4
                    || length(attrs[2], attrs[3]) != 40
                {
                    return Err(Error::Packet);
                }
                if attrs[7] & 0x02 == 0 {
                    return Err(Error::NoSha256);
                }
                self.phase =
                    Phase::Authenticating(attrs[8..].try_into().map_err(|_| Error::Packet)?);
                Ok(Event::Authenticate)
            }
            // No retry/downgrade on a NAK or Abort. Ignore their diagnostic payload.
            3 | 5 => Err(Error::Declined),
            6 => {
                // A normal disconnect can include one NO_ERROR status (§2.2.14).
                let no_error = count == 1
                    && attrs.len() == 12
                    && attrs[1] == 2
                    && length(attrs[2], attrs[3]) == 12
                    && attrs[7..] == [0; 5];
                if !no_error && (count != 0 || !attrs.is_empty()) {
                    return Err(Error::Packet);
                }
                self.phase = Phase::Closed;
                Ok(Event::Reply(control(7)))
            }
            7..=9 if count != 0 || !attrs.is_empty() => Err(Error::Packet),
            7 if matches!(self.phase, Phase::Disconnecting) => {
                self.phase = Phase::Closed;
                Ok(Event::Disconnected)
            }
            8 if matches!(self.phase, Phase::Bound) => Ok(Event::Reply(control(9))),
            9 if matches!(self.phase, Phase::Bound) => Ok(Event::Echoed),
            _ => Err(Error::State),
        }
    }

    fn check_ppp(&self, ppp: &[u8]) -> Result<(), Error> {
        let p = ppp.strip_prefix(&[0xff, 0x03]).unwrap_or(ppp);
        if p.len() < 3 || p[0] & 1 != 0 || p[1] & 1 != 1 {
            return Err(Error::Protocol);
        }
        match self.phase {
            Phase::Authenticating(_) => match u16::from_be_bytes([p[0], p[1]]) {
                0xc021 | 0xc223 | 0xc227 => Ok(()), // LCP, CHAP and EAP
                _ => Err(Error::Protocol),
            },
            Phase::Bound => Ok(()),
            _ => Err(Error::State),
        }
    }

    /// Encapsulate one non-compressed PPP frame, with optional FF 03 prefix.
    /// The returned buffer is zeroized on drop because PPP can contain secrets.
    pub fn send_ppp(&self, ppp: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if ppp.len() > MAX_PACKET - 4 {
            return Err(Error::Packet);
        }
        self.check_ppp(ppp)?;
        let len = (ppp.len() + 4) as u16;
        let mut out = Zeroizing::new(Vec::with_capacity(usize::from(len)));
        out.extend_from_slice(&[0x10, 0]);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(ppp);
        Ok(out)
    }

    /// Produce Call Connected **after** successful PPP authentication on this call.
    /// `hlak` is the 32-byte higher-layer authentication key from verified PPP.
    /// This method does not authenticate PPP or confirm server acceptance.
    pub fn bind(&mut self, hlak: &Zeroizing<[u8; 32]>) -> Result<[u8; 112], Error> {
        let Phase::Authenticating(nonce) = self.phase else {
            return Err(Error::State);
        };
        if bool::from(hlak.ct_eq(&[0; 32])) {
            self.phase = Phase::Closed;
            return Err(Error::NoKey);
        }
        // MS-SSTP §§2.2.11, 3.2.5.2.4: T1 fills a SHA-256 CMK. Only
        // the PRF+ output length is little-endian. MAC over the entire
        // message with Compound MAC still zero, not just the attribute.
        let mut packet = [0; 112];
        packet[..16].copy_from_slice(&[0x10, 1, 0, 112, 0, 4, 0, 1, 0, 3, 0, 104, 0, 0, 0, 2]);
        packet[16..48].copy_from_slice(&nonce);
        packet[48..80].copy_from_slice(&self.leaf_sha256);
        let key = hmac::Key::new(hmac::HMAC_SHA256, hlak.as_ref());
        let cmk = hmac::sign(&key, b"SSTP inner method derived CMK\x20\x00\x01");
        let key = hmac::Key::new(hmac::HMAC_SHA256, cmk.as_ref());
        let tag = hmac::sign(&key, &packet);
        packet[80..].copy_from_slice(tag.as_ref());
        self.phase = Phase::Bound;
        Ok(packet)
    }

    /// Request an echo on a bound call. The driver is responsible for timers.
    pub fn echo(&self) -> Result<[u8; 8], Error> {
        if !matches!(self.phase, Phase::Bound) {
            return Err(Error::State);
        }
        Ok(control(8))
    }

    /// Initiate a normal local disconnect including the NO_ERROR status.
    pub fn disconnect(&mut self) -> Result<[u8; 20], Error> {
        if !matches!(self.phase, Phase::Authenticating(_) | Phase::Bound) {
            return Err(Error::State);
        }
        self.phase = Phase::Disconnecting;
        Ok([
            0x10, 1, 0, 20, 0, 6, 0, 1, 0, 2, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0,
        ])
    }
}

fn control(kind: u8) -> [u8; 8] {
    [0x10, 1, 0, 8, 0, kind, 0, 0]
}

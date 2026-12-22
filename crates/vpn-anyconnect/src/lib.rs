//! CSTP v1 protocol foundation, **not** a complete AnyConnect client.
//!
//! [`Connect`] consumes a one-shot caller-provided cookie and performs verified
//! TLS over a supplied byte transport. [`Cstp`] is the in-memory codec only.
//! [`AnyConnectEngine`] adds a numeric TCP endpoint, negotiated route filtering and
//! packet transport for an application-scoped session. No gateway login or DTLS.
//! See the crate README for the supported subset and verification limits.

mod engine;
mod metadata;
mod policy;
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;
mod transport;

pub use engine::{AnyConnectConfig, AnyConnectEngine};
pub use transport::{Channel, Connect, TransportError};

pub use metadata::{Ipv6Parameters, Parameters};
use zeroize::{Zeroize, Zeroizing};

const RESPONSE_LIMIT: usize = 16 * 1024;
const HEADER: usize = 8;
const MAGIC: &[u8; 4] = b"STF\x01";

/// No raw reply bytes, server messages or payloads in diagnostics.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// HTTP status other than 200.
    #[error("CONNECT refused")]
    Refused,
    /// Inconsistent, incomplete, or invalid settings.
    #[error("invalid CSTP CONNECT metadata")]
    Metadata,
    /// Format or negotiation outside this subset.
    #[error("unsupported CSTP option or message")]
    Unsupported,
    /// HTTP head or record exceeds the supported size.
    #[error("CSTP limit exceeded")]
    Limit,
    /// Invalid header, control message or IP shape.
    #[error("invalid CSTP record")]
    Record,
    /// Writing before the negotiated parameters are available.
    #[error("awaiting CONNECT response")]
    Pending,
    /// End of input before a disconnect.
    #[error("CSTP stream ended unexpectedly")]
    UnexpectedEof,
    /// Termination or a previous decoding error ended the stream.
    #[error("CSTP stream closed")]
    Closed,
}

/// One received event. Packet data and control payloads do not implement Debug here.
#[derive(PartialEq, Eq)]
pub enum Event {
    /// The CONNECT response is complete. No route or DNS policy is applied.
    Configured(Parameters),
    /// One uncompressed IPv4 packet. No checksum or address policy here.
    Ipv4(Vec<u8>),
    /// One uncompressed IPv6 packet. A gateway may send one on an IPv4-only channel
    /// too, where it belongs to nobody and must be dropped.
    Ipv6(Vec<u8>),
    /// Peer detection request. Send a reply with the same payload.
    Probe(Vec<u8>),
    /// Peer detection response.
    Reply(Vec<u8>),
    /// Keepalive received.
    Keepalive,
    /// Peer closed the stream. The reason text is intentionally discarded.
    Disconnect,
    /// The server terminated the session.
    Terminated,
}

/// Supported outbound records for the data phase only.
pub enum Outbound<'a> {
    /// One inner IPv4 packet.
    Ipv4(&'a [u8]),
    /// One inner IPv6 packet on a dual-stack channel.
    Ipv6(&'a [u8]),
    /// Dead peer detection request.
    Probe(&'a [u8]),
    /// Dead peer detection response.
    Reply(&'a [u8]),
    /// Empty keepalive.
    Keepalive,
    /// Explicit local session close.
    Disconnect,
}

#[derive(Clone, Copy)]
enum Phase {
    Negotiating,
    Data(u16),
    Closed,
    Failed(Error),
}

/// Stateful parser with backpressure: input beyond one event remains with the caller.
pub struct Cstp {
    phase: Phase,
    dual_stack: bool,
    pending: Zeroizing<Vec<u8>>,
}

impl Default for Cstp {
    fn default() -> Self {
        Self {
            phase: Phase::Negotiating,
            dual_stack: false,
            // No reallocation while buffering a CONNECT response or one frame.
            pending: Zeroizing::new(Vec::with_capacity(RESPONSE_LIMIT)),
        }
    }
}

impl Cstp {
    /// Require a dual-stack lease. The default codec remains IPv4-only.
    pub fn dual_stack() -> Self {
        Self {
            dual_stack: true,
            ..Self::default()
        }
    }

    /// Consume bytes through at most one event. Keep passing the unconsumed
    /// suffix back until empty. None means more input is needed. Any decoding
    /// error is terminal; the stream never attempts to resynchronize.
    pub fn receive(&mut self, bytes: &mut &[u8]) -> Result<Option<Event>, Error> {
        let result = match self.phase {
            Phase::Negotiating => self.negotiate(bytes),
            Phase::Data(mtu) => self.frame(bytes, usize::from(mtu)),
            Phase::Closed | Phase::Failed(_) => return Err(Error::Closed),
        };
        if let Err(error) = result {
            self.phase = Phase::Failed(error);
        }
        if !matches!(result, Ok(None)) {
            self.pending.as_mut_slice().zeroize();
            self.pending.clear();
        }
        result
    }

    fn negotiate(&mut self, bytes: &mut &[u8]) -> Result<Option<Event>, Error> {
        while let Some((&byte, rest)) = bytes.split_first() {
            *bytes = rest;
            self.pending.push(byte);
            if self.pending.ends_with(b"\r\n\r\n") {
                let params = metadata::parse(&self.pending, self.dual_stack)?;
                self.phase = Phase::Data(params.mtu);
                return Ok(Some(Event::Configured(params)));
            }
            if self.pending.len() == RESPONSE_LIMIT {
                return Err(Error::Limit);
            }
        }
        Ok(None)
    }

    fn fill(&mut self, bytes: &mut &[u8], size: usize) -> bool {
        let n = size.saturating_sub(self.pending.len()).min(bytes.len());
        self.pending.extend_from_slice(&bytes[..n]);
        *bytes = &bytes[n..];
        self.pending.len() >= size
    }

    fn frame(&mut self, bytes: &mut &[u8], mtu: usize) -> Result<Option<Event>, Error> {
        if !self.fill(bytes, HEADER) {
            return Ok(None);
        }
        if &self.pending[..4] != MAGIC || self.pending[7] != 0 {
            return Err(Error::Record);
        }
        let size = usize::from(u16::from_be_bytes([self.pending[4], self.pending[5]]));
        if size > mtu {
            return Err(Error::Limit);
        }
        if !self.fill(bytes, HEADER + size) {
            return Ok(None);
        }
        let body = &self.pending[HEADER..];
        let event = match self.pending[6] {
            // Also without IPv6 in the tunnel: a gateway's kernel announces itself on its
            // tunnel device over IPv6 link-local addresses. The caller drops it.
            0 if body.first().is_some_and(|b| b >> 4 == 6) => {
                check_ipv6(body)?;
                Event::Ipv6(body.to_vec())
            }
            0 => {
                check_ipv4(body)?;
                Event::Ipv4(body.to_vec())
            }
            3 => Event::Probe(body.to_vec()),
            4 => Event::Reply(body.to_vec()),
            5 => Event::Disconnect,
            7 if body.is_empty() => Event::Keepalive,
            7 => return Err(Error::Record),
            9 => Event::Terminated,
            _ => return Err(Error::Unsupported),
        };
        if matches!(event, Event::Disconnect | Event::Terminated) {
            self.phase = Phase::Closed;
        }
        Ok(Some(event))
    }

    /// Encode one record within the negotiated MTU. Disconnect is terminal
    /// even if the caller subsequently fails to transmit those bytes.
    pub fn encode(&mut self, record: Outbound<'_>) -> Result<Vec<u8>, Error> {
        let mtu = match self.phase {
            Phase::Negotiating => return Err(Error::Pending),
            Phase::Closed | Phase::Failed(_) => return Err(Error::Closed),
            Phase::Data(mtu) => mtu,
        };
        let (kind, body): (u8, &[u8]) = match record {
            Outbound::Ipv4(ip) => {
                check_ipv4(ip)?;
                (0, ip)
            }
            Outbound::Ipv6(ip) => {
                if !self.dual_stack {
                    return Err(Error::Unsupported);
                }
                check_ipv6(ip)?;
                (0, ip)
            }
            Outbound::Probe(data) => (3, data),
            Outbound::Reply(data) => (4, data),
            Outbound::Keepalive => (7, &[]),
            Outbound::Disconnect => (5, &[0xb0]),
        };
        if body.len() > usize::from(mtu) {
            return Err(Error::Limit);
        }
        let mut bytes = Vec::with_capacity(HEADER + body.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&[kind, 0]);
        bytes.extend_from_slice(body);
        if kind == 5 {
            self.phase = Phase::Closed;
            self.pending.as_mut_slice().zeroize();
            self.pending.clear();
        }
        Ok(bytes)
    }

    /// Report whether the stream ended with an explicit close, not a truncated record.
    pub fn finish(self) -> Result<(), Error> {
        match self.phase {
            Phase::Closed => Ok(()),
            Phase::Failed(error) => Err(error),
            _ => Err(Error::UnexpectedEof),
        }
    }
}

fn check_ipv4(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() < 20 || bytes[0] >> 4 != 4 {
        return Err(Error::Record);
    }
    let header_len = usize::from(bytes[0] & 0x0f) * 4;
    let len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if !(20..=bytes.len()).contains(&header_len) || len != bytes.len() {
        return Err(Error::Record);
    }
    Ok(())
}

fn check_ipv6(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() < 40
        || bytes[0] >> 4 != 6
        || 40 + usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) != bytes.len()
    {
        return Err(Error::Record);
    }
    Ok(())
}

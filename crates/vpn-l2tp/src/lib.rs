//! L2TPv2 foundation for one incoming call (RFC 2661 §§3–7), **not** a VPN engine.
//!
//! No sockets, IKE or IP routing. The low-level codecs handle plaintext in memory.
//! The optional `eap-tls` feature adds mutual TLS 1.3 PPP setup exclusively on
//! [ProtectedCall]. The caller must supply an authenticated ESP transport SA
//! (RFC 3193) for both control and data, never a bare UDP socket.
//! The caller owns clocks, deadlines and retry scheduling. The narrow profile here
//! assumes synchronous framing, no tunnel secret and no hidden AVPs.

use std::num::NonZeroU16;

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;
mod wire;

use wire::{Control, Message};

/// Reason an in-memory operation did not produce a frame or transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Invalid length, version, required field or flag.
    Format,
    /// A mandatory feature of the received control message is unsupported.
    Unsupported,
    /// The recipient identifiers belong to another call.
    WrongRecipient,
    /// The requested operation is unavailable at this point in the exchange.
    State,
}

/// The local access concentrator's view of one tunnel and one incoming call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Start request sent; awaiting the network server's reply.
    WaitTunnel,
    /// Start confirmation sent; await its acknowledgement before requesting a call.
    WaitAck,
    /// Incoming-call request sent; awaiting the remote session identifier.
    WaitCall,
    /// ICCN emitted. PPP negotiation can start, not necessarily IP traffic.
    Ppp,
    /// CDN sent; no more PPP. Await its acknowledgement, then send StopCCN.
    Disconnecting,
    /// StopCCN has been sent; wait for its acknowledgement.
    Stopping,
    /// The peer initiated teardown. Repeat lost acknowledgements only; after
    /// the peer's CDN, [Call::request_stop] still closes the one-call tunnel.
    Draining,
    /// This context no longer originates frames.
    Closed,
}

/// One caller-supplied, non-zero local identifier per namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ids {
    /// Recipient tunnel ID on this endpoint.
    pub tunnel: NonZeroU16,
    /// Recipient session ID on this endpoint.
    pub session: NonZeroU16,
}

/// In-memory client progression, not an authenticated session.
///
/// One outstanding control transmission at a time. Equal IDs at opposite ends
/// are not required. Each call owns its sequencing, flight and teardown state.
pub struct Call {
    local: Ids,
    peer_tunnel: u16,
    peer_session: u16,
    serial: u32,
    speed: u32,
    phase: Phase,
    ns: u16,
    nr: u16,
    pending: Option<Vec<u8>>,
    /// The outstanding message is a Hello.
    hello_pending: bool,
    /// The peer cleared the call with CDN; the tunnel still needs a StopCCN.
    cleared: bool,
    stop_before_ppp: bool,
}

impl Call {
    /// Start with a new call serial and transmit speed in bits per second.
    /// The returned SCCRQ has both destination IDs set to zero.
    pub fn start(local: Ids, serial: u32, speed: u32) -> (Self, Vec<u8>) {
        let mut call = Self {
            local,
            peer_tunnel: 0,
            peer_session: 0,
            serial,
            speed,
            phase: Phase::WaitTunnel,
            ns: 0,
            nr: 0,
            pending: None,
            hello_pending: false,
            cleared: false,
            stop_before_ppp: false,
        };
        let start = call.send(0, Message::Start(local.tunnel));
        (call, start)
    }

    /// Current control phase. Only `Ppp` permits opaque data frames.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    fn send(&mut self, session: u16, message: Message) -> Vec<u8> {
        let bytes = wire::encode(self.peer_tunnel, session, self.ns, self.nr, message);
        if message != Message::Ack {
            self.ns = self.ns.wrapping_add(1);
            self.pending = Some(bytes.clone());
            self.hello_pending = message == Message::Hello;
        }
        bytes
    }

    /// Repeat the outstanding control message, keeping Ns and refreshing Nr.
    /// A future driver must enforce finite retries and backoff (RFC 2661 §5.8).
    pub fn retransmit(&self) -> Option<Vec<u8>> {
        let mut frame = self.pending.clone()?;
        frame[10..12].copy_from_slice(&self.nr.to_be_bytes());
        Some(frame)
    }

    /// Handle a single control datagram. Returns the reply, if any.
    /// ZLB acknowledgements don't consume a sequence number. A duplicate or
    /// future message never advances the incoming-call state.
    pub fn receive_control(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let frame = Control::parse(bytes)?;
        if frame.tunnel != self.local.tunnel.get()
            || (frame.session != 0 && frame.session != self.local.session.get())
        {
            return Err(Error::WrongRecipient);
        }
        if self.phase == Phase::Closed {
            return Err(Error::State);
        }
        if self.phase == Phase::Draining {
            // Let the driver drain a repeated teardown for its retry interval.
            if frame.ns == self.nr.wrapping_sub(1) {
                match frame.message()? {
                    Message::Stop(id) if id.get() == self.peer_tunnel => {
                        return Ok(Some(self.send(0, Message::Ack)));
                    }
                    Message::Disconnect(id) if id.get() == self.peer_session => {
                        return Ok(Some(self.send(0, Message::Ack)));
                    }
                    _ => {}
                }
            }
            return Err(Error::State);
        }
        if !frame.body.is_empty() && frame.ns != self.nr {
            // Discard out-of-order traffic; always re-ACK an old transmission
            // once we know the peer's tunnel ID, including a repeated StopCCN.
            return Ok((self.peer_tunnel != 0).then(|| self.send(0, Message::Ack)));
        }
        let incoming = match frame.message() {
            Err(Error::Unsupported) => {
                self.close();
                return Err(Error::Unsupported);
            }
            other => other?,
        };
        let acked = frame.nr == self.ns;
        let reply = match incoming {
            Message::Ack | Message::Hello => {
                if self.peer_tunnel == 0 && incoming == Message::Hello {
                    return Err(Error::State);
                }
                if acked && self.phase == Phase::WaitAck && self.stop_before_ppp {
                    // The tunnel is up but no call was requested: close it.
                    self.phase = Phase::Stopping;
                    Some((0, Message::Stop(self.local.tunnel)))
                } else if acked && self.phase == Phase::WaitAck {
                    self.phase = Phase::WaitCall;
                    Some((0, Message::RequestCall(self.local.session, self.serial)))
                } else if acked && self.phase == Phase::Stopping {
                    self.phase = Phase::Closed;
                    (incoming == Message::Hello).then_some((0, Message::Ack))
                } else if incoming == Message::Hello {
                    Some((0, Message::Ack))
                } else {
                    None
                }
            }
            Message::StartReply(tunnel) if self.phase == Phase::WaitTunnel && acked => {
                self.peer_tunnel = tunnel.get();
                self.phase = Phase::WaitAck;
                Some((0, Message::ConfirmTunnel))
            }
            // Sent before our Hello reached the peer: discard it unacknowledged, so the
            // peer repeats it once it has seen the Hello, and keep our flight intact.
            Message::ReplyCall(_)
                if self.phase == Phase::WaitCall && !acked && self.hello_pending =>
            {
                return Ok(None);
            }
            Message::ReplyCall(session) if self.phase == Phase::WaitCall && acked => {
                self.peer_session = session.get();
                if self.stop_before_ppp {
                    // An ICRQ was already sent. Finish its reliable flight,
                    // then close the one-call tunnel without admitting PPP.
                    self.phase = Phase::Stopping;
                    Some((0, Message::Stop(self.local.tunnel)))
                } else {
                    self.phase = Phase::Ppp;
                    Some((self.peer_session, Message::ConfirmCall(self.speed)))
                }
            }
            Message::Stop(tunnel) if tunnel.get() == self.peer_tunnel => {
                self.phase = Phase::Draining;
                self.pending = None;
                Some((0, Message::Ack))
            }
            Message::Disconnect(session) if session.get() == self.peer_session => {
                self.phase = Phase::Draining;
                self.pending = None;
                self.cleared = true;
                Some((0, Message::Ack))
            }
            // The link-info AVPs only matter to asynchronous framing; this
            // call is synchronous. Acknowledge and keep the call.
            Message::SetLinkInfo if matches!(self.phase, Phase::Ppp | Phase::Disconnecting) => {
                Some((0, Message::Ack))
            }
            _ => return Err(Error::State),
        };
        if acked {
            self.pending = None;
            self.hello_pending = false;
        }
        if incoming != Message::Ack {
            self.nr = self.nr.wrapping_add(1);
        }
        Ok(reply.map(|(session, message)| self.send(session, message)))
    }

    /// Emit a Hello keepalive (RFC 2661 §6.5) with no outstanding control
    /// message, once the call is open or while an acknowledged ICRQ waits for
    /// its reply. It is reliable: retransmit it with [Self::retransmit] until
    /// the peer acknowledges it.
    pub fn send_hello(&mut self) -> Result<Vec<u8>, Error> {
        if !matches!(self.phase, Phase::WaitCall | Phase::Ppp) || self.pending.is_some() {
            return Err(Error::State);
        }
        Ok(self.send(0, Message::Hello))
    }

    /// Emit CDN for an open call with no outstanding control message. PPP
    /// stops at once; after the acknowledgement, close the tunnel with
    /// [Self::request_stop].
    pub fn request_disconnect(&mut self) -> Result<Vec<u8>, Error> {
        if self.phase != Phase::Ppp || self.pending.is_some() {
            return Err(Error::State);
        }
        self.phase = Phase::Disconnecting;
        Ok(self.send(self.peer_session, Message::Disconnect(self.local.session)))
    }

    /// Emit StopCCN with no outstanding control message, from any state in
    /// which the peer knows the tunnel: after SCCCN, while the call is being
    /// set up, open, disconnected by us, or cleared by the peer's CDN. StopCCN
    /// closes the entire one-call tunnel and implicitly clears the call.
    /// To abandon a flight without transmitting another frame, use [Self::close].
    pub fn request_stop(&mut self) -> Result<Vec<u8>, Error> {
        let open = matches!(
            self.phase,
            Phase::WaitAck | Phase::WaitCall | Phase::Ppp | Phase::Disconnecting
        );
        if !(open || self.phase == Phase::Draining && self.cleared) || self.pending.is_some() {
            return Err(Error::State);
        }
        self.phase = Phase::Stopping;
        Ok(self.send(0, Message::Stop(self.local.tunnel)))
    }

    /// Clear local state on cancellation, loss of protection or deadline expiry.
    /// This does not perform a network close.
    pub fn close(&mut self) {
        self.phase = Phase::Closed;
        self.pending = None;
        self.hello_pending = false;
    }

    /// Frame a single PPP payload for the peer. No HDLC flags or checksum.
    pub fn encode_ppp(&self, ppp: &[u8]) -> Result<Vec<u8>, Error> {
        if self.phase != Phase::Ppp {
            return Err(Error::State);
        }
        wire::data(self.peer_tunnel, self.peer_session, ppp)
    }

    /// Borrow the PPP payload only for this local tunnel and session.
    /// Data sequencing/reordering is not implemented in this profile.
    pub fn decode_ppp<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8], Error> {
        let ppp = wire::payload(bytes, self.local)?;
        if self.phase != Phase::Ppp {
            return Err(Error::State);
        }
        Ok(ppp)
    }
}

/// Bytes of the L2TP header on every data message this client sends: flags
/// and version, tunnel id and session id, with no length, sequence or offset
/// fields ([Call::encode_ppp]).
pub const DATA_HEADER_LEN: usize = 6;

#[cfg(test)]
mod tests;

mod protected;
pub use protected::{EspTransport, Incoming, ProtectedCall, ProtectedError};

mod ipcp;
pub use ipcp::Ipcp;

#[cfg(feature = "eap-tls")]
mod ppp;
#[cfg(feature = "eap-tls")]
pub use ppp::{
    LCP_REPLY_LIMIT, PppError, PppFrame, PppLink, PppLinkControl, PppLinkError, PppOptions,
    PppSetup, Refused,
};
#[cfg(feature = "eap-tls")]
pub use vpn_ppp_eap::{ChapCredentials, EapTls, EapTlsPolicy, Gateway, PeerFactory, PppAuth};

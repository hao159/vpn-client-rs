//! Bind every transmission, including acknowledgements and retries, to one protected
//! datagram provider. Apps cannot extract the inner call or replace the provider.

use super::{Call, Error, Ids, Phase};

/// Contract for a previously authenticated, selector-bound ESP transport-mode SA.
///
/// The implementor owns both directions of the SA. It must encapsulate UDP and
/// L2TP under ESP, and validate the peer, replay window, integrity and selectors
/// before returning any frame. A bare UDP socket is **not** an implementation.
/// No production provider is shipped until IKE can negotiate this mode.
pub trait EspTransport {
    /// A sealed ESP datagram, not the inner UDP bytes.
    type Packet;
    /// An unrecoverable error, such as losing the transport-mode SA.
    type Failure;

    /// Return a newly sealed datagram, including a fresh ESP sequence number.
    fn seal(&mut self, frame: &[u8]) -> Result<Self::Packet, Self::Failure>;

    /// Return authenticated L2TP only. Discard unrelated, unauthenticated, or
    /// replayed packets with `Ok(None)`; losing the SA is a terminal error.
    fn open(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, Self::Failure>;
}

/// Session-level errors are distinct from loss of the protecting association.
#[derive(Debug, PartialEq, Eq)]
pub enum ProtectedError<E> {
    /// The L2TP operation failed.
    Call(Error),
    /// The authenticated transport failed. No plaintext retry is permitted.
    ProtectionLost(E),
}

/// Result of processing a packet under the call's protecting association.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming<P> {
    /// No delivery to this call, e.g. a packet discarded by ESP, or one for another tunnel.
    Dropped,
    /// The control plane consumed the packet and no response is needed.
    Consumed,
    /// A protected control response to transmit.
    Reply(P),
    /// Authenticated PPP frame for this call, not yet a network-layer packet.
    Ppp(Vec<u8>),
}

/// A single L2TP call bound to one ESP transport. No socket or IKE negotiation.
///
/// Every transmitted packet passes through [EspTransport::seal]. A fatal transport
/// error or local cancellation irrevocably retires the call and drops the SA.
pub struct ProtectedCall<T: EspTransport> {
    call: Call,
    transport: Option<T>,
}

impl<T: EspTransport> ProtectedCall<T> {
    /// Start after the transport has authenticated the peer and installed selectors.
    pub fn start(
        transport: T,
        local: Ids,
        serial: u32,
        speed: u32,
    ) -> Result<(Self, T::Packet), T::Failure> {
        let (call, request) = Call::start(local, serial, speed);
        let mut transport = transport;
        let first = transport.seal(&request)?;
        Ok((
            Self {
                call,
                transport: Some(transport),
            },
            first,
        ))
    }

    /// Current call phase, independent of PPP authentication.
    pub fn phase(&self) -> Phase {
        self.call.phase()
    }

    /// Whether a control message of ours is still unacknowledged. Drive
    /// [Self::retransmit] while this holds; Hello, CDN and StopCCN wait for it.
    pub fn awaiting_ack(&self) -> bool {
        self.call.pending.is_some()
    }

    #[cfg(feature = "eap-tls")]
    pub(crate) fn call_confirmed(&self) -> bool {
        self.phase() == Phase::Ppp && self.call.pending.is_none()
    }

    /// Immediately retire this call and its transport without sending anything.
    pub fn close(&mut self) {
        self.call.close();
        self.transport = None;
    }

    fn use_sa<R>(
        &mut self,
        f: impl FnOnce(&mut T) -> Result<R, T::Failure>,
    ) -> Result<R, ProtectedError<T::Failure>> {
        let transport = self
            .transport
            .as_mut()
            .ok_or(ProtectedError::Call(Error::State))?;
        f(transport).map_err(|error| {
            self.close();
            ProtectedError::ProtectionLost(error)
        })
    }

    /// Seal a retry as a **new** ESP packet while preserving L2TP Ns.
    /// The caller supplies the retry timer and backoff.
    pub fn retransmit(&mut self) -> Result<Option<T::Packet>, ProtectedError<T::Failure>> {
        self.call
            .retransmit()
            .map(|frame| self.use_sa(|sa| sa.seal(&frame)))
            .transpose()
    }

    /// Protect one outgoing PPP frame.
    pub fn send_ppp(&mut self, ppp: &[u8]) -> Result<T::Packet, ProtectedError<T::Failure>> {
        let frame = self.call.encode_ppp(ppp).map_err(ProtectedError::Call)?;
        self.use_sa(|sa| sa.seal(&frame))
    }

    /// Cancel a pending incoming call before admitting PPP. The next valid
    /// ICRP, or the ACK of an outstanding SCCCN, is answered with a protected
    /// StopCCN rather than ICCN or ICRQ. Outstanding retransmissions remain
    /// reliable until then; the caller must keep the original deadline and
    /// close locally if the peer never responds.
    pub fn stop_before_ppp(&mut self) -> Result<(), Error> {
        if !matches!(self.phase(), Phase::WaitAck | Phase::WaitCall) {
            return Err(Error::State);
        }
        self.call.stop_before_ppp = true;
        Ok(())
    }

    /// Send a protected Hello keepalive; see [Call::send_hello].
    pub fn send_hello(&mut self) -> Result<T::Packet, ProtectedError<T::Failure>> {
        let frame = self.call.send_hello().map_err(ProtectedError::Call)?;
        self.use_sa(|sa| sa.seal(&frame))
    }

    /// Send a protected CDN; see [Call::request_disconnect]. After its ACK,
    /// finish with [Self::request_stop].
    pub fn request_disconnect(&mut self) -> Result<T::Packet, ProtectedError<T::Failure>> {
        let frame = self
            .call
            .request_disconnect()
            .map_err(ProtectedError::Call)?;
        self.use_sa(|sa| sa.seal(&frame))
    }

    /// Initiate a protected StopCCN; see [Call::request_stop] for the states
    /// that allow it. Process its final ACK with [Self::receive].
    pub fn request_stop(&mut self) -> Result<T::Packet, ProtectedError<T::Failure>> {
        let frame = self.call.request_stop().map_err(ProtectedError::Call)?;
        self.use_sa(|sa| sa.seal(&frame))
    }

    /// Decrypt and validate the UDP datagram before touching L2TP state.
    /// A peer-initiated teardown retains the SA during [Phase::Draining] for
    /// repeated acknowledgements; call [Self::close] when its deadline expires.
    pub fn receive(
        &mut self,
        packet: &[u8],
    ) -> Result<Incoming<T::Packet>, ProtectedError<T::Failure>> {
        let Some(frame) = self.use_sa(|sa| sa.open(packet))? else {
            return Ok(Incoming::Dropped);
        };
        let first = frame.first().ok_or(ProtectedError::Call(Error::Format))?;
        if first & 0x80 == 0 {
            if self.phase() == Phase::Disconnecting {
                // PPP frames still in flight when the call was disconnected.
                return Ok(Incoming::Dropped);
            }
            return match self.call.decode_ppp(&frame) {
                Ok(ppp) => Ok(Incoming::Ppp(ppp.to_owned())),
                Err(Error::WrongRecipient) => Ok(Incoming::Dropped),
                Err(error) => Err(ProtectedError::Call(error)),
            };
        }
        let response = match self.call.receive_control(&frame) {
            Ok(Some(reply)) => self.use_sa(|sa| sa.seal(&reply)).map(Incoming::Reply),
            Ok(None) => Ok(Incoming::Consumed),
            // A peer that lost our last connection's IPsec SAs, but not yet its L2TP tunnel,
            // still sends to that tunnel from the same address and port.
            Err(Error::WrongRecipient) => Ok(Incoming::Dropped),
            Err(error) => Err(ProtectedError::Call(error)),
        };
        if self.call.phase() == Phase::Closed {
            self.transport = None;
        }
        response
    }
}

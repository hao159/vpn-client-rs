//! OpenVPN packet framing on UDP: one packet per datagram.
//!
//! Layout of a control packet (`draft-openvpntech-openvpn-wire-protocol-01`, openvpn
//! `ssl_pkt.h`): `opcode << 3 | key_id`, the sender's 8-byte session id, an ACK array
//! (`len`, `len` big-endian message ids, then the acknowledged peer's session id when
//! `len > 0`), a 4-byte message id (absent in `ACK_V1`), then the payload.

/// `P_CONTROL_SOFT_RESET_V1`: first message of every key id after 0 (renegotiation), in
/// both directions.
pub(crate) const SOFT_RESET_V1: u8 = 3;
/// `P_CONTROL_V1`: reliable control payload (TLS records).
pub(crate) const CONTROL_V1: u8 = 4;
/// `P_ACK_V1`: standalone acknowledgement.
pub(crate) const ACK_V1: u8 = 5;
/// `P_DATA_V1`: data packet without peer id.
pub(crate) const DATA_V1: u8 = 6;
/// `P_CONTROL_HARD_RESET_CLIENT_V2`: first client packet.
pub(crate) const HARD_RESET_CLIENT_V2: u8 = 7;
/// `P_CONTROL_HARD_RESET_SERVER_V2`: first server packet.
pub(crate) const HARD_RESET_SERVER_V2: u8 = 8;
/// `P_DATA_V2`: data packet with a 24-bit peer id.
pub(crate) const DATA_V2: u8 = 9;

/// Size of a session id.
pub(crate) const SESSION_ID_LEN: usize = 8;
/// Largest ACK array the openvpn reference implementation parses (`RELIABLE_ACK_SIZE`).
pub(crate) const MAX_ACKS_PARSED: usize = 8;

/// A session id.
pub(crate) type SessionId = [u8; SESSION_ID_LEN];

/// Why a datagram could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum WireError {
    /// Empty datagram or a header cut short.
    #[error("truncated packet")]
    Truncated,
    /// Opcode that this client does not handle.
    #[error("unknown opcode {0}")]
    UnknownOpcode(u8),
    /// ACK array longer than the protocol allows.
    #[error("too many acks: {0}")]
    TooManyAcks(usize),
    /// Bytes after a standalone ACK, or an ACK packet without acks.
    #[error("malformed ack packet")]
    MalformedAck,
}

/// Opcode and key id of the first byte.
pub(crate) fn split_header(byte: u8) -> (u8, u8) {
    (byte >> 3, byte & 0x07)
}

/// Opcode of a datagram, if it has a first byte.
pub(crate) fn opcode(datagram: &[u8]) -> Option<u8> {
    datagram.first().map(|b| split_header(*b).0)
}

/// True for the data-channel opcodes.
pub(crate) fn is_data(opcode: u8) -> bool {
    opcode == DATA_V1 || opcode == DATA_V2
}

/// A parsed or to-be-encoded control packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ControlPacket {
    /// One of the control opcodes.
    pub(crate) opcode: u8,
    /// Key id (0 for the initial key).
    pub(crate) key_id: u8,
    /// Sender's session id.
    pub(crate) session_id: SessionId,
    /// Message ids acknowledged by this packet.
    pub(crate) acks: Vec<u32>,
    /// Session id of the peer whose messages are acknowledged; present iff `acks` is not empty.
    pub(crate) ack_session_id: Option<SessionId>,
    /// Reliable message id; absent in `ACK_V1`.
    pub(crate) message_id: Option<u32>,
    /// Payload (TLS records for `CONTROL_V1`).
    pub(crate) payload: Vec<u8>,
}

impl ControlPacket {
    /// Appends the wire form to `out`.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        debug_assert!(self.acks.len() <= MAX_ACKS_PARSED);
        debug_assert_eq!(self.acks.is_empty(), self.ack_session_id.is_none());
        out.push((self.opcode << 3) | (self.key_id & 0x07));
        out.extend_from_slice(&self.session_id);
        out.push(self.acks.len() as u8);
        for id in &self.acks {
            out.extend_from_slice(&id.to_be_bytes());
        }
        if let Some(sid) = &self.ack_session_id {
            out.extend_from_slice(sid);
        }
        if let Some(id) = self.message_id {
            out.extend_from_slice(&id.to_be_bytes());
        }
        out.extend_from_slice(&self.payload);
    }

    /// Parses a control datagram.
    pub(crate) fn decode(datagram: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader(datagram);
        let (opcode, key_id) = split_header(r.u8()?);
        match opcode {
            SOFT_RESET_V1 | CONTROL_V1 | ACK_V1 | HARD_RESET_CLIENT_V2 | HARD_RESET_SERVER_V2 => {}
            other => return Err(WireError::UnknownOpcode(other)),
        }
        let session_id = r.array::<SESSION_ID_LEN>()?;
        let n = usize::from(r.u8()?);
        if n > MAX_ACKS_PARSED {
            return Err(WireError::TooManyAcks(n));
        }
        let mut acks = Vec::with_capacity(n);
        for _ in 0..n {
            acks.push(r.u32()?);
        }
        let ack_session_id = if n > 0 {
            Some(r.array::<SESSION_ID_LEN>()?)
        } else {
            None
        };
        let message_id = if opcode == ACK_V1 {
            if n == 0 || !r.0.is_empty() {
                return Err(WireError::MalformedAck);
            }
            None
        } else {
            Some(r.u32()?)
        };
        Ok(Self {
            opcode,
            key_id,
            session_id,
            acks,
            ack_session_id,
            message_id,
            payload: r.0.to_vec(),
        })
    }
}

/// Minimal big-endian reader over a byte slice.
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
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: SessionId = [1, 2, 3, 4, 5, 6, 7, 8];
    const REMOTE: SessionId = [9, 10, 11, 12, 13, 14, 15, 16];

    /// The client's first packet, laid out by hand from the draft.
    #[test]
    fn hard_reset_client_layout() {
        let p = ControlPacket {
            opcode: HARD_RESET_CLIENT_V2,
            key_id: 0,
            session_id: LOCAL,
            acks: vec![],
            ack_session_id: None,
            message_id: Some(0),
            payload: vec![],
        };
        let mut out = Vec::new();
        p.encode(&mut out);
        let mut expected = vec![0x38];
        expected.extend_from_slice(&LOCAL);
        expected.extend_from_slice(&[0, 0, 0, 0, 0]);
        assert_eq!(out, expected);
        assert_eq!(ControlPacket::decode(&out).unwrap(), p);
    }

    #[test]
    fn server_reset_with_ack_parses() {
        let mut d = vec![HARD_RESET_SERVER_V2 << 3];
        d.extend_from_slice(&REMOTE);
        d.push(1);
        d.extend_from_slice(&0u32.to_be_bytes());
        d.extend_from_slice(&LOCAL);
        d.extend_from_slice(&0u32.to_be_bytes());
        let p = ControlPacket::decode(&d).unwrap();
        assert_eq!(p.opcode, HARD_RESET_SERVER_V2);
        assert_eq!(p.session_id, REMOTE);
        assert_eq!(p.acks, vec![0]);
        assert_eq!(p.ack_session_id, Some(LOCAL));
        assert_eq!(p.message_id, Some(0));
        assert!(p.payload.is_empty());
    }

    #[test]
    fn control_with_payload_round_trips() {
        let p = ControlPacket {
            opcode: CONTROL_V1,
            key_id: 0,
            session_id: LOCAL,
            acks: vec![3, 4],
            ack_session_id: Some(REMOTE),
            message_id: Some(7),
            payload: b"tls bytes".to_vec(),
        };
        let mut out = Vec::new();
        p.encode(&mut out);
        assert_eq!(out[0], 0x20);
        assert_eq!(out.len(), 1 + 8 + 1 + 8 + 8 + 4 + 9);
        assert_eq!(ControlPacket::decode(&out).unwrap(), p);
    }

    #[test]
    fn standalone_ack_round_trips_without_message_id() {
        let p = ControlPacket {
            opcode: ACK_V1,
            key_id: 0,
            session_id: LOCAL,
            acks: vec![1],
            ack_session_id: Some(REMOTE),
            message_id: None,
            payload: vec![],
        };
        let mut out = Vec::new();
        p.encode(&mut out);
        assert_eq!(out.len(), 1 + 8 + 1 + 4 + 8);
        assert_eq!(ControlPacket::decode(&out).unwrap(), p);
    }

    #[test]
    fn rejects_unknown_and_data_opcodes() {
        for op in [0u8, 1, 2, DATA_V1, DATA_V2, 10, 11, 31] {
            let mut d = vec![op << 3];
            d.extend_from_slice(&[0; 13]);
            assert_eq!(
                ControlPacket::decode(&d),
                Err(WireError::UnknownOpcode(op)),
                "op {op}"
            );
        }
    }

    #[test]
    fn rejects_truncated_headers() {
        let mut full = Vec::new();
        ControlPacket {
            opcode: CONTROL_V1,
            key_id: 0,
            session_id: LOCAL,
            acks: vec![5],
            ack_session_id: Some(REMOTE),
            message_id: Some(1),
            payload: vec![],
        }
        .encode(&mut full);
        for len in 0..full.len() {
            assert_eq!(
                ControlPacket::decode(&full[..len]),
                Err(WireError::Truncated),
                "len {len}"
            );
        }
    }

    #[test]
    fn rejects_ack_count_beyond_datagram_or_limit() {
        let mut d = vec![CONTROL_V1 << 3];
        d.extend_from_slice(&REMOTE);
        d.push(3);
        d.extend_from_slice(&1u32.to_be_bytes());
        assert_eq!(ControlPacket::decode(&d), Err(WireError::Truncated));

        let mut d = vec![CONTROL_V1 << 3];
        d.extend_from_slice(&REMOTE);
        d.push(9);
        d.extend_from_slice(&[0; 64]);
        assert_eq!(ControlPacket::decode(&d), Err(WireError::TooManyAcks(9)));
    }

    #[test]
    fn rejects_malformed_standalone_ack() {
        let mut d = vec![ACK_V1 << 3];
        d.extend_from_slice(&REMOTE);
        d.push(0);
        assert_eq!(ControlPacket::decode(&d), Err(WireError::MalformedAck));

        let mut d = vec![ACK_V1 << 3];
        d.extend_from_slice(&REMOTE);
        d.push(1);
        d.extend_from_slice(&1u32.to_be_bytes());
        d.extend_from_slice(&LOCAL);
        d.push(0xff);
        assert_eq!(ControlPacket::decode(&d), Err(WireError::MalformedAck));
    }

    #[test]
    fn soft_reset_is_recognised() {
        let mut d = vec![(SOFT_RESET_V1 << 3) | 1];
        d.extend_from_slice(&REMOTE);
        d.push(0);
        d.extend_from_slice(&0u32.to_be_bytes());
        let p = ControlPacket::decode(&d).unwrap();
        assert_eq!((p.opcode, p.key_id), (SOFT_RESET_V1, 1));
    }

    #[test]
    fn data_opcodes_are_classified() {
        assert_eq!(opcode(&[DATA_V2 << 3]), Some(DATA_V2));
        assert!(is_data(DATA_V2) && is_data(DATA_V1) && !is_data(CONTROL_V1));
        assert_eq!(opcode(&[]), None);
    }
}

//! The EAP peer (RFC 3748) for EAP-MSCHAPv2 (RFC 2759 carried in EAP as described in
//! draft-kamath-pppext-eap-mschapv2), as carried in IKEv2 EAP payloads, and the MSK
//! derived from the MSCHAPv2 master key (RFC 3079).
//!
//! The packet layout, the MS-Length rule (`MS-Length = EAP Length - 5`), the username used
//! in the challenge hash and the MSK layout follow strongSwan 6.0.1's `eap_mschapv2`
//! plugin, the gateway this client interoperates with.
//!
//! The peer accepts exactly one conversation: an optional Identity request, one MSCHAPv2
//! Challenge, one MSCHAPv2 Success request whose authenticator response proves the gateway
//! knows the password, then EAP-Success. Anything else ends the conversation with an error.
//! Password-derived values live in [`Zeroizing`] buffers and no `Debug` output, error or
//! log line shows them.

use std::fmt;

use des::Des;
use des::cipher::{BlockCipherEncrypt, KeyInit};
use md4::{Digest, Md4};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use secrecy::{ExposeSecret, SecretString};
use zeroize::{Zeroize, Zeroizing};

/// EAP Code: Request.
const CODE_REQUEST: u8 = 1;
/// EAP Code: Response.
const CODE_RESPONSE: u8 = 2;
/// EAP Code: Success.
const CODE_SUCCESS: u8 = 3;
/// EAP Code: Failure.
const CODE_FAILURE: u8 = 4;

/// EAP Type: Identity.
const TYPE_IDENTITY: u8 = 1;
/// EAP Type: EAP-MSCHAPv2.
const TYPE_MSCHAPV2: u8 = 26;

/// MSCHAPv2 OpCode: Challenge.
const OP_CHALLENGE: u8 = 1;
/// MSCHAPv2 OpCode: Response.
const OP_RESPONSE: u8 = 2;
/// MSCHAPv2 OpCode: Success.
const OP_SUCCESS: u8 = 3;
/// MSCHAPv2 OpCode: Failure.
const OP_FAILURE: u8 = 4;

/// Code, Identifier and Length.
const EAP_HEADER_LEN: usize = 4;
/// The EAP header plus the Type octet; MS-Length counts everything after it.
const EAP_TYPE_HEADER_LEN: usize = 5;
/// The EAP header, Type, OpCode, MS-CHAPv2-ID and MS-Length.
const MSCHAPV2_HEADER_LEN: usize = 9;

/// Length of the authenticator and peer challenges.
const CHALLENGE_LEN: usize = 16;
/// Length of the NT-Response.
const NT_RESPONSE_LEN: usize = 24;
/// Value-Size of a Response: Peer-Challenge, 8 reserved octets, NT-Response, Flags.
const RESPONSE_VALUE_LEN: usize = CHALLENGE_LEN + 8 + NT_RESPONSE_LEN + 1;
/// Length of the authenticator response (a SHA-1 digest).
const AUTHENTICATOR_LEN: usize = 20;

/// Length of the MSK: two 16-byte start keys and 32 zero bytes.
pub(crate) const MSK_LEN: usize = 64;
/// Most calls to [`EapPeer::handle`]. A complete conversation takes four.
const MAX_ROUNDS: usize = 8;
/// Most characters of gateway text kept in [`EapError::Failure`].
const MAX_FAILURE_TEXT: usize = 128;

/// RFC 2759 §8.7 Magic1.
const AUTH_MAGIC1: &[u8; 39] = b"Magic server to client signing constant";
/// RFC 2759 §8.7 Magic2.
const AUTH_MAGIC2: &[u8; 41] = b"Pad to make it do more than one iteration";
/// RFC 3079 §3.4 Magic1.
const KEY_MAGIC1: &[u8; 27] = b"This is the MPPE Master Key";
/// RFC 3079 §3.4 Magic2: the client's send key.
const KEY_MAGIC2: &[u8; 84] =
    b"On the client side, this is the send key; on the server side, it is the receive key.";
/// RFC 3079 §3.4 Magic3: the client's receive key.
const KEY_MAGIC3: &[u8; 84] =
    b"On the client side, this is the receive key; on the server side, it is the send key.";
/// RFC 3079 §3.4 SHSpad1.
const SHS_PAD1: [u8; 40] = [0x00; 40];
/// RFC 3079 §3.4 SHSpad2.
const SHS_PAD2: [u8; 40] = [0xf2; 40];

/// Why the EAP conversation failed. Every variant ends the conversation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum EapError {
    /// The gateway sent EAP-Failure or an MSCHAPv2 Failure; holds the gateway's text,
    /// printable ASCII only and at most 128 characters.
    #[error("EAP authentication failed: {0}")]
    Failure(String),
    /// The gateway's MSCHAPv2 authenticator response does not prove it knows the password.
    #[error("EAP-MSCHAPv2 authenticator response does not verify")]
    AuthenticatorMismatch,
    /// The gateway requested an EAP method other than MSCHAPv2.
    #[error("EAP method {0} refused: only EAP-MSCHAPv2 is supported")]
    MethodRefused(u8),
    /// A well-formed packet arrived out of order.
    #[error("unexpected EAP packet: {0}")]
    Unexpected(&'static str),
    /// The gateway sent more packets than a complete conversation needs.
    #[error("too many EAP rounds")]
    TooManyRounds,
    /// A packet is truncated or a length field is inconsistent.
    #[error("malformed EAP packet: {0}")]
    Malformed(&'static str),
    /// The system random generator failed.
    #[error("random generator failed")]
    Rng,
}

/// The Master Session Key: the client send start key, the client receive start key and
/// 32 zero bytes, in strongSwan's layout. Wiped on drop.
pub(crate) struct Msk(Zeroizing<[u8; MSK_LEN]>);

impl Msk {
    /// The 64 MSK bytes.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for Msk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Msk(..)")
    }
}

/// What to do after a gateway packet.
pub(crate) enum EapStep {
    /// Send this EAP packet to the gateway.
    Respond(Vec<u8>),
    /// The gateway sent EAP-Success after proving it knows the password; the MSK keys the
    /// final IKE AUTH.
    Success(Msk),
}

impl fmt::Debug for EapStep {
    // A Response carries the NT-Response, which an offline search turns into the NT hash.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EapStep::Respond(packet) => write!(f, "Respond({} bytes)", packet.len()),
            EapStep::Success(msk) => f.debug_tuple("Success").field(msk).finish(),
        }
    }
}

/// Where the conversation is.
enum State {
    /// Nothing received yet.
    Start,
    /// The Identity response was sent.
    IdentitySent,
    /// The MSCHAPv2 Response was sent; the gateway must now prove the password.
    ResponseSent {
        /// MS-CHAPv2-ID of the Challenge, which the Success request repeats.
        ms_id: u8,
        /// The authenticator response the gateway must send.
        authenticator: Zeroizing<[u8; AUTHENTICATOR_LEN]>,
        /// The MSK, released only after EAP-Success.
        msk: Msk,
    },
    /// The gateway's authenticator verified and the Success response was sent.
    Verified {
        /// The MSK to release on EAP-Success.
        msk: Msk,
    },
    /// The conversation ended, successfully or not.
    Finished,
}

impl State {
    fn name(&self) -> &'static str {
        match self {
            State::Start => "Start",
            State::IdentitySent => "IdentitySent",
            State::ResponseSent { .. } => "ResponseSent",
            State::Verified { .. } => "Verified",
            State::Finished => "Finished",
        }
    }
}

/// The client side of one EAP-MSCHAPv2 conversation.
pub(crate) struct EapPeer {
    identity: String,
    nt_hash: Zeroizing<[u8; 16]>,
    state: State,
    rounds: usize,
    #[cfg(test)]
    fixed_peer_challenge: Option<[u8; CHALLENGE_LEN]>,
}

impl fmt::Debug for EapPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EapPeer")
            .field("identity", &self.identity)
            .field("state", &self.state.name())
            .field("rounds", &self.rounds)
            .finish_non_exhaustive()
    }
}

impl EapPeer {
    /// A peer that answers Identity with `identity` and authenticates with `password`.
    /// Only the NT hash of the password is kept.
    pub(crate) fn new(identity: String, password: SecretString) -> Self {
        Self {
            identity,
            nt_hash: nt_password_hash(password.expose_secret()),
            state: State::Start,
            rounds: 0,
            #[cfg(test)]
            fixed_peer_challenge: None,
        }
    }

    /// True after the MSCHAPv2 Response was sent and before the gateway answered it: the
    /// round a RADIUS backend may hold while it waits for a push approval.
    pub(crate) fn awaiting_verdict(&self) -> bool {
        matches!(self.state, State::ResponseSent { .. })
    }

    /// Uses `challenge` as the peer challenge instead of a random one.
    #[cfg(test)]
    fn with_peer_challenge(mut self, challenge: [u8; CHALLENGE_LEN]) -> Self {
        self.fixed_peer_challenge = Some(challenge);
        self
    }

    /// One EAP packet from the gateway (the full IKEv2 EAP payload body).
    pub(crate) fn handle(&mut self, msg: &[u8]) -> Result<EapStep, EapError> {
        if self.rounds >= MAX_ROUNDS {
            self.state = State::Finished;
            return Err(EapError::TooManyRounds);
        }
        self.rounds += 1;
        // Every error leaves the conversation finished; success paths set the next state.
        let state = std::mem::replace(&mut self.state, State::Finished);
        match parse_packet(msg)? {
            Packet::Failure => Err(EapError::Failure("EAP-Failure".to_string())),
            Packet::Success => match state {
                State::Verified { msk } => Ok(EapStep::Success(msk)),
                State::Finished => Err(EapError::Unexpected("EAP-Success after the end")),
                _ => Err(EapError::Unexpected(
                    "EAP-Success before the gateway proved the password",
                )),
            },
            Packet::Request {
                id,
                kind: TYPE_IDENTITY,
                ..
            } => match state {
                State::Start => {
                    self.state = State::IdentitySent;
                    Ok(EapStep::Respond(identity_response(id, &self.identity)?))
                }
                _ => Err(EapError::Unexpected(
                    "Identity request after the first round",
                )),
            },
            Packet::Request {
                id,
                kind: TYPE_MSCHAPV2,
                data,
            } => self.handle_mschapv2(state, id, data),
            Packet::Request { kind, .. } => Err(EapError::MethodRefused(kind)),
        }
    }

    fn handle_mschapv2(&mut self, state: State, id: u8, data: &[u8]) -> Result<EapStep, EapError> {
        let ms = parse_mschapv2(data)?;
        match (ms.opcode, state) {
            (OP_CHALLENGE, State::Start | State::IdentitySent) => {
                let (&value_size, rest) = ms
                    .body
                    .split_first()
                    .ok_or(EapError::Malformed("Challenge without Value-Size"))?;
                if usize::from(value_size) != CHALLENGE_LEN {
                    return Err(EapError::Malformed("Challenge Value-Size is not 16"));
                }
                if rest.len() < CHALLENGE_LEN {
                    return Err(EapError::Malformed("Challenge shorter than its Value-Size"));
                }
                let mut auth_challenge = [0u8; CHALLENGE_LEN];
                auth_challenge.copy_from_slice(&rest[..CHALLENGE_LEN]);
                let peer_challenge = self.peer_challenge()?;
                let out = mschapv2(
                    &self.nt_hash,
                    &auth_challenge,
                    &peer_challenge,
                    challenge_username(&self.identity),
                );
                let packet = mschapv2_response(
                    id,
                    ms.ms_id,
                    &peer_challenge,
                    &out.nt_response,
                    self.identity.as_bytes(),
                )?;
                self.state = State::ResponseSent {
                    ms_id: ms.ms_id,
                    authenticator: out.authenticator,
                    msk: out.msk,
                };
                Ok(EapStep::Respond(packet))
            }
            (OP_CHALLENGE, _) => Err(EapError::Unexpected("second MSCHAPv2 Challenge")),
            (
                OP_SUCCESS,
                State::ResponseSent {
                    ms_id,
                    authenticator,
                    msk,
                },
            ) => {
                if ms.ms_id != ms_id {
                    return Err(EapError::Unexpected(
                        "MSCHAPv2 Success for another MS-CHAPv2-ID",
                    ));
                }
                let received = parse_authenticator(c_string(ms.body))?;
                if !constant_time_eq(&received, authenticator.as_slice()) {
                    return Err(EapError::AuthenticatorMismatch);
                }
                self.state = State::Verified { msk };
                Ok(EapStep::Respond(vec![
                    CODE_RESPONSE,
                    id,
                    0,
                    6,
                    TYPE_MSCHAPV2,
                    OP_SUCCESS,
                ]))
            }
            (OP_SUCCESS, _) => Err(EapError::Unexpected(
                "MSCHAPv2 Success request before a Response",
            )),
            (OP_FAILURE, _) => Err(EapError::Failure(sanitize(c_string(ms.body)))),
            _ => Err(EapError::Unexpected("unsupported MSCHAPv2 OpCode")),
        }
    }

    fn peer_challenge(&self) -> Result<[u8; CHALLENGE_LEN], EapError> {
        #[cfg(test)]
        if let Some(challenge) = self.fixed_peer_challenge {
            return Ok(challenge);
        }
        let mut challenge = [0u8; CHALLENGE_LEN];
        getrandom::fill(&mut challenge).map_err(|_| EapError::Rng)?;
        Ok(challenge)
    }
}

/// A gateway packet whose EAP lengths are consistent.
enum Packet<'a> {
    /// An EAP Request; `data` follows the Type octet.
    Request { id: u8, kind: u8, data: &'a [u8] },
    /// EAP-Success.
    Success,
    /// EAP-Failure.
    Failure,
}

fn parse_packet(msg: &[u8]) -> Result<Packet<'_>, EapError> {
    let [code, id, len_hi, len_lo, ..] = *msg else {
        return Err(EapError::Malformed("shorter than the EAP header"));
    };
    if usize::from(u16::from_be_bytes([len_hi, len_lo])) != msg.len() {
        return Err(EapError::Malformed("EAP Length does not match the packet"));
    }
    match code {
        CODE_REQUEST => match msg.get(EAP_HEADER_LEN) {
            Some(&kind) => Ok(Packet::Request {
                id,
                kind,
                data: &msg[EAP_TYPE_HEADER_LEN..],
            }),
            None => Err(EapError::Malformed("EAP Request without a Type")),
        },
        CODE_SUCCESS | CODE_FAILURE if msg.len() != EAP_HEADER_LEN => Err(EapError::Malformed(
            "EAP-Success or EAP-Failure with a body",
        )),
        CODE_SUCCESS => Ok(Packet::Success),
        CODE_FAILURE => Ok(Packet::Failure),
        CODE_RESPONSE => Err(EapError::Unexpected("EAP Response from the gateway")),
        _ => Err(EapError::Malformed("unknown EAP Code")),
    }
}

/// The MSCHAPv2 header after the EAP Type octet.
struct MsChapV2<'a> {
    opcode: u8,
    ms_id: u8,
    /// Everything after MS-Length.
    body: &'a [u8],
}

/// Parses the OpCode, MS-CHAPv2-ID and MS-Length; MS-Length counts from the OpCode to the
/// end of the packet, so it equals the EAP Length minus 5.
fn parse_mschapv2(data: &[u8]) -> Result<MsChapV2<'_>, EapError> {
    let [opcode, ms_id, len_hi, len_lo, ..] = *data else {
        return Err(EapError::Malformed("shorter than the MSCHAPv2 header"));
    };
    if usize::from(u16::from_be_bytes([len_hi, len_lo])) != data.len() {
        return Err(EapError::Malformed("MS-Length does not match the packet"));
    }
    Ok(MsChapV2 {
        opcode,
        ms_id,
        body: &data[MSCHAPV2_HEADER_LEN - EAP_TYPE_HEADER_LEN..],
    })
}

/// The bytes before the first NUL: strongSwan's Success request ends with one.
fn c_string(bytes: &[u8]) -> &[u8] {
    bytes.split(|&b| b == 0).next().unwrap_or_default()
}

/// Extracts the single `S=<40 hex digits>` token of a Success message.
fn parse_authenticator(message: &[u8]) -> Result<[u8; AUTHENTICATOR_LEN], EapError> {
    let mut tokens = message
        .split(|&b| b == b' ')
        .filter_map(|t| t.strip_prefix(b"S="));
    let (Some(hex), None) = (tokens.next(), tokens.next()) else {
        return Err(EapError::Malformed(
            "Success message needs exactly one S= value",
        ));
    };
    if hex.len() != 2 * AUTHENTICATOR_LEN {
        return Err(EapError::Malformed("S= value is not 40 hex digits"));
    }
    let mut out = [0u8; AUTHENTICATOR_LEN];
    let (pairs, _) = hex.as_chunks::<2>();
    for (byte, pair) in out.iter_mut().zip(pairs) {
        let pair = std::str::from_utf8(pair)
            .map_err(|_| EapError::Malformed("S= value is not 40 hex digits"))?;
        // from_str_radix accepts a leading sign; only two hex digits are allowed here.
        if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EapError::Malformed("S= value is not 40 hex digits"));
        }
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| EapError::Malformed("S= value is not 40 hex digits"))?;
    }
    Ok(out)
}

/// Compares without branching on the contents.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Printable ASCII only, at most [`MAX_FAILURE_TEXT`] characters.
fn sanitize(text: &[u8]) -> String {
    vpn_core::sanitize_text(text, MAX_FAILURE_TEXT)
}

fn length_field(len: usize) -> Result<[u8; 2], EapError> {
    u16::try_from(len)
        .map(u16::to_be_bytes)
        .map_err(|_| EapError::Unexpected("identity too long for an EAP packet"))
}

/// Response/Identity.
fn identity_response(id: u8, identity: &str) -> Result<Vec<u8>, EapError> {
    let len = EAP_TYPE_HEADER_LEN + identity.len();
    let mut packet = Vec::with_capacity(len);
    packet.extend_from_slice(&[CODE_RESPONSE, id]);
    packet.extend_from_slice(&length_field(len)?);
    packet.push(TYPE_IDENTITY);
    packet.extend_from_slice(identity.as_bytes());
    Ok(packet)
}

/// Response/MSCHAPv2 with OpCode Response: Value-Size 49, then Peer-Challenge, 8 zero
/// bytes, NT-Response and Flags 0, then the full identity as Name.
fn mschapv2_response(
    id: u8,
    ms_id: u8,
    peer_challenge: &[u8; CHALLENGE_LEN],
    nt_response: &[u8; NT_RESPONSE_LEN],
    name: &[u8],
) -> Result<Vec<u8>, EapError> {
    let len = MSCHAPV2_HEADER_LEN + 1 + RESPONSE_VALUE_LEN + name.len();
    let mut packet = Vec::with_capacity(len);
    packet.extend_from_slice(&[CODE_RESPONSE, id]);
    packet.extend_from_slice(&length_field(len)?);
    packet.extend_from_slice(&[TYPE_MSCHAPV2, OP_RESPONSE, ms_id]);
    packet.extend_from_slice(&length_field(len - EAP_TYPE_HEADER_LEN)?);
    packet.push(RESPONSE_VALUE_LEN as u8);
    packet.extend_from_slice(peer_challenge);
    packet.extend_from_slice(&[0u8; 8]);
    packet.extend_from_slice(nt_response);
    packet.push(0);
    packet.extend_from_slice(name);
    Ok(packet)
}

/// The user name hashed into the challenge: the part after the first backslash, if any,
/// else the whole identity. strongSwan's `extract_username` splits at the first backslash
/// on both sides, so the gateway computes the same hash.
fn challenge_username(identity: &str) -> &[u8] {
    match identity.split_once('\\') {
        Some((_, user)) => user.as_bytes(),
        None => identity.as_bytes(),
    }
}

/// What one MSCHAPv2 exchange derives from the NT hash and both challenges.
struct MsChapV2Output {
    nt_response: [u8; NT_RESPONSE_LEN],
    authenticator: Zeroizing<[u8; AUTHENTICATOR_LEN]>,
    msk: Msk,
}

/// GenerateNTResponse, GenerateAuthenticatorResponse (RFC 2759 §8.1, §8.7) and the MSK.
fn mschapv2(
    nt_hash: &[u8; 16],
    auth_challenge: &[u8; CHALLENGE_LEN],
    peer_challenge: &[u8; CHALLENGE_LEN],
    username: &[u8],
) -> MsChapV2Output {
    let challenge = challenge_hash(peer_challenge, auth_challenge, username);
    let nt_response = challenge_response(&challenge, nt_hash);
    let hash_hash = md4(nt_hash);
    MsChapV2Output {
        nt_response,
        authenticator: authenticator_response(&hash_hash, &nt_response, &challenge),
        msk: generate_msk(&hash_hash, &nt_response),
    }
}

fn sha1(parts: &[&[u8]]) -> Zeroizing<[u8; 20]> {
    let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    for part in parts {
        ctx.update(part);
    }
    let mut out = Zeroizing::new([0u8; 20]);
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

fn md4(data: &[u8]) -> Zeroizing<[u8; 16]> {
    let mut digest = Md4::digest(data);
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    out
}

/// NtPasswordHash (RFC 2759 §8.3): MD4 of the UTF-16LE password. Like strongSwan's
/// `utf8_to_utf16le`, Unicode noncharacters are dropped before hashing.
fn nt_password_hash(password: &str) -> Zeroizing<[u8; 16]> {
    let mut unicode = Zeroizing::new(Vec::with_capacity(password.len() * 2));
    for c in password.chars().filter(|&c| !is_noncharacter(c)) {
        let mut units = [0u16; 2];
        for unit in c.encode_utf16(&mut units) {
            unicode.extend_from_slice(&unit.to_le_bytes());
        }
    }
    md4(&unicode)
}

/// U+FDD0..U+FDEF and the last two code points of every plane.
fn is_noncharacter(c: char) -> bool {
    let c = u32::from(c);
    (0xfdd0..=0xfdef).contains(&c) || c & 0xfffe == 0xfffe
}

/// ChallengeHash (RFC 2759 §8.2).
fn challenge_hash(
    peer_challenge: &[u8; CHALLENGE_LEN],
    auth_challenge: &[u8; CHALLENGE_LEN],
    username: &[u8],
) -> [u8; 8] {
    let digest = sha1(&[peer_challenge, auth_challenge, username]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// ChallengeResponse (RFC 2759 §8.5): the zero-padded 21-byte password hash as three DES
/// keys, each encrypting the challenge.
fn challenge_response(challenge: &[u8; 8], password_hash: &[u8; 16]) -> [u8; NT_RESPONSE_LEN] {
    let mut padded = Zeroizing::new([0u8; 21]);
    padded[..16].copy_from_slice(password_hash);
    let mut out = [0u8; NT_RESPONSE_LEN];
    let (keys, _) = padded.as_chunks::<7>();
    let (blocks, _) = out.as_chunks_mut::<8>();
    for (key, block) in keys.iter().zip(blocks) {
        let key = Zeroizing::new(des_key(key));
        let cipher = Des::new(&(*key).into());
        let mut buf = (*challenge).into();
        cipher.encrypt_block(&mut buf);
        block.copy_from_slice(&buf);
    }
    out
}

/// Spreads 56 key bits over 8 bytes, seven per byte, and sets odd parity in the low bit
/// (RFC 2759 §8.6, example in §9.3).
fn des_key(key: &[u8; 7]) -> [u8; 8] {
    let mut bits = [0u8; 8];
    bits[..7].copy_from_slice(key);
    let bits = u64::from_be_bytes(bits);
    std::array::from_fn(|i| {
        // Key bits 7i..7i+7 (from the most significant) land in bits 7..1 of byte i.
        let byte = ((bits >> (56 - i * 7)) as u8) & 0xfe;
        byte | u8::from(byte.count_ones().is_multiple_of(2))
    })
}

/// GenerateAuthenticatorResponse (RFC 2759 §8.7) without the `S=` text encoding.
fn authenticator_response(
    password_hash_hash: &[u8; 16],
    nt_response: &[u8; NT_RESPONSE_LEN],
    challenge: &[u8; 8],
) -> Zeroizing<[u8; AUTHENTICATOR_LEN]> {
    let digest = sha1(&[password_hash_hash, nt_response, AUTH_MAGIC1]);
    sha1(&[digest.as_slice(), challenge, AUTH_MAGIC2])
}

/// GetMasterKey (RFC 3079 §3.4).
fn master_key(
    password_hash_hash: &[u8; 16],
    nt_response: &[u8; NT_RESPONSE_LEN],
) -> Zeroizing<[u8; 16]> {
    let digest = sha1(&[password_hash_hash, nt_response, KEY_MAGIC1]);
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&digest[..16]);
    out
}

/// GetAsymmetricStartKey (RFC 3079 §3.4) for a 16-byte key; `magic` picks the direction.
fn start_key(master_key: &[u8; 16], magic: &[u8; 84]) -> Zeroizing<[u8; 16]> {
    let digest = sha1(&[master_key, &SHS_PAD1, magic, &SHS_PAD2]);
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&digest[..16]);
    out
}

/// The MSK as strongSwan's `GenerateMSK` builds it: the client send start key (Magic2),
/// the client receive start key (Magic3), then 32 zero bytes.
fn generate_msk(password_hash_hash: &[u8; 16], nt_response: &[u8; NT_RESPONSE_LEN]) -> Msk {
    let master = master_key(password_hash_hash, nt_response);
    let mut msk = Zeroizing::new([0u8; MSK_LEN]);
    msk[..16].copy_from_slice(start_key(&master, KEY_MAGIC2).as_slice());
    msk[16..32].copy_from_slice(start_key(&master, KEY_MAGIC3).as_slice());
    Msk(msk)
}

/// A gateway-side EAP-MSCHAPv2 authenticator for tests, built from the same primitives as
/// the peer and shaped like strongSwan 6.0.1's `eap_mschapv2` server: the Challenge names
/// the server "strongSwan", the MS-CHAPv2-ID equals the EAP Identifier of the Challenge,
/// each request increments the Identifier, the Success request is
/// `S=<uppercase hex> M=Welcome2strongSwan` followed by a NUL, and a wrong NT-Response
/// draws a retriable MSCHAPv2 Failure (`E=691 R=1 C=<new challenge>`).
#[cfg(test)]
pub(crate) mod test_server {
    use super::*;

    /// Identifier of the first request.
    const FIRST_IDENTIFIER: u8 = 0x41;

    /// What the server sent last.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Stage {
        Idle,
        IdentitySent,
        ChallengeSent,
        SuccessSent,
        Done,
        Failed,
    }

    /// The authenticator for one user.
    pub(crate) struct EapServer {
        identity: String,
        nt_hash: Zeroizing<[u8; 16]>,
        skip_identity: bool,
        corrupt_authenticator: bool,
        challenge: [u8; CHALLENGE_LEN],
        id: u8,
        ms_id: u8,
        stage: Stage,
        result: Option<MsChapV2Output>,
    }

    impl EapServer {
        /// A server for `identity` with `password`. `skip_identity`: start directly with
        /// the MSCHAPv2 Challenge (strongSwan does this when `eap_id` equals the IKE
        /// identity).
        pub(crate) fn new(identity: &str, password: &str, skip_identity: bool) -> Self {
            let mut challenge = [0u8; CHALLENGE_LEN];
            getrandom::fill(&mut challenge).expect("system random generator");
            Self {
                identity: identity.to_string(),
                nt_hash: nt_password_hash(password),
                skip_identity,
                corrupt_authenticator: false,
                challenge,
                id: FIRST_IDENTIFIER,
                ms_id: FIRST_IDENTIFIER,
                stage: Stage::Idle,
                result: None,
            }
        }

        /// Uses `challenge` as the authenticator challenge instead of a random one.
        pub(crate) fn with_challenge(mut self, challenge: [u8; CHALLENGE_LEN]) -> Self {
            self.challenge = challenge;
            self
        }

        /// Flips one bit of the authenticator response in the Success request, as a gateway
        /// that does not know the password would get it wrong.
        pub(crate) fn corrupt_authenticator(mut self) -> Self {
            self.corrupt_authenticator = true;
            self
        }

        /// First request to send (Identity or Challenge).
        pub(crate) fn start(&mut self) -> Vec<u8> {
            if self.skip_identity {
                self.challenge_request()
            } else {
                self.stage = Stage::IdentitySent;
                eap_packet(CODE_REQUEST, self.id, &[TYPE_IDENTITY])
            }
        }

        /// Handles the peer's response; returns the next packet (request, EAP-Success, or
        /// EAP-Failure). Any response it does not expect draws EAP-Failure.
        pub(crate) fn handle(&mut self, response: &[u8]) -> Vec<u8> {
            match self.step(response) {
                Some(packet) => packet,
                None => {
                    self.stage = Stage::Failed;
                    eap_packet(CODE_FAILURE, self.id, &[])
                }
            }
        }

        /// The MSK once the exchange succeeded (same 64-byte layout as the peer's).
        pub(crate) fn msk(&self) -> Option<Vec<u8>> {
            match (self.stage, &self.result) {
                (Stage::Done, Some(result)) => Some(result.msk.as_bytes().to_vec()),
                _ => None,
            }
        }

        fn step(&mut self, response: &[u8]) -> Option<Vec<u8>> {
            let [CODE_RESPONSE, id, len_hi, len_lo, kind, ..] = *response else {
                return None;
            };
            let consistent = id == self.id
                && usize::from(u16::from_be_bytes([len_hi, len_lo])) == response.len();
            if !consistent {
                return None;
            }
            let data = &response[EAP_TYPE_HEADER_LEN..];
            match (self.stage, kind) {
                (Stage::IdentitySent, TYPE_IDENTITY) if data == self.identity.as_bytes() => {
                    self.id = self.id.wrapping_add(1);
                    Some(self.challenge_request())
                }
                (Stage::ChallengeSent, TYPE_MSCHAPV2) => self.check_response(data),
                (Stage::SuccessSent, TYPE_MSCHAPV2) if data == [OP_SUCCESS] => {
                    self.stage = Stage::Done;
                    Some(eap_packet(CODE_SUCCESS, self.id, &[]))
                }
                _ => None,
            }
        }

        fn challenge_request(&mut self) -> Vec<u8> {
            self.ms_id = self.id;
            self.stage = Stage::ChallengeSent;
            let body = [&[CHALLENGE_LEN as u8][..], &self.challenge, b"strongSwan"].concat();
            self.mschapv2_request(OP_CHALLENGE, &body)
        }

        /// Checks a Response the way strongSwan's `process_server_response` does, and
        /// answers with the Success or Failure request.
        fn check_response(&mut self, data: &[u8]) -> Option<Vec<u8>> {
            let value = data.get(5..5 + RESPONSE_VALUE_LEN)?;
            let well_formed = data.len() >= 5 + RESPONSE_VALUE_LEN
                && data[..2] == [OP_RESPONSE, self.ms_id]
                && usize::from(u16::from_be_bytes([data[2], data[3]])) == data.len()
                && usize::from(data[4]) == RESPONSE_VALUE_LEN
                && value[CHALLENGE_LEN..CHALLENGE_LEN + 8] == [0; 8]
                && value[RESPONSE_VALUE_LEN - 1] == 0
                && data[5 + RESPONSE_VALUE_LEN..] == *self.identity.as_bytes();
            if !well_formed {
                return None;
            }
            let peer_challenge: [u8; CHALLENGE_LEN] = value[..CHALLENGE_LEN].try_into().ok()?;
            let nt_response = &value[CHALLENGE_LEN + 8..CHALLENGE_LEN + 8 + NT_RESPONSE_LEN];
            let result = mschapv2(
                &self.nt_hash,
                &self.challenge,
                &peer_challenge,
                challenge_username(&self.identity),
            );
            self.id = self.id.wrapping_add(1);
            if !constant_time_eq(nt_response, &result.nt_response) {
                self.stage = Stage::Failed;
                getrandom::fill(&mut self.challenge).expect("system random generator");
                let text = format!("E=691 R=1 C={}", upper_hex(&self.challenge));
                return Some(self.mschapv2_request(OP_FAILURE, text.as_bytes()));
            }
            let mut authenticator = *result.authenticator;
            if self.corrupt_authenticator {
                authenticator[0] ^= 1;
            }
            self.result = Some(result);
            self.stage = Stage::SuccessSent;
            let text = format!("S={} M=Welcome2strongSwan\0", upper_hex(&authenticator));
            Some(self.mschapv2_request(OP_SUCCESS, text.as_bytes()))
        }

        fn mschapv2_request(&self, opcode: u8, body: &[u8]) -> Vec<u8> {
            mschapv2_packet(self.id, opcode, self.ms_id, body)
        }
    }

    fn upper_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02X}")).collect()
    }

    /// An EAP packet with a correct Length.
    pub(crate) fn eap_packet(code: u8, id: u8, body: &[u8]) -> Vec<u8> {
        let len = u16::try_from(EAP_HEADER_LEN + body.len()).expect("test packet length");
        [&[code, id][..], &len.to_be_bytes(), body].concat()
    }

    /// An MSCHAPv2 request with MS-Length set to the EAP Length minus 5, as strongSwan's
    /// `set_ms_length` does.
    pub(crate) fn mschapv2_packet(id: u8, opcode: u8, ms_id: u8, body: &[u8]) -> Vec<u8> {
        let ms_len = u16::try_from(4 + body.len()).expect("test packet length");
        let data = [
            &[TYPE_MSCHAPV2, opcode, ms_id][..],
            &ms_len.to_be_bytes(),
            body,
        ]
        .concat();
        eap_packet(CODE_REQUEST, id, &data)
    }

    /// strongSwan's Success request text for `authenticator`.
    pub(crate) fn success_packet(id: u8, ms_id: u8, authenticator: &[u8]) -> Vec<u8> {
        let text = format!("S={} M=Welcome2strongSwan\0", upper_hex(authenticator));
        mschapv2_packet(id, OP_SUCCESS, ms_id, text.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::test_server::{EapServer, eap_packet as eap, mschapv2_packet, success_packet};
    use super::*;
    use crate::testing::hex;

    // RFC 2759 §9.2 "Hash Example" (https://www.rfc-editor.org/rfc/rfc2759.txt), which
    // RFC 3079 §3.5.3 repeats as the initial values of its 128-bit sample.
    const RFC_USER: &str = "User";
    const RFC_PASSWORD: &str = "clientPass";
    const RFC_AUTH_CHALLENGE: &str = "5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28";
    const RFC_PEER_CHALLENGE: &str = "21 40 23 24 25 5E 26 2A 28 29 5F 2B 3A 33 7C 7E";
    const RFC_CHALLENGE: &str = "D0 2E 43 86 BC E9 12 26";
    const RFC_PASSWORD_HASH: &str = "44 EB BA 8D 53 12 B8 D6 11 47 44 11 F5 69 89 AE";
    const RFC_NT_RESPONSE: &str =
        "82 30 9E CD 8D 70 8B 5E A0 8F AA 39 81 CD 83 54 42 33 11 4A 3D 85 D6 DF";
    const RFC_PASSWORD_HASH_HASH: &str = "41 C0 0C 58 4B D2 D9 1C 40 17 A2 A1 2F A5 9F 3F";
    const RFC_AUTHENTICATOR_RESPONSE: &str = "S=407A5589115FD0D6209F510FE9C04566932CDA56";
    // RFC 3079 §3.5.3 "Sample 128-bit Key Derivation" (https://www.rfc-editor.org/rfc/rfc3079.txt).
    const RFC_MASTER_KEY: &str = "FD EC E3 71 7A 8C 83 8C B3 88 E5 27 AE 3C DD 31";
    const RFC_SEND_START_KEY_128: &str = "8B 7C DC 14 9B 99 3A 1B A1 18 CB 15 3F 56 DC CB";

    fn arr<const N: usize>(s: &str) -> [u8; N] {
        hex(s).try_into().expect("vector length")
    }

    fn password(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    fn rfc_peer(identity: &str) -> EapPeer {
        EapPeer::new(identity.to_string(), password(RFC_PASSWORD))
            .with_peer_challenge(arr(RFC_PEER_CHALLENGE))
    }

    fn rfc_server(identity: &str, password: &str) -> EapServer {
        EapServer::new(identity, password, false).with_challenge(arr(RFC_AUTH_CHALLENGE))
    }

    fn respond(step: Result<EapStep, EapError>) -> Vec<u8> {
        match step {
            Ok(EapStep::Respond(packet)) => packet,
            other => panic!("expected a response, got {other:?}"),
        }
    }

    fn identity_request(id: u8) -> Vec<u8> {
        eap(CODE_REQUEST, id, &[TYPE_IDENTITY])
    }

    fn challenge_request(id: u8, ms_id: u8, challenge: &[u8; 16]) -> Vec<u8> {
        let body = [&[16u8][..], challenge, b"strongSwan"].concat();
        mschapv2_packet(id, OP_CHALLENGE, ms_id, &body)
    }

    /// Runs Identity and Challenge between `peer` and `server`; returns the server's next
    /// packet (its Success or Failure request) and the peer's Response.
    fn through_challenge(peer: &mut EapPeer, server: &mut EapServer) -> (Vec<u8>, Vec<u8>) {
        let identity = respond(peer.handle(&server.start()));
        let challenge = server.handle(&identity);
        let response = respond(peer.handle(&challenge));
        (server.handle(&response), response)
    }

    #[test]
    fn rfc2759_hash_example() {
        let password_hash = nt_password_hash(RFC_PASSWORD);
        assert_eq!(*password_hash, arr(RFC_PASSWORD_HASH));
        let hash_hash = md4(password_hash.as_slice());
        assert_eq!(*hash_hash, arr(RFC_PASSWORD_HASH_HASH));
        let challenge = challenge_hash(
            &arr(RFC_PEER_CHALLENGE),
            &arr(RFC_AUTH_CHALLENGE),
            RFC_USER.as_bytes(),
        );
        assert_eq!(challenge, arr(RFC_CHALLENGE));
        let nt_response = challenge_response(&challenge, &password_hash);
        assert_eq!(nt_response, arr(RFC_NT_RESPONSE));
        let authenticator = authenticator_response(&hash_hash, &nt_response, &challenge);
        assert_eq!(
            authenticator.as_slice(),
            hex(&RFC_AUTHENTICATOR_RESPONSE[2..])
        );
        assert_eq!(
            parse_authenticator(RFC_AUTHENTICATOR_RESPONSE.as_bytes()).unwrap(),
            *authenticator
        );
    }

    /// RFC 2759 §9.3: DES keys from the hash of the password "MyPw", with odd parity.
    #[test]
    fn rfc2759_des_key_generation() {
        let password_hash = nt_password_hash("MyPw");
        assert_eq!(
            *password_hash,
            arr::<16>("FC 15 6A F7 ED CD 6C 0E DD E3 33 7D 42 7F 4E AC")
        );
        assert_eq!(
            des_key(password_hash[..7].try_into().unwrap()),
            arr::<8>("FD 0B 5B 5E 7F 6E 34 D9")
        );
        assert_eq!(
            des_key(password_hash[7..14].try_into().unwrap()),
            arr::<8>("0E 6E 79 67 37 EA 08 FE")
        );
    }

    /// RFC 3079 §3.5.3: the master key and the 128-bit send start key. The RFC's sample is
    /// the server's send key, which RFC 3079 §3.4 derives with Magic3 (`IsSend && IsServer`)
    /// and which is the client's receive key: the second MSK half, where strongSwan's
    /// `GenerateMSK` puts its `master_send_key`. The first half is the client's send key
    /// (Magic2); the RFC prints no value for it.
    #[test]
    fn rfc3079_master_and_start_keys_fill_the_msk() {
        let hash_hash = arr(RFC_PASSWORD_HASH_HASH);
        let nt_response = arr(RFC_NT_RESPONSE);
        let master = master_key(&hash_hash, &nt_response);
        assert_eq!(*master, arr(RFC_MASTER_KEY));
        assert_eq!(*start_key(&master, KEY_MAGIC3), arr(RFC_SEND_START_KEY_128));

        let msk = generate_msk(&hash_hash, &nt_response);
        let msk = msk.as_bytes();
        assert_eq!(msk.len(), MSK_LEN);
        assert_eq!(
            msk[..16],
            *start_key(&master, KEY_MAGIC2),
            "client send key"
        );
        assert_eq!(
            msk[16..32],
            hex(RFC_SEND_START_KEY_128),
            "client receive key = server send key"
        );
        assert_eq!(msk[32..], [0; 32]);
        assert_ne!(msk[..16], msk[16..32]);
    }

    /// The magic strings equal the byte arrays printed in the RFCs.
    #[test]
    fn magic_constants_match_the_rfc_arrays() {
        // RFC 3079 §3.4.
        assert_eq!(
            KEY_MAGIC1.as_slice(),
            hex("54 68 69 73 20 69 73 20 74 68 65 20 4d 50 50 45 20 4d 61 73 74 65 72 20 4b 65 79")
        );
        assert_eq!(
            KEY_MAGIC2.as_slice(),
            hex("4f 6e 20 74 68 65 20 63 6c 69 65 6e 74 20 73 69 64 65 2c 20
                 74 68 69 73 20 69 73 20 74 68 65 20 73 65 6e 64 20 6b 65 79
                 3b 20 6f 6e 20 74 68 65 20 73 65 72 76 65 72 20 73 69 64 65
                 2c 20 69 74 20 69 73 20 74 68 65 20 72 65 63 65 69 76 65 20
                 6b 65 79 2e")
        );
        assert_eq!(
            KEY_MAGIC3.as_slice(),
            hex("4f 6e 20 74 68 65 20 63 6c 69 65 6e 74 20 73 69 64 65 2c 20
                 74 68 69 73 20 69 73 20 74 68 65 20 72 65 63 65 69 76 65 20
                 6b 65 79 3b 20 6f 6e 20 74 68 65 20 73 65 72 76 65 72 20 73
                 69 64 65 2c 20 69 74 20 69 73 20 74 68 65 20 73 65 6e 64 20
                 6b 65 79 2e")
        );
        // RFC 2759 §8.7.
        assert_eq!(
            AUTH_MAGIC1.as_slice(),
            hex("4D 61 67 69 63 20 73 65 72 76 65 72 20 74 6F 20 63 6C 69 65
                 6E 74 20 73 69 67 6E 69 6E 67 20 63 6F 6E 73 74 61 6E 74")
        );
        assert_eq!(
            AUTH_MAGIC2.as_slice(),
            hex("50 61 64 20 74 6F 20 6D 61 6B 65 20 69 74 20 64 6F 20 6D 6F
                 72 65 20 74 68 61 6E 20 6F 6E 65 20 69 74 65 72 61 74 69 6F 6E")
        );
    }

    #[test]
    fn full_conversation_yields_the_msk() {
        let mut peer = rfc_peer(RFC_USER);
        let mut server = rfc_server(RFC_USER, RFC_PASSWORD);

        let request = server.start();
        let identity = respond(peer.handle(&request));
        assert_eq!(
            identity,
            [
                &[CODE_RESPONSE, request[1], 0, 9, TYPE_IDENTITY][..],
                b"User"
            ]
            .concat()
        );

        let challenge = server.handle(&identity);
        let response = respond(peer.handle(&challenge));
        // Identifier and MS-CHAPv2-ID echoed, MS-Length = Length - 5, Value-Size 49,
        // reserved and flags zero, Name = identity, and the RFC NT-Response on the wire.
        assert_eq!(response[..2], [CODE_RESPONSE, challenge[1]]);
        assert_eq!(
            usize::from(u16::from_be_bytes([response[2], response[3]])),
            response.len()
        );
        assert_eq!(response[4..7], [TYPE_MSCHAPV2, OP_RESPONSE, challenge[6]]);
        assert_eq!(
            usize::from(u16::from_be_bytes([response[7], response[8]])),
            response.len() - 5
        );
        assert_eq!(response[9], 49);
        assert_eq!(response[10..26], hex(RFC_PEER_CHALLENGE));
        assert_eq!(response[26..34], [0; 8]);
        assert_eq!(response[34..58], hex(RFC_NT_RESPONSE));
        assert_eq!(response[58], 0);
        assert_eq!(&response[59..], b"User");

        let success_request = server.handle(&response);
        assert!(
            success_request
                .ends_with(b"S=407A5589115FD0D6209F510FE9C04566932CDA56 M=Welcome2strongSwan\0"),
            "RFC 2759 authenticator response"
        );
        let ack = respond(peer.handle(&success_request));
        assert_eq!(
            ack,
            [
                CODE_RESPONSE,
                success_request[1],
                0,
                6,
                TYPE_MSCHAPV2,
                OP_SUCCESS
            ]
        );

        let eap_success = server.handle(&ack);
        assert_eq!(eap_success, eap(CODE_SUCCESS, success_request[1], &[]));
        let Ok(EapStep::Success(msk)) = peer.handle(&eap_success) else {
            panic!("expected success");
        };
        assert_eq!(Some(msk.as_bytes().to_vec()), server.msk());
        assert_eq!(msk.as_bytes()[16..32], hex(RFC_SEND_START_KEY_128));
        assert_eq!(
            peer.handle(&eap_success).unwrap_err(),
            EapError::Unexpected("EAP-Success after the end")
        );
    }

    #[test]
    fn challenge_without_identity_round_is_accepted() {
        let mut peer = EapPeer::new("alice@example.com".into(), password("pw"));
        let mut server = EapServer::new("alice@example.com", "pw", true);
        let mut packet = server.start();
        let msk = loop {
            match peer.handle(&packet).expect("conversation succeeds") {
                EapStep::Respond(response) => packet = server.handle(&response),
                EapStep::Success(msk) => break msk,
            }
        };
        assert_eq!(Some(msk.as_bytes().to_vec()), server.msk());
        assert_eq!(peer.rounds, 3);
    }

    #[test]
    fn random_peer_challenges_differ() {
        let take = || {
            let mut peer = EapPeer::new("u".into(), password("pw"));
            let response = respond(peer.handle(&challenge_request(1, 1, &[0; 16])));
            response[10..26].to_vec()
        };
        assert_ne!(take(), take());
    }

    /// The Name carries the whole identity; the challenge hash uses the part after the
    /// first backslash, as strongSwan does on both sides.
    #[test]
    fn domain_prefix_is_sent_but_not_hashed() {
        let mut peer = rfc_peer("EXAMPLE\\User");
        let mut server = rfc_server("EXAMPLE\\User", RFC_PASSWORD);
        let (next, response) = through_challenge(&mut peer, &mut server);
        assert_eq!(&response[59..], b"EXAMPLE\\User");
        assert_eq!(response[34..58], hex(RFC_NT_RESPONSE));
        assert_eq!(next[5], OP_SUCCESS, "server accepted the Response");
        assert_eq!(challenge_username("a\\b\\c"), b"b\\c");
        assert_eq!(challenge_username("user@example.com"), b"user@example.com");
        assert_eq!(challenge_username("DOMAIN\\"), b"");
    }

    #[test]
    fn unicode_password_is_hashed_as_utf16le() {
        let expected = md4(&[0xe9, 0x00, 0x3d, 0xd8, 0x00, 0xde]);
        assert_eq!(*nt_password_hash("\u{e9}\u{1f600}"), *expected);
        // Noncharacters are dropped, as strongSwan's UTF-16 conversion does.
        assert_eq!(
            *nt_password_hash("a\u{fdd0}\u{ffff}b"),
            *nt_password_hash("ab")
        );
    }

    #[test]
    fn eap_failure_ends_the_conversation() {
        let mut peer = rfc_peer(RFC_USER);
        assert_eq!(
            peer.handle(&eap(CODE_FAILURE, 1, &[])).unwrap_err(),
            EapError::Failure("EAP-Failure".into())
        );
        // After a verified Success request, before EAP-Success.
        let mut peer = rfc_peer(RFC_USER);
        let mut server = rfc_server(RFC_USER, RFC_PASSWORD);
        let (success_request, _) = through_challenge(&mut peer, &mut server);
        respond(peer.handle(&success_request));
        assert!(matches!(
            peer.handle(&eap(CODE_FAILURE, success_request[1], &[])),
            Err(EapError::Failure(_))
        ));
    }

    #[test]
    fn wrong_password_draws_mschapv2_failure() {
        let mut peer = rfc_peer(RFC_USER);
        let mut server = rfc_server(RFC_USER, "another password");
        let (failure, _) = through_challenge(&mut peer, &mut server);
        let EapError::Failure(text) = peer.handle(&failure).unwrap_err() else {
            panic!("expected Failure");
        };
        assert!(text.starts_with("E=691 R=1 C="), "{text}");
        assert_eq!(server.msk(), None);
    }

    #[test]
    fn mschapv2_failure_text_is_sanitized() {
        let mut peer = rfc_peer(RFC_USER);
        let mut server = rfc_server(RFC_USER, RFC_PASSWORD);
        let (_, response) = through_challenge(&mut peer, &mut server);
        let hostile = format!(
            "E=691 R=1 C=00112233445566778899AABBCCDDEEFF V=3 M=\x1b[31mbad\r\n\x07{}\u{e9}\0tail",
            "x".repeat(200)
        );
        let err = peer
            .handle(&mschapv2_packet(
                response[1].wrapping_add(1),
                OP_FAILURE,
                response[6],
                hostile.as_bytes(),
            ))
            .unwrap_err();
        let EapError::Failure(text) = err else {
            panic!("expected Failure, got {err:?}");
        };
        assert!(text.starts_with("E=691 R=1 C=00112233445566778899AABBCCDDEEFF V=3 M=[31mbad"));
        assert_eq!(text.len(), MAX_FAILURE_TEXT);
        assert!(text.bytes().all(|b| (0x20..=0x7e).contains(&b)));
        // A retry with a new challenge is not supported: the conversation is over.
        assert!(peer.handle(&challenge_request(10, 0x43, &[1; 16])).is_err());
    }

    #[test]
    fn wrong_authenticator_response_is_refused() {
        let mut peer = rfc_peer(RFC_USER);
        let mut server = rfc_server(RFC_USER, RFC_PASSWORD).corrupt_authenticator();
        let (forged, _) = through_challenge(&mut peer, &mut server);
        assert_eq!(
            peer.handle(&forged).unwrap_err(),
            EapError::AuthenticatorMismatch
        );
        // Nothing releases the MSK afterwards.
        assert!(peer.handle(&eap(CODE_SUCCESS, forged[1], &[])).is_err());

        // A gateway that skips the NT-Response check and guesses the password computes
        // another authenticator.
        let mut peer = rfc_peer(RFC_USER);
        let response = respond(peer.handle(&challenge_request(8, 0x42, &arr(RFC_AUTH_CHALLENGE))));
        let guessed = mschapv2(
            &nt_password_hash("guess"),
            &arr(RFC_AUTH_CHALLENGE),
            &response[10..26].try_into().unwrap(),
            b"User",
        );
        assert_eq!(
            peer.handle(&success_packet(9, 0x42, guessed.authenticator.as_slice()))
                .unwrap_err(),
            EapError::AuthenticatorMismatch
        );
    }

    #[test]
    fn malformed_success_messages_are_refused() {
        let auth = "407A5589115FD0D6209F510FE9C04566932CDA56";
        let one = "Success message needs exactly one S= value";
        let digits = "S= value is not 40 hex digits";
        for (message, expected) in [
            ("M=hello".to_string(), one),
            (format!("S={auth} S={auth}"), one),
            (format!("S={}", &auth[..39]), digits),
            (format!("S={auth}0"), digits),
            (format!("S={}G", &auth[..39]), digits),
            (format!("S=+{}", &auth[..39]), digits),
        ] {
            let mut peer = rfc_peer(RFC_USER);
            respond(peer.handle(&challenge_request(8, 0x42, &arr(RFC_AUTH_CHALLENGE))));
            assert_eq!(
                peer.handle(&mschapv2_packet(9, OP_SUCCESS, 0x42, message.as_bytes()))
                    .unwrap_err(),
                EapError::Malformed(expected),
                "{message}"
            );
        }
        assert_eq!(
            parse_authenticator(format!("S={}", auth.to_lowercase()).as_bytes()).unwrap(),
            parse_authenticator(format!("S={auth} M=x").as_bytes()).unwrap()
        );

        // The Success request must repeat the Challenge's MS-CHAPv2-ID.
        let mut peer = rfc_peer(RFC_USER);
        let mut server = rfc_server(RFC_USER, RFC_PASSWORD);
        let (mut other_id, _) = through_challenge(&mut peer, &mut server);
        other_id[6] = other_id[6].wrapping_add(1);
        assert!(matches!(
            peer.handle(&other_id),
            Err(EapError::Unexpected(_))
        ));
    }

    #[test]
    fn eap_success_before_the_authenticator_is_refused() {
        let early = EapError::Unexpected("EAP-Success before the gateway proved the password");
        let mut peer = rfc_peer(RFC_USER);
        assert_eq!(peer.handle(&eap(CODE_SUCCESS, 1, &[])).unwrap_err(), early);

        let mut peer = rfc_peer(RFC_USER);
        respond(peer.handle(&identity_request(1)));
        assert_eq!(peer.handle(&eap(CODE_SUCCESS, 2, &[])).unwrap_err(), early);

        let mut peer = rfc_peer(RFC_USER);
        let mut server = rfc_server(RFC_USER, RFC_PASSWORD);
        let (success_request, _) = through_challenge(&mut peer, &mut server);
        assert_eq!(
            peer.handle(&eap(CODE_SUCCESS, success_request[1], &[]))
                .unwrap_err(),
            early
        );
    }

    #[test]
    fn other_methods_are_refused() {
        // Notification, MD5-Challenge, EAP-TLS, Nak, Expanded Type.
        for kind in [2u8, 4, 13, 3, 254] {
            let mut peer = rfc_peer(RFC_USER);
            assert_eq!(
                peer.handle(&eap(CODE_REQUEST, 1, &[kind, 0x10, 1, 2, 3]))
                    .unwrap_err(),
                EapError::MethodRefused(kind)
            );

            let mut peer = rfc_peer(RFC_USER);
            respond(peer.handle(&identity_request(1)));
            assert_eq!(
                peer.handle(&eap(CODE_REQUEST, 2, &[kind])).unwrap_err(),
                EapError::MethodRefused(kind)
            );

            // A switch away from MSCHAPv2 after the Response.
            let mut peer = rfc_peer(RFC_USER);
            let mut server = rfc_server(RFC_USER, RFC_PASSWORD);
            let (success_request, _) = through_challenge(&mut peer, &mut server);
            assert_eq!(
                peer.handle(&eap(CODE_REQUEST, success_request[1], &[kind]))
                    .unwrap_err(),
                EapError::MethodRefused(kind)
            );
        }
    }

    #[test]
    fn out_of_order_requests_are_refused() {
        // A second Identity request, before and after MSCHAPv2 began.
        let mut peer = rfc_peer(RFC_USER);
        respond(peer.handle(&identity_request(1)));
        assert!(matches!(
            peer.handle(&identity_request(2)),
            Err(EapError::Unexpected(_))
        ));
        let mut peer = rfc_peer(RFC_USER);
        respond(peer.handle(&challenge_request(1, 1, &[1; 16])));
        assert!(matches!(
            peer.handle(&identity_request(2)),
            Err(EapError::Unexpected(_))
        ));
        // A second Challenge.
        let mut peer = rfc_peer(RFC_USER);
        respond(peer.handle(&challenge_request(1, 1, &[1; 16])));
        assert!(matches!(
            peer.handle(&challenge_request(2, 2, &[1; 16])),
            Err(EapError::Unexpected(_))
        ));
        // A Success request before any Challenge, and OpCodes a gateway never sends.
        let mut peer = rfc_peer(RFC_USER);
        assert!(matches!(
            peer.handle(&success_packet(1, 1, &[0; 20])),
            Err(EapError::Unexpected(_))
        ));
        for opcode in [OP_RESPONSE, 7, 0, 255] {
            let mut peer = rfc_peer(RFC_USER);
            assert_eq!(
                peer.handle(&mschapv2_packet(1, opcode, 1, b"x"))
                    .unwrap_err(),
                EapError::Unexpected("unsupported MSCHAPv2 OpCode")
            );
        }
        // A Response sent by the gateway.
        let mut peer = rfc_peer(RFC_USER);
        assert!(matches!(
            peer.handle(&eap(CODE_RESPONSE, 1, &[TYPE_IDENTITY])),
            Err(EapError::Unexpected(_))
        ));
    }

    #[test]
    fn rounds_are_bounded() {
        let mut peer = rfc_peer(RFC_USER);
        let mut server = rfc_server(RFC_USER, RFC_PASSWORD);
        let (success_request, _) = through_challenge(&mut peer, &mut server);
        let ack = respond(peer.handle(&success_request));
        assert!(matches!(
            peer.handle(&server.handle(&ack)),
            Ok(EapStep::Success(_))
        ));
        for _ in 4..MAX_ROUNDS {
            assert!(matches!(
                peer.handle(&identity_request(1)),
                Err(EapError::Unexpected(_))
            ));
        }
        for _ in 0..2 {
            assert_eq!(
                peer.handle(&identity_request(1)).unwrap_err(),
                EapError::TooManyRounds
            );
        }
    }

    #[test]
    fn length_fields_are_checked() {
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (vec![], "shorter than the EAP header"),
            (vec![1, 1, 0], "shorter than the EAP header"),
            (vec![1, 1, 0, 4], "EAP Request without a Type"),
            (vec![1, 1, 0, 6, 1], "EAP Length does not match the packet"),
            (vec![1, 1, 0, 4, 1], "EAP Length does not match the packet"),
            (
                vec![3, 1, 0, 5, 0],
                "EAP-Success or EAP-Failure with a body",
            ),
            (
                vec![4, 1, 0, 5, 0],
                "EAP-Success or EAP-Failure with a body",
            ),
            (vec![9, 1, 0, 4], "unknown EAP Code"),
            (
                vec![1, 1, 0, 8, 26, 1, 1, 0],
                "shorter than the MSCHAPv2 header",
            ),
            (
                eap(CODE_REQUEST, 1, &[26, 1, 1, 0, 5]),
                "MS-Length does not match the packet",
            ),
            (
                eap(CODE_REQUEST, 1, &[26, 1, 1, 0, 3]),
                "MS-Length does not match the packet",
            ),
            (
                mschapv2_packet(1, OP_CHALLENGE, 1, &[]),
                "Challenge without Value-Size",
            ),
            (
                mschapv2_packet(1, OP_CHALLENGE, 1, &[8; 17]),
                "Challenge Value-Size is not 16",
            ),
            (
                mschapv2_packet(1, OP_CHALLENGE, 1, &[16; 16]),
                "Challenge shorter than its Value-Size",
            ),
        ];
        for (packet, reason) in cases {
            let mut peer = rfc_peer(RFC_USER);
            assert_eq!(
                peer.handle(&packet).unwrap_err(),
                EapError::Malformed(reason),
                "{packet:02x?}"
            );
        }
        // Every truncation of a valid Challenge, and a trailing byte, fail cleanly.
        let full = challenge_request(1, 1, &[5; 16]);
        for len in 0..full.len() {
            let mut peer = rfc_peer(RFC_USER);
            assert!(peer.handle(&full[..len]).is_err(), "truncated to {len}");
        }
        let mut peer = rfc_peer(RFC_USER);
        let mut long = full.clone();
        long.push(0);
        assert!(peer.handle(&long).is_err(), "trailing byte");
    }

    #[test]
    fn identity_too_long_for_a_packet_is_an_error() {
        let mut peer = EapPeer::new("u".repeat(65_531), password("pw"));
        assert!(matches!(
            peer.handle(&identity_request(1)),
            Err(EapError::Unexpected(_))
        ));
        // Fits a Response/Identity but not a Response/MSCHAPv2 (59 bytes before the Name).
        let mut peer = EapPeer::new("u".repeat(65_480), password("pw"));
        respond(peer.handle(&identity_request(1)));
        assert!(matches!(
            peer.handle(&challenge_request(2, 2, &[0; 16])),
            Err(EapError::Unexpected(_))
        ));
    }

    /// Random packets and mutations of valid ones never panic.
    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let seeds = [
            identity_request(1),
            challenge_request(2, 3, &[7; 16]),
            success_packet(3, 3, &[1; 20]),
            mschapv2_packet(3, OP_FAILURE, 3, b"E=691"),
            eap(CODE_SUCCESS, 4, &[]),
        ];
        for _ in 0..20_000 {
            let mut peer = rfc_peer(RFC_USER);
            for _ in 0..(next() % 6) {
                let mut packet = seeds[(next() % 5) as usize].clone();
                match next() % 3 {
                    0 => {
                        let len = (next() % 80) as usize;
                        packet = (0..len).map(|_| next() as u8).collect();
                    }
                    1 => {
                        let at = (next() as usize) % packet.len();
                        packet[at] ^= next() as u8;
                    }
                    _ => packet.truncate((next() as usize) % (packet.len() + 1)),
                }
                let _ = peer.handle(&packet);
            }
        }
    }

    #[test]
    fn test_server_refuses_bad_responses() {
        // Wrong identity in the Identity response.
        let mut server = EapServer::new("alice", "pw", false);
        let request = server.start();
        let mut bob = EapPeer::new("bob".into(), password("pw"));
        let reply = server.handle(&respond(bob.handle(&request)));
        assert_eq!(reply, eap(CODE_FAILURE, request[1], &[]));
        assert_eq!(server.msk(), None);
        // A wrong identifier.
        let mut server = EapServer::new("alice", "pw", false);
        let request = server.start();
        let reply = server.handle(&eap(CODE_RESPONSE, request[1] ^ 1, b"\x01alice"));
        assert_eq!(reply[0], CODE_FAILURE);
    }

    #[test]
    fn debug_output_hides_secrets() {
        let mut peer = rfc_peer(RFC_USER);
        let mut server = rfc_server(RFC_USER, RFC_PASSWORD);
        let (success_request, _) = through_challenge(&mut peer, &mut server);
        assert_eq!(
            format!("{peer:?}"),
            "EapPeer { identity: \"User\", state: \"ResponseSent\", rounds: 2, .. }"
        );
        let step = peer.handle(&success_request).unwrap();
        assert_eq!(format!("{step:?}"), "Respond(6 bytes)");
        let step = peer
            .handle(&eap(CODE_SUCCESS, success_request[1], &[]))
            .unwrap();
        assert_eq!(format!("{step:?}"), "Success(Msk(..))");
        let EapStep::Success(msk) = step else {
            panic!("expected success")
        };
        assert_eq!(format!("{msk:?}"), "Msk(..)");
    }
}

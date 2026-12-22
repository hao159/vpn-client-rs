//! The MS-CHAPv2 peer of a PPP link (RFC 1994 with algorithm 0x81, RFC 2759), an explicit
//! opt-in for gateways without EAP. The parent link owns timeouts and retransmissions.

use std::fmt;

use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::EapTls;
use crate::mschapv2::{
    AUTHENTICATOR_LEN, CHALLENGE_LEN, RESPONSE_VALUE_LEN, challenge_username, constant_time_eq,
    mschapv2, nt_password_hash, parse_authenticator,
};

const CHALLENGE: u8 = 1;
const RESPONSE: u8 = 2;
const SUCCESS: u8 = 3;
const FAILURE: u8 = 4;
/// Code, Identifier and Length.
const HEADER_LEN: usize = 4;
/// Longest user name, as for the EAP identity.
const MAX_USERNAME: usize = 253;
/// Most characters of peer text kept in [`ChapError::Refused`].
const MAX_TEXT: usize = 128;

/// How the client authenticates on a PPP link. The caller picks one; a link never falls
/// back from one to the other.
#[derive(Clone)]
pub enum PppAuth {
    /// Mutual EAP-TLS with certificates, the default.
    EapTls(EapTls),
    /// MS-CHAPv2 with a password. A legacy mechanism: links refuse it unless their
    /// security policy allows it.
    Mschapv2(ChapCredentials),
}

impl From<EapTls> for PppAuth {
    fn from(auth: EapTls) -> Self {
        Self::EapTls(auth)
    }
}

impl From<ChapCredentials> for PppAuth {
    fn from(auth: ChapCredentials) -> Self {
        Self::Mschapv2(auth)
    }
}

/// A user name and the NT hash of its password; the password itself is not kept.
#[derive(Clone)]
pub struct ChapCredentials {
    username: String,
    nt_hash: Zeroizing<[u8; 16]>,
}

impl fmt::Debug for ChapCredentials {
    // The NT hash is as good as the password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChapCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl ChapCredentials {
    /// Fails on an empty, too long or unprintable user name, and on an empty password.
    pub fn new(username: String, password: &SecretString) -> Result<Self, ChapError> {
        if username.is_empty()
            || username.len() > MAX_USERNAME
            || username.chars().any(char::is_control)
        {
            return Err(ChapError::Credentials("unusable user name"));
        }
        if password.expose_secret().is_empty() {
            return Err(ChapError::Credentials("empty password"));
        }
        Ok(Self {
            username,
            nt_hash: nt_password_hash(password.expose_secret()),
        })
    }

    /// The user name.
    pub fn username(&self) -> &str {
        &self.username
    }
}

/// Why the authentication failed. Every variant is terminal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChapError {
    /// The credentials cannot be used.
    #[error("MS-CHAPv2 credentials: {0}")]
    Credentials(&'static str),
    /// The peer refused the credentials; holds its text, printable ASCII only.
    #[error("MS-CHAPv2 refused: {0}")]
    Refused(String),
    /// The peer's answer does not prove that it knows the password.
    #[error("the MS-CHAPv2 server did not prove it knows the password")]
    ServerNotAuthenticated,
    /// A malformed packet.
    #[error("malformed MS-CHAPv2 packet: {0}")]
    Malformed(&'static str),
    /// A valid packet that has no place at this point.
    #[error("unexpected MS-CHAPv2 packet: {0}")]
    Unexpected(&'static str),
    /// The system random generator failed.
    #[error("random generator failed")]
    Rng,
}

/// What to do after a CHAP packet.
pub enum ChapAction {
    /// Send this CHAP packet, and again on every timeout until the next action: the
    /// server only repeats its verdict when it sees the response again (RFC 1994 §4.2).
    Reply(Zeroizing<Vec<u8>>),
    /// Both sides proved they know the password. Holds the client's MPPE send and
    /// receive start keys, for links that need crypto binding (SSTP).
    Authenticated(Zeroizing<[u8; 32]>),
}

struct Sent {
    challenge: Vec<u8>,
    response: Zeroizing<Vec<u8>>,
    authenticator: Zeroizing<[u8; AUTHENTICATOR_LEN]>,
    keys: Zeroizing<[u8; 32]>,
}

enum State {
    Start,
    Sent(Box<Sent>),
    Finished,
}

/// Single-use MS-CHAPv2 state for one link: one challenge, one response, one verdict.
pub struct ChapPeer {
    credentials: ChapCredentials,
    state: State,
}

impl ChapPeer {
    /// A fresh authentication with `credentials`.
    pub fn new(credentials: ChapCredentials) -> Self {
        Self {
            credentials,
            state: State::Start,
        }
    }

    /// Process one CHAP packet, without the PPP protocol field.
    pub fn step(&mut self, packet: &[u8]) -> Result<ChapAction, ChapError> {
        let mut peer_challenge = [0; CHALLENGE_LEN];
        getrandom::fill(&mut peer_challenge).map_err(|_| ChapError::Rng)?;
        self.step_with(packet, &peer_challenge)
    }

    /// [`Self::step`] with a chosen peer challenge, for known answers.
    pub(crate) fn step_with(
        &mut self,
        packet: &[u8],
        peer_challenge: &[u8; CHALLENGE_LEN],
    ) -> Result<ChapAction, ChapError> {
        // Every error leaves the peer finished.
        let state = std::mem::replace(&mut self.state, State::Finished);
        let &[code, id, hi, lo, ..] = packet else {
            return Err(ChapError::Malformed("shorter than its header"));
        };
        // Octets past the Length are padding (RFC 1994 §4).
        let packet = packet
            .get(..usize::from(u16::from_be_bytes([hi, lo])))
            .filter(|p| p.len() >= HEADER_LEN)
            .ok_or(ChapError::Malformed("Length does not fit the packet"))?;
        let body = &packet[HEADER_LEN..];
        match (code, state) {
            (CHALLENGE, State::Start) => {
                let sent = self.respond(id, packet, body, peer_challenge)?;
                let response = sent.response.clone();
                self.state = State::Sent(Box::new(sent));
                Ok(ChapAction::Reply(response))
            }
            // The same challenge again: the response was lost, or crossed it. A new
            // response would give an observer a second exchange to attack.
            (CHALLENGE, State::Sent(sent)) if sent.challenge == packet => {
                let response = sent.response.clone();
                self.state = State::Sent(sent);
                Ok(ChapAction::Reply(response))
            }
            (SUCCESS, State::Sent(sent)) if id == sent.response[1] => {
                let received = parse_authenticator(body).map_err(ChapError::Malformed)?;
                if !constant_time_eq(&received, sent.authenticator.as_slice()) {
                    return Err(ChapError::ServerNotAuthenticated);
                }
                Ok(ChapAction::Authenticated(sent.keys))
            }
            (FAILURE, State::Sent(sent)) if id == sent.response[1] => {
                Err(ChapError::Refused(printable(body)))
            }
            (CHALLENGE, _) => Err(ChapError::Unexpected("a second challenge")),
            (SUCCESS | FAILURE, _) => Err(ChapError::Unexpected("a verdict on no response")),
            _ => Err(ChapError::Unexpected("not a server code")),
        }
    }

    fn respond(
        &self,
        id: u8,
        packet: &[u8],
        body: &[u8],
        peer_challenge: &[u8; CHALLENGE_LEN],
    ) -> Result<Sent, ChapError> {
        let (&size, rest) = body
            .split_first()
            .ok_or(ChapError::Malformed("no Value-Size"))?;
        let challenge: &[u8; CHALLENGE_LEN] = rest
            .first_chunk()
            .filter(|_| usize::from(size) == CHALLENGE_LEN)
            .ok_or(ChapError::Malformed("the challenge is not 16 bytes"))?;
        let name = self.credentials.username.as_bytes();
        let out = mschapv2(
            &self.credentials.nt_hash,
            challenge,
            peer_challenge,
            challenge_username(&self.credentials.username),
        );
        let len = HEADER_LEN + 1 + RESPONSE_VALUE_LEN + name.len();
        let mut response = Zeroizing::new(Vec::with_capacity(len));
        response.extend_from_slice(&[RESPONSE, id]);
        // At most 307: the user name is bounded.
        response.extend_from_slice(&(len as u16).to_be_bytes());
        response.push(RESPONSE_VALUE_LEN as u8);
        response.extend_from_slice(peer_challenge);
        response.extend_from_slice(&[0; 8]);
        response.extend_from_slice(&out.nt_response);
        response.push(0);
        response.extend_from_slice(name);
        Ok(Sent {
            challenge: packet.to_vec(),
            response,
            authenticator: out.authenticator,
            keys: out.keys,
        })
    }
}

fn printable(text: &[u8]) -> String {
    text.iter()
        .filter(|b| b.is_ascii_graphic() || **b == b' ')
        .take(MAX_TEXT)
        .map(|b| char::from(*b))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::ChapServer;

    // RFC 2759 §9.2.
    const PEER_CHALLENGE: [u8; 16] = *b"!@#$%^&*()_+:3|~";
    const AUTH_CHALLENGE: [u8; 16] = [
        0x5b, 0x5d, 0x7c, 0x7d, 0x7b, 0x3f, 0x2f, 0x3e, 0x3c, 0x2c, 0x60, 0x21, 0x32, 0x26, 0x26,
        0x28,
    ];
    const NT_RESPONSE: [u8; 24] = [
        0x82, 0x30, 0x9e, 0xcd, 0x8d, 0x70, 0x8b, 0x5e, 0xa0, 0x8f, 0xaa, 0x39, 0x81, 0xcd, 0x83,
        0x54, 0x42, 0x33, 0x11, 0x4a, 0x3d, 0x85, 0xd6, 0xdf,
    ];
    const AUTHENTICATOR: &[u8] = b"S=407A5589115FD0D6209F510FE9C04566932CDA56 M=Welcome";

    fn credentials(user: &str, password: &str) -> ChapCredentials {
        ChapCredentials::new(user.into(), &password.to_owned().into()).unwrap()
    }

    fn packet(code: u8, id: u8, body: &[u8]) -> Vec<u8> {
        let len = (4 + body.len()) as u16;
        [&[code, id][..], &len.to_be_bytes(), body].concat()
    }

    fn challenge(id: u8) -> Vec<u8> {
        packet(1, id, &[&[16][..], &AUTH_CHALLENGE, b"router"].concat())
    }

    fn reply(result: Result<ChapAction, ChapError>) -> Vec<u8> {
        match result {
            Ok(ChapAction::Reply(packet)) => packet.to_vec(),
            Ok(ChapAction::Authenticated(_)) => panic!("authenticated too early"),
            Err(e) => panic!("{e}"),
        }
    }

    fn error(result: Result<ChapAction, ChapError>) -> ChapError {
        result.err().expect("an error")
    }

    fn answered() -> ChapPeer {
        let mut peer = ChapPeer::new(credentials("User", "clientPass"));
        reply(peer.step_with(&challenge(7), &PEER_CHALLENGE));
        peer
    }

    #[test]
    fn rfc2759_example_authenticates_both_sides() {
        let mut peer = ChapPeer::new(credentials("User", "clientPass"));
        let response = reply(peer.step_with(&challenge(7), &PEER_CHALLENGE));
        let value = [&PEER_CHALLENGE[..], &[0; 8], &NT_RESPONSE, &[0]].concat();
        assert_eq!(
            response,
            packet(2, 7, &[&[49][..], &value, b"User"].concat())
        );
        // A repeated challenge gets the same response, not a new one.
        assert_eq!(reply(peer.step(&challenge(7))), response);
        let Ok(ChapAction::Authenticated(keys)) = peer.step(&packet(3, 7, AUTHENTICATOR)) else {
            panic!("not authenticated");
        };
        // RFC 3079 §3.5.3: the client's receive key.
        assert_eq!(
            keys[16..],
            [
                0x8b, 0x7c, 0xdc, 0x14, 0x9b, 0x99, 0x3a, 0x1b, 0xa1, 0x18, 0xcb, 0x15, 0x3f, 0x56,
                0xdc, 0xcb
            ]
        );
        assert!(matches!(
            error(peer.step(&packet(3, 7, AUTHENTICATOR))),
            ChapError::Unexpected(_)
        ));
    }

    #[test]
    fn a_server_that_does_not_know_the_password_is_refused() {
        let mut wrong = AUTHENTICATOR.to_vec();
        wrong[2] = b'5';
        assert_eq!(
            error(answered().step(&packet(3, 7, &wrong))),
            ChapError::ServerNotAuthenticated
        );
        // Success without the proof, and MS-CHAPv1's plain text.
        for body in [&b""[..], b"M=Welcome", b"S=407A"] {
            assert!(matches!(
                error(answered().step(&packet(3, 7, body))),
                ChapError::Malformed(_)
            ));
        }
        // Success before any response.
        let mut peer = ChapPeer::new(credentials("User", "clientPass"));
        assert!(matches!(
            error(peer.step(&packet(3, 7, AUTHENTICATOR))),
            ChapError::Unexpected(_)
        ));
        // Success for another response, and a new challenge instead of a verdict.
        for bad in [packet(3, 8, AUTHENTICATOR), challenge(8)] {
            assert!(matches!(
                error(answered().step(&bad)),
                ChapError::Unexpected(_)
            ));
        }
    }

    #[test]
    fn refusal_text_is_printable_and_ends_the_peer() {
        let mut peer = answered();
        assert_eq!(
            error(peer.step(&packet(4, 7, b"E=691 R=1\n\x1b[31m M=bad"))),
            ChapError::Refused("E=691 R=1[31m M=bad".into())
        );
        assert!(matches!(
            error(peer.step(&challenge(9))),
            ChapError::Unexpected(_)
        ));
    }

    #[test]
    fn malformed_packets_are_refused_and_padding_is_not() {
        for bad in [
            &[][..],
            &[1, 7, 0],
            &[1, 7, 0, 3],
            &[1, 7, 0, 9, 16],
            &packet(1, 7, &[]),
            // MS-CHAPv1's 8-byte challenge.
            &packet(1, 7, &[8, 1, 2, 3, 4, 5, 6, 7, 8]),
            &packet(1, 7, &[16, 1, 2, 3]),
        ] {
            let mut peer = ChapPeer::new(credentials("User", "clientPass"));
            assert!(
                matches!(error(peer.step(bad)), ChapError::Malformed(_)),
                "{bad:?}"
            );
        }
        let padded = [&challenge(7)[..], &[0, 0]].concat();
        let mut peer = ChapPeer::new(credentials("User", "clientPass"));
        reply(peer.step(&padded));
    }

    #[test]
    fn unusable_credentials_are_refused_and_debug_hides_the_hash() {
        for (user, password) in [
            ("", "x"),
            ("a\nb", "x"),
            (&"u".repeat(254)[..], "x"),
            ("u", ""),
        ] {
            assert!(ChapCredentials::new(user.into(), &password.to_owned().into()).is_err());
        }
        let shown = format!("{:?}", credentials("User", "clientPass"));
        assert_eq!(
            shown,
            "ChapCredentials { username: \"User\", password: \"<redacted>\" }"
        );
    }

    #[test]
    fn the_test_server_tells_right_from_wrong() {
        for (password, ok) in [("secret", true), ("guess", false)] {
            let mut server = ChapServer::new("LAB\\user", "secret");
            let mut peer = ChapPeer::new(credentials("LAB\\user", password));
            let response = reply(peer.step(&server.challenge(3)));
            let verdict = peer.step(&server.verdict(&response));
            match verdict {
                Ok(ChapAction::Authenticated(keys)) => {
                    assert!(ok);
                    assert_eq!(Some(keys), server.keys);
                }
                Err(ChapError::Refused(text)) => {
                    assert!(!ok && text.starts_with("E=691"), "{text}");
                }
                _ => panic!("no verdict"),
            }
        }
    }
}

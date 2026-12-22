//! AUTH payload inputs (RFC 7296 §2.15, §2.16): the signed octets of each side and the
//! shared-key AUTH value that EAP methods with an MSK use.

use crate::keys::{Prf, Secret};
use crate::wire::Identification;

/// "Key Pad for IKEv2" (RFC 7296 §2.15).
const KEY_PAD: &[u8] = b"Key Pad for IKEv2";
/// AUTH method: Shared Key Message Integrity Code.
pub(crate) const METHOD_SHARED_KEY: u8 = 2;
/// AUTH method: Digital Signature (RFC 7427).
pub(crate) const METHOD_DIGITAL_SIGNATURE: u8 = 14;

/// The octets one side authenticates: its own first message (`RealMessage1` for the
/// initiator, `RealMessage2` for the responder), the peer's nonce, and
/// `prf(SK_p, ID')` over the sender's ID payload body.
pub(crate) fn signed_octets(
    prf: Prf,
    own_first_message: &[u8],
    peer_nonce: &[u8],
    sk_p: &[u8],
    id: &Identification,
) -> Vec<u8> {
    let maced_id = prf.prf(sk_p, &id.body());
    let mut out = Vec::with_capacity(own_first_message.len() + peer_nonce.len() + maced_id.len());
    out.extend_from_slice(own_first_message);
    out.extend_from_slice(peer_nonce);
    out.extend_from_slice(&maced_id);
    out
}

/// `AUTH = prf(prf(secret, "Key Pad for IKEv2"), <signed octets>)`, where the secret is
/// the EAP MSK (RFC 7296 §2.16) or the pre-shared key (§2.15).
pub(crate) fn shared_key_auth(prf: Prf, secret: &[u8], octets: &[u8]) -> Secret {
    let key = prf.prf(secret, KEY_PAD);
    prf.prf(&key, octets)
}

/// Validate a shared-key AUTH without exposing the expected value.
pub(crate) fn shared_key_auth_matches(
    prf: Prf,
    secret: &[u8],
    octets: &[u8],
    received: &[u8],
) -> bool {
    auth_matches(&shared_key_auth(prf, secret, octets), received)
}

/// Constant-time comparison of a received shared-key AUTH value with the expected one.
pub(crate) fn auth_matches(expected: &[u8], received: &[u8]) -> bool {
    // Lengths are public (both are PRF outputs); the contents are compared without an
    // early exit.
    expected.len() == received.len()
        && expected
            .iter()
            .zip(received)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::id_type;

    #[test]
    fn signed_octets_follow_rfc7296() {
        let prf = Prf::HmacSha256;
        let id = Identification::new(id_type::RFC822_ADDR, b"u@example.test".to_vec());
        let octets = signed_octets(prf, b"message", b"nonce", b"skp", &id);
        let mut id_body = vec![id_type::RFC822_ADDR, 0, 0, 0];
        id_body.extend_from_slice(b"u@example.test");
        let expected = [b"message".as_slice(), b"nonce", &prf.prf(b"skp", &id_body)].concat();
        assert_eq!(octets, expected);
    }

    #[test]
    fn msk_auth_uses_the_key_pad() {
        let prf = Prf::HmacSha384;
        let msk = [7u8; 64];
        let inner = prf.prf(&msk, b"Key Pad for IKEv2");
        assert_eq!(
            *shared_key_auth(prf, &msk, b"octets"),
            *prf.prf(&inner, b"octets")
        );
        assert!(auth_matches(
            &shared_key_auth(prf, &msk, b"x"),
            &shared_key_auth(prf, &msk, b"x")
        ));
        assert!(!auth_matches(
            &shared_key_auth(prf, &msk, b"x"),
            &shared_key_auth(prf, &msk, b"y")
        ));
        assert!(!auth_matches(&[1, 2], &[1]));
    }
}

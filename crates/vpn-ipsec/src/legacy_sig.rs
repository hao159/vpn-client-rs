//! The pre-RFC 7427 AUTH signature formats FortiGate uses when `digital-signature-auth`
//! is off (ADR 0008):
//!
//! - method 1, RSA Digital Signature: PKCS#1 v1.5 with SHA-1 (RFC 7296 §3.8). webpki has
//!   no SHA-1 RSA algorithm, so [`RSA_PKCS1_SHA1`] adapts ring's
//!   `RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY`; webpki still parses the
//!   SubjectPublicKeyInfo and checks that the key is RSA. ring refuses moduli under 2048
//!   bits.
//! - methods 9 and 10, ECDSA with SHA-256 on P-256 and SHA-384 on P-384 (RFC 4754): the
//!   signature is the fixed-length `r ‖ s`, which [`fixed_to_der`] re-encodes as the DER
//!   `ECDSA-Sig-Value` webpki verifies. webpki also enforces the curve.
//!
//! These adapters are security-critical. They are used for the AUTH payload only, never
//! for certificate chains, whose algorithms stay webpki's.

use rustls_pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};

/// AlgorithmIdentifier contents for sha1WithRSAEncryption (1.2.840.113549.1.1.5, NULL).
const SHA1_WITH_RSA: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00,
]);

/// RSA PKCS#1 v1.5 with SHA-1, for AUTH method 1 only.
#[derive(Debug)]
pub(crate) struct RsaPkcs1Sha1;

/// The single instance of [`RsaPkcs1Sha1`].
pub(crate) static RSA_PKCS1_SHA1: RsaPkcs1Sha1 = RsaPkcs1Sha1;

impl SignatureVerificationAlgorithm for RsaPkcs1Sha1 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
            public_key,
        )
        .verify(message, signature)
        .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        rustls_pki_types::alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        SHA1_WITH_RSA
    }
}

/// Re-encodes a fixed-length ECDSA signature `r ‖ s` of `2 * scalar_len` bytes as a DER
/// `ECDSA-Sig-Value`. `None` when the length is wrong or either half is zero.
pub(crate) fn fixed_to_der(signature: &[u8], scalar_len: usize) -> Option<Vec<u8>> {
    if signature.len() != 2 * scalar_len {
        return None;
    }
    let (r, s) = signature.split_at(scalar_len);
    let mut body = Vec::with_capacity(2 * scalar_len + 6);
    der_integer(r, &mut body)?;
    der_integer(s, &mut body)?;
    let mut out = vec![0x30];
    der_length(body.len(), &mut out);
    out.extend_from_slice(&body);
    Some(out)
}

/// Appends a positive DER INTEGER for the big-endian unsigned `value`.
fn der_integer(value: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let start = value.iter().position(|b| *b != 0)?;
    let digits = &value[start..];
    let pad = digits[0] & 0x80 != 0;
    out.push(0x02);
    der_length(digits.len() + usize::from(pad), out);
    if pad {
        out.push(0);
    }
    out.extend_from_slice(digits);
    Some(())
}

fn der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        out.push(0x81);
        out.push(len as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_signatures_become_minimal_der() {
        let mut sig = vec![0u8; 64];
        sig[1] = 0x7f; // r = 0x7f << 240: one leading zero byte dropped, no pad
        sig[32] = 0x80; // s with the top bit set: padded with 0x00
        let der = fixed_to_der(&sig, 32).unwrap();
        assert_eq!(&der[..2], &[0x30, 2 + 31 + 2 + 33]);
        assert_eq!(&der[2..5], &[0x02, 31, 0x7f]);
        assert_eq!(&der[35..39], &[0x02, 33, 0x00, 0x80]);
    }

    #[test]
    fn wrong_lengths_and_zero_halves_are_refused() {
        assert!(fixed_to_der(&[1u8; 63], 32).is_none());
        assert!(fixed_to_der(&[1u8; 96], 32).is_none());
        let mut zero_r = vec![1u8; 64];
        zero_r[..32].fill(0);
        assert!(fixed_to_der(&zero_r, 32).is_none());
        assert!(fixed_to_der(&[1u8; 96], 48).is_some());
    }

    #[test]
    fn the_largest_p384_signature_still_fits_a_short_length() {
        let der = fixed_to_der(&[0xffu8; 96], 48).unwrap();
        assert_eq!(&der[..2], &[0x30, 2 * (2 + 49)]);
        assert_eq!(der.len(), 2 + 2 * (2 + 49));
    }
}

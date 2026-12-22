//! AES-CBC with a truncated HMAC-SHA2 tag (RFC 3602, RFC 4868), offered
//! after AES-GCM for gateways whose policy has none.
//!
//! Both users, SK payloads and ESP, encrypt then MAC: the tag covers the ciphertext and
//! everything before it, and an inbound message is decrypted only after its tag verified
//! in constant time. The IV is random for every message (RFC 3602 §2.4 forbids a
//! predictable one). Padding is the caller's: SK and ESP pad differently.

use std::fmt;

use aes::{Aes128, Aes256};
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use ring::hmac;
use ring::rand::SecureRandom;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The AES block size, which is also the IV size.
pub(crate) const BLOCK_LEN: usize = 16;

/// `ENCR_AES_CBC` (RFC 3602).
pub(crate) const ENCR_AES_CBC: u16 = 12;

/// An HMAC-SHA2 integrity transform with its RFC 4868 truncation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Integ {
    /// `AUTH_HMAC_SHA2_256_128`.
    Sha256,
    /// `AUTH_HMAC_SHA2_384_192`.
    Sha384,
    /// `AUTH_HMAC_SHA2_512_256`.
    Sha512,
}

impl Integ {
    /// Every integrity transform offered, in order of preference.
    pub(crate) const ALL: [Integ; 3] = [Integ::Sha256, Integ::Sha384, Integ::Sha512];

    /// The IANA transform id.
    pub(crate) fn transform_id(self) -> u16 {
        match self {
            Integ::Sha256 => 12,
            Integ::Sha384 => 13,
            Integ::Sha512 => 14,
        }
    }

    /// The transform with IANA id `id`, if offered.
    pub(crate) fn from_transform_id(id: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|i| i.transform_id() == id)
    }

    /// Key length in bytes: the hash output length (RFC 4868 §2.1.1).
    pub(crate) fn key_len(self) -> usize {
        match self {
            Integ::Sha256 => 32,
            Integ::Sha384 => 48,
            Integ::Sha512 => 64,
        }
    }

    /// Tag length in bytes: half the hash output (RFC 4868 §2.3).
    pub(crate) fn tag_len(self) -> usize {
        self.key_len() / 2
    }

    fn algorithm(self) -> hmac::Algorithm {
        match self {
            Integ::Sha256 => hmac::HMAC_SHA256,
            Integ::Sha384 => hmac::HMAC_SHA384,
            Integ::Sha512 => hmac::HMAC_SHA512,
        }
    }
}

/// A key of the wrong length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid AES-CBC or HMAC key length")]
pub(crate) struct KeyLength;

/// The data is not a whole number of blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("AES-CBC data is not block aligned")]
pub(crate) struct NotAligned;

/// One direction's AES-CBC and HMAC keys.
pub(crate) struct CbcHmac {
    encr: Zeroizing<Vec<u8>>,
    mac: hmac::Key,
    integ: Integ,
}

impl fmt::Debug for CbcHmac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CbcHmac")
            .field("key_bits", &(self.encr.len() * 8))
            .field("integ", &self.integ)
            .finish_non_exhaustive()
    }
}

/// AES-CBC over whole blocks with a 16- or 32-byte `key`, in place and without padding.
pub(crate) fn encrypt(key: &[u8], iv: &[u8; BLOCK_LEN], buf: &mut [u8]) -> Result<(), NotAligned> {
    if !buf.len().is_multiple_of(BLOCK_LEN) {
        return Err(NotAligned);
    }
    let len = buf.len();
    let done = match key.len() {
        16 => cbc::Encryptor::<Aes128>::new_from_slices(key, iv)
            .map_err(|_| NotAligned)?
            .encrypt_padded::<NoPadding>(buf, len)
            .is_ok(),
        _ => cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
            .map_err(|_| NotAligned)?
            .encrypt_padded::<NoPadding>(buf, len)
            .is_ok(),
    };
    if done { Ok(()) } else { Err(NotAligned) }
}

/// The inverse of [`encrypt`]. It authenticates nothing.
pub(crate) fn decrypt(key: &[u8], iv: &[u8; BLOCK_LEN], buf: &mut [u8]) -> Result<(), NotAligned> {
    if !buf.len().is_multiple_of(BLOCK_LEN) {
        return Err(NotAligned);
    }
    let done = match key.len() {
        16 => cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
            .map_err(|_| NotAligned)?
            .decrypt_padded::<NoPadding>(buf)
            .is_ok(),
        _ => cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
            .map_err(|_| NotAligned)?
            .decrypt_padded::<NoPadding>(buf)
            .is_ok(),
    };
    if done { Ok(()) } else { Err(NotAligned) }
}

impl CbcHmac {
    /// Keys for one direction: a 16- or 32-byte AES key and an `integ`-sized HMAC key.
    pub(crate) fn new(integ: Integ, encr_key: &[u8], integ_key: &[u8]) -> Result<Self, KeyLength> {
        if !matches!(encr_key.len(), 16 | 32) || integ_key.len() != integ.key_len() {
            return Err(KeyLength);
        }
        Ok(Self {
            encr: Zeroizing::new(encr_key.to_vec()),
            mac: hmac::Key::new(integ.algorithm(), integ_key),
            integ,
        })
    }

    /// Length of the truncated tag.
    pub(crate) fn tag_len(&self) -> usize {
        self.integ.tag_len()
    }

    /// A fresh random IV.
    pub(crate) fn iv(rng: &dyn SecureRandom) -> Result<[u8; BLOCK_LEN], ring::error::Unspecified> {
        let mut iv = [0u8; BLOCK_LEN];
        rng.fill(&mut iv)?;
        Ok(iv)
    }

    /// Encrypts `buf` in place; it must be a whole number of blocks.
    pub(crate) fn encrypt(&self, iv: &[u8; BLOCK_LEN], buf: &mut [u8]) -> Result<(), NotAligned> {
        encrypt(&self.encr, iv, buf)
    }

    /// Decrypts `buf` in place; it must be a whole number of blocks. Call only after the
    /// tag verified.
    pub(crate) fn decrypt(&self, iv: &[u8; BLOCK_LEN], buf: &mut [u8]) -> Result<(), NotAligned> {
        decrypt(&self.encr, iv, buf)
    }

    /// Appends the truncated tag over everything already in `out`.
    pub(crate) fn append_tag(&self, out: &mut Vec<u8>) {
        let tag = hmac::sign(&self.mac, out);
        out.extend_from_slice(&tag.as_ref()[..self.tag_len()]);
    }

    /// True if `tag` is the truncated tag over `data`; compared in constant time.
    pub(crate) fn verify(&self, data: &[u8], tag: &[u8]) -> bool {
        if tag.len() != self.tag_len() {
            return false;
        }
        let full = hmac::sign(&self.mac, data);
        full.as_ref()[..self.tag_len()].ct_eq(tag).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::hex;

    #[test]
    fn aes_cbc_matches_rfc3602() {
        // RFC 3602 §4, cases 2 and 4 (AES-128); AES-256 from NIST SP 800-38A F.2.5.
        let cases = [
            (
                "c286696d887c9aa0611bbb3e2025a45a",
                "562e17996d093d28ddb3ba695a2e6f58",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "d296cd94c2cccf8a3a863028b5e1dc0a7586602d253cfff91b8266bea6d61ab1",
            ),
            (
                "56e47a38c5598974bc46903dba290349",
                "8ce82eefbea0da3c44699ed7db51b7d9",
                "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
                 c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf",
                "c30e32ffedc0774e6aff6af0869f71aa0f3af07a9a31a9c684db207eb0ef8e4e\
                 35907aa632c3ffdf868bb7b29d3d46ad83ce9f9a102ee99d49a53e87f4c3da55",
            ),
            (
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                "000102030405060708090a0b0c0d0e0f",
                "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
                "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d",
            ),
        ];
        for (key, iv, plain, cipher) in cases {
            let iv: [u8; BLOCK_LEN] = hex(iv).try_into().unwrap();
            let keys = CbcHmac::new(Integ::Sha256, &hex(key), &[0; 32]).unwrap();
            let mut buf = hex(plain);
            keys.encrypt(&iv, &mut buf).unwrap();
            assert_eq!(buf, hex(cipher));
            keys.decrypt(&iv, &mut buf).unwrap();
            assert_eq!(buf, hex(plain));
        }
    }

    #[test]
    fn unaligned_data_and_bad_keys_are_refused() {
        let keys = CbcHmac::new(Integ::Sha256, &[0; 16], &[0; 32]).unwrap();
        assert_eq!(keys.encrypt(&[0; 16], &mut [0; 17]), Err(NotAligned));
        assert_eq!(keys.decrypt(&[0; 16], &mut [0; 15]), Err(NotAligned));
        assert!(CbcHmac::new(Integ::Sha256, &[0; 24], &[0; 32]).is_err());
        assert!(CbcHmac::new(Integ::Sha384, &[0; 32], &[0; 32]).is_err());
    }

    #[test]
    fn truncated_tags_match_rfc4868() {
        // RFC 4868 §2.7.2.1-3, test case AUTH-1 ("Hi There"), each truncated.
        let cases = [
            (
                Integ::Sha256,
                "0b".repeat(32),
                "198a607eb44bfbc69903a0f1cf2bbdc5",
            ),
            (
                Integ::Sha384,
                "0b".repeat(48),
                "b6a8d5636f5c6a7224f9977dcf7ee6c7fb6d0c48cbdee973",
            ),
            (
                Integ::Sha512,
                "0b".repeat(64),
                "637edc6e01dce7e6742a99451aae82df23da3e92439e590e43e761b33e910fb8",
            ),
        ];
        for (integ, key, tag) in cases {
            let keys = CbcHmac::new(integ, &[0; 16], &hex(&key)).unwrap();
            let mut out = b"Hi There".to_vec();
            keys.append_tag(&mut out);
            assert_eq!(out[8..], hex(tag)[..], "{integ:?}");
            assert!(keys.verify(b"Hi There", &hex(tag)));
            let mut forged = hex(tag);
            forged[0] ^= 1;
            assert!(!keys.verify(b"Hi There", &forged));
            assert!(!keys.verify(b"Hi There", &hex(tag)[1..]));
            assert_eq!(Integ::from_transform_id(integ.transform_id()), Some(integ));
        }
        assert_eq!(Integ::from_transform_id(2), None);
    }
}

//! Encrypted and Authenticated (SK) payload protection (RFC 7296 §3.14): AES-GCM
//! (RFC 5282), or with `fortigate_compat` AES-CBC with a truncated HMAC (RFC 3602,
//! RFC 4868).
//!
//! With AES-GCM the SK payload body is `IV (8) | ciphertext | ICV (16)`, the nonce is
//! `salt (4) | IV`, and the AAD covers the IKE header through the SK payload's generic
//! header. [`IkeSaCrypto`] owns both directions' keys and the outbound IV counter for the
//! whole IKE SA. The counter is the IV: strictly increasing, independent of message ids,
//! never random and never reset. The handshake creates the value once and moves it to the
//! driver, so the counter carries over.
//!
//! With AES-CBC the body is `IV (16) | ciphertext | ICV`, the IV is random, and the ICV
//! is the truncated HMAC of the whole message up to the ICV: encrypt then MAC. An inbound
//! ICV is verified before anything is decrypted.

use std::fmt;

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::SystemRandom;

use crate::cbc_hmac::{BLOCK_LEN, CbcHmac};
use crate::keys::GCM_SALT_LEN;
use crate::proposal::Cipher;
use crate::wire::{self, GENERIC_HEADER_LEN, HEADER_LEN, Header, Payload, WireError, payload_type};

/// Size of the explicit IV in each AES-GCM SK payload.
pub(crate) const IV_LEN: usize = 8;
/// Size of the AES-GCM-16 ICV.
pub(crate) const ICV_LEN: usize = 16;

/// Why an SK payload could not be produced or opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SkError {
    /// The message or its plaintext is malformed.
    #[error(transparent)]
    Wire(#[from] WireError),
    /// The message does not consist of exactly one SK payload.
    #[error("message is not a single SK payload")]
    NotSk,
    /// The ICV did not verify. The message is discarded; no state changes.
    #[error("SK payload failed authentication")]
    Authentication,
    /// The pad length exceeds the plaintext.
    #[error("invalid SK padding")]
    Padding,
    /// The outbound IV counter is exhausted; the IKE SA must not send again.
    #[error("IV space exhausted")]
    IvExhausted,
    /// A key has the wrong length.
    #[error("invalid SK key")]
    Key,
}

/// AES-CBC and HMAC keys for both directions.
struct CbcKeys {
    seal: CbcHmac,
    open: CbcHmac,
}

/// AES-GCM keys and salts for both directions.
struct GcmKeys {
    seal_key: LessSafeKey,
    seal_salt: [u8; GCM_SALT_LEN],
    open_key: LessSafeKey,
    open_salt: [u8; GCM_SALT_LEN],
}

/// How SK payloads are protected.
enum Protection {
    // Boxed: key schedules are large, and a value of either variant moves around.
    Gcm(Box<GcmKeys>),
    Cbc(Box<CbcKeys>),
}

/// The IKE SA's SK payload keys and outbound IV counter.
pub(crate) struct IkeSaCrypto {
    protection: Protection,
    /// The next AES-GCM IV; unused with AES-CBC, whose IVs are random.
    next_iv: u64,
}

impl fmt::Debug for IkeSaCrypto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let suite = match self.protection {
            Protection::Gcm(_) => "aes-gcm",
            Protection::Cbc(_) => "aes-cbc-hmac",
        };
        f.debug_struct("IkeSaCrypto")
            .field("suite", &suite)
            .field("next_iv", &self.next_iv)
            .finish_non_exhaustive()
    }
}

pub(crate) fn split_key(key_and_salt: &[u8]) -> Result<(LessSafeKey, [u8; GCM_SALT_LEN]), SkError> {
    let alg = match key_and_salt.len() {
        36 => &aead::AES_256_GCM,
        20 => &aead::AES_128_GCM,
        _ => return Err(SkError::Key),
    };
    let (key, salt) = key_and_salt.split_at(key_and_salt.len() - GCM_SALT_LEN);
    let key = UnboundKey::new(alg, key).map_err(|_| SkError::Key)?;
    let mut s = [0u8; GCM_SALT_LEN];
    s.copy_from_slice(salt);
    Ok((LessSafeKey::new(key), s))
}

pub(crate) fn nonce(salt: &[u8; GCM_SALT_LEN], iv: &[u8; IV_LEN]) -> Nonce {
    let mut n = [0u8; aead::NONCE_LEN];
    n[..GCM_SALT_LEN].copy_from_slice(salt);
    n[GCM_SALT_LEN..].copy_from_slice(iv);
    Nonce::assume_unique_for_key(n)
}

/// Writes the IKE header and the SK payload's generic header for a payload of
/// `sk_len` bytes, refusing a message over the size limit.
fn sk_headers(header: &Header, first_inner: u8, sk_len: usize) -> Result<Vec<u8>, SkError> {
    let total = HEADER_LEN + sk_len;
    if total > wire::MAX_MESSAGE_LEN {
        return Err(WireError::TooLarge(total).into());
    }
    let mut out = Vec::with_capacity(total);
    header.encode_into(payload_type::SK, total, &mut out);
    out.push(first_inner);
    out.push(0);
    out.extend_from_slice(&(sk_len as u16).to_be_bytes());
    Ok(out)
}

impl IkeSaCrypto {
    /// AES-GCM keys for our side: `outbound` is the key and salt we encrypt with (`SK_ei`
    /// for the initiator), `inbound` the one we decrypt with (`SK_er`).
    pub(crate) fn new(outbound: &[u8], inbound: &[u8]) -> Result<Self, SkError> {
        if outbound.len() != inbound.len() {
            return Err(SkError::Key);
        }
        let (seal_key, seal_salt) = split_key(outbound)?;
        let (open_key, open_salt) = split_key(inbound)?;
        Ok(Self {
            protection: Protection::Gcm(Box::new(GcmKeys {
                seal_key,
                seal_salt,
                open_key,
                open_salt,
            })),
            next_iv: 0,
        })
    }

    /// Keys for `cipher`: `(encryption, integrity)` we seal with, then the pair we open
    /// with. The integrity keys are empty for AES-GCM.
    pub(crate) fn for_cipher(
        cipher: Cipher,
        outbound: (&[u8], &[u8]),
        inbound: (&[u8], &[u8]),
    ) -> Result<Self, SkError> {
        match cipher {
            Cipher::Gcm { .. } => Self::new(outbound.0, inbound.0),
            Cipher::Cbc { integ, .. } => Ok(Self {
                protection: Protection::Cbc(Box::new(CbcKeys {
                    seal: CbcHmac::new(integ, outbound.0, outbound.1).map_err(|_| SkError::Key)?,
                    open: CbcHmac::new(integ, inbound.0, inbound.1).map_err(|_| SkError::Key)?,
                })),
                next_iv: 0,
            }),
        }
    }

    /// Encodes `inner` and returns the complete message: `header`, then one SK payload
    /// holding the encrypted payloads. With AES-GCM, uses and advances the IV counter.
    pub(crate) fn seal(&mut self, header: &Header, inner: &[Payload]) -> Result<Vec<u8>, SkError> {
        let (first_inner, mut plaintext) = wire::encode_payloads(inner);
        match &self.protection {
            Protection::Gcm(keys) => {
                // Refuse before the counter would wrap: the last value is never used, so
                // the increment below cannot overflow.
                if self.next_iv == u64::MAX {
                    return Err(SkError::IvExhausted);
                }
                // AES-GCM needs no block padding; the Pad Length octet is always present.
                plaintext.push(0);
                let sk_len = GENERIC_HEADER_LEN + IV_LEN + plaintext.len() + ICV_LEN;
                let mut out = sk_headers(header, first_inner, sk_len)?;
                let iv = self.next_iv.to_be_bytes();
                let tag = keys
                    .seal_key
                    .seal_in_place_separate_tag(
                        nonce(&keys.seal_salt, &iv),
                        Aad::from(&out[..]),
                        &mut plaintext,
                    )
                    .map_err(|_| SkError::Key)?;
                self.next_iv += 1;
                out.extend_from_slice(&iv);
                out.extend_from_slice(&plaintext);
                out.extend_from_slice(tag.as_ref());
                debug_assert_eq!(out.len(), HEADER_LEN + sk_len);
                Ok(out)
            }
            Protection::Cbc(keys) => {
                let seal = &keys.seal;
                // Padding to the block size; the pad bytes may be anything (RFC 7296 §3.14).
                let pad = (BLOCK_LEN - (plaintext.len() + 1) % BLOCK_LEN) % BLOCK_LEN;
                plaintext.resize(plaintext.len() + pad, 0);
                plaintext.push(pad as u8);
                let sk_len = GENERIC_HEADER_LEN + BLOCK_LEN + plaintext.len() + seal.tag_len();
                let mut out = sk_headers(header, first_inner, sk_len)?;
                let iv = CbcHmac::iv(&SystemRandom::new()).map_err(|_| SkError::Key)?;
                seal.encrypt(&iv, &mut plaintext)
                    .map_err(|_| SkError::Padding)?;
                out.extend_from_slice(&iv);
                out.extend_from_slice(&plaintext);
                seal.append_tag(&mut out);
                debug_assert_eq!(out.len(), HEADER_LEN + sk_len);
                Ok(out)
            }
        }
    }

    /// Verifies and decrypts a message that consists of one SK payload; returns the header
    /// and the inner payloads. A message that fails changes nothing.
    pub(crate) fn open(&self, msg: &[u8]) -> Result<(Header, Vec<Payload>), SkError> {
        let (header, first) = Header::decode(msg)?;
        if first != payload_type::SK {
            return Err(SkError::NotSk);
        }
        let sk = msg.get(HEADER_LEN..).ok_or(WireError::Truncated)?;
        let mut r = wire::Reader(sk);
        let first_inner = r.u8()?;
        r.u8()?;
        let sk_len = r.u16()? as usize;
        // The SK payload must be the only payload: it runs to the end of the message.
        if sk_len != sk.len() {
            return Err(SkError::NotSk);
        }
        let body = r.0;
        let mut plaintext = match &self.protection {
            Protection::Gcm(keys) => {
                if body.len() < IV_LEN + 1 + ICV_LEN {
                    return Err(WireError::Truncated.into());
                }
                let aad = &msg[..HEADER_LEN + GENERIC_HEADER_LEN];
                let mut iv = [0u8; IV_LEN];
                iv.copy_from_slice(&body[..IV_LEN]);
                let mut in_out = body[IV_LEN..].to_vec();
                let len = keys
                    .open_key
                    .open_in_place(nonce(&keys.open_salt, &iv), Aad::from(aad), &mut in_out)
                    .map_err(|_| SkError::Authentication)?
                    .len();
                in_out.truncate(len);
                in_out
            }
            Protection::Cbc(keys) => {
                let open = &keys.open;
                let tag_len = open.tag_len();
                if body.len() < BLOCK_LEN + BLOCK_LEN + tag_len {
                    return Err(WireError::Truncated.into());
                }
                let (signed, tag) = msg.split_at(msg.len() - tag_len);
                if !open.verify(signed, tag) {
                    return Err(SkError::Authentication);
                }
                let iv: [u8; BLOCK_LEN] = body[..BLOCK_LEN].try_into().expect("16 bytes");
                let mut ciphertext = body[BLOCK_LEN..body.len() - tag_len].to_vec();
                // Authentic but not whole blocks: the peer's encoder is broken.
                open.decrypt(&iv, &mut ciphertext)
                    .map_err(|_| SkError::Padding)?;
                ciphertext
            }
        };
        let pad_len = usize::from(plaintext.pop().ok_or(SkError::Padding)?);
        let inner_len = plaintext
            .len()
            .checked_sub(pad_len)
            .ok_or(SkError::Padding)?;
        let payloads = wire::decode_payloads(first_inner, &plaintext[..inner_len])?;
        Ok((header, payloads))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Notify, exchange, flags, notify};

    const KEY_I: [u8; 36] = [0x11; 36];
    const KEY_R: [u8; 36] = [0x22; 36];

    fn pair() -> (IkeSaCrypto, IkeSaCrypto) {
        (
            IkeSaCrypto::new(&KEY_I, &KEY_R).unwrap(),
            IkeSaCrypto::new(&KEY_R, &KEY_I).unwrap(),
        )
    }

    fn header(message_id: u32) -> Header {
        Header {
            spi_i: [1; 8],
            spi_r: [2; 8],
            exchange: exchange::INFORMATIONAL,
            flags: flags::INITIATOR,
            message_id,
        }
    }

    fn inner() -> Vec<Payload> {
        vec![
            Payload::Notify(Notify::new(notify::INITIAL_CONTACT, vec![])),
            Payload::Vendor(b"v".to_vec()),
        ]
    }

    #[test]
    fn seal_then_open_round_trips_both_key_sizes() {
        for len in [36usize, 20] {
            let (a, b) = (vec![7u8; len], vec![9u8; len]);
            let mut ours = IkeSaCrypto::new(&a, &b).unwrap();
            let peer = IkeSaCrypto::new(&b, &a).unwrap();
            let msg = ours.seal(&header(4), &inner()).unwrap();
            assert_eq!(msg[16], payload_type::SK);
            let (h, payloads) = peer.open(&msg).unwrap();
            assert_eq!(h, header(4));
            assert_eq!(payloads, inner());
            assert!(
                ours.open(&msg).is_err(),
                "a message is not readable with the other direction's key"
            );
        }
        assert_eq!(
            IkeSaCrypto::new(&[0; 36], &[0; 20]).unwrap_err(),
            SkError::Key
        );
        assert_eq!(
            IkeSaCrypto::new(&[0; 24], &[0; 24]).unwrap_err(),
            SkError::Key
        );
    }

    #[test]
    fn iv_is_a_counter_independent_of_message_ids() {
        let (mut ours, peer) = pair();
        let mut ivs = Vec::new();
        // Message ids repeat and go backwards (retransmits, responses); the IV never does.
        for id in [0u32, 0, 5, 1, 1, u32::MAX, 0] {
            let msg = ours.seal(&header(id), &inner()).unwrap();
            ivs.push(u64::from_be_bytes(msg[32..40].try_into().unwrap()));
            assert!(peer.open(&msg).is_ok());
        }
        assert_eq!(ivs, (0..7).collect::<Vec<u64>>());
    }

    #[test]
    fn refuses_to_seal_before_the_counter_wraps() {
        let (mut ours, peer) = pair();
        ours.next_iv = u64::MAX - 1;
        let last = ours.seal(&header(1), &inner()).unwrap();
        assert!(peer.open(&last).is_ok());
        assert_eq!(ours.seal(&header(2), &inner()), Err(SkError::IvExhausted));
        assert_eq!(
            ours.seal(&header(2), &inner()),
            Err(SkError::IvExhausted),
            "stays exhausted"
        );
    }

    #[test]
    fn tampering_anywhere_fails_authentication() {
        let (mut ours, peer) = pair();
        let msg = ours.seal(&header(9), &inner()).unwrap();
        // Every byte of header, SK generic header (the AAD), IV, ciphertext and ICV, except
        // the length fields whose change is caught by framing first.
        for i in 0..msg.len() {
            let mut m = msg.clone();
            m[i] ^= 0x01;
            assert!(peer.open(&m).is_err(), "byte {i} flipped and accepted");
        }
        let mut wrong_aad = msg.clone();
        wrong_aad[19] ^= flags::RESPONSE;
        assert_eq!(peer.open(&wrong_aad), Err(SkError::Authentication));
        let mut wrong_icv = msg.clone();
        *wrong_icv.last_mut().unwrap() ^= 0x80;
        assert_eq!(peer.open(&wrong_icv), Err(SkError::Authentication));
    }

    #[test]
    fn framing_and_padding_are_checked() {
        let (mut ours, peer) = pair();
        // A plaintext message is not an SK message.
        let plain = wire::encode_message(&header(1), &inner());
        assert_eq!(peer.open(&plain), Err(SkError::NotSk));
        // A payload after the SK payload (length no longer covers the message).
        let mut trailing = ours.seal(&header(1), &inner()).unwrap();
        trailing.extend_from_slice(&[0, 0, 0, 4]);
        let total = trailing.len() as u32;
        trailing[24..28].copy_from_slice(&total.to_be_bytes());
        assert_eq!(peer.open(&trailing), Err(SkError::NotSk));
        // Too short to hold IV, pad length and ICV.
        let empty_sk = wire::encode_message(
            &header(1),
            &[Payload::Sk {
                first_inner: 0,
                body: vec![0; 20],
            }],
        );
        assert_eq!(
            peer.open(&empty_sk),
            Err(SkError::Wire(WireError::Truncated))
        );

        // A pad length longer than the plaintext, sealed by a correct peer key.
        let sealer = IkeSaCrypto::new(&KEY_I, &KEY_R).unwrap();
        let mut msg = Vec::new();
        let h = header(3);
        let body_plain = vec![200u8]; // pad length 200, nothing before it
        let sk_len = GENERIC_HEADER_LEN + IV_LEN + body_plain.len() + ICV_LEN;
        h.encode_into(payload_type::SK, HEADER_LEN + sk_len, &mut msg);
        msg.extend_from_slice(&[0, 0]);
        msg.extend_from_slice(&(sk_len as u16).to_be_bytes());
        let iv = [0u8; IV_LEN];
        let mut ct = body_plain.clone();
        let Protection::Gcm(keys) = &sealer.protection else {
            panic!("AES-GCM keys")
        };
        let tag = keys
            .seal_key
            .seal_in_place_separate_tag(nonce(&keys.seal_salt, &iv), Aad::from(&msg[..]), &mut ct)
            .unwrap();
        msg.extend_from_slice(&iv);
        msg.extend_from_slice(&ct);
        msg.extend_from_slice(tag.as_ref());
        assert_eq!(peer.open(&msg), Err(SkError::Padding));
    }

    #[test]
    fn debug_shows_no_keys() {
        let (ours, _) = pair();
        let text = format!("{ours:?}");
        assert!(text.contains("next_iv: 0"));
        assert!(!text.contains("17") && !text.contains("0x11"), "{text}");
    }

    fn cbc_pair(integ: crate::cbc_hmac::Integ, key_len: usize) -> (IkeSaCrypto, IkeSaCrypto) {
        let cipher = Cipher::Cbc { key_len, integ };
        let (ei, er) = (vec![0x31; key_len], vec![0x32; key_len]);
        let (ai, ar) = (vec![0x41; integ.key_len()], vec![0x42; integ.key_len()]);
        (
            IkeSaCrypto::for_cipher(cipher, (&ei, &ai), (&er, &ar)).unwrap(),
            IkeSaCrypto::for_cipher(cipher, (&er, &ar), (&ei, &ai)).unwrap(),
        )
    }

    #[test]
    fn cbc_seals_encrypt_then_mac_and_opens() {
        use crate::cbc_hmac::Integ;
        for integ in Integ::ALL {
            for key_len in [16, 32] {
                let (mut ours, peer) = cbc_pair(integ, key_len);
                let a = ours.seal(&header(4), &inner()).unwrap();
                let b = ours.seal(&header(4), &inner()).unwrap();
                // Random IVs: the same message never encrypts the same way.
                assert_ne!(a[32..48], b[32..48]);
                let body = a.len() - HEADER_LEN - GENERIC_HEADER_LEN - BLOCK_LEN - integ.tag_len();
                assert_eq!(body % BLOCK_LEN, 0);
                let (h, payloads) = peer.open(&a).unwrap();
                assert_eq!((h, payloads), (header(4), inner()));
                assert!(ours.open(&a).is_err(), "wrong direction");
                // Every byte, header included, is covered by the ICV.
                for i in 0..a.len() {
                    let mut m = a.clone();
                    m[i] ^= 0x01;
                    assert!(peer.open(&m).is_err(), "byte {i} flipped and accepted");
                }
                let mut wrong_icv = a.clone();
                *wrong_icv.last_mut().unwrap() ^= 0x80;
                assert_eq!(peer.open(&wrong_icv), Err(SkError::Authentication));
            }
        }
        assert!(format!("{:?}", cbc_pair(Integ::Sha256, 16).0).contains("aes-cbc-hmac"));
    }

    #[test]
    fn cbc_keys_of_the_wrong_size_are_refused() {
        let cipher = Cipher::Cbc {
            key_len: 32,
            integ: crate::cbc_hmac::Integ::Sha512,
        };
        let r = IkeSaCrypto::for_cipher(cipher, (&[0; 32], &[0; 32]), (&[0; 32], &[0; 64]));
        assert_eq!(r.unwrap_err(), SkError::Key);
    }
}

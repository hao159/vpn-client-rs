//! WireGuard key newtypes.
//!
//! Private and preshared keys live in a [`secrecy::SecretBox`] that is zeroized on
//! drop and never printed. Zeroization is partial: boringtun keeps its own copies of
//! the keys handed to it, and the preshared key is passed to it as a plain array.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use secrecy::{ExposeSecret, SecretBox};
use zeroize::{Zeroize, Zeroizing};

/// Error returned when a key cannot be parsed.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The input is not standard base64 of exactly 32 bytes.
    #[error("key must be 32 bytes of standard base64")]
    Invalid,
}

/// Decodes standard base64 into a boxed secret of exactly 32 bytes.
fn decode_secret(s: &str) -> Result<SecretBox<[u8; 32]>, KeyError> {
    let decoded = Zeroizing::new(STANDARD.decode(s).map_err(|_| KeyError::Invalid)?);
    if decoded.len() != 32 {
        return Err(KeyError::Invalid);
    }
    Ok(SecretBox::init_with_mut(|k: &mut [u8; 32]| {
        k.copy_from_slice(&decoded)
    }))
}

/// Fills a boxed secret with 32 bytes from the OS RNG.
fn random_secret() -> SecretBox<[u8; 32]> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS RNG unavailable");
    let secret = SecretBox::new(Box::new(b));
    b.zeroize();
    secret
}

/// A WireGuard static private key (Curve25519 scalar).
pub struct PrivateKey(SecretBox<[u8; 32]>);

impl PrivateKey {
    /// Parses a key from standard base64 encoding of 32 bytes.
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        decode_secret(s).map(Self)
    }

    /// Generates a new random key from the OS RNG.
    ///
    /// # Panics
    ///
    /// Panics when the OS RNG is unavailable.
    pub fn generate() -> Self {
        Self(random_secret())
    }

    /// Derives the matching public key.
    pub fn public_key(&self) -> PublicKey {
        let pk = boringtun::x25519::PublicKey::from(&self.to_static_secret());
        PublicKey(pk.to_bytes())
    }

    /// Copies the key into boringtun's secret type.
    pub(crate) fn to_static_secret(&self) -> boringtun::x25519::StaticSecret {
        boringtun::x25519::StaticSecret::from(*self.0.expose_secret())
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(<redacted>)")
    }
}

/// A WireGuard static public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    /// Parses a key from standard base64 encoding of 32 bytes.
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        let decoded = STANDARD.decode(s).map_err(|_| KeyError::Invalid)?;
        let bytes: [u8; 32] = decoded.try_into().map_err(|_| KeyError::Invalid)?;
        Ok(Self(bytes))
    }

    /// Encodes the key as standard base64.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }

    /// Raw key bytes.
    pub(crate) fn as_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_base64())
    }
}

/// A WireGuard preshared key (optional symmetric key mixed into the handshake).
pub struct PresharedKey(SecretBox<[u8; 32]>);

impl PresharedKey {
    /// Parses a key from standard base64 encoding of 32 bytes.
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        decode_secret(s).map(Self)
    }

    /// Generates a new random key from the OS RNG.
    ///
    /// # Panics
    ///
    /// Panics when the OS RNG is unavailable.
    pub fn generate() -> Self {
        Self(random_secret())
    }

    /// Copies the key bytes for boringtun.
    pub(crate) fn psk_bytes(&self) -> [u8; 32] {
        *self.0.expose_secret()
    }
}

impl fmt::Debug for PresharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresharedKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_base64_round_trip() {
        let pk = PrivateKey::generate().public_key();
        assert_eq!(PublicKey::from_base64(&pk.to_base64()).unwrap(), pk);
    }

    #[test]
    fn rejects_31_bytes() {
        let s = STANDARD.encode([0u8; 31]);
        assert!(matches!(
            PrivateKey::from_base64(&s),
            Err(KeyError::Invalid)
        ));
        assert!(matches!(PublicKey::from_base64(&s), Err(KeyError::Invalid)));
        assert!(matches!(
            PresharedKey::from_base64(&s),
            Err(KeyError::Invalid)
        ));
    }

    #[test]
    fn rejects_non_base64() {
        assert!(matches!(
            PrivateKey::from_base64("not base64!"),
            Err(KeyError::Invalid)
        ));
        assert!(matches!(
            PublicKey::from_base64("not base64!"),
            Err(KeyError::Invalid)
        ));
    }

    #[test]
    fn private_key_debug_redacted() {
        let k = PrivateKey::generate();
        assert_eq!(format!("{:?}", k), "PrivateKey(<redacted>)");
    }

    #[test]
    fn fixed_bytes_key_is_deterministic() {
        let seven = STANDARD.encode([7u8; 32]);
        let eight = STANDARD.encode([8u8; 32]);
        let a = PrivateKey::from_base64(&seven).unwrap().public_key();
        let b = PrivateKey::from_base64(&seven).unwrap().public_key();
        let c = PrivateKey::from_base64(&eight).unwrap().public_key();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}

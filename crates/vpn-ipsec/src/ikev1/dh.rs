//! The Diffie-Hellman groups of the IKEv1 offer: the ECP groups of RFC 5903 through ring,
//! and the 2048-bit MODP group of RFC 3526, the strongest one many older gateways have.
//! The 1024- and 1536-bit groups are not offered.

use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Odd, U512, U2048};
use ring::rand::SecureRandom;
use zeroize::Zeroizing;

use crate::keys::{DhGroup, KeyError, KeyShare, Secret};

/// RFC 3526 §3: 2^2048 - 2^1984 - 1 + 2^64 * ([2^1918 pi] + 124476), a safe prime.
const PRIME: &str = "\
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\
4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05\
98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB\
9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\
E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\
3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";
const MODP_LEN: usize = 256;

/// A group of the offer, in our order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Group {
    Ecp256,
    Ecp384,
    Modp2048,
}

impl Group {
    pub(super) const ALL: [Self; 3] = [Self::Ecp256, Self::Ecp384, Self::Modp2048];

    pub(super) fn id(self) -> u16 {
        match self {
            Self::Ecp256 => DhGroup::Ecp256.id(),
            Self::Ecp384 => DhGroup::Ecp384.id(),
            Self::Modp2048 => 14,
        }
    }
}

/// Our ephemeral key in one group.
pub(super) enum Share {
    Ecp(KeyShare),
    Modp {
        // Over twice the group's 112-bit strength, which a safe prime makes enough
        // (RFC 3526 §8).
        secret: Zeroizing<U512>,
        public: Vec<u8>,
    },
}

fn field() -> FixedMontyParams<{ U2048::LIMBS }> {
    let prime = Odd::new(U2048::from_be_hex(PRIME)).expect("the prime is odd");
    FixedMontyParams::new_vartime(prime)
}

impl Share {
    pub(super) fn generate(group: Group, rng: &dyn SecureRandom) -> Result<Self, KeyError> {
        let ecp = |g| KeyShare::generate(g, rng).map(Self::Ecp);
        match group {
            Group::Ecp256 => ecp(DhGroup::Ecp256),
            Group::Ecp384 => ecp(DhGroup::Ecp384),
            Group::Modp2048 => {
                let mut bytes = Zeroizing::new([0; U512::BYTES]);
                rng.fill(&mut *bytes).map_err(|_| KeyError::Rng)?;
                let secret = Zeroizing::new(U512::from_be_slice(&*bytes));
                let public = FixedMontyForm::new(&U2048::from_u8(2), &field())
                    .pow(&secret)
                    .retrieve();
                Ok(Self::Modp {
                    secret,
                    public: public.to_be_bytes().as_ref().to_vec(),
                })
            }
        }
    }

    pub(super) fn public_value(&self) -> &[u8] {
        match self {
            Self::Ecp(share) => share.public_value(),
            Self::Modp { public, .. } => public,
        }
    }

    /// The shared secret with the gateway's public value, at its full length.
    pub(super) fn agree(self, peer: &[u8]) -> Result<Secret, KeyError> {
        match self {
            Self::Ecp(share) => share.agree(peer),
            Self::Modp { secret, .. } => {
                if peer.len() != MODP_LEN {
                    return Err(KeyError::InvalidPublicValue);
                }
                let peer = U2048::from_be_slice(peer);
                let prime = U2048::from_be_hex(PRIME);
                // 0, 1 and p - 1 lie in the only small subgroups of a safe prime.
                if peer <= U2048::ONE || peer >= prime.wrapping_sub(&U2048::ONE) {
                    return Err(KeyError::InvalidPublicValue);
                }
                let shared = FixedMontyForm::new(&peer, &field()).pow(&secret);
                let shared = Zeroizing::new(shared.retrieve());
                Ok(Zeroizing::new(shared.to_be_bytes().as_ref().to_vec()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;

    use super::*;

    #[test]
    fn both_sides_agree_in_every_group() {
        let rng = SystemRandom::new();
        for group in Group::ALL {
            let (a, b) = (
                Share::generate(group, &rng).unwrap(),
                Share::generate(group, &rng).unwrap(),
            );
            let (pa, pb) = (a.public_value().to_vec(), b.public_value().to_vec());
            assert_ne!(pa, pb);
            assert_eq!(a.agree(&pb).unwrap(), b.agree(&pa).unwrap(), "{group:?}");
        }
    }

    #[test]
    fn degenerate_modp_values_are_refused() {
        let prime = U2048::from_be_hex(PRIME);
        for bad in [
            U2048::ZERO,
            U2048::ONE,
            prime.wrapping_sub(&U2048::ONE),
            prime,
            prime.wrapping_add(&U2048::ONE),
        ] {
            let share = Share::generate(Group::Modp2048, &SystemRandom::new()).unwrap();
            let bytes = bad.to_be_bytes();
            assert_eq!(
                share.agree(bytes.as_ref()),
                Err(KeyError::InvalidPublicValue)
            );
        }
        let share = Share::generate(Group::Modp2048, &SystemRandom::new()).unwrap();
        assert!(share.agree(&[2; 255]).is_err());
    }
}

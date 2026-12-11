//! IKEv2 key material (RFC 7296 §2.13, §2.14, §2.17, §2.18): the PRF and prf+, ECDH key
//! shares (RFC 5903, RFC 8031), SKEYSEED for a new and for a rekeyed IKE SA, the seven
//! `SK_*` values and child SA keys.
//!
//! Key direction belongs to the exchange that created the keys: the `_i` keys protect
//! what that exchange's initiator sends. [`Role`] says which side we were.
//!
//! With AES-GCM there are no integrity keys: `SK_ai`, `SK_ar` and the child integrity
//! keys are empty, and each encryption key carries its 4-byte salt (RFC 5282 §7.1). The
//! AES-CBC suites of `fortigate_compat` add HMAC keys and have no salt. Secret values
//! live in [`Zeroizing`] buffers and no `Debug` output shows them.

use std::fmt;

use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
use ring::hmac;
use ring::rand::SecureRandom;
use zeroize::Zeroizing;

use crate::proposal::Cipher;

/// Bytes of salt appended to each AES-GCM key (RFC 5282 §7.1).
pub(crate) const GCM_SALT_LEN: usize = 4;
/// Most output prf+ can produce: 255 iterations of the PRF (RFC 7296 §2.13).
const PRF_PLUS_MAX_ROUNDS: usize = 255;

/// A secret byte string, wiped on drop.
pub(crate) type Secret = Zeroizing<Vec<u8>>;

/// Our side in the exchange that created a set of keys (RFC 7296 §2.2): the initiator
/// seals with the `_i` keys, the responder with the `_r` keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// We sent the request: our `IKE_SA_INIT`/`IKE_AUTH`, or a rekey we started.
    Initiator,
    /// The gateway sent the request, as in a rekey it started.
    Responder,
}

/// Why a key operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum KeyError {
    /// The system random generator failed.
    #[error("random generator failed")]
    Rng,
    /// The peer's KE public value has the wrong length or is not a valid point.
    #[error("invalid KE public value")]
    InvalidPublicValue,
    /// More prf+ output was requested than RFC 7296 allows.
    #[error("prf+ output of {0} bytes is too long")]
    PrfPlusTooLong(usize),
}

/// A negotiated pseudorandom function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Prf {
    /// `PRF_HMAC_SHA2_256` (transform id 5).
    HmacSha256,
    /// `PRF_HMAC_SHA2_384` (transform id 6).
    HmacSha384,
    /// `PRF_HMAC_SHA2_512` (transform id 7).
    HmacSha512,
}

impl Prf {
    /// IANA transform id.
    pub(crate) const fn transform_id(self) -> u16 {
        match self {
            Prf::HmacSha256 => 5,
            Prf::HmacSha384 => 6,
            Prf::HmacSha512 => 7,
        }
    }

    /// The PRF for an IANA transform id.
    pub(crate) fn from_transform_id(id: u16) -> Option<Self> {
        match id {
            5 => Some(Prf::HmacSha256),
            6 => Some(Prf::HmacSha384),
            7 => Some(Prf::HmacSha512),
            _ => None,
        }
    }

    /// Output length, which is also the length of `SK_d`, `SK_pi` and `SK_pr`.
    pub(crate) const fn output_len(self) -> usize {
        match self {
            Prf::HmacSha256 => 32,
            Prf::HmacSha384 => 48,
            Prf::HmacSha512 => 64,
        }
    }

    fn algorithm(self) -> hmac::Algorithm {
        match self {
            Prf::HmacSha256 => hmac::HMAC_SHA256,
            Prf::HmacSha384 => hmac::HMAC_SHA384,
            Prf::HmacSha512 => hmac::HMAC_SHA512,
        }
    }

    /// `prf(key, data)`.
    pub(crate) fn prf(self, key: &[u8], data: &[u8]) -> Secret {
        let tag = hmac::sign(&hmac::Key::new(self.algorithm(), key), data);
        Zeroizing::new(tag.as_ref().to_vec())
    }

    /// `prf+(key, seed)` truncated to `len` bytes: `T1 = prf(K, S | 0x01)`,
    /// `Tn = prf(K, Tn-1 | S | n)`.
    pub(crate) fn prf_plus(self, key: &[u8], seed: &[u8], len: usize) -> Result<Secret, KeyError> {
        if len > PRF_PLUS_MAX_ROUNDS * self.output_len() {
            return Err(KeyError::PrfPlusTooLong(len));
        }
        let key = hmac::Key::new(self.algorithm(), key);
        let mut out = Zeroizing::new(Vec::with_capacity(len + self.output_len()));
        let mut prev: Option<hmac::Tag> = None;
        let mut counter = 1u8;
        while out.len() < len {
            let mut ctx = hmac::Context::with_key(&key);
            if let Some(t) = &prev {
                ctx.update(t.as_ref());
            }
            ctx.update(seed);
            ctx.update(&[counter]);
            let t = ctx.sign();
            out.extend_from_slice(t.as_ref());
            prev = Some(t);
            counter = counter.wrapping_add(1);
        }
        out.truncate(len);
        Ok(out)
    }
}

/// A key exchange method this client supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DhGroup {
    /// 256-bit random ECP group (19).
    Ecp256,
    /// 384-bit random ECP group (20).
    Ecp384,
    /// Curve25519 (31).
    Curve25519,
}

impl DhGroup {
    /// IANA group number.
    pub(crate) const fn id(self) -> u16 {
        match self {
            DhGroup::Ecp256 => 19,
            DhGroup::Ecp384 => 20,
            DhGroup::Curve25519 => 31,
        }
    }

    /// The group for an IANA number.
    pub(crate) fn from_id(id: u16) -> Option<Self> {
        match id {
            19 => Some(DhGroup::Ecp256),
            20 => Some(DhGroup::Ecp384),
            31 => Some(DhGroup::Curve25519),
            _ => None,
        }
    }

    /// Length of the KE payload's public value: `X | Y` for ECP (RFC 5903 §7), the
    /// u-coordinate for Curve25519 (RFC 8031 §2).
    pub(crate) const fn public_len(self) -> usize {
        match self {
            DhGroup::Ecp256 => 64,
            DhGroup::Ecp384 => 96,
            DhGroup::Curve25519 => 32,
        }
    }

    fn algorithm(self) -> &'static agreement::Algorithm {
        match self {
            DhGroup::Ecp256 => &agreement::ECDH_P256,
            DhGroup::Ecp384 => &agreement::ECDH_P384,
            DhGroup::Curve25519 => &agreement::X25519,
        }
    }

    fn is_ecp(self) -> bool {
        !matches!(self, DhGroup::Curve25519)
    }
}

/// Our ephemeral key share for one `IKE_SA_INIT` attempt.
pub(crate) struct KeyShare {
    group: DhGroup,
    private: EphemeralPrivateKey,
    public: Vec<u8>,
}

impl fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyShare")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl KeyShare {
    /// Generates a fresh key share.
    pub(crate) fn generate(group: DhGroup, rng: &dyn SecureRandom) -> Result<Self, KeyError> {
        let private =
            EphemeralPrivateKey::generate(group.algorithm(), rng).map_err(|_| KeyError::Rng)?;
        let public = private.compute_public_key().map_err(|_| KeyError::Rng)?;
        let public = public.as_ref();
        // ring encodes ECP points uncompressed with a leading 0x04; IKEv2 sends X | Y.
        let public = if group.is_ecp() {
            public[1..].to_vec()
        } else {
            public.to_vec()
        };
        debug_assert_eq!(public.len(), group.public_len());
        Ok(Self {
            group,
            private,
            public,
        })
    }

    /// The group.
    pub(crate) fn group(&self) -> DhGroup {
        self.group
    }

    /// The public value for the KE payload.
    pub(crate) fn public_value(&self) -> &[u8] {
        &self.public
    }

    /// Computes the shared secret `g^ir` from the peer's KE public value: the x coordinate
    /// for ECP (RFC 5903 §9), the X25519 output for Curve25519. Consumes the share.
    pub(crate) fn agree(self, peer_public: &[u8]) -> Result<Secret, KeyError> {
        if peer_public.len() != self.group.public_len() {
            return Err(KeyError::InvalidPublicValue);
        }
        let mut encoded = Vec::with_capacity(peer_public.len() + 1);
        if self.group.is_ecp() {
            encoded.push(0x04);
        }
        encoded.extend_from_slice(peer_public);
        let peer = UnparsedPublicKey::new(self.group.algorithm(), encoded);
        agreement::agree_ephemeral(self.private, &peer, |secret| {
            Zeroizing::new(secret.to_vec())
        })
        .map_err(|_| KeyError::InvalidPublicValue)
    }
}

/// `SKEYSEED = prf(Ni | Nr, g^ir)`. The negotiated PRFs are all HMAC, which takes the
/// whole nonce concatenation as its key.
pub(crate) fn skeyseed(prf: Prf, ni: &[u8], nr: &[u8], shared: &[u8]) -> Secret {
    let mut nonces = Zeroizing::new(Vec::with_capacity(ni.len() + nr.len()));
    nonces.extend_from_slice(ni);
    nonces.extend_from_slice(nr);
    prf.prf(&nonces, shared)
}

/// SKEYSEED of an IKE SA that rekeys another: `prf(SK_d(old), g^ir(new) | Ni | Nr)`
/// (RFC 7296 §2.18). `prf` is the old IKE SA's PRF. strongSwan also uses the old PRF for
/// the `prf+` that follows (`keymat_v2.c:361-383`), where the RFC names the new one; a
/// rekey keeps the PRF unchanged, so the two agree.
pub(crate) fn rekey_skeyseed(
    prf: Prf,
    old_sk_d: &[u8],
    shared: &[u8],
    ni: &[u8],
    nr: &[u8],
) -> Secret {
    let mut data = Zeroizing::new(Vec::with_capacity(shared.len() + ni.len() + nr.len()));
    data.extend_from_slice(shared);
    data.extend_from_slice(ni);
    data.extend_from_slice(nr);
    prf.prf(old_sk_d, &data)
}

/// The IKE SA keys.
pub(crate) struct IkeKeys {
    /// `SK_d`: seeds child SA keys.
    pub(crate) sk_d: Secret,
    /// `SK_ai`: initiator-to-responder integrity key; empty for AES-GCM.
    pub(crate) sk_ai: Secret,
    /// `SK_ar`: responder-to-initiator integrity key; empty for AES-GCM.
    pub(crate) sk_ar: Secret,
    /// `SK_ei`: initiator-to-responder encryption key (and AES-GCM salt).
    pub(crate) sk_ei: Secret,
    /// `SK_er`: responder-to-initiator encryption key (and AES-GCM salt).
    pub(crate) sk_er: Secret,
    /// `SK_pi`: authenticates the initiator's identity in AUTH.
    pub(crate) sk_pi: Secret,
    /// `SK_pr`: authenticates the responder's identity in AUTH.
    pub(crate) sk_pr: Secret,
}

impl fmt::Debug for IkeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IkeKeys { .. }")
    }
}

/// Derives `{SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr} =
/// prf+(SKEYSEED, Ni | Nr | SPIi | SPIr)` sized for `cipher` (`SK_ai` and `SK_ar` are
/// empty for AES-GCM).
pub(crate) fn derive_ike_keys(
    prf: Prf,
    cipher: Cipher,
    skeyseed: &[u8],
    ni: &[u8],
    nr: &[u8],
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
) -> Result<IkeKeys, KeyError> {
    let mut seed = Vec::with_capacity(ni.len() + nr.len() + 16);
    seed.extend_from_slice(ni);
    seed.extend_from_slice(nr);
    seed.extend_from_slice(spi_i);
    seed.extend_from_slice(spi_r);
    let d = prf.output_len();
    let a = cipher.integ_len();
    let e = cipher.encr_len();
    let stream = prf.prf_plus(skeyseed, &seed, d + 2 * a + 2 * e + 2 * d)?;
    let mut parts = [d, a, a, e, e, d, d].into_iter().scan(0usize, |at, len| {
        let part = Zeroizing::new(stream[*at..*at + len].to_vec());
        *at += len;
        Some(part)
    });
    let mut next = || parts.next().expect("seven parts");
    Ok(IkeKeys {
        sk_d: next(),
        sk_ai: next(),
        sk_ar: next(),
        sk_ei: next(),
        sk_er: next(),
        sk_pi: next(),
        sk_pr: next(),
    })
}

/// The keys of one child SA per direction: the encryption key (and AES-GCM salt), and
/// the integrity key, empty for AES-GCM. "Initiator" is the initiator of the exchange that
/// created the child SA.
pub(crate) struct ChildKeys {
    /// Initiator-to-responder encryption key.
    pub(crate) encr_i: Secret,
    /// Initiator-to-responder integrity key.
    pub(crate) integ_i: Secret,
    /// Responder-to-initiator encryption key.
    pub(crate) encr_r: Secret,
    /// Responder-to-initiator integrity key.
    pub(crate) integ_r: Secret,
}

impl ChildKeys {
    /// The `(encryption, integrity)` keys we seal with in `role`.
    pub(crate) fn outbound(&self, role: Role) -> (&[u8], &[u8]) {
        match role {
            Role::Initiator => (&self.encr_i, &self.integ_i),
            Role::Responder => (&self.encr_r, &self.integ_r),
        }
    }

    /// The `(encryption, integrity)` keys we open with in `role`.
    pub(crate) fn inbound(&self, role: Role) -> (&[u8], &[u8]) {
        match role {
            Role::Initiator => (&self.encr_r, &self.integ_r),
            Role::Responder => (&self.encr_i, &self.integ_i),
        }
    }
}

impl fmt::Debug for ChildKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChildKeys { .. }")
    }
}

/// Derives child SA keys: `KEYMAT = prf+(SK_d, [g^ir] | Ni | Nr)`, with the shared secret
/// of a CREATE_CHILD_SA key exchange when there was one (PFS), initiator-to-responder keys
/// first, and in each direction the encryption key before the integrity key (RFC 7296
/// §2.17).
pub(crate) fn derive_child_keys(
    prf: Prf,
    cipher: Cipher,
    sk_d: &[u8],
    shared: Option<&[u8]>,
    ni: &[u8],
    nr: &[u8],
) -> Result<ChildKeys, KeyError> {
    let shared = shared.unwrap_or_default();
    let mut seed = Zeroizing::new(Vec::with_capacity(shared.len() + ni.len() + nr.len()));
    seed.extend_from_slice(shared);
    seed.extend_from_slice(ni);
    seed.extend_from_slice(nr);
    let e = cipher.encr_len();
    let a = cipher.integ_len();
    let keymat = prf.prf_plus(sk_d, &seed, 2 * (e + a))?;
    let part = |from: usize, len: usize| Zeroizing::new(keymat[from..from + len].to_vec());
    Ok(ChildKeys {
        encr_i: part(0, e),
        integ_i: part(e, a),
        encr_r: part(e + a, e),
        integ_r: part(2 * e + a, a),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Kat, hex};
    use crate::wire::{Payload, encode_payloads};
    use ring::rand::SystemRandom;

    #[test]
    fn prf_matches_rfc4231_test_case_2() {
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        let cases = [
            (
                Prf::HmacSha256,
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                Prf::HmacSha384,
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
            ),
            (
                Prf::HmacSha512,
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ),
        ];
        for (prf, expected) in cases {
            assert_eq!(*prf.prf(key, data), hex(expected), "{prf:?}");
            assert_eq!(prf.output_len(), expected.len() / 2);
        }
    }

    #[test]
    fn prf_plus_chains_and_truncates() {
        let prf = Prf::HmacSha256;
        let (k, s) = (b"key".as_slice(), b"seed".as_slice());
        let t1 = prf.prf(k, &[s, &[1]].concat());
        let t2 = prf.prf(k, &[t1.as_slice(), s, &[2]].concat());
        let t3 = prf.prf(k, &[t2.as_slice(), s, &[3]].concat());
        let expected = [t1.as_slice(), &t2, &t3].concat();
        assert_eq!(*prf.prf_plus(k, s, 96).unwrap(), expected);
        assert_eq!(*prf.prf_plus(k, s, 40).unwrap(), expected[..40]);
        assert!(prf.prf_plus(k, s, 255 * 32).is_ok());
        assert_eq!(
            prf.prf_plus(k, s, 255 * 32 + 1),
            Err(KeyError::PrfPlusTooLong(255 * 32 + 1))
        );
    }

    /// RFC 5903 §8.1 and §8.2: the KE payloads encode the public values as `X | Y`, and ring
    /// accepts them as points. ring cannot import a fixed private scalar, so the RFC's
    /// shared values are not reproducible here; the lab handshake covers ECDH end to end.
    #[test]
    fn ecp_ke_payloads_match_rfc5903() {
        let cases = [
            (
                DhGroup::Ecp256,
                "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C37725811805271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3",
                "0000004800130000",
            ),
            (
                DhGroup::Ecp384,
                "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6DE3AC808ACB4BDB4C88732AEE95F41AA9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38EEB9FCFF3C2C947DAE69B4C634573A81C",
                "0000006800140000",
            ),
        ];
        let rng = SystemRandom::new();
        for (group, gi, header) in cases {
            let gi = hex(gi);
            assert_eq!(gi.len(), group.public_len());
            let (_, encoded) = encode_payloads(&[Payload::Ke {
                group: group.id(),
                data: gi.clone(),
            }]);
            assert_eq!(
                encoded,
                [hex(header), gi.clone()].concat(),
                "{group:?} KE payload"
            );
            let ours = KeyShare::generate(group, &rng).unwrap();
            let secret = ours.agree(&gi).unwrap();
            assert_eq!(
                secret.len(),
                group.public_len() / 2,
                "the shared secret is the x coordinate"
            );
        }
    }

    #[test]
    fn key_shares_agree_in_both_directions() {
        let rng = SystemRandom::new();
        for group in [DhGroup::Ecp256, DhGroup::Ecp384, DhGroup::Curve25519] {
            let a = KeyShare::generate(group, &rng).unwrap();
            let b = KeyShare::generate(group, &rng).unwrap();
            assert_eq!(a.public_value().len(), group.public_len());
            assert_eq!(a.group(), group);
            let (pa, pb) = (a.public_value().to_vec(), b.public_value().to_vec());
            assert_ne!(pa, pb);
            let s1 = a.agree(&pb).unwrap();
            let s2 = b.agree(&pa).unwrap();
            assert_eq!(*s1, *s2, "{group:?}");
            assert!(!format!("{:?}", KeyShare::generate(group, &rng).unwrap()).contains("private"));
        }
    }

    #[test]
    fn invalid_peer_values_are_rejected() {
        let rng = SystemRandom::new();
        for group in [DhGroup::Ecp256, DhGroup::Ecp384, DhGroup::Curve25519] {
            let short = KeyShare::generate(group, &rng).unwrap();
            assert_eq!(
                short.agree(&vec![1; group.public_len() - 1]),
                Err(KeyError::InvalidPublicValue)
            );
            let prefixed = KeyShare::generate(group, &rng).unwrap();
            let mut with_prefix = vec![0x04];
            with_prefix.extend(KeyShare::generate(group, &rng).unwrap().public_value());
            assert_eq!(
                prefixed.agree(&with_prefix),
                Err(KeyError::InvalidPublicValue)
            );
        }
        // Not on the curve.
        let share = KeyShare::generate(DhGroup::Ecp256, &rng).unwrap();
        assert_eq!(share.agree(&[0x11; 64]), Err(KeyError::InvalidPublicValue));
    }

    /// The pinned strongSwan 6.0.1 capture (AES-256-GCM, PRF-HMAC-SHA2-256, ECP-256):
    /// the logged shared secret, nonces and SPIs reproduce SKEYSEED, every `SK_*` and both
    /// child keys byte for byte.
    #[test]
    fn strongswan_capture_reproduces_every_key() {
        let kat = Kat::load();
        let prf = Prf::HmacSha256;
        let seed = skeyseed(prf, kat.get("ni"), kat.get("nr"), kat.get("ke_secret"));
        assert_eq!(*seed, kat.get("skeyseed"), "SKEYSEED");

        let spi = |k| <[u8; 8]>::try_from(kat.get(k)).unwrap();
        let keys = derive_ike_keys(
            prf,
            Cipher::Gcm { key_len: 32 },
            &seed,
            kat.get("ni"),
            kat.get("nr"),
            &spi("spi_i"),
            &spi("spi_r"),
        )
        .unwrap();
        for (name, value) in [
            ("sk_d", &keys.sk_d),
            ("sk_ei", &keys.sk_ei),
            ("sk_er", &keys.sk_er),
            ("sk_pi", &keys.sk_pi),
            ("sk_pr", &keys.sk_pr),
        ] {
            assert_eq!(value.as_slice(), kat.get(name), "{name}");
        }
        assert_eq!(keys.sk_ei.len(), 36, "AES-256-GCM key and salt");
        assert!(keys.sk_ai.is_empty() && keys.sk_ar.is_empty());

        let gcm = Cipher::Gcm { key_len: 32 };
        let child =
            derive_child_keys(prf, gcm, &keys.sk_d, None, kat.get("ni"), kat.get("nr")).unwrap();
        assert!(child.integ_i.is_empty() && child.integ_r.is_empty());
        assert_eq!(
            child.encr_i.as_slice(),
            kat.get("child_enc_i"),
            "child initiator key"
        );
        assert_eq!(
            child.encr_r.as_slice(),
            kat.get("child_enc_r"),
            "child responder key"
        );
        assert_eq!(kat.get("msk").len(), 64, "EAP-MSCHAPv2 MSK");
        assert_eq!(
            format!("{keys:?} {child:?}"),
            "IkeKeys { .. } ChildKeys { .. }"
        );
    }

    #[test]
    fn cbc_keys_take_integrity_material_in_rfc_order() {
        let prf = Prf::HmacSha384;
        let cipher = Cipher::Cbc {
            key_len: 16,
            integ: crate::cbc_hmac::Integ::Sha256,
        };
        let (ni, nr, seed) = ([1u8; 32], [2u8; 32], [3u8; 48]);
        let (spi_i, spi_r) = ([4u8; 8], [5u8; 8]);
        let keys = derive_ike_keys(prf, cipher, &seed, &ni, &nr, &spi_i, &spi_r).unwrap();
        let input = [&ni[..], &nr, &spi_i, &spi_r].concat();
        let stream = prf
            .prf_plus(&seed, &input, 48 + 2 * 32 + 2 * 16 + 2 * 48)
            .unwrap();
        let mut at = 0;
        for (name, value, len) in [
            ("sk_d", &keys.sk_d, 48),
            ("sk_ai", &keys.sk_ai, 32),
            ("sk_ar", &keys.sk_ar, 32),
            ("sk_ei", &keys.sk_ei, 16),
            ("sk_er", &keys.sk_er, 16),
            ("sk_pi", &keys.sk_pi, 48),
            ("sk_pr", &keys.sk_pr, 48),
        ] {
            assert_eq!(value.as_slice(), &stream[at..at + len], "{name}");
            at += len;
        }
        let child = derive_child_keys(prf, cipher, &keys.sk_d, None, &ni, &nr).unwrap();
        let keymat = prf
            .prf_plus(&keys.sk_d, &[&ni[..], &nr].concat(), 2 * (16 + 32))
            .unwrap();
        assert_eq!(child.encr_i.as_slice(), &keymat[..16]);
        assert_eq!(child.integ_i.as_slice(), &keymat[16..48]);
        assert_eq!(child.encr_r.as_slice(), &keymat[48..64]);
        assert_eq!(child.integ_r.as_slice(), &keymat[64..96]);
    }
    /// RFC 7296 §2.17: with a CREATE_CHILD_SA key exchange the shared secret leads the
    /// seed, `KEYMAT = prf+(SK_d, g^ir | Ni | Nr)`; without one the seed is `Ni | Nr`.
    #[test]
    fn child_keys_put_the_pfs_secret_before_the_nonces() {
        let prf = Prf::HmacSha256;
        let gcm = Cipher::Gcm { key_len: 32 };
        let (sk_d, shared, ni, nr) = ([0x0d; 32], [0x5a; 32], [0x01; 32], [0x02; 32]);
        let pfs = derive_child_keys(prf, gcm, &sk_d, Some(&shared), &ni, &nr).unwrap();
        let keymat = prf
            .prf_plus(&sk_d, &[&shared[..], &ni, &nr].concat(), 2 * 36)
            .unwrap();
        assert_eq!(pfs.encr_i.as_slice(), &keymat[..36]);
        assert_eq!(pfs.encr_r.as_slice(), &keymat[36..]);
        let plain = derive_child_keys(prf, gcm, &sk_d, None, &ni, &nr).unwrap();
        assert_ne!(plain.encr_i, pfs.encr_i);
        let empty = derive_child_keys(prf, gcm, &sk_d, Some(&[]), &ni, &nr).unwrap();
        assert_eq!(
            empty.encr_i, plain.encr_i,
            "no secret is the RFC's no-PFS seed"
        );
    }

    /// RFC 7296 §2.18: `SKEYSEED = prf(SK_d(old), g^ir | Ni | Nr)`, keyed with the old
    /// `SK_d` (where the first SKEYSEED is keyed with the nonces), and the seven keys then
    /// come from the new nonces and SPIs.
    #[test]
    fn rekeyed_ike_sa_seeds_from_the_old_sk_d() {
        let prf = Prf::HmacSha384;
        let (old_sk_d, shared, ni, nr) = ([0x0d; 48], [0x5a; 48], [0x01; 32], [0x02; 48]);
        let seed = rekey_skeyseed(prf, &old_sk_d, &shared, &ni, &nr);
        let expected = prf.prf(&old_sk_d, &[&shared[..], &ni, &nr].concat());
        assert_eq!(*seed, *expected);
        assert_eq!(seed.len(), 48);
        assert_ne!(*seed, *skeyseed(prf, &ni, &nr, &shared));
        let (spi_i, spi_r) = ([7u8; 8], [8u8; 8]);
        let gcm = Cipher::Gcm { key_len: 16 };
        let keys = derive_ike_keys(prf, gcm, &seed, &ni, &nr, &spi_i, &spi_r).unwrap();
        let stream = prf
            .prf_plus(&seed, &[&ni[..], &nr, &spi_i, &spi_r].concat(), 48 + 2 * 20)
            .unwrap();
        assert_eq!(keys.sk_d.as_slice(), &stream[..48]);
        assert_eq!(keys.sk_ei.as_slice(), &stream[48..68]);
        assert_eq!(keys.sk_er.as_slice(), &stream[68..88]);
    }

    /// The pinned strongSwan 6.0.1 rekey capture (AES-256-GCM, PRF-HMAC-SHA2-256, ECP-256;
    /// `scripts/interop/run-m3.sh kat-rekey`). The values come from one lab run between a
    /// stock strongSwan client and gateway that was torn down after capture; none is a
    /// production secret. Each rekey's logged inputs reproduce strongSwan's keys byte for
    /// byte: a CHILD SA rekey without a key exchange (`KEYMAT = prf+(SK_d, Ni | Nr)`), one
    /// with an ECP-256 exchange (`prf+(SK_d, g^ir | Ni | Nr)`), and an IKE SA rekey
    /// (`SKEYSEED = prf(SK_d(old), g^ir | Ni | Nr)`, then the seven keys from the new
    /// nonces and SPIs).
    #[test]
    fn strongswan_rekey_capture_reproduces_every_key() {
        let kat = Kat::load_rekey();
        let prf = Prf::HmacSha256;
        let gcm = Cipher::Gcm { key_len: 32 };

        let child = derive_child_keys(
            prf,
            gcm,
            kat.get("sk_d"),
            None,
            kat.get("child_ni"),
            kat.get("child_nr"),
        )
        .unwrap();
        assert_eq!(
            child.encr_i.as_slice(),
            kat.get("child_enc_i"),
            "CHILD SA rekey, initiator key"
        );
        assert_eq!(
            child.encr_r.as_slice(),
            kat.get("child_enc_r"),
            "CHILD SA rekey, responder key"
        );
        assert!(child.integ_i.is_empty() && child.integ_r.is_empty());

        let pfs = derive_child_keys(
            prf,
            gcm,
            kat.get("pfs_sk_d"),
            Some(kat.get("pfs_ke_secret")),
            kat.get("pfs_ni"),
            kat.get("pfs_nr"),
        )
        .unwrap();
        assert_eq!(
            pfs.encr_i.as_slice(),
            kat.get("pfs_enc_i"),
            "PFS rekey, initiator key"
        );
        assert_eq!(
            pfs.encr_r.as_slice(),
            kat.get("pfs_enc_r"),
            "PFS rekey, responder key"
        );

        let seed = rekey_skeyseed(
            prf,
            kat.get("sk_d"),
            kat.get("ike_ke_secret"),
            kat.get("ike_ni"),
            kat.get("ike_nr"),
        );
        assert_eq!(*seed, kat.get("ike_skeyseed"), "rekeyed SKEYSEED");
        let spi = |k| <[u8; 8]>::try_from(kat.get(k)).unwrap();
        let keys = derive_ike_keys(
            prf,
            gcm,
            &seed,
            kat.get("ike_ni"),
            kat.get("ike_nr"),
            &spi("ike_spi_i"),
            &spi("ike_spi_r"),
        )
        .unwrap();
        for (name, value) in [
            ("ike_sk_d", &keys.sk_d),
            ("ike_sk_ei", &keys.sk_ei),
            ("ike_sk_er", &keys.sk_er),
            ("ike_sk_pi", &keys.sk_pi),
            ("ike_sk_pr", &keys.sk_pr),
        ] {
            assert_eq!(value.as_slice(), kat.get(name), "{name}");
        }
        assert!(keys.sk_ai.is_empty() && keys.sk_ar.is_empty());
    }

    #[test]
    fn child_key_direction_follows_the_role() {
        let keys = derive_child_keys(
            Prf::HmacSha256,
            Cipher::Cbc {
                key_len: 16,
                integ: crate::cbc_hmac::Integ::Sha256,
            },
            &[1; 32],
            None,
            &[2; 32],
            &[3; 32],
        )
        .unwrap();
        let i = (keys.encr_i.as_slice(), keys.integ_i.as_slice());
        let r = (keys.encr_r.as_slice(), keys.integ_r.as_slice());
        assert_eq!(keys.outbound(Role::Initiator), i);
        assert_eq!(keys.inbound(Role::Initiator), r);
        assert_eq!(keys.outbound(Role::Responder), r);
        assert_eq!(keys.inbound(Role::Responder), i);
    }
}

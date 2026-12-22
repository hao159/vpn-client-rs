//! The pre-2.5 derivation of data-channel keys: the TLS 1.0 PRF (MD5 and SHA-1, RFC 2246
//! §5) over the random values both sides send in key method 2 (openvpn `ssl.c`,
//! `generate_key_expansion_openvpn_prf`).
//!
//! Only for connections that allow
//! [`LegacyMechanism::OpenVpnTls1PrfDataKeys`](vpn_core::LegacyMechanism::OpenVpnTls1PrfDataKeys),
//! and only when the server does not take TLS keying material. The inputs travel inside
//! TLS, so the keys are as secret as the TLS session; they are not bound to it as
//! exported keys are.

use md5::{Digest, Md5};
use ring::hmac;
use zeroize::Zeroizing;

use crate::control::{KEY_MATERIAL_LEN, KeyMaterial};
use crate::wire::SessionId;

/// The client's key method 2 random values: pre-master 48, random1 32, random2 32.
pub(crate) const CLIENT_RANDOM_LEN: usize = 48 + 32 + 32;
/// The server's: random1 32, random2 32.
pub(crate) const SERVER_RANDOM_LEN: usize = 32 + 32;

const MD5_BLOCK: usize = 64;

/// HMAC-MD5 (RFC 2104) of the concatenated `parts`.
fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut block = Zeroizing::new([0u8; MD5_BLOCK]);
    if key.len() > MD5_BLOCK {
        block[..16].copy_from_slice(&Md5::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| Zeroizing::new(block.map(|b| b ^ byte));
    let mut inner = Md5::new();
    inner.update(pad(0x36).as_slice());
    for part in parts {
        inner.update(part);
    }
    let mut outer = Md5::new();
    outer.update(pad(0x5c).as_slice());
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// HMAC-SHA1 of the concatenated `parts`.
fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let mut context = hmac::Context::with_key(&key);
    for part in parts {
        context.update(part);
    }
    let mut out = [0; 20];
    out.copy_from_slice(context.sign().as_ref());
    out
}

/// XORs `P_hash(secret, seed)` (RFC 2246 §5) into `out`.
fn p_hash<const N: usize>(
    mac: fn(&[u8], &[&[u8]]) -> [u8; N],
    secret: &[u8],
    seed: &[u8],
    out: &mut [u8],
) {
    let mut a = Zeroizing::new(mac(secret, &[seed]));
    for chunk in out.chunks_mut(N) {
        let block = Zeroizing::new(mac(secret, &[a.as_slice(), seed]));
        for (o, b) in chunk.iter_mut().zip(block.iter()) {
            *o ^= b;
        }
        a = Zeroizing::new(mac(secret, &[a.as_slice()]));
    }
}

/// The TLS 1.0 PRF. `seed` starts with the label.
fn tls1_prf<const N: usize>(secret: &[u8], seed: &[u8]) -> Zeroizing<[u8; N]> {
    // The halves share the middle byte when the length is odd.
    let half = secret.len().div_ceil(2);
    let mut out = Zeroizing::new([0u8; N]);
    p_hash(hmac_md5, &secret[..half], seed, out.as_mut_slice());
    p_hash(
        hmac_sha1,
        &secret[secret.len() - half..],
        seed,
        out.as_mut_slice(),
    );
    out
}

/// The 256-byte data-channel key block, in the layout of the TLS exporter's.
pub(crate) fn derive(
    client: &[u8; CLIENT_RANDOM_LEN],
    server: &[u8; SERVER_RANDOM_LEN],
    client_sid: SessionId,
    server_sid: SessionId,
) -> KeyMaterial {
    let (pre_master, client_randoms) = client.split_at(48);
    let (client1, client2) = client_randoms.split_at(32);
    let (server1, server2) = server.split_at(32);
    let seed = Zeroizing::new([b"OpenVPN master secret".as_slice(), client1, server1].concat());
    let master = tls1_prf::<48>(pre_master, &seed);
    let seed = Zeroizing::new(
        [
            b"OpenVPN key expansion".as_slice(),
            client2,
            server2,
            &client_sid,
            &server_sid,
        ]
        .concat(),
    );
    tls1_prf::<KEY_MATERIAL_LEN>(master.as_slice(), &seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn hmac_md5_matches_rfc2202() {
        assert_eq!(
            hmac_md5(&[0x0b; 16], &[b"Hi ", b"There"]).to_vec(),
            hex("9294727a3638bb1c13f48ef8158bfc9d")
        );
        assert_eq!(
            hmac_md5(
                &[0xaa; 80],
                &[b"Test Using Larger Than Block-Size Key - Hash Key First"]
            )
            .to_vec(),
            hex("6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd")
        );
    }

    /// Reference values from `openssl kdf ... TLS1-PRF` with `digest:MD5-SHA1`.
    #[test]
    fn the_prf_matches_openssl_for_even_and_odd_secrets() {
        for (len, expected) in [
            (
                48,
                "0f64ed024d8b533117265744c1da139b5754bd57a44d17ee5efd869cc01187fcecaa6ffb196e0154",
            ),
            (
                47,
                "c0a63f564c0d1692bc0ed49dbeac104b2f8296e848d92c36cecce5d59c1ae09f4eb3f5f808a64482",
            ),
        ] {
            let secret: Vec<u8> = (1..=len).collect();
            assert_eq!(
                tls1_prf::<40>(&secret, b"label seed").to_vec(),
                hex(expected)
            );
        }
    }

    /// Computed with an independent Python implementation of openvpn's two steps.
    #[test]
    fn the_key_block_follows_openvpn() {
        let keys = derive(
            &[1; CLIENT_RANDOM_LEN],
            &[2; SERVER_RANDOM_LEN],
            [3; 8],
            [4; 8],
        );
        assert_eq!(keys[..16].to_vec(), hex("b1fca6d0021442f4ac23a3f9bce1d847"));
        assert_eq!(
            keys[240..].to_vec(),
            hex("f1c1d9e06f6743bba12fc260f7223159")
        );
    }

    #[test]
    fn every_input_changes_the_keys() {
        let (c, s) = ([1; CLIENT_RANDOM_LEN], [2; SERVER_RANDOM_LEN]);
        let base = derive(&c, &s, [3; 8], [4; 8]);
        for i in [0, 47, 48, 80, 111] {
            let mut other = c;
            other[i] ^= 1;
            assert_ne!(derive(&other, &s, [3; 8], [4; 8]), base, "client byte {i}");
        }
        for i in [0, 32, 63] {
            let mut other = s;
            other[i] ^= 1;
            assert_ne!(derive(&c, &other, [3; 8], [4; 8]), base, "server byte {i}");
        }
        assert_ne!(derive(&c, &s, [5; 8], [4; 8]), base);
        assert_ne!(derive(&c, &s, [3; 8], [5; 8]), base);
    }
}

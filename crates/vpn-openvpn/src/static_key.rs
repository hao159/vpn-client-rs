//! OpenVPN static key files ("OpenVPN Static key V1"), as written by
//! `openvpn --genkey secret` or `openvpn --genkey tls-crypt`.
//!
//! The file holds 256 bytes as hex digits between a header and a footer line; ASCII
//! whitespace between the digits is ignored and text outside the two lines (the
//! `#` comments `--genkey` writes) is skipped (openvpn 2.6 `crypto.c:1162-1340`). The
//! 256 bytes are two key sets `keys[0]` and `keys[1]`, each a 64-byte cipher key followed
//! by a 64-byte HMAC key (`crypto.h:149-155`).

use std::fmt;

use vpn_core::VpnError;
use zeroize::Zeroizing;

/// Size of the key material in a static key file.
pub(crate) const STATIC_KEY_LEN: usize = 256;
/// Size of one key set: cipher key then HMAC key.
const KEY_SET_LEN: usize = 128;
/// Size of the cipher (or HMAC) part of a key set.
const PART_LEN: usize = 64;

const HEADER: &[u8] = b"-----BEGIN OpenVPN Static key V1-----";
const FOOTER: &[u8] = b"-----END OpenVPN Static key V1-----";

/// A parsed OpenVPN static key (tls-crypt or tls-auth). Secret: zeroized on drop and
/// never printed.
pub struct StaticKey(Zeroizing<Vec<u8>>);

impl StaticKey {
    /// Parses the text of an "OpenVPN Static key V1" file. Anything other than exactly
    /// 256 bytes of hex between one header and one footer line is refused; error
    /// messages never quote the file.
    pub fn from_pem(text: &[u8]) -> Result<Self, VpnError> {
        let start = find(text, HEADER)
            .ok_or_else(|| invalid("no \"-----BEGIN OpenVPN Static key V1-----\" line"))?
            + HEADER.len();
        let body = &text[start..];
        let end = find(body, FOOTER)
            .ok_or_else(|| invalid("no \"-----END OpenVPN Static key V1-----\" line"))?;
        let mut key = Zeroizing::new(Vec::with_capacity(STATIC_KEY_LEN));
        let mut high: Option<u8> = None;
        for &c in &body[..end] {
            if c.is_ascii_whitespace() {
                continue;
            }
            let nibble = hex_value(c).ok_or_else(|| invalid("non-hex character in the key"))?;
            match high.take() {
                None => high = Some(nibble),
                Some(h) => {
                    if key.len() == STATIC_KEY_LEN {
                        return Err(invalid("more than 256 key bytes"));
                    }
                    key.push((h << 4) | nibble);
                }
            }
        }
        if high.is_some() {
            return Err(invalid("odd number of hex digits"));
        }
        if key.len() != STATIC_KEY_LEN {
            return Err(invalid("fewer than 256 key bytes"));
        }
        Ok(Self(key))
    }

    /// Cipher key of `keys[index]` (64 bytes; AES-256 uses the first 32).
    pub(crate) fn cipher(&self, index: KeyIndex) -> &[u8] {
        let at = index as usize * KEY_SET_LEN;
        &self.0[at..at + PART_LEN]
    }

    /// HMAC key of `keys[index]` (64 bytes; a digest of length n uses the first n).
    pub(crate) fn hmac(&self, index: KeyIndex) -> &[u8] {
        let at = index as usize * KEY_SET_LEN + PART_LEN;
        &self.0[at..at + PART_LEN]
    }
}

/// Which of the two key sets of a static key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyIndex {
    /// `keys[0]`: the server sends with it.
    Zero = 0,
    /// `keys[1]`: the client sends with it.
    One = 1,
}

impl fmt::Debug for StaticKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticKey(<redacted>)")
    }
}

fn invalid(what: &str) -> VpnError {
    VpnError::Config(format!("static key: {what}"))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testing::UPSTREAM_KEY_PEM;

    /// A static key file holding `bytes`, 16 bytes per line as `--genkey` writes it.
    pub(crate) fn pem_of(bytes: &[u8]) -> String {
        let mut s = String::from("-----BEGIN OpenVPN Static key V1-----\n");
        for line in bytes.chunks(16) {
            for b in line {
                s.push_str(&format!("{b:02x}"));
            }
            s.push('\n');
        }
        s.push_str("-----END OpenVPN Static key V1-----\n");
        s
    }

    fn config_error(text: &[u8]) -> String {
        match StaticKey::from_pem(text) {
            Err(VpnError::Config(m)) => m,
            Err(other) => panic!("expected a config error, got {other:?}"),
            Ok(_) => panic!("accepted an invalid key file"),
        }
    }

    #[test]
    fn upstream_key_parses_into_two_key_sets() {
        let k = StaticKey::from_pem(UPSTREAM_KEY_PEM.as_bytes()).unwrap();
        assert_eq!(k.cipher(KeyIndex::Zero)[..4], [0x37, 0x26, 0x8e, 0xa8]);
        assert_eq!(k.hmac(KeyIndex::Zero)[..4], [0xde, 0x63, 0xeb, 0xc6]);
        assert_eq!(k.cipher(KeyIndex::One)[..4], [0xa0, 0xc1, 0xc4, 0x89]);
        assert_eq!(k.hmac(KeyIndex::One)[..4], [0xbb, 0x0f, 0x9a, 0xd1]);
        assert_eq!(k.hmac(KeyIndex::One)[60..], [0xee, 0xb8, 0xb9, 0xe6]);
    }

    #[test]
    fn whitespace_case_and_surrounding_text_are_accepted() {
        let bytes: Vec<u8> = (0..=255).collect();
        let pem = pem_of(&bytes).replace('\n', "\r\n").to_uppercase();
        let pem = pem.replace("OPENVPN STATIC KEY V1", "OpenVPN Static key V1");
        let pem = format!("leading text\n{pem}trailing text\n");
        let k = StaticKey::from_pem(pem.as_bytes()).unwrap();
        assert_eq!(k.cipher(KeyIndex::Zero), &bytes[..64]);
        assert_eq!(k.hmac(KeyIndex::Zero), &bytes[64..128]);
        assert_eq!(k.cipher(KeyIndex::One), &bytes[128..192]);
        assert_eq!(k.hmac(KeyIndex::One), &bytes[192..]);
    }

    #[test]
    fn debug_is_redacted() {
        let k = StaticKey::from_pem(UPSTREAM_KEY_PEM.as_bytes()).unwrap();
        assert_eq!(format!("{k:?}"), "StaticKey(<redacted>)");
    }

    #[test]
    fn invalid_files_are_refused_without_echoing_them() {
        let good = UPSTREAM_KEY_PEM;
        let cases: Vec<(String, &str)> = vec![
            (String::new(), "BEGIN"),
            (good.replace("-----BEGIN", "-----START"), "BEGIN"),
            (good.replace("-----END", "-----STOP"), "END"),
            (good.replace("Static key V1", "Static key V2"), "BEGIN"),
            (good.replace("37268ea8", "3726zzz8"), "non-hex"),
            (good.replace("37268ea8", "37268ea"), "odd"),
            (
                good.replace("2b4126b999005ade802797b0eeb8b9e6\n", ""),
                "fewer",
            ),
            (good.replace("2b4126b9", "2b4126b900"), "more"),
            (good.replace("e78b18b1", "e78b-8b1"), "non-hex"),
        ];
        for (text, needle) in cases {
            let m = config_error(text.as_bytes());
            assert!(m.contains(needle), "{m}");
            assert!(!m.contains("37268ea8") && !m.contains("zzz"), "{m}");
        }
        // The private-key PEM of another format is not a static key either.
        let m = config_error(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
        assert!(m.contains("BEGIN"), "{m}");
    }
}

//! MS-CHAPv2 (RFC 2759) with its MPPE start keys (RFC 3079), for EAP-MSCHAPv2 in IKEv2
//! and, as an explicit opt-in, for PPP inside a protected tunnel.
//!
//! The exchange can be broken offline by anyone who sees it: the response is three DES
//! encryptions under the MD4 hash of the password. It must only ever run inside a tunnel
//! whose server has already been authenticated. MS-CHAPv1 is not implemented.

use des::Des;
use des::cipher::{BlockCipherEncrypt, KeyInit};
use md4::{Digest, Md4};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use zeroize::{Zeroize, Zeroizing};

/// Length of the authenticator and peer challenges.
pub const CHALLENGE_LEN: usize = 16;
/// Length of the NT-Response.
pub const NT_RESPONSE_LEN: usize = 24;
/// Value-Size of a Response: Peer-Challenge, 8 reserved octets, NT-Response, Flags.
pub const RESPONSE_VALUE_LEN: usize = CHALLENGE_LEN + 8 + NT_RESPONSE_LEN + 1;
/// Length of the authenticator response (a SHA-1 digest).
pub const AUTHENTICATOR_LEN: usize = 20;

/// RFC 2759 §8.7 Magic1.
const AUTH_MAGIC1: &[u8; 39] = b"Magic server to client signing constant";
/// RFC 2759 §8.7 Magic2.
const AUTH_MAGIC2: &[u8; 41] = b"Pad to make it do more than one iteration";
/// RFC 3079 §3.4 Magic1.
const KEY_MAGIC1: &[u8; 27] = b"This is the MPPE Master Key";
/// RFC 3079 §3.4 Magic2: the client's send key.
const KEY_MAGIC2: &[u8; 84] =
    b"On the client side, this is the send key; on the server side, it is the receive key.";
/// RFC 3079 §3.4 Magic3: the client's receive key.
const KEY_MAGIC3: &[u8; 84] =
    b"On the client side, this is the receive key; on the server side, it is the send key.";
/// RFC 3079 §3.4 SHSpad1.
const SHS_PAD1: [u8; 40] = [0x00; 40];
/// RFC 3079 §3.4 SHSpad2.
const SHS_PAD2: [u8; 40] = [0xf2; 40];

/// Extracts the single `S=<40 hex digits>` token of a Success message.
pub fn parse_authenticator(message: &[u8]) -> Result<[u8; AUTHENTICATOR_LEN], &'static str> {
    let mut tokens = message
        .split(|&b| b == b' ')
        .filter_map(|t| t.strip_prefix(b"S="));
    let (Some(hex), None) = (tokens.next(), tokens.next()) else {
        return Err("Success message needs exactly one S= value");
    };
    if hex.len() != 2 * AUTHENTICATOR_LEN {
        return Err("S= value is not 40 hex digits");
    }
    let mut out = [0u8; AUTHENTICATOR_LEN];
    let (pairs, _) = hex.as_chunks::<2>();
    for (byte, pair) in out.iter_mut().zip(pairs) {
        let pair = std::str::from_utf8(pair).map_err(|_| "S= value is not 40 hex digits")?;
        // from_str_radix accepts a leading sign; only two hex digits are allowed here.
        if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("S= value is not 40 hex digits");
        }
        *byte = u8::from_str_radix(pair, 16).map_err(|_| "S= value is not 40 hex digits")?;
    }
    Ok(out)
}

/// Compares without branching on the contents.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The user name hashed into the challenge: the part after the first backslash, if any,
/// else the whole identity. strongSwan's `extract_username` splits at the first backslash
/// on both sides, so the gateway computes the same hash.
pub fn challenge_username(identity: &str) -> &[u8] {
    match identity.split_once('\\') {
        Some((_, user)) => user.as_bytes(),
        None => identity.as_bytes(),
    }
}

/// What one MSCHAPv2 exchange derives from the NT hash and both challenges.
pub struct Exchange {
    /// Proves to the authenticator that we know the password.
    pub nt_response: [u8; NT_RESPONSE_LEN],
    /// The authenticator response the server must answer with.
    pub authenticator: Zeroizing<[u8; AUTHENTICATOR_LEN]>,
    /// The client's 16-byte send start key, then its receive start key: the first 32
    /// bytes of the EAP-MSCHAPv2 MSK, and SSTP's higher-layer authentication key.
    pub keys: Zeroizing<[u8; 32]>,
}

/// GenerateNTResponse, GenerateAuthenticatorResponse (RFC 2759 §8.1, §8.7) and the MPPE
/// start keys. `username` is what [`challenge_username`] returns.
pub fn mschapv2(
    nt_hash: &[u8; 16],
    auth_challenge: &[u8; CHALLENGE_LEN],
    peer_challenge: &[u8; CHALLENGE_LEN],
    username: &[u8],
) -> Exchange {
    let challenge = challenge_hash(peer_challenge, auth_challenge, username);
    let nt_response = challenge_response(&challenge, nt_hash);
    let hash_hash = md4(nt_hash);
    Exchange {
        nt_response,
        authenticator: authenticator_response(&hash_hash, &nt_response, &challenge),
        keys: start_keys(&hash_hash, &nt_response),
    }
}

fn sha1(parts: &[&[u8]]) -> Zeroizing<[u8; 20]> {
    let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    for part in parts {
        ctx.update(part);
    }
    let mut out = Zeroizing::new([0u8; 20]);
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

fn md4(data: &[u8]) -> Zeroizing<[u8; 16]> {
    let mut digest = Md4::digest(data);
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    out
}

/// NtPasswordHash (RFC 2759 §8.3): MD4 of the UTF-16LE password. Like strongSwan's
/// `utf8_to_utf16le`, Unicode noncharacters are dropped before hashing.
pub fn nt_password_hash(password: &str) -> Zeroizing<[u8; 16]> {
    let mut unicode = Zeroizing::new(Vec::with_capacity(password.len() * 2));
    for c in password.chars().filter(|&c| !is_noncharacter(c)) {
        let mut units = [0u16; 2];
        for unit in c.encode_utf16(&mut units) {
            unicode.extend_from_slice(&unit.to_le_bytes());
        }
    }
    md4(&unicode)
}

/// U+FDD0..U+FDEF and the last two code points of every plane.
fn is_noncharacter(c: char) -> bool {
    let c = u32::from(c);
    (0xfdd0..=0xfdef).contains(&c) || c & 0xfffe == 0xfffe
}

/// ChallengeHash (RFC 2759 §8.2).
fn challenge_hash(
    peer_challenge: &[u8; CHALLENGE_LEN],
    auth_challenge: &[u8; CHALLENGE_LEN],
    username: &[u8],
) -> [u8; 8] {
    let digest = sha1(&[peer_challenge, auth_challenge, username]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// ChallengeResponse (RFC 2759 §8.5): the zero-padded 21-byte password hash as three DES
/// keys, each encrypting the challenge.
fn challenge_response(challenge: &[u8; 8], password_hash: &[u8; 16]) -> [u8; NT_RESPONSE_LEN] {
    let mut padded = Zeroizing::new([0u8; 21]);
    padded[..16].copy_from_slice(password_hash);
    let mut out = [0u8; NT_RESPONSE_LEN];
    let (keys, _) = padded.as_chunks::<7>();
    let (blocks, _) = out.as_chunks_mut::<8>();
    for (key, block) in keys.iter().zip(blocks) {
        let key = Zeroizing::new(des_key(key));
        let cipher = Des::new(&(*key).into());
        let mut buf = (*challenge).into();
        cipher.encrypt_block(&mut buf);
        block.copy_from_slice(&buf);
    }
    out
}

/// Spreads 56 key bits over 8 bytes, seven per byte, and sets odd parity in the low bit
/// (RFC 2759 §8.6, example in §9.3).
fn des_key(key: &[u8; 7]) -> [u8; 8] {
    let mut bits = [0u8; 8];
    bits[..7].copy_from_slice(key);
    let bits = u64::from_be_bytes(bits);
    std::array::from_fn(|i| {
        // Key bits 7i..7i+7 (from the most significant) land in bits 7..1 of byte i.
        let byte = ((bits >> (56 - i * 7)) as u8) & 0xfe;
        byte | u8::from(byte.count_ones().is_multiple_of(2))
    })
}

/// GenerateAuthenticatorResponse (RFC 2759 §8.7) without the `S=` text encoding.
fn authenticator_response(
    password_hash_hash: &[u8; 16],
    nt_response: &[u8; NT_RESPONSE_LEN],
    challenge: &[u8; 8],
) -> Zeroizing<[u8; AUTHENTICATOR_LEN]> {
    let digest = sha1(&[password_hash_hash, nt_response, AUTH_MAGIC1]);
    sha1(&[digest.as_slice(), challenge, AUTH_MAGIC2])
}

/// GetMasterKey (RFC 3079 §3.4).
fn master_key(
    password_hash_hash: &[u8; 16],
    nt_response: &[u8; NT_RESPONSE_LEN],
) -> Zeroizing<[u8; 16]> {
    let digest = sha1(&[password_hash_hash, nt_response, KEY_MAGIC1]);
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&digest[..16]);
    out
}

/// GetAsymmetricStartKey (RFC 3079 §3.4) for a 16-byte key; `magic` picks the direction.
fn start_key(master_key: &[u8; 16], magic: &[u8; 84]) -> Zeroizing<[u8; 16]> {
    let digest = sha1(&[master_key, &SHS_PAD1, magic, &SHS_PAD2]);
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&digest[..16]);
    out
}

/// The client's send start key (Magic2), then its receive start key (Magic3).
fn start_keys(
    password_hash_hash: &[u8; 16],
    nt_response: &[u8; NT_RESPONSE_LEN],
) -> Zeroizing<[u8; 32]> {
    let master = master_key(password_hash_hash, nt_response);
    let mut keys = Zeroizing::new([0u8; 32]);
    keys[..16].copy_from_slice(start_key(&master, KEY_MAGIC2).as_slice());
    keys[16..].copy_from_slice(start_key(&master, KEY_MAGIC3).as_slice());
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 2759 §9.2 "Hash Example" (https://www.rfc-editor.org/rfc/rfc2759.txt), which
    // RFC 3079 §3.5.3 repeats as the initial values of its 128-bit sample.
    const RFC_USER: &str = "User";
    const RFC_PASSWORD: &str = "clientPass";
    const RFC_AUTH_CHALLENGE: &str = "5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28";
    const RFC_PEER_CHALLENGE: &str = "21 40 23 24 25 5E 26 2A 28 29 5F 2B 3A 33 7C 7E";
    const RFC_CHALLENGE: &str = "D0 2E 43 86 BC E9 12 26";
    const RFC_PASSWORD_HASH: &str = "44 EB BA 8D 53 12 B8 D6 11 47 44 11 F5 69 89 AE";
    const RFC_NT_RESPONSE: &str =
        "82 30 9E CD 8D 70 8B 5E A0 8F AA 39 81 CD 83 54 42 33 11 4A 3D 85 D6 DF";
    const RFC_PASSWORD_HASH_HASH: &str = "41 C0 0C 58 4B D2 D9 1C 40 17 A2 A1 2F A5 9F 3F";
    const RFC_AUTHENTICATOR_RESPONSE: &str = "S=407A5589115FD0D6209F510FE9C04566932CDA56";
    // RFC 3079 §3.5.3 "Sample 128-bit Key Derivation" (https://www.rfc-editor.org/rfc/rfc3079.txt).
    const RFC_MASTER_KEY: &str = "FD EC E3 71 7A 8C 83 8C B3 88 E5 27 AE 3C DD 31";
    const RFC_SEND_START_KEY_128: &str = "8B 7C DC 14 9B 99 3A 1B A1 18 CB 15 3F 56 DC CB";

    fn hex(text: &str) -> Vec<u8> {
        let digits: String = text.split_whitespace().collect();
        (0..digits.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
            .collect()
    }

    fn arr<const N: usize>(text: &str) -> [u8; N] {
        hex(text).try_into().unwrap()
    }

    #[test]
    fn rfc2759_hash_example() {
        let password_hash = nt_password_hash(RFC_PASSWORD);
        assert_eq!(*password_hash, arr(RFC_PASSWORD_HASH));
        let hash_hash = md4(password_hash.as_slice());
        assert_eq!(*hash_hash, arr(RFC_PASSWORD_HASH_HASH));
        let challenge = challenge_hash(
            &arr(RFC_PEER_CHALLENGE),
            &arr(RFC_AUTH_CHALLENGE),
            RFC_USER.as_bytes(),
        );
        assert_eq!(challenge, arr(RFC_CHALLENGE));
        let nt_response = challenge_response(&challenge, &password_hash);
        assert_eq!(nt_response, arr(RFC_NT_RESPONSE));
        let authenticator = authenticator_response(&hash_hash, &nt_response, &challenge);
        assert_eq!(
            authenticator.as_slice(),
            hex(&RFC_AUTHENTICATOR_RESPONSE[2..])
        );
        assert_eq!(
            parse_authenticator(RFC_AUTHENTICATOR_RESPONSE.as_bytes()).unwrap(),
            *authenticator
        );
    }

    /// RFC 2759 §9.3: DES keys from the hash of the password "MyPw", with odd parity.
    #[test]
    fn rfc2759_des_key_generation() {
        let password_hash = nt_password_hash("MyPw");
        assert_eq!(
            *password_hash,
            arr::<16>("FC 15 6A F7 ED CD 6C 0E DD E3 33 7D 42 7F 4E AC")
        );
        assert_eq!(
            des_key(password_hash[..7].try_into().unwrap()),
            arr::<8>("FD 0B 5B 5E 7F 6E 34 D9")
        );
        assert_eq!(
            des_key(password_hash[7..14].try_into().unwrap()),
            arr::<8>("0E 6E 79 67 37 EA 08 FE")
        );
    }

    /// RFC 3079 §3.5.3: the master key and the 128-bit send start key. The RFC's sample is
    /// the server's send key, which RFC 3079 §3.4 derives with Magic3 (`IsSend && IsServer`)
    /// and which is the client's receive key: the second half. The first half is the client's send key
    /// (Magic2); the RFC prints no value for it.
    #[test]
    fn rfc3079_master_and_start_keys() {
        let hash_hash = arr(RFC_PASSWORD_HASH_HASH);
        let nt_response = arr(RFC_NT_RESPONSE);
        let master = master_key(&hash_hash, &nt_response);
        assert_eq!(*master, arr(RFC_MASTER_KEY));
        assert_eq!(*start_key(&master, KEY_MAGIC3), arr(RFC_SEND_START_KEY_128));

        let keys = start_keys(&hash_hash, &nt_response);
        assert_eq!(
            keys[..16],
            *start_key(&master, KEY_MAGIC2),
            "client send key"
        );
        assert_eq!(
            keys[16..],
            hex(RFC_SEND_START_KEY_128),
            "client receive key = server send key"
        );
        assert_ne!(keys[..16], keys[16..]);
    }

    /// The magic strings equal the byte arrays printed in the RFCs.
    #[test]
    fn magic_constants_match_the_rfc_arrays() {
        // RFC 3079 §3.4.
        assert_eq!(
            KEY_MAGIC1.as_slice(),
            hex("54 68 69 73 20 69 73 20 74 68 65 20 4d 50 50 45 20 4d 61 73 74 65 72 20 4b 65 79")
        );
        assert_eq!(
            KEY_MAGIC2.as_slice(),
            hex("4f 6e 20 74 68 65 20 63 6c 69 65 6e 74 20 73 69 64 65 2c 20
                 74 68 69 73 20 69 73 20 74 68 65 20 73 65 6e 64 20 6b 65 79
                 3b 20 6f 6e 20 74 68 65 20 73 65 72 76 65 72 20 73 69 64 65
                 2c 20 69 74 20 69 73 20 74 68 65 20 72 65 63 65 69 76 65 20
                 6b 65 79 2e")
        );
        assert_eq!(
            KEY_MAGIC3.as_slice(),
            hex("4f 6e 20 74 68 65 20 63 6c 69 65 6e 74 20 73 69 64 65 2c 20
                 74 68 69 73 20 69 73 20 74 68 65 20 72 65 63 65 69 76 65 20
                 6b 65 79 3b 20 6f 6e 20 74 68 65 20 73 65 72 76 65 72 20 73
                 69 64 65 2c 20 69 74 20 69 73 20 74 68 65 20 73 65 6e 64 20
                 6b 65 79 2e")
        );
        // RFC 2759 §8.7.
        assert_eq!(
            AUTH_MAGIC1.as_slice(),
            hex("4D 61 67 69 63 20 73 65 72 76 65 72 20 74 6F 20 63 6C 69 65
                 6E 74 20 73 69 67 6E 69 6E 67 20 63 6F 6E 73 74 61 6E 74")
        );
        assert_eq!(
            AUTH_MAGIC2.as_slice(),
            hex("50 61 64 20 74 6F 20 6D 61 6B 65 20 69 74 20 64 6F 20 6D 6F
                 72 65 20 74 68 61 6E 20 6F 6E 65 20 69 74 65 72 61 74 69 6F 6E")
        );
    }

    /// The challenge hash uses the part after the first backslash.
    #[test]
    fn domain_prefix_is_not_hashed() {
        assert_eq!(challenge_username("a\\b\\c"), b"b\\c");
        assert_eq!(challenge_username("user@example.com"), b"user@example.com");
        assert_eq!(challenge_username("DOMAIN\\"), b"");
    }

    #[test]
    fn unicode_password_is_hashed_as_utf16le() {
        let expected = md4(&[0xe9, 0x00, 0x3d, 0xd8, 0x00, 0xde]);
        assert_eq!(*nt_password_hash("\u{e9}\u{1f600}"), *expected);
        // Noncharacters are dropped, as strongSwan's UTF-16 conversion does.
        assert_eq!(
            *nt_password_hash("a\u{fdd0}\u{ffff}b"),
            *nt_password_hash("ab")
        );
    }
}

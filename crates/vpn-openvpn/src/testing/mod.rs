//! Test and fuzz surface: the in-test OpenVPN server for unit tests and the fuzz entry
//! points with the fixed key material they share.

#[cfg(test)]
mod fixtures;
#[cfg(test)]
pub(crate) use fixtures::*;

pub mod fuzz;

use zeroize::Zeroizing;

use crate::control::{KEY_MATERIAL_LEN, KeyMaterial};

/// The static key of openvpn's unit tests (`tests/unit_tests/openvpn/test_pkt.c`),
/// with the comment lines `openvpn --genkey` writes.
pub(crate) const UPSTREAM_KEY_PEM: &str = "#\n# 2048 bit OpenVPN static key\n#\n\
-----BEGIN OpenVPN Static key V1-----\n\
37268ea8f95d7f71f9fb8fc03770c460\n\
daf714a483d815c013ce0a537efc18f2\n\
8f4f172669d9e6a413bac6741d8ea054\n\
00f49b7fd6326470f23798c606bf53d4\n\
de63ebc64ec59d57ce5d04d5b62e68b5\n\
3ca6e5354351097fa370446c4d269f18\n\
7bb6ae54af2dc70ff7317fe2f8754b82\n\
82aad4202f9fa42c8640245d883e2c54\n\
a0c1c489a036cf3a8964d8d289c1583b\n\
9447c262b1da5fd167a5d27bd5ac5143\n\
17bc2343a31a2efc38dd920d910375f5\n\
1c2e27f3afd36c49269da079f7ce466e\n\
bb0f9ad13e9bbb4665974e6bc24b513c\n\
5700393bf4a3e7f967e2f384069ac8a8\n\
e78b18b15604993fd16515cce9c0f3e4\n\
2b4126b999005ade802797b0eeb8b9e6\n\
-----END OpenVPN Static key V1-----\n";

/// A server `HARD_RESET_SERVER_V2` from session `a1..a8`, acknowledging message 0 of
/// client session `01..08`, as hex. The wrapped forms below use packet id 1, time
/// `0x5f5e1000` and `keys[0]` of [`UPSTREAM_KEY_PEM`]; they were computed with Python's
/// `hmac` module and `openssl enc -aes-256-ctr`, not by this crate.
pub(crate) const SERVER_RESET_PLAIN: &str =
    "40 a1a2a3a4a5a6a7a8 01 00000000 0102030405060708 00000000";
/// [`SERVER_RESET_PLAIN`] under tls-crypt.
pub(crate) const SERVER_RESET_TLS_CRYPT: &str = "40 a1a2a3a4a5a6a7a8 00000001 5f5e1000
    9e19ddf71e646166269e3aea58de5fb113a8ba8ea942f3ad7efa152549eec393
    53597c88ec14c876683e13c86f750a27e1";
/// Opcode, session id, HMAC and packet id of [`SERVER_RESET_PLAIN`] under tls-auth with
/// each digest; the rest of the packet follows in the clear.
pub(crate) const SERVER_RESET_TLS_AUTH: [(crate::TlsAuthDigest, &str); 3] = [
    (
        crate::TlsAuthDigest::Sha1,
        "40a1a2a3a4a5a6a7a8 1a8a9add79571c37580dd02646c61150feacca8a 00000001 5f5e1000",
    ),
    (
        crate::TlsAuthDigest::Sha256,
        "40a1a2a3a4a5a6a7a8 2370571af315b2930766a43820c73a5e836ac0a476e2fc51b992665a52c8f430
         00000001 5f5e1000",
    ),
    (
        crate::TlsAuthDigest::Sha512,
        "40a1a2a3a4a5a6a7a8 983f998bf02fbb34f744f1e54792c8baad09b80f0863e17501d142a3004630fe
         c3ec9c90c8a89d30593d26210b6008947d8b3ea77a8b9e5197c91c7b5466f25a 00000001 5f5e1000",
    ),
];

/// Bytes of a hex string; whitespace is ignored. Panics on anything else (test data).
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex test data"))
        .collect()
}

/// Deterministic TLS-EKM block (byte `i` is `i`), so data-channel tests, fuzzing and
/// benchmarks seal and open with the same keys on every run.
pub(crate) fn fixed_key_material() -> KeyMaterial {
    let mut k = Zeroizing::new([0u8; KEY_MATERIAL_LEN]);
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    k
}

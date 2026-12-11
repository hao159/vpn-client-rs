//! Static-key protection of control packets: tls-auth and tls-crypt (version 1).
//!
//! Both wrap the whole encoded control packet (`opcode << 3 | key_id`, session id, the
//! ACK array, message id, payload) of every key id, resets, `SOFT_RESET_V1` and
//! `ACK_V1` included. One [`ControlAuth`] serves the whole session, so its packet ids
//! continue across renegotiations as openvpn's per-session `tls_wrap` state does (2.6
//! `ssl.c:1183-1203`). Line references are to openvpn 2.6.23 (`release/2.6` at
//! `d242e41`).
//!
//! The packet id is the long form: a 4-byte counter starting at 1 and the 4-byte Unix
//! time at which the sender started (`packet_id.c:324-379`). A receiver accepts a
//! packet only after authentication and only once, within a window of 64 ids per time
//! value; a later time restarts the window and an earlier one is refused
//! (`packet_id.c:200-269`, `packet_id.h:100`). The id is tested when the datagram is
//! verified but recorded only once the control channel has matched the packet to its
//! own session (`ssl.c:3803-3834`), so an authentic packet of another session, which
//! anyone holding the static key or replaying the server can produce, cannot move the
//! window.
//!
//! **tls-crypt** (`tls_crypt.c:146-320`, `ssl_pkt.c:120-164`):
//!
//! ```text
//! op | session id | packet id 4 | time 4 | tag 32 | AES-256-CTR(rest of the packet)
//! tag = HMAC-SHA256(Ka, op | session id | packet id | time | plaintext rest)
//! IV  = tag[0..16]
//! ```
//!
//! The client sends with `keys[1]` and receives with `keys[0]` of the key file
//! (`tls_crypt.c:62-75`): AES-256 takes the first 32 bytes of the cipher key, HMAC the
//! first 32 bytes of the HMAC key. Unwrapping decrypts into a zeroized scratch buffer,
//! checks the tag over the plaintext in constant time and only then the replay window.
//!
//! **tls-auth** (`ssl_pkt.c:60-107`, `ssl_pkt.c:120-137` and `198-243`; the no-cipher
//! path of `crypto.c:247-277` and `crypto.c:505-523`, `614-630`):
//!
//! ```text
//! op | session id | hmac | packet id 4 | time 4 | rest of the packet (clear)
//! hmac = HMAC-digest(Ka, packet id | time | op | session id | rest)
//! ```
//!
//! `swap_hmac` moves the HMAC and the packet id behind the opcode and session id on
//! the wire, while the HMAC input keeps them in front. The digest is the `auth` option
//! (default SHA1) and its key is the first digest-length bytes of the HMAC key. With
//! `key-direction 1` (`crypto.c:1464-1466`, `KEY_DIRECTION_INVERSE` at
//! `crypto.c:1517-1521`) the client sends with `keys[1]` and receives with `keys[0]`;
//! that is the only direction supported here.

use ctr::cipher::{KeyIvInit, StreamCipher};
use ring::hmac;
use vpn_core::VpnError;
use zeroize::Zeroizing;

use crate::config::{ControlAuthConfig, TlsAuthDigest};
use crate::static_key::{KeyIndex, StaticKey};
use crate::wire::SESSION_ID_LEN;

type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

/// Opcode byte and session id, in the clear in front of every wrapped packet.
const HEADER_LEN: usize = 1 + SESSION_ID_LEN;
/// Long-form packet id: counter and time.
const PACKET_ID_LEN: usize = 8;
/// tls-crypt HMAC-SHA256 tag.
const TAG_LEN: usize = 32;
/// AES-256 key size.
const CIPHER_KEY_LEN: usize = 32;
/// Bytes tls-crypt adds to every control packet.
pub(crate) const TLS_CRYPT_OVERHEAD: usize = PACKET_ID_LEN + TAG_LEN;
/// openvpn's default `replay-window` (`DEFAULT_SEQ_BACKTRACK`).
const REPLAY_WINDOW: u32 = 64;

/// Why an inbound control datagram was dropped before decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnwrapError {
    /// Too short to carry the wrapping.
    Malformed,
    /// The HMAC or tag did not match: wrong key, wrong direction or forged.
    Unauthenticated,
    /// Authentic, but its packet id was already seen or is outside the window.
    Replayed,
}

/// Keys of one tls-crypt direction.
struct CryptKey {
    cipher: Zeroizing<[u8; CIPHER_KEY_LEN]>,
    mac: hmac::Key,
}

impl CryptKey {
    fn new(key: &StaticKey, index: KeyIndex) -> Self {
        let mut cipher = Zeroizing::new([0u8; CIPHER_KEY_LEN]);
        cipher.copy_from_slice(&key.cipher(index)[..CIPHER_KEY_LEN]);
        Self {
            cipher,
            mac: hmac::Key::new(hmac::HMAC_SHA256, &key.hmac(index)[..TAG_LEN]),
        }
    }

    fn ctr(&self, tag: &[u8]) -> Aes256Ctr {
        let iv: &[u8; 16] = tag[..16].try_into().expect("the tag is 32 bytes");
        let key: &[u8; CIPHER_KEY_LEN] = &self.cipher;
        Aes256Ctr::new(key.into(), iv.into())
    }
}

/// Wrapping in force. ring keeps its own copy of each HMAC key and does not zeroize it.
enum Mode {
    None,
    Auth {
        send: hmac::Key,
        recv: hmac::Key,
        tag_len: usize,
    },
    Crypt {
        send: CryptKey,
        recv: CryptKey,
    },
}

/// Packet ids seen from the peer (openvpn `packet_id_test` and `packet_id_add` in
/// backtrack mode).
#[derive(Debug, Default)]
struct ReplayWindow {
    /// Time of the current window; `None` before the first packet.
    time: Option<u32>,
    /// Highest id seen at that time.
    highest: u32,
    /// Bit `n` set: id `highest - n` was seen.
    seen: u64,
}

impl ReplayWindow {
    /// Records `(id, time)` and returns true when it is new.
    #[cfg(test)]
    fn check_and_add(&mut self, p: PacketId) -> bool {
        let new = self.test(p);
        if new {
            self.add(p);
        }
        new
    }

    /// True when `p` is new (openvpn `packet_id_test`); changes nothing.
    fn test(&self, p: PacketId) -> bool {
        if p.id == 0 {
            return false;
        }
        match self.time {
            Some(t) if p.time < t => false,
            Some(t) if p.time == t => {
                if p.id > self.highest {
                    return true;
                }
                let back = self.highest - p.id;
                back < REPLAY_WINDOW && self.seen & (1 << back) == 0
            }
            _ => true,
        }
    }

    /// Records `p`, which [`ReplayWindow::test`] accepted (openvpn `packet_id_add`).
    fn add(&mut self, p: PacketId) {
        debug_assert!(self.test(p), "only new packet ids are recorded");
        if self.time != Some(p.time) {
            *self = Self {
                time: Some(p.time),
                highest: p.id,
                seen: 1,
            };
        } else if p.id > self.highest {
            let shift = p.id - self.highest;
            self.seen = if shift >= REPLAY_WINDOW {
                1
            } else {
                (self.seen << shift) | 1
            };
            self.highest = p.id;
        } else {
            self.seen |= 1 << (self.highest - p.id);
        }
    }
}

/// Packet id and time of an authenticated inbound datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PacketId {
    id: u32,
    time: u32,
}

/// Wrapping state of one control session: the keys, our packet id counter and the
/// peer's replay window, shared by every key id.
pub(crate) struct ControlAuth {
    mode: Mode,
    /// Last packet id sent; the first packet carries 1.
    send_id: u32,
    /// Time sent with every packet: when this session started.
    send_time: u32,
    replay: ReplayWindow,
}

fn digest_algorithm(digest: TlsAuthDigest) -> hmac::Algorithm {
    match digest {
        TlsAuthDigest::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        TlsAuthDigest::Sha256 => hmac::HMAC_SHA256,
        TlsAuthDigest::Sha512 => hmac::HMAC_SHA512,
    }
}

/// tls-crypt wrap of `body` behind `head` with `packet_id`:
/// `head | packet_id | tag | AES-256-CTR(body)`, tag over `head | packet_id | body`.
fn tls_crypt_seal(key: &CryptKey, head: &[u8], packet_id: &[u8; 8], body: &[u8]) -> Vec<u8> {
    let mut mac = hmac::Context::with_key(&key.mac);
    mac.update(head);
    mac.update(packet_id);
    mac.update(body);
    let tag = mac.sign();
    let mut out = Vec::with_capacity(head.len() + TLS_CRYPT_OVERHEAD + body.len());
    out.extend_from_slice(head);
    out.extend_from_slice(packet_id);
    out.extend_from_slice(tag.as_ref());
    let start = out.len();
    out.extend_from_slice(body);
    key.ctr(tag.as_ref()).apply_keystream(&mut out[start..]);
    out
}

impl ControlAuth {
    /// Wrapping for `config`, sending `time` (Unix seconds, truncated to 32 bits as
    /// openvpn does) in every packet id.
    pub(crate) fn new(config: &ControlAuthConfig, time: u32) -> Self {
        let mode = match config {
            ControlAuthConfig::None => Mode::None,
            ControlAuthConfig::TlsAuth { key, digest } => {
                let algorithm = digest_algorithm(*digest);
                let tag_len = algorithm.digest_algorithm().output_len();
                Mode::Auth {
                    send: hmac::Key::new(algorithm, &key.hmac(KeyIndex::One)[..tag_len]),
                    recv: hmac::Key::new(algorithm, &key.hmac(KeyIndex::Zero)[..tag_len]),
                    tag_len,
                }
            }
            ControlAuthConfig::TlsCrypt(key) => Mode::Crypt {
                send: CryptKey::new(key, KeyIndex::One),
                recv: CryptKey::new(key, KeyIndex::Zero),
            },
        };
        Self {
            mode,
            send_id: 0,
            send_time: time,
            replay: ReplayWindow::default(),
        }
    }

    /// No wrapping.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn none() -> Self {
        Self::new(&ControlAuthConfig::None, 0)
    }

    /// Bytes the wrapping adds to every control packet.
    pub(crate) fn overhead(&self) -> usize {
        match &self.mode {
            Mode::None => 0,
            Mode::Auth { tag_len, .. } => tag_len + PACKET_ID_LEN,
            Mode::Crypt { .. } => TLS_CRYPT_OVERHEAD,
        }
    }

    fn next_packet_id(&mut self) -> Result<[u8; PACKET_ID_LEN], VpnError> {
        // openvpn lets the long form roll over once its time has moved on; four
        // billion control packets in one session do not happen, so end it instead.
        self.send_id = self
            .send_id
            .checked_add(1)
            .ok_or_else(|| VpnError::TunnelLost("control packet ids exhausted".into()))?;
        let mut id = [0u8; PACKET_ID_LEN];
        id[..4].copy_from_slice(&self.send_id.to_be_bytes());
        id[4..].copy_from_slice(&self.send_time.to_be_bytes());
        Ok(id)
    }

    /// Wraps one encoded control packet for the wire.
    pub(crate) fn wrap(&mut self, packet: Vec<u8>) -> Result<Vec<u8>, VpnError> {
        if matches!(self.mode, Mode::None) {
            return Ok(packet);
        }
        debug_assert!(packet.len() >= HEADER_LEN, "an encoded control packet");
        let packet_id = self.next_packet_id()?;
        let (head, body) = packet.split_at(HEADER_LEN.min(packet.len()));
        Ok(match &self.mode {
            Mode::None => unreachable!("handled above"),
            Mode::Auth { send, .. } => {
                let mut mac = hmac::Context::with_key(send);
                mac.update(&packet_id);
                mac.update(head);
                mac.update(body);
                let tag = mac.sign();
                let mut out = Vec::with_capacity(packet.len() + self.overhead());
                out.extend_from_slice(head);
                out.extend_from_slice(tag.as_ref());
                out.extend_from_slice(&packet_id);
                out.extend_from_slice(body);
                out
            }
            Mode::Crypt { send, .. } => tls_crypt_seal(send, head, &packet_id, body),
        })
    }

    /// Authenticates and decrypts one datagram and tests its packet id against the
    /// replay window without recording it. Returns the encoded control packet (in
    /// `scratch` when wrapping is on) and the packet id to pass to
    /// [`ControlAuth::commit`] once the packet is known to belong to this session; `None`
    /// without wrapping. As in openvpn, where `tls_pre_decrypt` matches the session
    /// before the replay state changes, an authentic packet for another session must not
    /// move the window.
    pub(crate) fn verify<'a>(
        &self,
        datagram: &'a [u8],
        scratch: &'a mut Zeroizing<Vec<u8>>,
    ) -> Result<(&'a [u8], Option<PacketId>), UnwrapError> {
        scratch.clear();
        let packet_id: &[u8] = match &self.mode {
            Mode::None => return Ok((datagram, None)),
            Mode::Auth { recv, tag_len, .. } => {
                if datagram.len() < HEADER_LEN + tag_len + PACKET_ID_LEN {
                    return Err(UnwrapError::Malformed);
                }
                let (head, rest) = datagram.split_at(HEADER_LEN);
                let (tag, rest) = rest.split_at(*tag_len);
                let (packet_id, body) = rest.split_at(PACKET_ID_LEN);
                scratch.extend_from_slice(packet_id);
                scratch.extend_from_slice(head);
                scratch.extend_from_slice(body);
                hmac::verify(recv, scratch, tag).map_err(|_| UnwrapError::Unauthenticated)?;
                scratch.drain(..PACKET_ID_LEN);
                packet_id
            }
            Mode::Crypt { recv, .. } => {
                if datagram.len() < HEADER_LEN + TLS_CRYPT_OVERHEAD {
                    return Err(UnwrapError::Malformed);
                }
                let (authenticated, rest) = datagram.split_at(HEADER_LEN + PACKET_ID_LEN);
                let (tag, ciphertext) = rest.split_at(TAG_LEN);
                scratch.extend_from_slice(authenticated);
                scratch.extend_from_slice(ciphertext);
                recv.ctr(tag)
                    .apply_keystream(&mut scratch[authenticated.len()..]);
                hmac::verify(&recv.mac, scratch, tag).map_err(|_| UnwrapError::Unauthenticated)?;
                scratch.drain(HEADER_LEN..HEADER_LEN + PACKET_ID_LEN);
                &authenticated[HEADER_LEN..]
            }
        };
        let packet_id = PacketId {
            id: u32::from_be_bytes(packet_id[..4].try_into().expect("4 bytes")),
            time: u32::from_be_bytes(packet_id[4..].try_into().expect("4 bytes")),
        };
        if !self.replay.test(packet_id) {
            return Err(UnwrapError::Replayed);
        }
        Ok((scratch.as_slice(), Some(packet_id)))
    }

    /// Records the packet id of a datagram that [`ControlAuth::verify`] accepted and the
    /// caller matched to this session. Call it without handling other datagrams in
    /// between, so the id is still new.
    pub(crate) fn commit(&mut self, packet_id: Option<PacketId>) {
        if let Some(p) = packet_id {
            self.replay.add(p);
        }
    }

    /// [`ControlAuth::verify`] then [`ControlAuth::commit`], with no session checks in
    /// between: for tests and the fuzz entry point.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn unwrap<'a>(
        &mut self,
        datagram: &'a [u8],
        scratch: &'a mut Zeroizing<Vec<u8>>,
    ) -> Result<&'a [u8], UnwrapError> {
        let (packet, packet_id) = self.verify(datagram, scratch)?;
        self.commit(packet_id);
        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{
        SERVER_RESET_PLAIN, SERVER_RESET_TLS_AUTH, SERVER_RESET_TLS_CRYPT, UPSTREAM_KEY_PEM, hex,
    };

    fn key() -> StaticKey {
        StaticKey::from_pem(UPSTREAM_KEY_PEM.as_bytes()).unwrap()
    }

    fn tls_crypt(time: u32) -> ControlAuth {
        ControlAuth::new(&ControlAuthConfig::TlsCrypt(key()), time)
    }

    fn tls_auth(digest: TlsAuthDigest, time: u32) -> ControlAuth {
        ControlAuth::new(&ControlAuthConfig::TlsAuth { key: key(), digest }, time)
    }

    /// `client_reset_v2_tls_crypt` of openvpn `tests/unit_tests/openvpn/test_pkt.c`: a
    /// client `HARD_RESET_CLIENT_V2` (no ACKs, message id 0) with packet id 1.
    const UPSTREAM_CLIENT_RESET_TLS_CRYPT: &str = "38 f419cb12d1f9e48f 00000001 61d3f8e1
        330206f5 6802be44 fbed9050 64e3db43 416bec5e 52671946 2b7eb90c 96defc9b 05c44879 f7";
    /// `client_reset_v2_tls_auth` of the same file, HMAC-SHA1, packet id 1.
    const UPSTREAM_CLIENT_RESET_TLS_AUTH: &str = "38 de694c5c7bfba274
        93537c1ded4e781529ae7cfe4b8c6d6b2b51f05a 00000001 61d3bf6c 00 00000000";

    fn unwrap_owned(auth: &mut ControlAuth, d: &[u8]) -> Result<Vec<u8>, UnwrapError> {
        let mut scratch = Zeroizing::new(Vec::new());
        auth.unwrap(d, &mut scratch).map(<[u8]>::to_vec)
    }

    #[test]
    fn tls_crypt_wrap_matches_the_upstream_client_reset() {
        let mut auth = tls_crypt(0x61d3_f8e1);
        let plain = hex("38 f419cb12d1f9e48f 00 00000000");
        assert_eq!(
            auth.wrap(plain).unwrap(),
            hex(UPSTREAM_CLIENT_RESET_TLS_CRYPT)
        );
    }

    #[test]
    fn tls_crypt_seal_matches_the_upstream_dynamic_key_vector() {
        // openvpn `test_tls_crypt.c` `test_tls_crypt_secure_reneg_key`: every key byte
        // 0xba, packet id 1, time 0, no header, plaintext "1234567890".
        let key = CryptKey {
            cipher: Zeroizing::new([0xba; CIPHER_KEY_LEN]),
            mac: hmac::Key::new(hmac::HMAC_SHA256, &[0xba; TAG_LEN]),
        };
        let out = tls_crypt_seal(&key, &[], &[0, 0, 0, 1, 0, 0, 0, 0], b"1234567890");
        let expected = hex(
            "0000000100000000 e319277f1c8d6e6a7796a855337b9cfb56e1f13a870e6647
            dfa195c92c17a015ba4967a11d55ea1a06a7",
        );
        assert_eq!(out, expected);
    }

    #[test]
    fn tls_crypt_unwraps_an_independent_server_vector() {
        let mut auth = tls_crypt(1);
        let wire = hex(SERVER_RESET_TLS_CRYPT);
        assert_eq!(
            unwrap_owned(&mut auth, &wire).unwrap(),
            hex(SERVER_RESET_PLAIN)
        );
        assert_eq!(
            unwrap_owned(&mut auth, &wire),
            Err(UnwrapError::Replayed),
            "the same packet id twice"
        );
    }

    #[test]
    fn tls_crypt_refuses_the_clients_own_direction_and_any_flipped_byte() {
        // The upstream client packet is sealed with keys[1]; the client opens keys[0].
        let mut auth = tls_crypt(1);
        let client = hex(UPSTREAM_CLIENT_RESET_TLS_CRYPT);
        assert_eq!(
            unwrap_owned(&mut auth, &client),
            Err(UnwrapError::Unauthenticated)
        );
        let wire = hex(SERVER_RESET_TLS_CRYPT);
        for i in 0..wire.len() {
            let mut bad = wire.clone();
            bad[i] ^= 0x01;
            assert_eq!(
                unwrap_owned(&mut auth, &bad),
                Err(UnwrapError::Unauthenticated),
                "byte {i}"
            );
        }
        for len in 0..HEADER_LEN + TLS_CRYPT_OVERHEAD {
            assert_eq!(
                unwrap_owned(&mut auth, &wire[..len]),
                Err(UnwrapError::Malformed)
            );
        }
        // None of the failures touched the replay window.
        assert_eq!(
            unwrap_owned(&mut auth, &wire).unwrap(),
            hex(SERVER_RESET_PLAIN)
        );
    }

    #[test]
    fn tls_auth_wrap_matches_the_upstream_client_reset() {
        let mut auth = tls_auth(TlsAuthDigest::Sha1, 0x61d3_bf6c);
        let plain = hex("38 de694c5c7bfba274 00 00000000");
        assert_eq!(
            auth.wrap(plain).unwrap(),
            hex(UPSTREAM_CLIENT_RESET_TLS_AUTH)
        );
    }

    #[test]
    fn tls_auth_unwraps_independent_server_vectors_per_digest() {
        for (digest, head) in SERVER_RESET_TLS_AUTH {
            let mut wire = hex(head);
            wire.extend_from_slice(&hex(SERVER_RESET_PLAIN)[HEADER_LEN..]);
            let mut auth = tls_auth(digest, 1);
            assert_eq!(auth.overhead() + hex(SERVER_RESET_PLAIN).len(), wire.len());
            assert_eq!(
                unwrap_owned(&mut auth, &wire).unwrap(),
                hex(SERVER_RESET_PLAIN),
                "{digest:?}"
            );
            assert_eq!(unwrap_owned(&mut auth, &wire), Err(UnwrapError::Replayed));
            // Another digest never authenticates it.
            let other = if digest == TlsAuthDigest::Sha1 {
                TlsAuthDigest::Sha256
            } else {
                TlsAuthDigest::Sha1
            };
            assert_eq!(
                unwrap_owned(&mut tls_auth(other, 1), &wire),
                Err(UnwrapError::Unauthenticated),
                "{digest:?}"
            );
            for i in 0..wire.len() {
                let mut bad = wire.clone();
                bad[i] ^= 0x80;
                assert_eq!(
                    unwrap_owned(&mut tls_auth(digest, 1), &bad),
                    Err(UnwrapError::Unauthenticated),
                    "{digest:?} byte {i}"
                );
            }
        }
        let mut auth = tls_auth(TlsAuthDigest::Sha1, 1);
        assert_eq!(
            unwrap_owned(&mut auth, &hex(UPSTREAM_CLIENT_RESET_TLS_AUTH)),
            Err(UnwrapError::Unauthenticated),
            "keys[1] is the client's sending key"
        );
        assert_eq!(
            unwrap_owned(&mut auth, &[0x40; HEADER_LEN + 20 + PACKET_ID_LEN - 1]),
            Err(UnwrapError::Malformed)
        );
    }

    #[test]
    fn packet_ids_count_from_one_with_a_fixed_time() {
        let cases = [
            (tls_crypt(0x0102_0304), HEADER_LEN),
            (
                tls_auth(TlsAuthDigest::Sha256, 0x0102_0304),
                HEADER_LEN + 32,
            ),
        ];
        for (mut auth, id_at) in cases {
            for expected in 1u32..=3 {
                let out = auth
                    .wrap(hex("28 0102030405060708 01 00000000 a1a2a3a4a5a6a7a8"))
                    .unwrap();
                assert_eq!(out[id_at..id_at + 4], expected.to_be_bytes());
                assert_eq!(out[id_at + 4..id_at + 8], [1, 2, 3, 4]);
                assert_eq!(out.len(), 22 + auth.overhead());
            }
        }
        let mut auth = tls_crypt(0);
        auth.send_id = u32::MAX;
        assert!(matches!(
            auth.wrap(vec![0x20; HEADER_LEN + 5]),
            Err(VpnError::TunnelLost(_))
        ));
    }

    #[test]
    fn no_wrapping_passes_packets_through() {
        let mut auth = ControlAuth::none();
        assert_eq!(auth.overhead(), 0);
        assert_eq!(auth.wrap(vec![1, 2, 3]).unwrap(), vec![1, 2, 3]);
        assert_eq!(unwrap_owned(&mut auth, &[4, 5]).unwrap(), vec![4, 5]);
    }

    #[test]
    fn replay_window_follows_openvpn_backtrack_mode() {
        let mut w = ReplayWindow::default();
        assert!(
            !w.check_and_add(PacketId { id: 0, time: 10 }),
            "id 0 is never valid"
        );
        assert!(w.check_and_add(PacketId { id: 5, time: 10 }));
        assert!(!w.check_and_add(PacketId { id: 5, time: 10 }));
        assert!(
            w.check_and_add(PacketId { id: 3, time: 10 }),
            "reordered within the window"
        );
        assert!(!w.check_and_add(PacketId { id: 3, time: 10 }));
        assert!(w.check_and_add(PacketId { id: 70, time: 10 }));
        assert!(
            w.check_and_add(PacketId { id: 7, time: 10 }),
            "63 behind the highest"
        );
        assert!(
            !w.check_and_add(PacketId { id: 6, time: 10 }),
            "64 behind the highest"
        );
        assert!(!w.check_and_add(PacketId { id: 4, time: 10 }));
        assert!(
            w.check_and_add(PacketId { id: 500, time: 10 }),
            "a jump beyond the window"
        );
        assert!(!w.check_and_add(PacketId { id: 70, time: 10 }));
        assert!(
            !w.check_and_add(PacketId { id: 600, time: 9 }),
            "time going back"
        );
        assert!(
            w.check_and_add(PacketId { id: 1, time: 11 }),
            "a later time restarts the window"
        );
        assert!(!w.check_and_add(PacketId { id: 1, time: 11 }));
        assert!(!w.check_and_add(PacketId { id: 501, time: 10 }));
    }
}

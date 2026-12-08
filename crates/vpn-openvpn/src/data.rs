//! AES-256-GCM `DATA_V2` data channel with a replay window.
//!
//! Packet layout (openvpn `crypto.c`, `ssl.c`): `[DATA_V2 << 3 | key_id][peer_id:24]
//! [packet_id:32][tag:16][ciphertext]`. Nonce = `packet_id ‖ implicit_iv(8)`; additional
//! data = the first four header bytes ‖ `packet_id`. The tag precedes the ciphertext.

use std::time::{Duration, Instant};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, Tag, UnboundKey};
use vpn_core::VpnError;

use crate::control::{KEY_MATERIAL_LEN, KeyMaterial};
use crate::wire::{DATA_V2, split_header};

/// Plaintext of a keepalive (`ping.c`).
pub(crate) const PING_MAGIC: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];
/// Prefix of an OCC message (`occ.c`).
pub(crate) const OCC_MAGIC: [u8; 16] = [
    0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c,
];
/// OCC opcode announcing that the sender exits (`occ.h`).
pub(crate) const OCC_EXIT: u8 = 6;
/// Header length: opcode/peer id (4) + packet id (4).
const HEADER: usize = 8;
/// AEAD tag length.
const TAG: usize = 16;
/// Bytes added to each plaintext.
pub(crate) const OVERHEAD: usize = HEADER + TAG;
/// Replay window in packets (openvpn default `replay-window 64 15`).
const REPLAY_WINDOW: u32 = 64;
/// Late packets are accepted only this long after a higher packet id arrived.
const REPLAY_TIME: Duration = Duration::from_secs(15);

/// One direction's key: cipher key and implicit IV.
struct DirectionKey {
    key: LessSafeKey,
    implicit_iv: [u8; 8],
}

impl DirectionKey {
    /// From one 128-byte half of the key block: cipher 64 (AES-256 uses the first
    /// 32), then hmac 64 (the implicit IV is its first 8 bytes for AEAD ciphers).
    fn new(half: &[u8]) -> Self {
        let key = UnboundKey::new(&AES_256_GCM, &half[..32]).expect("32-byte AES-256 key");
        let mut implicit_iv = [0u8; 8];
        implicit_iv.copy_from_slice(&half[64..72]);
        Self {
            key: LessSafeKey::new(key),
            implicit_iv,
        }
    }

    fn nonce(&self, packet_id: u32) -> Nonce {
        let mut n = [0u8; NONCE_LEN];
        n[..4].copy_from_slice(&packet_id.to_be_bytes());
        n[4..].copy_from_slice(&self.implicit_iv);
        Nonce::assume_unique_for_key(n)
    }
}

/// Sliding replay window; the caller checks before decrypting and commits after.
#[derive(Debug, Default)]
pub(crate) struct ReplayWindow {
    /// Highest accepted id (0 = none yet).
    highest: u32,
    /// Bit i set = id `highest - i` accepted.
    bits: u64,
    /// When `highest` was accepted.
    highest_at: Option<Instant>,
}

impl ReplayWindow {
    /// True when `id` may be accepted at `now`. Does not change state.
    pub(crate) fn check(&self, id: u32, now: Instant) -> bool {
        if id == 0 {
            return false;
        }
        if id > self.highest {
            return true;
        }
        let back = self.highest - id;
        back < REPLAY_WINDOW
            && self.bits & (1 << back) == 0
            && self
                .highest_at
                .is_none_or(|t| now.duration_since(t) <= REPLAY_TIME)
    }

    /// Records `id` as accepted; call only after a successful [`ReplayWindow::check`]
    /// and authentication.
    pub(crate) fn commit(&mut self, id: u32, now: Instant) {
        if id > self.highest {
            let shift = id - self.highest;
            self.bits = if shift >= 64 { 0 } else { self.bits << shift };
            self.bits |= 1;
            self.highest = id;
            self.highest_at = Some(now);
        } else {
            self.bits |= 1 << (self.highest - id);
        }
    }
}

/// What an accepted data packet carried.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Inbound {
    /// An inner IP packet.
    Packet(Vec<u8>),
    /// A keepalive.
    Ping,
    /// An OCC message with its opcode.
    Occ(Option<u8>),
}

/// Why an inbound packet was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DropReason {
    /// Too short, wrong opcode, key id or peer id, or packet id 0.
    Header,
    /// Replayed or too old.
    Replay,
    /// Authentication failed.
    Auth,
}

/// Data channel of one session (key id 0).
pub(crate) struct DataChannel {
    tx: DirectionKey,
    rx: DirectionKey,
    peer_id: u32,
    next_tx_id: u32,
    replay: ReplayWindow,
}

impl DataChannel {
    /// Splits the TLS-EKM block: client→server keys first. `client` selects our side.
    pub(crate) fn new(keys: &KeyMaterial, peer_id: u32, client: bool) -> Self {
        let half = KEY_MATERIAL_LEN / 2;
        let (c2s, s2c) = (
            DirectionKey::new(&keys[..half]),
            DirectionKey::new(&keys[half..]),
        );
        let (tx, rx) = if client { (c2s, s2c) } else { (s2c, c2s) };
        Self {
            tx,
            rx,
            peer_id: peer_id & 0x00ff_ffff,
            next_tx_id: 1,
            replay: ReplayWindow::default(),
        }
    }

    fn header(&self) -> [u8; 4] {
        let mut h = (self.peer_id).to_be_bytes();
        h[0] = DATA_V2 << 3;
        h
    }

    /// Encrypts `plaintext` into `out` (cleared first). Fails with `TunnelLost` before
    /// the 32-bit packet id would wrap: the key must not be reused.
    pub(crate) fn seal(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<(), VpnError> {
        if self.next_tx_id == u32::MAX {
            return Err(VpnError::TunnelLost(
                "data channel packet ids exhausted; renegotiation is not supported".into(),
            ));
        }
        let id = self.next_tx_id;
        self.next_tx_id += 1;
        let head = self.header();
        out.clear();
        out.extend_from_slice(&head);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&[0u8; TAG]);
        out.extend_from_slice(plaintext);
        let aad: [u8; HEADER] = out[..HEADER].try_into().expect("header length");
        let tag = self
            .tx
            .key
            .seal_in_place_separate_tag(self.tx.nonce(id), Aad::from(aad), &mut out[OVERHEAD..])
            .map_err(|_| VpnError::Engine("aead seal failed".into()))?;
        out[HEADER..OVERHEAD].copy_from_slice(tag.as_ref());
        Ok(())
    }

    /// Checks, decrypts and records one data datagram. The replay window advances only
    /// after authentication succeeds.
    pub(crate) fn open(&mut self, datagram: &[u8], now: Instant) -> Result<Inbound, DropReason> {
        if datagram.len() < OVERHEAD {
            return Err(DropReason::Header);
        }
        let (opcode, key_id) = split_header(datagram[0]);
        let peer = u32::from_be_bytes([0, datagram[1], datagram[2], datagram[3]]);
        let id = u32::from_be_bytes(datagram[4..8].try_into().expect("4 bytes"));
        if opcode != DATA_V2 || key_id != 0 || peer != self.peer_id || id == 0 {
            return Err(DropReason::Header);
        }
        if !self.replay.check(id, now) {
            return Err(DropReason::Replay);
        }
        let aad: [u8; HEADER] = datagram[..HEADER].try_into().expect("header length");
        let tag = Tag::try_from(&datagram[HEADER..OVERHEAD]).map_err(|_| DropReason::Header)?;
        let mut buf = datagram[OVERHEAD..].to_vec();
        let plain_len = self
            .rx
            .key
            .open_in_place_separate_tag(self.rx.nonce(id), Aad::from(aad), tag, &mut buf, 0..)
            .map_err(|_| DropReason::Auth)?
            .len();
        buf.truncate(plain_len);
        self.replay.commit(id, now);
        Ok(if buf == PING_MAGIC {
            Inbound::Ping
        } else if buf.starts_with(&OCC_MAGIC) {
            Inbound::Occ(buf.get(OCC_MAGIC.len()).copied())
        } else {
            Inbound::Packet(buf)
        })
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;

    fn keys() -> KeyMaterial {
        let mut k = Zeroizing::new([0u8; KEY_MATERIAL_LEN]);
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        k
    }

    fn pair() -> (DataChannel, DataChannel) {
        let k = keys();
        (
            DataChannel::new(&k, 7, true),
            DataChannel::new(&k, 7, false),
        )
    }

    #[test]
    fn round_trip_and_layout() {
        let (mut c, mut s) = pair();
        let mut out = Vec::new();
        c.seal(b"hello ip packet", &mut out).unwrap();
        assert_eq!(out.len(), OVERHEAD + 15);
        assert_eq!(out[..4], [DATA_V2 << 3, 0, 0, 7]);
        assert_eq!(out[4..8], 1u32.to_be_bytes());
        assert_eq!(
            s.open(&out, Instant::now()),
            Ok(Inbound::Packet(b"hello ip packet".to_vec()))
        );
        c.seal(b"x", &mut out).unwrap();
        assert_eq!(out[4..8], 2u32.to_be_bytes());
    }

    /// The tag sits between the header and the ciphertext: recompute it with ring over
    /// the expected AAD and compare.
    #[test]
    fn tag_precedes_ciphertext_and_aad_covers_header() {
        let k = keys();
        let mut c = DataChannel::new(&k, 0x0a0b0c, true);
        let mut out = Vec::new();
        c.seal(b"payload", &mut out).unwrap();
        let direct = DirectionKey::new(&k[..128]);
        let mut buf = b"payload".to_vec();
        let mut aad = vec![DATA_V2 << 3, 0x0a, 0x0b, 0x0c];
        aad.extend_from_slice(&1u32.to_be_bytes());
        let tag = direct
            .key
            .seal_in_place_separate_tag(direct.nonce(1), Aad::from(&aad), &mut buf)
            .unwrap();
        assert_eq!(&out[8..24], tag.as_ref());
        assert_eq!(&out[24..], &buf[..]);
    }

    #[test]
    fn key_directions_are_split() {
        let k = keys();
        let mut c = DataChannel::new(&k, 7, true);
        let mut c2 = DataChannel::new(&k, 7, true);
        let mut out = Vec::new();
        c.seal(b"abc", &mut out).unwrap();
        // Another client cannot open client->server traffic.
        assert_eq!(c2.open(&out, Instant::now()), Err(DropReason::Auth));
        let first: Vec<u8> = k[..128].to_vec();
        let direct = DirectionKey::new(&first);
        assert_eq!(direct.implicit_iv, k[64..72]);
    }

    #[test]
    fn tampering_is_rejected() {
        let (mut c, mut s) = pair();
        let mut out = Vec::new();
        c.seal(b"abcdef", &mut out).unwrap();
        for i in [1usize, 3, 7, 10, 29] {
            let mut bad = out.clone();
            bad[i] ^= 1;
            let r = s.open(&bad, Instant::now());
            assert!(
                matches!(r, Err(DropReason::Auth | DropReason::Header)),
                "byte {i}: {r:?}"
            );
        }
        assert!(s.open(&out, Instant::now()).is_ok());
    }

    #[test]
    fn header_checks() {
        let (mut c, mut s) = pair();
        let mut out = Vec::new();
        c.seal(b"abc", &mut out).unwrap();
        let now = Instant::now();
        let mut key1 = out.clone();
        key1[0] |= 1;
        assert_eq!(s.open(&key1, now), Err(DropReason::Header));
        let mut peer = out.clone();
        peer[3] = 8;
        assert_eq!(s.open(&peer, now), Err(DropReason::Header));
        let mut zero = out.clone();
        zero[4..8].copy_from_slice(&[0; 4]);
        assert_eq!(s.open(&zero, now), Err(DropReason::Header));
        assert_eq!(s.open(&out[..20], now), Err(DropReason::Header));
    }

    #[test]
    fn replay_and_too_old_are_rejected() {
        let (mut c, mut s) = pair();
        let t = Instant::now();
        let mut packets = Vec::new();
        for _ in 0..70 {
            let mut out = Vec::new();
            c.seal(b"p", &mut out).unwrap();
            packets.push(out);
        }
        assert!(s.open(&packets[5], t).is_ok());
        assert_eq!(s.open(&packets[5], t), Err(DropReason::Replay));
        assert!(s.open(&packets[2], t).is_ok(), "reordered within window");
        assert!(s.open(&packets[69], t).is_ok());
        assert_eq!(
            s.open(&packets[3], t),
            Err(DropReason::Replay),
            "id 4 is 66 behind 70"
        );
        assert!(s.open(&packets[60], t + REPLAY_TIME).is_ok());
        assert_eq!(
            s.open(&packets[61], t + REPLAY_TIME + Duration::from_secs(1)),
            Err(DropReason::Replay),
            "late beyond the time window"
        );
    }

    #[test]
    fn forged_high_id_does_not_advance_the_window() {
        let (mut c, mut s) = pair();
        let t = Instant::now();
        let mut out = Vec::new();
        c.seal(b"first", &mut out).unwrap();
        let mut forged = out.clone();
        forged[4..8].copy_from_slice(&1_000_000u32.to_be_bytes());
        assert_eq!(s.open(&forged, t), Err(DropReason::Auth));
        assert!(s.open(&out, t).is_ok(), "low id still accepted");
    }

    #[test]
    fn ping_and_occ_are_recognised() {
        let (mut c, mut s) = pair();
        let mut out = Vec::new();
        c.seal(&PING_MAGIC, &mut out).unwrap();
        assert_eq!(s.open(&out, Instant::now()), Ok(Inbound::Ping));
        let mut occ = OCC_MAGIC.to_vec();
        occ.push(OCC_EXIT);
        c.seal(&occ, &mut out).unwrap();
        assert_eq!(
            s.open(&out, Instant::now()),
            Ok(Inbound::Occ(Some(OCC_EXIT)))
        );
    }

    #[test]
    fn packet_id_exhaustion_fails_before_wrap() {
        let (mut c, _) = pair();
        c.next_tx_id = u32::MAX - 1;
        let mut out = Vec::new();
        c.seal(b"last", &mut out).unwrap();
        assert!(matches!(
            c.seal(b"x", &mut out),
            Err(VpnError::TunnelLost(_))
        ));
    }
}

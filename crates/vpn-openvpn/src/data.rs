//! AES-256-GCM data channel with a replay window.
//!
//! Packet layout (openvpn `crypto.c`, `ssl.c`): `[DATA_V2 << 3 | key_id][peer_id:24]
//! [packet_id:32][tag:16][ciphertext]`. Nonce = `packet_id ‖ implicit_iv(8)`; additional
//! data = the first four header bytes ‖ `packet_id`. The tag precedes the ciphertext.
//!
//! A server that pushes no peer id uses the older `DATA_V1`: `[DATA_V1 << 3 | key_id]
//! [packet_id:32][tag:16][ciphertext]`, with `packet_id` alone as additional data. A
//! changed first byte then names no key or another one, and the tag does not verify.
//!
//! [`DataChannel`] is one key id. [`DataKeys`] holds the keys of a session across
//! renegotiations: each with its own replay window, inbound accepted on every installed
//! key, outbound on one key chosen by the renegotiation rules.

use std::time::{Duration, Instant};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, Tag, UnboundKey};
use vpn_core::{ReplayWindow, VpnError};
use zeroize::Zeroize;

use crate::control::{KEY_MATERIAL_LEN, KeyMaterial};
use crate::wire::{DATA_V1, DATA_V2, split_header};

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
/// Longest header: opcode/peer id (4) + packet id (4).
const HEADER: usize = 8;
/// Packet id length.
const PACKET_ID: usize = 4;
/// AEAD tag length.
const TAG: usize = 16;
/// Most bytes added to each plaintext.
pub(crate) const OVERHEAD: usize = HEADER + TAG;
/// Late packets (openvpn default `replay-window 64 15`; the 64-packet window is
/// [`vpn_core::REPLAY_WINDOW`]) are accepted only this long after a higher packet id arrived.
const REPLAY_TIME: Duration = Duration::from_secs(15);
/// Outbound packet id from which the client asks for a renegotiation (openvpn
/// `packet_id.h`, `PACKET_ID_WRAP_TRIGGER`), well before the id would wrap.
pub(crate) const RENEGOTIATE_AT_PACKET_ID: u32 = 0xFF00_0000;
/// Most AES blocks and packets under one key and direction. Up to here an attacker tells
/// AES-GCM from an ideal cipher with a probability of at most 2^-57
/// (draft-irtf-cfrg-aead-limits, the bound openvpn 2.7 uses). Full-size packets reach it
/// after about a terabyte, long before their ids run out.
const KEY_USAGE_LIMIT: u64 = 1 << 36;
/// Usage from which the client asks for a renegotiation.
const RENEGOTIATE_AT_USAGE: u64 = KEY_USAGE_LIMIT / 8 * 7;
/// Packets that may fail authentication under one key before it opens nothing more, which
/// bounds the chance of a forgery.
const FORGERY_LIMIT: u64 = 1 << 36;

/// One direction's key: cipher key and implicit IV. The implicit IV is zeroized on drop;
/// ring keeps its expanded AES key schedule in memory it does not zeroize.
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

impl Drop for DirectionKey {
    fn drop(&mut self) {
        self.implicit_iv.zeroize();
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

/// Data channel of one key id.
pub(crate) struct DataChannel {
    key_id: u8,
    tx: DirectionKey,
    rx: DirectionKey,
    /// `None`: `DATA_V1` packets.
    peer_id: Option<u32>,
    next_tx_id: u32,
    /// [`usage`] of everything sealed and opened with this key.
    tx_usage: u64,
    rx_usage: u64,
    /// Packets that failed authentication.
    forged: u64,
    replay: ReplayWindow,
}

/// What one packet adds to a key's usage: the blocks of its plaintext, one for the
/// additional data, and the invocation itself.
fn usage(plaintext: usize) -> u64 {
    plaintext.div_ceil(16) as u64 + 2
}

impl DataChannel {
    /// Convenience constructor for fixtures with the initial key.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn new(keys: &KeyMaterial, peer_id: Option<u32>, client: bool) -> Self {
        Self::for_key(0, keys, peer_id, client)
    }

    /// Splits the TLS-EKM block for key id `key_id` (0..=7): client→server
    /// keys first. `client` selects our side.
    pub(crate) fn for_key(
        key_id: u8,
        keys: &KeyMaterial,
        peer_id: Option<u32>,
        client: bool,
    ) -> Self {
        debug_assert!(key_id < 8, "key ids are three bits");
        let half = KEY_MATERIAL_LEN / 2;
        let (c2s, s2c) = (
            DirectionKey::new(&keys[..half]),
            DirectionKey::new(&keys[half..]),
        );
        let (tx, rx) = if client { (c2s, s2c) } else { (s2c, c2s) };
        Self {
            key_id: key_id & 0x07,
            tx,
            rx,
            peer_id: peer_id.map(|id| id & 0x00ff_ffff),
            next_tx_id: 1,
            tx_usage: 0,
            rx_usage: 0,
            forged: 0,
            replay: ReplayWindow::new(Some(REPLAY_TIME)),
        }
    }

    /// What precedes the packet id: four bytes with a peer id, one without.
    fn prefix(&self) -> ([u8; 4], usize) {
        match self.peer_id {
            Some(id) => {
                let mut h = id.to_be_bytes();
                h[0] = (DATA_V2 << 3) | self.key_id;
                (h, 4)
            }
            None => ([(DATA_V1 << 3) | self.key_id, 0, 0, 0], 1),
        }
    }

    /// Where the additional data starts: `DATA_V1` does not authenticate its first byte.
    fn aad_start(&self, prefix: usize) -> usize {
        if self.peer_id.is_some() { 0 } else { prefix }
    }

    /// True once the packet ids or the usage of either direction near their limit. The
    /// peer's direction counts too: a server without a limit of its own relies on us.
    pub(crate) fn wants_renegotiation(&self) -> bool {
        self.next_tx_id >= RENEGOTIATE_AT_PACKET_ID
            || self.tx_usage >= RENEGOTIATE_AT_USAGE
            || self.rx_usage >= RENEGOTIATE_AT_USAGE
            || self.forged >= FORGERY_LIMIT / 2
    }

    /// True when the key opens no more packets.
    fn inbound_spent(&self) -> bool {
        self.rx_usage >= KEY_USAGE_LIMIT || self.forged >= FORGERY_LIMIT
    }

    /// True when every packet id or the key's usage is spent: [`DataChannel::seal`] fails
    /// from now on.
    fn exhausted(&self) -> bool {
        self.next_tx_id == u32::MAX || self.tx_usage >= KEY_USAGE_LIMIT
    }

    /// Encrypts `plaintext` into `out` (cleared first). Fails with `TunnelLost` before
    /// the 32-bit packet id would wrap or the key's usage passes its limit.
    pub(crate) fn seal(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<(), VpnError> {
        if self.exhausted() {
            return Err(VpnError::TunnelLost(
                "data channel key used up before a renegotiation replaced it".into(),
            ));
        }
        let id = self.next_tx_id;
        self.next_tx_id += 1;
        self.tx_usage += usage(plaintext.len());
        let (prefix, len) = self.prefix();
        let header = len + PACKET_ID;
        out.clear();
        out.extend_from_slice(&prefix[..len]);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&[0u8; TAG]);
        out.extend_from_slice(plaintext);
        let (head, body) = out.split_at_mut(header + TAG);
        let aad = Aad::from(&head[self.aad_start(len)..header]);
        let tag = self
            .tx
            .key
            .seal_in_place_separate_tag(self.tx.nonce(id), aad, body)
            .map_err(|_| VpnError::Engine("aead seal failed".into()))?;
        head[header..].copy_from_slice(tag.as_ref());
        Ok(())
    }

    /// Checks, decrypts and records one data datagram. The replay window advances only
    /// after authentication succeeds.
    pub(crate) fn open(&mut self, datagram: &[u8], now: Instant) -> Result<Inbound, DropReason> {
        let (prefix, len) = self.prefix();
        let header = len + PACKET_ID;
        if datagram.len() < header + TAG || datagram[..len] != prefix[..len] {
            return Err(DropReason::Header);
        }
        let id = u32::from_be_bytes(datagram[len..header].try_into().expect("4 bytes"));
        if id == 0 {
            return Err(DropReason::Header);
        }
        if !self.replay.check(id, now) {
            return Err(DropReason::Replay);
        }
        if self.inbound_spent() {
            return Err(DropReason::Auth);
        }
        let aad = Aad::from(&datagram[self.aad_start(len)..header]);
        let tag = Tag::try_from(&datagram[header..header + TAG]).map_err(|_| DropReason::Header)?;
        let mut buf = datagram[header + TAG..].to_vec();
        let plain_len = self
            .rx
            .key
            .open_in_place_separate_tag(self.rx.nonce(id), aad, tag, &mut buf, 0..)
            .map_err(|_| {
                self.forged += 1;
                DropReason::Auth
            })?
            .len();
        buf.truncate(plain_len);
        self.rx_usage += usage(plain_len);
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

/// Most keys held at once: the current key, the lame duck and a key that was just
/// installed. The renegotiation logic retires keys before a fourth is installed.
const MAX_KEYS: usize = 3;

/// The data keys of one session, oldest first.
///
/// Every installed key opens inbound packets with its own replay window. Outbound
/// packets use one key: a newly installed key takes over only when
/// [`DataKeys::switch_to`] names it or the first authenticated packet arrives on it, as
/// openvpn's `tls_select_encryption_key` keeps the older key until then.
pub(crate) struct DataKeys {
    peer_id: Option<u32>,
    client: bool,
    keys: Vec<DataChannel>,
    /// Key id used for sealing; always one of `keys`.
    send: u8,
}

impl DataKeys {
    /// Starts with key id 0 from the first handshake's key material.
    pub(crate) fn new(keys: &KeyMaterial, peer_id: Option<u32>, client: bool) -> Self {
        Self {
            peer_id,
            client,
            keys: vec![DataChannel::for_key(0, keys, peer_id, client)],
            send: 0,
        }
    }

    fn position(&self, key_id: u8) -> Option<usize> {
        self.keys.iter().position(|k| k.key_id == key_id)
    }

    /// Adds the keys of a completed renegotiation as the newest key. Inbound packets
    /// open on it at once; sending stays on the current key.
    pub(crate) fn install(&mut self, key_id: u8, keys: &KeyMaterial) {
        if let Some(i) = self.position(key_id) {
            // A key id comes back only after it was retired; replace a stale entry.
            self.keys.remove(i);
        }
        if self.keys.len() >= MAX_KEYS {
            debug_assert!(false, "more than {MAX_KEYS} data keys");
            let oldest = self.keys[0].key_id;
            self.retire(oldest);
        }
        self.keys.push(DataChannel::for_key(
            key_id,
            keys,
            self.peer_id,
            self.client,
        ));
        if self.position(self.send).is_none() {
            self.send = key_id;
        }
    }

    /// Sends on `key_id` from now on, if it is installed and newer than the send key.
    /// Never moves back to an older key.
    pub(crate) fn switch_to(&mut self, key_id: u8) {
        if let (Some(new), Some(cur)) = (self.position(key_id), self.position(self.send))
            && new > cur
        {
            self.send = key_id;
        }
    }

    /// Drops `key_id`; its implicit IVs are zeroized. When it was the send key, sending
    /// moves to the oldest remaining key.
    pub(crate) fn retire(&mut self, key_id: u8) {
        let Some(i) = self.position(key_id) else {
            return;
        };
        self.keys.remove(i);
        if self.send == key_id
            && let Some(first) = self.keys.first()
        {
            self.send = first.key_id;
        }
    }

    /// Key id used for sealing.
    #[cfg(test)]
    pub(crate) fn send_key_id(&self) -> u8 {
        self.send
    }

    /// Moves the newest key's next outbound packet id, to reach the trigger in tests.
    #[cfg(test)]
    pub(crate) fn set_next_packet_id(&mut self, id: u32) {
        if let Some(k) = self.keys.last_mut() {
            k.next_tx_id = id;
        }
    }

    /// True when the newest key, the one sending ends up on, nears one of its limits.
    pub(crate) fn wants_renegotiation(&self) -> bool {
        self.keys
            .last()
            .is_some_and(DataChannel::wants_renegotiation)
    }

    /// True when the newest key received as much as one key may, or as many forgeries. An
    /// older key in that state only stops opening packets.
    pub(crate) fn inbound_spent(&self) -> bool {
        self.keys.last().is_some_and(DataChannel::inbound_spent)
    }

    /// Seals with the send key. A send key that is used up hands over to
    /// the newest key, when there is a newer one, instead of failing.
    pub(crate) fn seal(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<(), VpnError> {
        let Some(mut i) = self.position(self.send) else {
            return Err(VpnError::Engine("no data channel key to send on".into()));
        };
        if self.keys[i].exhausted() && i + 1 < self.keys.len() {
            i = self.keys.len() - 1;
            self.send = self.keys[i].key_id;
        }
        self.keys[i].seal(plaintext, out)
    }

    /// Opens a datagram with the key its header names. The first authenticated packet
    /// on a key newer than the send key moves sending to that key.
    pub(crate) fn open(&mut self, datagram: &[u8], now: Instant) -> Result<Inbound, DropReason> {
        let key_id = datagram
            .first()
            .map(|b| split_header(*b).1)
            .ok_or(DropReason::Header)?;
        let i = self.position(key_id).ok_or(DropReason::Header)?;
        let inbound = self.keys[i].open(datagram, now)?;
        self.switch_to(key_id);
        Ok(inbound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::fixed_key_material as keys;

    fn pair() -> (DataChannel, DataChannel) {
        let k = keys();
        (
            DataChannel::new(&k, Some(7), true),
            DataChannel::new(&k, Some(7), false),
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
        let mut c = DataChannel::new(&k, Some(0x0a0b0c), true);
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

    /// Without a peer id: one header byte, and the packet id alone as additional data.
    #[test]
    fn a_server_without_a_peer_id_gets_the_older_packet_format() {
        let k = keys();
        let mut c = DataChannel::for_key(2, &k, None, true);
        let mut s = DataChannel::for_key(2, &k, None, false);
        let (mut out, now) = (Vec::new(), Instant::now());
        c.seal(b"payload", &mut out).unwrap();
        let direct = DirectionKey::new(&k[..128]);
        let mut buf = b"payload".to_vec();
        let tag = direct
            .key
            .seal_in_place_separate_tag(direct.nonce(1), Aad::from(1u32.to_be_bytes()), &mut buf)
            .unwrap();
        let expected = [&[(DATA_V1 << 3) | 2, 0, 0, 0, 1], tag.as_ref(), &buf].concat();
        assert_eq!(out, expected);

        for (i, reason) in [
            (0, DropReason::Header),
            (4, DropReason::Auth),
            (5, DropReason::Auth),
            (21, DropReason::Auth),
        ] {
            let mut forged = out.clone();
            forged[i] ^= 0x80;
            assert_eq!(s.open(&forged, now), Err(reason), "byte {i}");
        }
        for len in 0..21 {
            assert_eq!(s.open(&out[..len], now), Err(DropReason::Header));
        }
        let opened = Ok(Inbound::Packet(b"payload".to_vec()));
        assert_eq!(s.open(&out, now), opened);
        assert_eq!(s.open(&out, now), Err(DropReason::Replay));
        // A session has one format: neither end takes the other's packets.
        let mut with_id = DataChannel::for_key(2, &k, Some(7), false);
        assert_eq!(with_id.open(&out, now), Err(DropReason::Header));
        DataChannel::for_key(2, &k, Some(7), true)
            .seal(b"payload", &mut out)
            .unwrap();
        assert_eq!(s.open(&out, now), Err(DropReason::Header));
    }

    #[test]
    fn key_directions_are_split() {
        let k = keys();
        let mut c = DataChannel::new(&k, Some(7), true);
        let mut c2 = DataChannel::new(&k, Some(7), true);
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

    fn sealed(c: &mut DataChannel, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        c.seal(plaintext, &mut out).unwrap();
        out
    }

    /// Distinct key material per key id.
    fn keys_for(key_id: u8) -> KeyMaterial {
        let mut k = keys();
        k.iter_mut().for_each(|b| *b ^= key_id.wrapping_mul(0x3b));
        k
    }

    #[test]
    fn key_id_is_in_the_header_and_checked() {
        let k = keys_for(5);
        let mut c = DataChannel::for_key(5, &k, Some(7), true);
        let mut s = DataChannel::for_key(5, &k, Some(7), false);
        let out = sealed(&mut c, b"abc");
        assert_eq!(out[0], (DATA_V2 << 3) | 5);
        assert_eq!(
            s.open(&out, Instant::now()),
            Ok(Inbound::Packet(b"abc".to_vec()))
        );
        let mut other = DataChannel::for_key(4, &k, Some(7), false);
        assert_eq!(other.open(&out, Instant::now()), Err(DropReason::Header));
    }

    #[test]
    fn old_key_opens_until_retired_and_each_key_has_its_own_replay_window() {
        let now = Instant::now();
        let mut client = DataKeys::new(&keys_for(0), Some(7), true);
        let mut server0 = DataChannel::for_key(0, &keys_for(0), Some(7), false);
        let mut server1 = DataChannel::for_key(1, &keys_for(1), Some(7), false);
        let old = sealed(&mut server0, b"old");
        client.install(1, &keys_for(1));
        assert_eq!(client.send_key_id(), 0, "sending stays on the old key");
        assert_eq!(client.open(&old, now), Ok(Inbound::Packet(b"old".to_vec())));
        assert_eq!(client.open(&old, now), Err(DropReason::Replay));
        // Packet id 1 on the new key is not a replay of packet id 1 on the old one.
        let new = sealed(&mut server1, b"new");
        assert_eq!(new[4..8], old[4..8]);
        assert_eq!(client.open(&new, now), Ok(Inbound::Packet(b"new".to_vec())));
        let late = sealed(&mut server0, b"late");
        assert!(client.open(&late, now).is_ok(), "lame duck still accepted");
        client.retire(0);
        let after = sealed(&mut server0, b"after");
        assert_eq!(client.open(&after, now), Err(DropReason::Header));
    }

    #[test]
    fn sending_moves_on_switch_or_first_packet_on_the_new_key_never_back() {
        let now = Instant::now();
        let mut client = DataKeys::new(&keys_for(0), Some(7), true);
        client.install(1, &keys_for(1));
        let mut out = Vec::new();
        client.seal(b"x", &mut out).unwrap();
        assert_eq!(split_header(out[0]).1, 0);
        // An inbound packet on the new key moves sending to it.
        let mut server1 = DataChannel::for_key(1, &keys_for(1), Some(7), false);
        client.open(&sealed(&mut server1, b"hi"), now).unwrap();
        assert_eq!(client.send_key_id(), 1);
        client.seal(b"x", &mut out).unwrap();
        assert_eq!(split_header(out[0]).1, 1);
        // A late switch to an older key is ignored, and so is a forged packet on a new key.
        client.switch_to(0);
        assert_eq!(client.send_key_id(), 1);
        client.install(2, &keys_for(2));
        let mut forged = sealed(&mut server1, b"f");
        forged[0] = (DATA_V2 << 3) | 2;
        assert_eq!(client.open(&forged, now), Err(DropReason::Auth));
        assert_eq!(client.send_key_id(), 1);
        client.switch_to(2);
        assert_eq!(client.send_key_id(), 2);
    }

    #[test]
    fn retiring_the_send_key_moves_sending_to_the_oldest_remaining_key() {
        let mut k = DataKeys::new(&keys_for(0), Some(7), true);
        k.install(1, &keys_for(1));
        k.retire(0);
        assert_eq!(k.send_key_id(), 1);
        k.install(2, &keys_for(2));
        k.install(3, &keys_for(3));
        k.retire(1);
        assert_eq!(k.send_key_id(), 2, "the older of the remaining keys");
    }

    #[test]
    fn packet_id_trigger_and_handover_on_exhaustion() {
        let mut k = DataKeys::new(&keys_for(0), Some(7), true);
        assert!(!k.wants_renegotiation());
        k.keys[0].next_tx_id = RENEGOTIATE_AT_PACKET_ID - 1;
        let mut out = Vec::new();
        k.seal(b"x", &mut out).unwrap();
        assert!(k.wants_renegotiation());
        // The renegotiated key wants no other one, though sending is still on the old key.
        k.install(1, &keys_for(1));
        assert!(!k.wants_renegotiation());
        k.keys[0].next_tx_id = u32::MAX;
        k.seal(b"x", &mut out).unwrap();
        assert_eq!(split_header(out[0]).1, 1, "exhausted send key hands over");
        assert_eq!(k.send_key_id(), 1);
    }
    #[test]
    fn a_key_near_its_usage_limit_is_replaced_and_never_used_past_it() {
        let mut k = DataKeys::new(&keys_for(0), Some(7), true);
        let mut out = Vec::new();
        k.seal(&[0; 1400], &mut out).unwrap();
        assert_eq!(k.keys[0].tx_usage, 88 + 2);
        k.keys[0].tx_usage = RENEGOTIATE_AT_USAGE - 1;
        assert!(!k.wants_renegotiation());
        k.seal(b"x", &mut out).unwrap();
        assert!(k.wants_renegotiation());
        k.keys[0].tx_usage = KEY_USAGE_LIMIT;
        let r = k.seal(b"x", &mut out);
        assert!(matches!(r, Err(VpnError::TunnelLost(_))));
        k.install(1, &keys_for(1));
        k.seal(b"x", &mut out).unwrap();
        assert_eq!(split_header(out[0]).1, 1, "a used up key hands over");
    }

    #[test]
    fn received_traffic_and_forgeries_wear_a_key_too() {
        let now = Instant::now();
        let mut client = DataKeys::new(&keys_for(0), Some(7), true);
        let mut server = DataChannel::for_key(0, &keys_for(0), Some(7), false);
        client.keys[0].rx_usage = RENEGOTIATE_AT_USAGE - 1;
        client.open(&sealed(&mut server, b"x"), now).unwrap();
        assert!(client.wants_renegotiation());

        client.keys[0].rx_usage = 0;
        client.keys[0].forged = FORGERY_LIMIT - 1;
        let mut forged = sealed(&mut server, b"x");
        forged[10] ^= 1;
        assert_eq!(client.open(&forged, now), Err(DropReason::Auth));
        assert!(client.wants_renegotiation());
        assert!(client.inbound_spent());
        let genuine = sealed(&mut server, b"x");
        assert_eq!(client.open(&genuine, now), Err(DropReason::Auth));

        client.keys[0].forged = 0;
        assert!(!client.inbound_spent());
        client.keys[0].rx_usage = KEY_USAGE_LIMIT;
        assert_eq!(client.open(&genuine, now), Err(DropReason::Auth));
        // The key that replaces it goes on.
        client.install(1, &keys_for(1));
        assert!(!client.inbound_spent());
    }
}

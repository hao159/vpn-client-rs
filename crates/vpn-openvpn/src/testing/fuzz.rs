//! Fuzz entry points over the real parsers and state machines, plus a fixed-key
//! data-channel handle for benchmarks.
//!
//! Every entry takes arbitrary bytes, ignores the result and must neither panic nor
//! run unbounded. Keys and the clock base are fixed so a crash input reproduces.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use zeroize::Zeroizing;

use crate::config::ControlAuthConfig;
use crate::control::{
    ControlChannel, RekeyTimers, options_name_our_cipher, server_key_method_2_len,
};
use crate::control_auth::ControlAuth;
use crate::data::{DataChannel, OCC_EXIT, OCC_MAGIC, PING_MAGIC};
use crate::push;
use crate::static_key::StaticKey;
use crate::testing::fixed_key_material;
use crate::testing::{
    SERVER_RESET_PLAIN, SERVER_RESET_TLS_AUTH, SERVER_RESET_TLS_CRYPT, UPSTREAM_KEY_PEM, hex,
};
use crate::tls::client_config;
use crate::wire::{
    ACK_V1, CONTROL_V1, ControlPacket, HARD_RESET_CLIENT_V2, HARD_RESET_SERVER_V2, MAX_ACKS_PARSED,
    SESSION_ID_LEN, SOFT_RESET_V1, SessionId,
};

/// Local session id of the fuzzed control channel; patched into every ACK array.
const LOCAL_SID: SessionId = *b"fuzz-sid";
/// Server session id used by the seeds (the unit tests' choice).
const REMOTE_SID: SessionId = [0x42; SESSION_ID_LEN];
/// Peer id of the fixed-key data channel.
const PEER_ID: u32 = 7;
/// Most datagrams one control input is split into.
const MAX_DATAGRAMS: usize = 32;
/// Most datagrams drained from the control channel after each input datagram.
const MAX_TRANSMITS: usize = 64;

/// Clock base captured once, so time-dependent checks see the same `now` in every run.
fn base_instant() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

/// The production TLS policy with no trusted CA and no client certificate: built once.
/// Arbitrary input cannot present a chain to any CA, so neither changes which server
/// messages are parsed before verification fails.
fn fuzz_client_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            client_config(&[], None, None, vpn_core::SecurityPolicy::STRICT)
                .expect("the fixed TLS policy builds with the ring provider")
        })
        .clone()
}

/// Parses one control datagram (`ControlPacket::decode`).
pub fn openvpn_packet(data: &[u8]) {
    let _ = ControlPacket::decode(data);
}

/// The TCP framing: the input's first byte sets the size of the reads. Every packet must
/// come out whole and in order, whatever the cuts.
pub fn openvpn_stream(data: &[u8]) {
    let Some((&chunk, stream)) = data.split_first() else {
        return;
    };
    let mut deframer = crate::link::Deframer::default();
    let mut out = vec![0u8; 4096];
    let mut rest = stream;
    for part in stream.chunks(usize::from(chunk).max(1)) {
        deframer.push(part);
        loop {
            match deframer.next(&mut out) {
                Ok(Some(n)) => {
                    assert_eq!(usize::from(u16::from_be_bytes([rest[0], rest[1]])), n);
                    assert_eq!(rest[2..2 + n], out[..n]);
                    rest = &rest[2 + n..];
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
}

/// Parses `data` as the text of a `PUSH_REPLY` (lossy UTF-8, as the control channel
/// does before calling the parser), as the first push and as a push after setup.
pub fn openvpn_push(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = push::parse(&text);
    let _ = push::parse_update(&text);
}

/// Runs the server key method 2 length parser on `data`, and the search for the cipher in
/// the options of a complete message; in production they see TLS plaintext only after the
/// handshake.
pub fn openvpn_key_method(data: &[u8]) {
    if let Ok(Some(len)) = server_key_method_2_len(data) {
        let _ = options_name_our_cipher(&data[..len]);
    }
}

/// The wrappings [`openvpn_control_auth`] tries, all with the key of openvpn's unit
/// tests: tls-crypt and tls-auth with each digest. Built once.
fn fuzz_control_auth_configs() -> &'static [ControlAuthConfig] {
    static CONFIGS: OnceLock<Vec<ControlAuthConfig>> = OnceLock::new();
    CONFIGS.get_or_init(|| {
        let key = || StaticKey::from_pem(UPSTREAM_KEY_PEM.as_bytes()).expect("the fixed key");
        let mut configs = vec![ControlAuthConfig::TlsCrypt(key())];
        for (digest, _) in SERVER_RESET_TLS_AUTH {
            configs.push(ControlAuthConfig::TlsAuth { key: key(), digest });
        }
        configs
    })
}

/// Unwraps `data` as a server control datagram under each wrapping of
/// `fuzz_control_auth_configs`, twice so the second pass meets the replay window, and
/// decodes what authenticates. Arbitrary input almost never authenticates; the seeds
/// (vectors wrapped outside this crate) do, and mutations of them reach every check.
pub fn openvpn_control_auth(data: &[u8]) {
    for config in fuzz_control_auth_configs() {
        let mut auth = ControlAuth::new(config, 0);
        for _ in 0..2 {
            let mut scratch = Zeroizing::new(Vec::new());
            if let Ok(packet) = auth.unwrap(data, &mut scratch) {
                let _ = ControlPacket::decode(packet);
            }
        }
    }
}

/// Parses `data` as an "OpenVPN Static key V1" file.
pub fn openvpn_static_key(data: &[u8]) {
    let _ = StaticKey::from_pem(data);
}

/// Feeds a sequence of datagrams to two control channels with a pinned local session id,
/// draining the transmit queue after each datagram:
///
/// 1. a fresh channel at a fixed time, which sees the handshake path;
/// 2. a channel whose first key counts as established with the server session pinned
///    to the seeds' `REMOTE_SID`, so soft resets reach renegotiation and key ids 1..=7.
///    Arbitrary input cannot complete TLS, so this pass is the only way there. Its clock
///    advances one second per datagram under short renegotiation timers
///    (`FUZZ_REKEY`), so the client's own renegotiation, the hand-window failure and
///    the key's expiry all happen within `MAX_DATAGRAMS`.
///
/// Framing: each datagram is a big-endian u16 length followed by that many bytes; a
/// missing or overlong length makes the rest of the input the last datagram. At most
/// `MAX_DATAGRAMS` are fed. In every datagram whose ACK array is non-empty, the
/// acknowledged session id is overwritten with the pinned local id, because the
/// protocol requires that echo before anything reaches the reliability layer or TLS.
/// Packets with an empty ACK array are left alone. The first error ends a pass, as the
/// engine would end the session.
pub fn openvpn_control(data: &[u8]) {
    let datagrams: Vec<&[u8]> = split_datagrams(data)
        .into_iter()
        .take(MAX_DATAGRAMS)
        .collect();
    let now = base_instant();
    if let Ok(channel) = ControlChannel::with_pinned_session_id(
        fuzz_client_config(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        LOCAL_SID,
    ) {
        feed(channel, &datagrams, |_| now);
    }
    if let Ok(channel) = ControlChannel::established_for_fuzzing(
        fuzz_client_config(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        LOCAL_SID,
        REMOTE_SID,
        FUZZ_REKEY,
        now,
    ) {
        feed(channel, &datagrams, |i| now + Duration::from_secs(i as u64));
    }
}

/// Renegotiation timers of the established pass, in datagrams (one second each).
const FUZZ_REKEY: RekeyTimers = RekeyTimers {
    reneg: Some(Duration::from_secs(4)),
    hand_window: Duration::from_secs(2),
    tran_window: Duration::from_secs(16),
};

/// Feeds `datagrams` to `channel`, the i-th at `clock(i)` after running its timers.
fn feed(mut channel: ControlChannel, datagrams: &[&[u8]], clock: impl Fn(usize) -> Instant) {
    // Send the client reset first, as the engine does.
    if !drain(&mut channel, clock(0)) {
        return;
    }
    for (i, datagram) in datagrams.iter().enumerate() {
        let now = clock(i);
        let mut datagram = datagram.to_vec();
        echo_local_sid(&mut datagram);
        if channel.handle_timeout(now).is_err()
            || channel.handle_datagram(&datagram, now).is_err()
            || !drain(&mut channel, now)
        {
            return;
        }
        while channel.poll_key_event().is_some() {}
    }
}

/// Polls up to [`MAX_TRANSMITS`] datagrams; false when the channel failed.
fn drain(channel: &mut ControlChannel, now: Instant) -> bool {
    for _ in 0..MAX_TRANSMITS {
        match channel.poll_transmit(now) {
            Ok(Some(_)) => {}
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
    true
}

/// Splits `data` by the u16 length framing of [`openvpn_control`].
fn split_datagrams(mut data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let declared = match data {
            [hi, lo, rest @ ..] => {
                let len = usize::from(u16::from_be_bytes([*hi, *lo]));
                (len <= rest.len()).then_some((len, rest))
            }
            _ => None,
        };
        let Some((len, rest)) = declared else {
            out.push(data);
            break;
        };
        out.push(&rest[..len]);
        data = &rest[len..];
    }
    out
}

/// Overwrites the acknowledged session id of a control datagram with [`LOCAL_SID`].
/// Layout: opcode byte, session id, ACK count, count x u32, then the acked session id.
fn echo_local_sid(datagram: &mut [u8]) {
    const COUNT: usize = 1 + SESSION_ID_LEN;
    let Some(&count) = datagram.get(COUNT) else {
        return;
    };
    let count = usize::from(count);
    if count == 0 || count > MAX_ACKS_PARSED {
        return;
    }
    let start = COUNT + 1 + 4 * count;
    if let Some(sid) = datagram.get_mut(start..start + SESSION_ID_LEN) {
        sid.copy_from_slice(&LOCAL_SID);
    }
}

/// Opens a data-channel packet with fixed keys (AES-256-GCM, peer id 7).
///
/// Mode byte: even opens `data[1..]` as a received datagram; odd seals `data[1..]` as
/// plaintext with the server's half of the same keys, then opens the result, which
/// reaches the parsing after decryption. Empty input returns at once.
pub fn openvpn_data_open(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut handle = DataChannelHandle::with_peer_id((mode & 2 == 0).then_some(PEER_ID));
    if mode % 2 == 0 {
        handle.open(rest);
    } else {
        let sealed = handle.seal(rest);
        handle.open(&sealed);
    }
}

/// Both ends of one data channel keyed from fixed material, for benchmarks: `seal`
/// encrypts as the server, `open` decrypts as the client.
pub struct DataChannelHandle {
    server: DataChannel,
    client: DataChannel,
    now: Instant,
}

impl DataChannelHandle {
    /// Derives both directions from the fixed key block; all key setup happens here.
    pub fn new() -> Self {
        Self::with_peer_id(Some(PEER_ID))
    }

    fn with_peer_id(peer_id: Option<u32>) -> Self {
        let keys = fixed_key_material();
        Self {
            server: DataChannel::new(&keys, peer_id, false),
            client: DataChannel::new(&keys, peer_id, true),
            now: base_instant(),
        }
    }

    /// Seals `plaintext` as the next server packet. Returns an empty vector once the
    /// 32-bit packet ids are exhausted (the channel then refuses to reuse its key).
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plaintext.len() + crate::data::OVERHEAD);
        if self.server.seal(plaintext, &mut out).is_err() {
            out.clear();
        }
        out
    }

    /// Opens `packet` on the client side; true when the real open accepted it.
    pub fn open(&mut self, packet: &[u8]) -> bool {
        self.client.open(packet, self.now).is_ok()
    }
}

impl Default for DataChannelHandle {
    fn default() -> Self {
        Self::new()
    }
}

/// Encodes one control packet.
fn packet(
    opcode: u8,
    session_id: SessionId,
    acks: &[u32],
    message_id: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    let key_id = if opcode == SOFT_RESET_V1 { 1 } else { 0 };
    packet_on_key(key_id, opcode, session_id, acks, message_id, payload)
}

/// Encodes one control packet of `key_id`.
fn packet_on_key(
    key_id: u8,
    opcode: u8,
    session_id: SessionId,
    acks: &[u32],
    message_id: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    ControlPacket {
        opcode,
        key_id,
        session_id,
        acks: acks.to_vec(),
        ack_session_id: (!acks.is_empty()).then_some(LOCAL_SID),
        message_id,
        payload: payload.to_vec(),
    }
    .encode(&mut out);
    out
}

/// Frames datagrams for [`openvpn_control`].
fn frame(datagrams: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for d in datagrams {
        let len = u16::try_from(d.len()).expect("seed datagrams are short");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(d);
    }
    out
}

/// (target name, input) pairs built from the crate's unit-test vectors and the
/// captured push replies under `tests/fixtures`.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut seeds = Vec::new();

    // A plaintext fatal handshake_failure alert record (control-channel unit test).
    let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    let reset = packet(HARD_RESET_SERVER_V2, REMOTE_SID, &[0], Some(0), &[]);
    let packets = [
        packet(HARD_RESET_CLIENT_V2, LOCAL_SID, &[], Some(0), &[]),
        reset.clone(),
        packet(CONTROL_V1, LOCAL_SID, &[3, 4], Some(7), b"tls bytes"),
        packet(ACK_V1, LOCAL_SID, &[1], None, &[]),
        packet(SOFT_RESET_V1, REMOTE_SID, &[], Some(0), &[]),
        packet(CONTROL_V1, REMOTE_SID, &[], Some(1), &alert),
    ];
    for p in &packets {
        seeds.push(("openvpn_packet", p.clone()));
    }

    let control = [
        vec![reset.clone()],
        vec![
            reset.clone(),
            packet(CONTROL_V1, REMOTE_SID, &[], Some(1), &alert),
        ],
        vec![reset.clone(), reset.clone()],
        vec![
            reset.clone(),
            packet(ACK_V1, REMOTE_SID, &[1], None, &[]),
            packet(CONTROL_V1, REMOTE_SID, &[], Some(1_000), &[]),
            packet(SOFT_RESET_V1, REMOTE_SID, &[], Some(9), &[]),
        ],
        vec![
            packet(CONTROL_V1, [1; SESSION_ID_LEN], &[], Some(0), &[]),
            packet(HARD_RESET_SERVER_V2, [2; SESSION_ID_LEN], &[], Some(0), &[]),
            reset.clone(),
            packet(CONTROL_V1, REMOTE_SID, &[], Some(2), &alert),
            packet(CONTROL_V1, REMOTE_SID, &[], Some(1), &[]),
        ],
        // Renegotiation, reached in the established pass: the server's soft reset on the
        // next key id, its acknowledgement of ours, a TLS alert on that key, then a soft
        // reset on the key id after it.
        vec![
            packet_on_key(1, SOFT_RESET_V1, REMOTE_SID, &[], Some(0), &[]),
            packet_on_key(1, ACK_V1, REMOTE_SID, &[0, 1], None, &[]),
            packet_on_key(1, CONTROL_V1, REMOTE_SID, &[], Some(1), &alert),
            packet_on_key(2, SOFT_RESET_V1, REMOTE_SID, &[], Some(0), &[]),
        ],
        // A replayed soft reset and unexpected key ids, then quiet datagrams while the
        // client's own renegotiations time out and the key expires.
        [
            packet_on_key(1, SOFT_RESET_V1, REMOTE_SID, &[], Some(0), &[]),
            packet_on_key(1, SOFT_RESET_V1, REMOTE_SID, &[], Some(0), &[]),
            packet_on_key(7, SOFT_RESET_V1, REMOTE_SID, &[], Some(0), &[]),
            packet_on_key(0, SOFT_RESET_V1, REMOTE_SID, &[], Some(0), &[]),
            packet_on_key(3, CONTROL_V1, REMOTE_SID, &[], Some(1), &[]),
        ]
        .into_iter()
        .chain(std::iter::repeat_n(
            packet_on_key(0, ACK_V1, REMOTE_SID, &[0], None, &[]),
            20,
        ))
        .collect(),
    ];
    for datagrams in &control {
        seeds.push(("openvpn_control", frame(datagrams)));
    }

    let lab = include_str!("../../tests/fixtures/push-reply-lab.txt").trim_end();
    let stub = include_str!("../../tests/fixtures/push-reply-compress-stub-v2.txt").trim_end();
    for reply in [
        lab.to_owned(),
        stub.to_owned(),
        format!("{lab},route 192.168.7.0 255.255.255.0,route 10.9.9.9"),
        format!("{lab},route 1.2.3.0 255.255.255.0 net_gateway,dhcp-option DNS fd00::53"),
        format!("{lab},push-continuation 1"),
        format!("{lab},redirect-gateway def1"),
        format!("{lab},ifconfig-ipv6 fd00:8::1000/64 fd00:8::1,route-ipv6 fd00:9::/48"),
        format!("{lab},redirect-gateway ipv6 !ipv4,dhcp-option DNS6 fd00::53"),
        format!("{lab},auth-token SESS_ID_AT_c2VjcmV0,auth-token-user dXNlcg=="),
        "PUSH_REPLY,auth-token SESS_ID_AT_bmV4dA==,peer-id 0".to_owned(),
        "PUSH_REPLY,auth-token-user !!,route 10.0.0.0 255.0.0.0".to_owned(),
        format!("{lab},auth-pending 60"),
        "PUSH_REQUEST".to_owned(),
    ] {
        seeds.push(("openvpn_push", reply.into_bytes()));
    }

    // The first byte is the size of the reads.
    for read_size in [1, 3, 255] {
        let mut stream = vec![read_size];
        for packet in [&b"\x38reset"[..], &[7; 300], b"x"] {
            stream.extend_from_slice(&u16::try_from(packet.len()).unwrap_or(0).to_be_bytes());
            stream.extend_from_slice(packet);
        }
        seeds.push(("openvpn_stream", stream));
    }

    let mut km = vec![0, 0, 0, 0, 2];
    km.extend_from_slice(&[0; 64]);
    km.extend_from_slice(&[0, 2, b'x', 0, 0, 0, 0, 0]);
    seeds.push(("openvpn_key_method", km.clone()));
    km.extend_from_slice(&[0, 0]);
    seeds.push(("openvpn_key_method", km.clone()));
    km[4] = 1;
    seeds.push(("openvpn_key_method", km));

    let mut occ = OCC_MAGIC.to_vec();
    occ.push(OCC_EXIT);
    for plaintext in [
        b"hello ip packet".to_vec(),
        b"payload".to_vec(),
        Vec::new(),
        PING_MAGIC.to_vec(),
        occ,
    ] {
        let mut sealed = vec![0];
        sealed.extend_from_slice(&DataChannelHandle::new().seal(&plaintext));
        seeds.push(("openvpn_data_open", sealed));
        let mut seal_first = vec![1];
        seal_first.extend_from_slice(&plaintext);
        seeds.push(("openvpn_data_open", seal_first));
    }

    seeds.push(("openvpn_control_auth", hex(SERVER_RESET_TLS_CRYPT)));
    for (_, head) in SERVER_RESET_TLS_AUTH {
        let mut wrapped = hex(head);
        wrapped.extend_from_slice(&hex(SERVER_RESET_PLAIN)[1 + SESSION_ID_LEN..]);
        seeds.push(("openvpn_control_auth", wrapped));
    }
    seeds.push(("openvpn_static_key", UPSTREAM_KEY_PEM.as_bytes().to_vec()));

    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(target: &str, entry: fn(&[u8])) {
        let seeds: Vec<Vec<u8>> = seeds()
            .into_iter()
            .filter(|(name, _)| *name == target)
            .map(|(_, input)| input)
            .collect();
        assert!(!seeds.is_empty(), "no seeds for {target}");
        for input in &seeds {
            entry(input);
        }
        for input in [&[][..], &[0x00], &[0x01], &[0xff; 64]] {
            entry(input);
        }
    }

    #[test]
    fn packet_decode_survives_seeds_and_garbage() {
        run("openvpn_packet", openvpn_packet);
    }

    #[test]
    fn push_parse_survives_seeds_and_garbage() {
        run("openvpn_push", openvpn_push);
    }

    #[test]
    fn stream_framing_survives_seeds_and_garbage() {
        run("openvpn_stream", openvpn_stream);
    }

    #[test]
    fn key_method_parser_survives_seeds_and_garbage() {
        run("openvpn_key_method", openvpn_key_method);
    }

    #[test]
    fn control_channel_survives_seeds_and_garbage() {
        run("openvpn_control", openvpn_control);
    }

    #[test]
    fn control_auth_survives_seeds_and_garbage() {
        run("openvpn_control_auth", openvpn_control_auth);
        run("openvpn_static_key", openvpn_static_key);
    }

    /// Every control-auth seed authenticates under exactly one wrapping, so the fuzzer
    /// starts past the HMAC check; the static key seed parses.
    #[test]
    fn control_auth_seeds_authenticate() {
        for (name, input) in seeds() {
            match name {
                "openvpn_control_auth" => {
                    let accepted = fuzz_control_auth_configs()
                        .iter()
                        .filter(|config| {
                            let mut scratch = Zeroizing::new(Vec::new());
                            ControlAuth::new(config, 0)
                                .unwrap(&input, &mut scratch)
                                .is_ok_and(|p| p == hex(SERVER_RESET_PLAIN))
                        })
                        .count();
                    assert_eq!(accepted, 1, "{input:?}");
                }
                "openvpn_static_key" => {
                    StaticKey::from_pem(&input).unwrap();
                }
                _ => {}
            }
        }
    }

    #[test]
    fn data_open_survives_seeds_and_garbage() {
        run("openvpn_data_open", openvpn_data_open);
    }

    #[test]
    fn data_seeds_open_in_both_modes() {
        for (_, input) in seeds().iter().filter(|(n, _)| *n == "openvpn_data_open") {
            let mut handle = DataChannelHandle::new();
            let accepted = if input[0] % 2 == 0 {
                handle.open(&input[1..])
            } else {
                let sealed = handle.seal(&input[1..]);
                handle.open(&sealed)
            };
            assert!(accepted, "{input:?}");
        }
    }

    #[test]
    fn handle_round_trips_and_rejects_replay() {
        let mut handle = DataChannelHandle::default();
        let sealed = handle.seal(b"bench payload");
        assert!(handle.open(&sealed));
        assert!(!handle.open(&sealed));
    }

    #[test]
    fn control_framing_and_session_echo() {
        let a = packet(ACK_V1, REMOTE_SID, &[1], None, &[]);
        let framed = frame(&[a.clone(), vec![9, 9]]);
        let mut input = framed.clone();
        input.extend_from_slice(&[0xff, 0xff, 1]);
        let parts = split_datagrams(&input);
        assert_eq!(parts, vec![&a[..], &[9, 9][..], &[0xff, 0xff, 1][..]]);

        let mut foreign = a.clone();
        foreign[14..22].copy_from_slice(&[0x11; SESSION_ID_LEN]);
        echo_local_sid(&mut foreign);
        assert_eq!(foreign, a);
        assert_eq!(
            ControlPacket::decode(&foreign).unwrap().ack_session_id,
            Some(LOCAL_SID)
        );
    }

    /// With the echo patched in, a seed pins the server session and its next message
    /// reaches TLS: the plaintext alert record is processed and ends the handshake.
    #[test]
    fn control_seed_reaches_the_tls_feed() {
        let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        let mut reset = packet(HARD_RESET_SERVER_V2, REMOTE_SID, &[0], Some(0), &[]);
        reset[14..22].copy_from_slice(&[0; SESSION_ID_LEN]);
        let input = frame(&[reset, packet(CONTROL_V1, REMOTE_SID, &[], Some(1), &alert)]);
        let now = base_instant();
        let mut channel = ControlChannel::with_pinned_session_id(
            fuzz_client_config(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            LOCAL_SID,
        )
        .unwrap();
        assert!(drain(&mut channel, now));
        let mut results = Vec::new();
        for datagram in split_datagrams(&input) {
            let mut datagram = datagram.to_vec();
            echo_local_sid(&mut datagram);
            results.push(channel.handle_datagram(&datagram, now));
        }
        assert!(matches!(results[0], Ok(false)), "{:?}", results[0]);
        assert!(
            matches!(&results[1], Err(e) if e.to_string().contains("before the server was authenticated")),
            "{:?}",
            results[1]
        );
        assert_eq!(channel.drops().foreign_session, 0);
    }

    /// The established pass opens a renegotiation on a server soft reset and sends our
    /// reset and ClientHello on key id 1; its key expires within one input.
    #[test]
    fn established_pass_reaches_renegotiation() {
        let now = base_instant();
        let mut channel = ControlChannel::established_for_fuzzing(
            fuzz_client_config(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            LOCAL_SID,
            REMOTE_SID,
            FUZZ_REKEY,
            now,
        )
        .unwrap();
        let reset = packet_on_key(1, SOFT_RESET_V1, REMOTE_SID, &[], Some(0), &[]);
        assert!(!channel.handle_datagram(&reset, now).unwrap());
        let sent: Vec<ControlPacket> = std::iter::from_fn(|| channel.poll_transmit(now).unwrap())
            .map(|d| ControlPacket::decode(&d).unwrap())
            .collect();
        assert!(
            sent.iter()
                .any(|p| (p.key_id, p.opcode) == (1, SOFT_RESET_V1))
        );
        assert!(sent.iter().any(|p| (p.key_id, p.opcode) == (1, CONTROL_V1)));
        assert!(FUZZ_REKEY.tran_window < Duration::from_secs(MAX_DATAGRAMS as u64));
        assert!(
            channel
                .handle_timeout(now + FUZZ_REKEY.tran_window)
                .is_err()
        );
    }
}

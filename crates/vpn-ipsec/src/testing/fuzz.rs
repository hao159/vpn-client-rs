//! Fuzz entry points. Each takes arbitrary bytes and drives one parser or state machine of
//! this crate through its real code path; results are discarded, and the oracle is that
//! nothing panics and time and memory stay bounded. Keys, SPIs, nonces and the EAP peer
//! challenge are fixed, so a failing input reproduces on its own; the one exception is
//! the random half of a rekey answer, on whose values no branch depends.
//!
//! Several targets split their input into records: a big-endian `u16` length, then that
//! many bytes (fewer at the end of the input). In the seal-first targets the first input
//! byte chooses the mode: an even byte opens each record as received bytes; an odd byte
//! treats each record as plaintext, seals it as the peer would through the real seal
//! path, then opens the result, so the fuzzer reaches what lies behind the integrity
//! check. The other bits of that byte choose the protection suite, as each target says.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use ring::rand::SystemRandom;
use rustls_pki_types::UnixTime;

use super::{
    ESP_CLIENT_SPI, ESP_GATEWAY_SPI, RFC_PASSWORD, RFC_USER, child_rekey_request, config,
    esp_cbc_child, esp_pair, every_payload, ike_rekey_request, ipv4, ipv6, rfc_peer, rfc_server,
    sk_cbc_pair, sk_pair, wire_header,
};
use crate::IkePresharedKey;
use crate::auth::{METHOD_SHARED_KEY, shared_key_auth};
use crate::cbc_hmac::Integ;
use crate::eap::EapStep;
use crate::eap::test_server::EapServer;
use crate::esp::{EspSa, push_plaintext, seal_raw};
use crate::handshake::{
    AuthSession, AuthStep, ClientAuth, InitDone, InitEvent, InitExchange, PINNED_SPIS,
};
use crate::keys::{DhGroup, KeyShare, Prf};
use crate::proposal::{self, Cipher, IkeSuite};
use crate::rekey;
use crate::sk::{IkeSaCrypto, Reassembly};
use crate::verifier::{GatewayId, GatewayTrust};
use crate::wire::{
    self, Configuration, Header, Identification, Notify, Payload, TrafficSelector, cfg, exchange,
    flags, notify, payload_type,
};

/// FortiGate gateway-authentication captures: an IKE_SA_INIT reply and the IKE_AUTH
/// payloads that authenticate the gateway, with a real certificate chain.
const CAPTURES: [&str; 7] = [
    include_str!("../../tests/fixtures/fortigate-7.4/ecdsa-method9.txt"),
    include_str!("../../tests/fixtures/fortigate-7.4/ecdsa-method14.txt"),
    include_str!("../../tests/fixtures/fortigate-7.4/ecdsa-method14-sha512.txt"),
    include_str!("../../tests/fixtures/fortigate-7.4/ecdsa-dn-idr.txt"),
    include_str!("../../tests/fixtures/fortigate-7.4/rsa-method1.txt"),
    include_str!("../../tests/fixtures/fortigate-7.4/rsa-method14.txt"),
    include_str!("../../tests/fixtures/fortigate-7.4/rsa4096-nofrag.txt"),
];
/// The CAs that issued the captured gateway certificates.
const CA_PEMS: [&str; 2] = [
    include_str!("../../tests/fixtures/fortigate-7.4/ca-ecdsa.pem"),
    include_str!("../../tests/fixtures/fortigate-7.4/ca-rsa.pem"),
];
/// The gateway name the captured certificates carry.
const CAPTURE_GATEWAY_ID: &str = "fgt.lab.vpnrs.test";
/// A time at which every captured certificate is valid (the last capture's).
const CAPTURE_TIME: u64 = 1_796_806_220;
/// The gateway address the IKE_SA_INIT exchange is built for.
const GATEWAY_ADDR: &str = "192.0.2.1:4500";
/// The fixed SKEYSEED of the IKE_AUTH session.
const SKEYSEED: [u8; 32] = [0x5e; 32];
/// Mode bit: seal each record before opening it.
const SEAL_FIRST: u8 = 0b1;

/// Splits `data` into length-prefixed records.
fn records(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = data;
    std::iter::from_fn(move || {
        let (len, tail) = rest.split_first_chunk::<2>()?;
        let n = usize::from(u16::from_be_bytes(*len)).min(tail.len());
        let (record, next) = tail.split_at(n);
        rest = next;
        Some(record)
    })
}

/// One time base for every call, for APIs that take `now`.
fn base_instant() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

/// `IKE_SA_INIT` replies and `IKE_AUTH` payloads: `wire::decode_message` on the input,
/// then `wire::decode_payloads` with the first byte as the first payload type and the
/// rest as the chain.
pub fn ike_message(data: &[u8]) {
    let _ = wire::decode_message(data);
    if let Some((&first, chain)) = data.split_first() {
        let _ = wire::decode_payloads(first, chain);
    }
}

/// IKEv1 messages from a gateway: main mode answers, and quick mode and INFORMATIONAL
/// payloads behind the authentication; the low two bits of the first byte choose.
#[cfg(feature = "l2tp")]
pub fn ikev1_message(data: &[u8]) {
    crate::ikev1::fuzz::message(data);
}

/// SK protection for a mode byte: bits 1-2 select AES-256-GCM (0) or AES-256-CBC with
/// HMAC-SHA2-256, -384 or -512 (1 to 3). Returns the receiving side, then the sender.
fn sk_suite(mode: u8) -> (IkeSaCrypto, IkeSaCrypto) {
    match (mode >> 1) % 4 {
        0 => sk_pair(),
        i => sk_cbc_pair(Integ::ALL[usize::from(i - 1)], 32),
    }
}

/// Seals a seal-first record `first inner payload type | fragment number | total |
/// plaintext chain` under `header`. Number and total 0 make an SK payload; anything else
/// an Encrypted Fragment with those fields, consistent or not.
fn seal_record(sender: &mut IkeSaCrypto, header: &Header, record: &[u8]) -> Option<Vec<u8>> {
    let [first_inner, number, total, plaintext @ ..] = record else {
        return None;
    };
    let fragment = (*number != 0 || *total != 0).then(|| (u16::from(*number), u16::from(*total)));
    sender
        .seal_plaintext(header, *first_inner, fragment, plaintext.to_vec())
        .ok()
}

/// Opens one received message as a receiver does: an Encrypted Fragment joins
/// `reassembly` and a complete set is decoded; anything else is opened as one SK payload.
fn open_sk(receiver: &IkeSaCrypto, reassembly: &mut Reassembly, msg: &[u8]) {
    match Header::decode(msg) {
        Ok((_, first)) if first == payload_type::SKF => {
            if let Ok((_, fragment)) = receiver.open_fragment(msg)
                && let Some((first_inner, chain)) = reassembly.add(fragment)
            {
                let _ = wire::decode_payloads(first_inner, &chain);
            }
        }
        _ => {
            let _ = receiver.open(msg);
        }
    }
}

/// SK payload decryption and RFC 7383 fragment reassembly under fixed keys
/// (`IkeSaCrypto::open`, `open_fragment`, `Reassembly::add`). Seal-first; bits 1-2 of the
/// mode byte select AES-256-GCM (0) or AES-256-CBC with HMAC-SHA2-256, -384 or -512 (1 to
/// 3). Every record is one message, and the
/// fragments of one input share one reassembly. A seal-first record is `first inner
/// payload type | fragment number | total fragments | plaintext chain`, number and total 0
/// for an SK payload.
pub fn ike_sk_open(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let (receiver, mut sender) = sk_suite(mode);
    let header = wire_header(exchange::IKE_AUTH, flags::RESPONSE, 1);
    let mut reassembly = Reassembly::default();
    for record in records(rest) {
        if mode & SEAL_FIRST == 0 {
            open_sk(&receiver, &mut reassembly, record);
        } else if let Some(msg) = seal_record(&mut sender, &header, record) {
            open_sk(&receiver, &mut reassembly, &msg);
        }
    }
}

/// Mode bit of [`ike_auth_reply`]: AES-256-CBC/HMAC-SHA2-256 and the FortiGate
/// compatibility checks instead of AES-256-GCM.
const AUTH_COMPAT: u8 = 0b10;
/// Mode bit of [`ike_auth_reply`]: the records are `IKE_SA_INIT` replies.
const AUTH_INIT_REPLY: u8 = 0b100;

/// Mode bit of [`ike_auth_reply`]: both sides use a pre-shared key.
const AUTH_PSK: u8 = 0b1000;
/// Mode bit of [`ike_auth_reply`]: ask for IPv6 beside IPv4.
const AUTH_IPV6: u8 = 0b1_0000;
/// The pre-shared key.
const PSK: &str = "not-a-real-pre-shared-key";

/// Trust anchors from the capture CAs, parsed once.
fn capture_trust() -> &'static GatewayTrust {
    static TRUST: OnceLock<GatewayTrust> = OnceLock::new();
    TRUST.get_or_init(|| {
        GatewayTrust::from_pem(&CA_PEMS.concat()).expect("the committed CA certificates parse")
    })
}

/// An `IKE_AUTH` session after its first request, on a pinned `IKE_SA_INIT` with
/// fragmentation negotiated, trusting the capture CAs at the capture time, and the SK
/// protection the gateway answers it with.
fn auth_session(compat: bool, psk: bool, ipv6: bool) -> (AuthSession, IkeSaCrypto) {
    let cipher = if compat {
        Cipher::Cbc {
            key_len: 32,
            integ: Integ::Sha256,
        }
    } else {
        Cipher::Gcm { key_len: 32 }
    };
    let suite = IkeSuite {
        cipher,
        prf: Prf::HmacSha256,
        group: DhGroup::Ecp256,
    };
    let (init, keys) = InitDone::pinned(suite, &SKEYSEED, true).expect("fixed IKE SA keys derive");
    let gateway = IkeSaCrypto::for_cipher(
        cipher,
        (&keys.sk_er, &keys.sk_ar),
        (&keys.sk_ei, &keys.sk_ai),
    )
    .expect("derived keys have the suite's sizes");
    let mut profile = config(gateway_addr(), String::new());
    profile.gateway_id = CAPTURE_GATEWAY_ID.into();
    profile.fortigate_compat = compat;
    profile.ipv6 = ipv6;
    let mut session = AuthSession::new(
        init,
        &profile,
        capture_trust().clone(),
        GatewayId::parse(CAPTURE_GATEWAY_ID).expect("the capture gateway name parses"),
        UnixTime::since_unix_epoch(Duration::from_secs(CAPTURE_TIME)),
        &SystemRandom::new(),
        if psk {
            ClientAuth::Psk(
                IkePresharedKey::new(PSK.into()),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
        } else {
            ClientAuth::password(
                &profile.eap_identity,
                &profile
                    .eap_password
                    .as_ref()
                    .expect("the test configuration has a password")
                    .secret(),
                None,
            )
        },
    )
    .expect("a pinned session starts");
    session
        .first_request()
        .expect("the first IKE_AUTH request seals under fresh keys");
    (session, gateway)
}

fn gateway_addr() -> SocketAddr {
    GATEWAY_ADDR.parse().expect("a literal socket address")
}

/// Feeds `IKE_SA_INIT` replies to a fresh exchange, each with our SPI written over its
/// first eight bytes as a gateway echoes it, until one is accepted; its KE value is then
/// agreed with ours as the handshake does.
fn init_replies(data: &[u8]) {
    let rng = SystemRandom::new();
    let mut init = InitExchange::new(gateway_addr(), &rng).expect("a key share");
    for record in records(data) {
        let mut msg = record.to_vec();
        let spi_i = &init.request()[..8];
        if let Some(spi) = msg.get_mut(..8) {
            spi.copy_from_slice(spi_i);
        }
        match init.on_message(&msg, &rng) {
            InitEvent::Reply(reply) => {
                let _ = init.complete(reply);
                return;
            }
            InitEvent::Failed(_) => return,
            InitEvent::Ignore(_) | InitEvent::Resend => {}
        }
    }
}

/// The initiator's judgement of `IKE_AUTH` responses (`AuthSession::on_response`):
/// decryption under fixed SK keys, fragment reassembly, then the gateway-authentication
/// parser, certificate chain and AUTH check. Seal-first: an odd mode byte seals each
/// record (as in [`ike_sk_open`]) under the gateway's keys with the IKE_AUTH response
/// header the session waits for. Mode bit 1 selects AES-CBC/HMAC with the FortiGate
/// compatibility checks. Mode bit 2 instead feeds the records to the `IKE_SA_INIT` reply
/// parser of a fresh exchange (`InitExchange::on_message`, then `complete`), with our SPI
/// written over each record's first eight bytes.
///
/// Mode bit 3 authenticates both sides with a fixed pre-shared key instead, and mode bit 4
/// asks for IPv6 beside IPv4. An accepted reply becomes the tunnel's addresses and routes.
///
/// A certificate gateway's AUTH signs values only the real gateway knows, so the EAP and
/// final phases behind it stay unreachable; [`eap_mschapv2`] covers the EAP parser. The
/// pre-shared key's AUTH covers fixed values here, so the seeds pass it, and mutations of
/// what follows reach the configuration and CHILD SA checks.
pub fn ike_auth_reply(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let compat = mode & AUTH_COMPAT != 0;
    let ipv6 = mode & AUTH_IPV6 != 0;
    if mode & AUTH_INIT_REPLY != 0 {
        init_replies(rest);
        return;
    }
    let (mut session, mut gateway) = auth_session(compat, mode & AUTH_PSK != 0, ipv6);
    let (spi_i, spi_r) = PINNED_SPIS;
    let mut header = Header {
        spi_i,
        spi_r,
        exchange: exchange::IKE_AUTH,
        flags: flags::RESPONSE,
        message_id: 1,
    };
    for record in records(rest) {
        let step = if mode & SEAL_FIRST == 0 {
            session.on_response(record)
        } else if let Some(msg) = seal_record(&mut gateway, &header, record) {
            session.on_response(&msg)
        } else {
            continue;
        };
        match step {
            AuthStep::Ignore => {}
            // The session sent its next request; answer that one.
            AuthStep::Send(_) => header.message_id += 1,
            AuthStep::Done(sa) => {
                let _ = crate::engine::tunnel_config(&sa.tunnel, 1400, ipv6);
                return;
            }
            AuthStep::Failed(_) => return,
        }
    }
}

/// `GatewayId::parse` on the input as UTF-8 (invalid UTF-8 is skipped), then the IDr it
/// sends and the match against it.
pub fn ike_gateway_id(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(id) = GatewayId::parse(text) {
        let _ = id.matches(&id.idr());
    }
}

/// One EAP-MSCHAPv2 peer (`EapPeer::handle`) with the RFC 2759 user, password and peer
/// challenge, given each record as the next gateway packet. With the RFC 2759
/// authenticator challenge the gateway's authenticator response is known, so the whole
/// conversation, EAP-Success included, is reachable.
pub fn eap_mschapv2(data: &[u8]) {
    let mut peer = rfc_peer(RFC_USER);
    for record in records(data) {
        let _ = peer.handle(record);
    }
}

/// ESP protection for a mode byte: bits 1-2 select AES-256-GCM (0) or AES-128-CBC with
/// HMAC-SHA2-256, -384 or -512 (1 to 3). Returns our SA, then the gateway's.
fn esp_suite(mode: u8) -> (EspSa, EspSa) {
    match (mode >> 1) % 4 {
        0 => esp_pair(),
        i => cbc_esp_pair(Integ::ALL[usize::from(i - 1)]),
    }
}

/// The AES-CBC/HMAC counterpart of [`esp_pair`].
fn cbc_esp_pair(integ: Integ) -> (EspSa, EspSa) {
    let sa = |inbound, outbound, seal, open| {
        EspSa::new(&esp_cbc_child(inbound, outbound, seal, open, integ))
            .expect("fixed CBC keys have the right sizes")
    };
    (
        sa(ESP_CLIENT_SPI, ESP_GATEWAY_SPI, 1, 2),
        sa(ESP_GATEWAY_SPI, ESP_CLIENT_SPI, 2, 1),
    )
}

/// Inbound ESP (`EspSa::open`): SPI, replay window, ICV, padding and next header, with one
/// SA per input so the replay window sees every record. Seal-first; bits 1-2 of the mode
/// byte select AES-256-GCM (0) or AES-128-CBC with HMAC-SHA2-256, -384 or -512 (1 to 3).
/// With AES-GCM a seal-first record is
/// `sequence number (4) | plaintext`, the plaintext including padding and trailer, so the
/// post-decryption checks see fuzzer bytes. With AES-CBC it is the inner packet, which
/// the real seal pads, with consecutive sequence numbers.
pub fn esp_open(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let (mut ours, mut gateway) = esp_suite(mode);
    let now = base_instant();
    let gcm = (mode >> 1) % 4 == 0;
    let mut packet = Vec::new();
    for record in records(rest) {
        if mode & SEAL_FIRST == 0 {
            let _ = ours.open(record, now);
            continue;
        }
        if gcm {
            let Some((seq, plaintext)) = record.split_first_chunk::<4>() else {
                continue;
            };
            packet = seal_raw(&mut gateway, u32::from_be_bytes(*seq), plaintext);
        } else if gateway.seal(record, &mut packet).is_err() {
            continue;
        }
        let _ = ours.open(&packet, now);
    }
}

/// Client selector of `esp_transport_open`.
#[cfg(feature = "l2tp-transport")]
const TRANSPORT_LOCAL: std::net::SocketAddrV4 =
    std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 2), 1701);
/// Gateway selector of `esp_transport_open`.
#[cfg(feature = "l2tp-transport")]
const TRANSPORT_REMOTE: std::net::SocketAddrV4 =
    std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 1), 1701);
/// Mode bit of `esp_transport_open`: the record is a whole UDP datagram that the gateway
/// seals as is, instead of an L2TP frame it wraps in a valid UDP header.
#[cfg(feature = "l2tp-transport")]
const RAW_UDP: u8 = 0b100;

/// Inbound transport-mode ESP for L2TP (`esp::transport::Transport::open`): the ESP checks
/// of `esp_open` with UDP as the required next header, then the UDP length, selector
/// ports and checksum. Bits 0 and 1 of the mode byte select seal-first and AES-256-GCM (0)
/// or AES-128-CBC with HMAC-SHA2-256 (1); bit 2 selects whole fuzzer UDP datagrams
/// (`RAW_UDP`) or L2TP frames sealed in a valid UDP header. Without seal-first each record
/// is a packet as received. Accepted payloads must be what the gateway sealed.
#[cfg(feature = "l2tp-transport")]
pub fn esp_transport_open(data: &[u8]) {
    use crate::esp::transport::Transport;
    use vpn_l2tp::EspTransport;
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let (ours, gateway) = esp_suite(mode & 0b10);
    let mut ours = Transport::fixed(ours, TRANSPORT_LOCAL, TRANSPORT_REMOTE);
    let mut gateway = Transport::fixed(gateway, TRANSPORT_REMOTE, TRANSPORT_LOCAL);
    for record in records(rest) {
        if mode & SEAL_FIRST == 0 {
            let _ = ours.open(record);
            continue;
        }
        let sealed = if mode & RAW_UDP != 0 {
            gateway.seal_udp_bytes(record)
        } else {
            gateway.seal(record)
        };
        let Ok(packet) = sealed else {
            continue;
        };
        if let Ok(Some(payload)) = ours.open(&packet) {
            if mode & RAW_UDP == 0 {
                assert_eq!(payload, record, "transport open changed a sealed frame");
            } else {
                assert!(
                    record.ends_with(&payload),
                    "payload is not the datagram's tail"
                );
            }
        }
    }
}

/// The IKE SA a fuzzed `CREATE_CHILD_SA` request arrives on.
const REKEY_SUITE: IkeSuite = IkeSuite {
    cipher: Cipher::Gcm { key_len: 32 },
    prf: Prf::HmacSha256,
    group: DhGroup::Ecp256,
};
/// That IKE SA's `SK_d`.
const REKEY_SK_D: [u8; 32] = [0x5d; 32];

/// A gateway's `CREATE_CHILD_SA` request (`rekey::parse`, `answer_child`, `answer_ike`)
/// as the driver answers it on a fixed IKE SA (AES-256-GCM, PRF-HMAC-SHA2-256, a fixed
/// `SK_d`) whose CHILD SA uses AES-256-GCM. The first input byte is
/// unused, kept so that saved corpora still apply. The second is the first payload type and the
/// rest the decrypted payload chain. An accepted rekey builds the new ESP SA or IKE SA
/// keys and encodes the response. The answer's nonce, SPI and key share come from the
/// system random generator; no branch depends on their values.
pub fn ike_create_child_sa(data: &[u8]) {
    let Some((_, rest)) = data.split_first() else {
        return;
    };
    let Some((&first, chain)) = rest.split_first() else {
        return;
    };
    let Ok(payloads) = wire::decode_payloads(first, chain) else {
        return;
    };
    let ctx = rekey::Context {
        suite: REKEY_SUITE,
        sk_d: &REKEY_SK_D,
    };
    let rng = SystemRandom::new();
    let reply = match rekey::parse(&payloads) {
        Ok(rekey::Request::Child(req)) => {
            let taken = |spi: [u8; 4]| spi == ESP_CLIENT_SPI;
            match rekey::answer_child(&req, ctx, REKEY_SUITE.cipher, taken, &rng) {
                Ok((reply, child)) => {
                    let _ = EspSa::new(&child);
                    reply
                }
                Err(refusal) => vec![refusal.notify()],
            }
        }
        Ok(rekey::Request::Ike(req)) => match rekey::answer_ike(&req, ctx, &rng) {
            Ok((reply, _)) => reply,
            Err(refusal) => vec![refusal.notify()],
        },
        Ok(rekey::Request::NewChild) => vec![rekey::Refusal::NoAdditionalSas.notify()],
        Err(refusal) => vec![refusal.notify()],
    };
    let _ = wire::encode_payloads(&reply);
}

/// A rekey input: the mode byte, then the encoded payloads.
fn rekey_input(mode: u8, payloads: &[Payload]) -> Vec<u8> {
    let (first, chain) = wire::encode_payloads(payloads);
    [&[mode, first][..], &chain].concat()
}

/// Gateway CHILD SA rekeys without and with each KE group, AES-CBC with the opt-in, an
/// IKE SA rekey, and a request for an additional CHILD SA.
fn rekey_seeds() -> Vec<Vec<u8>> {
    let rng = SystemRandom::new();
    let ni = [0x61; 32];
    let new_spi = [0xd0, 0, 0, 1];
    let gcm = REKEY_SUITE.cipher;
    let mut out = vec![rekey_input(
        0,
        &child_rekey_request(ESP_GATEWAY_SPI, new_spi, &ni, None, gcm),
    )];
    for group in [DhGroup::Ecp256, DhGroup::Curve25519, DhGroup::Ecp384] {
        let share = KeyShare::generate(group, &rng).expect("a working random generator");
        out.push(rekey_input(
            0,
            &child_rekey_request(
                ESP_GATEWAY_SPI,
                new_spi,
                &ni,
                Some((group, share.public_value())),
                gcm,
            ),
        ));
        out.push(rekey_input(
            0,
            &ike_rekey_request([0xe1; 8], &ni, (group, share.public_value()), REKEY_SUITE),
        ));
    }
    let cbc = Cipher::Cbc {
        key_len: 32,
        integ: Integ::Sha256,
    };
    out.push(rekey_input(
        1,
        &child_rekey_request(ESP_GATEWAY_SPI, new_spi, &ni, None, cbc),
    ));
    let mut additional = child_rekey_request(ESP_GATEWAY_SPI, new_spi, &ni, None, gcm);
    additional.remove(0);
    out.push(rekey_input(0, &additional));
    out
}

/// A pair of ESP SAs with fixed keys for benchmarks: the gateway seals, we open.
struct EspHandle {
    ours: EspSa,
    gateway: EspSa,
    now: Instant,
}

impl EspHandle {
    fn new((ours, gateway): (EspSa, EspSa)) -> Self {
        Self {
            ours,
            gateway,
            now: base_instant(),
        }
    }

    fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.gateway
            .seal(plaintext, &mut out)
            .expect("fewer than 2^32 packets sealed and a working random generator");
        out
    }

    fn open(&mut self, packet: &[u8]) -> bool {
        self.ours.open(packet, self.now).is_ok()
    }
}

/// ESP with AES-256-GCM under fixed keys, for benchmarks. Each sealed packet carries the
/// next sequence number and opens once; a replay is refused.
pub struct EspGcmHandle(EspHandle);

impl EspGcmHandle {
    /// Sets up both directions' keys.
    pub fn new() -> Self {
        Self(EspHandle::new(esp_pair()))
    }

    /// Seals `plaintext` as an inner IPv4 packet from the gateway.
    ///
    /// # Panics
    ///
    /// After 2^32 - 1 packets, when the sequence numbers run out.
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        self.0.seal(plaintext)
    }

    /// Whether our SA accepts `packet`.
    pub fn open(&mut self, packet: &[u8]) -> bool {
        self.0.open(packet)
    }
}

impl Default for EspGcmHandle {
    fn default() -> Self {
        Self::new()
    }
}

/// ESP with AES-128-CBC and HMAC-SHA2-256 under fixed keys, for benchmarks. Each sealed
/// packet carries the next sequence number and opens once; a replay is refused.
pub struct EspCbcHandle(EspHandle);

impl EspCbcHandle {
    /// Sets up both directions' keys.
    pub fn new() -> Self {
        Self(EspHandle::new(cbc_esp_pair(Integ::Sha256)))
    }

    /// Seals `plaintext` as an inner IPv4 packet from the gateway, with a random IV.
    ///
    /// # Panics
    ///
    /// After 2^32 - 1 packets, when the sequence numbers run out, or if the system random
    /// generator fails.
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        self.0.seal(plaintext)
    }

    /// Whether our SA accepts `packet`.
    pub fn open(&mut self, packet: &[u8]) -> bool {
        self.0.open(packet)
    }
}

impl Default for EspCbcHandle {
    fn default() -> Self {
        Self::new()
    }
}

/// A record: the big-endian `u16` length, then `bytes`.
fn record(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).expect("a seed record fits a u16 length");
    [&len.to_be_bytes()[..], bytes].concat()
}

/// An input: the mode byte, then each item as a record.
fn framed<B: AsRef<[u8]>>(mode: u8, items: &[B]) -> Vec<u8> {
    let mut out = vec![mode];
    for item in items {
        out.extend(record(item.as_ref()));
    }
    out
}

/// The values of `key` in a capture's `key=value` lines, in order.
fn capture_values<'a>(capture: &'a str, key: &'a str) -> impl Iterator<Item = &'a str> {
    capture.lines().filter_map(move |line| {
        let (k, v) = line.split_once('=')?;
        (k == key).then_some(v)
    })
}

/// The one value of `key` in a capture.
fn capture_value<'a>(capture: &'a str, key: &'a str) -> &'a str {
    capture_values(capture, key)
        .next()
        .expect("the committed capture has every key")
}

/// A capture's `IKE_SA_INIT` reply: the head of its signed octets, as long as the IKE
/// header's length field says.
fn capture_init_reply(capture: &str) -> Vec<u8> {
    let octets = super::hex(capture_value(capture, "octets"));
    let len = u32::from_be_bytes(octets[24..28].try_into().expect("4 bytes"));
    octets[..len as usize].to_vec()
}

/// The `IKE_AUTH` payloads a capture's gateway authenticated with: IDr, certificates and
/// AUTH, then an EAP Identity request.
fn capture_auth_payloads(capture: &str) -> Vec<Payload> {
    let number = |key| -> u8 {
        capture_value(capture, key)
            .parse()
            .expect("a small number in the committed capture")
    };
    let mut payloads = vec![Payload::IdR(Identification::new(
        number("idr_type"),
        super::hex(capture_value(capture, "idr")),
    ))];
    payloads.extend(capture_values(capture, "cert").map(|cert| Payload::Cert {
        encoding: 4,
        data: super::hex(cert),
    }));
    payloads.push(Payload::Auth {
        method: number("auth_method"),
        data: super::hex(capture_value(capture, "auth_data")),
    });
    payloads.push(Payload::Eap(rfc_server(RFC_USER, RFC_PASSWORD).start()));
    payloads
}

/// Seal-first records for `payloads`: one SK payload, and the same chain in `pieces`
/// Encrypted Fragments, last first.
fn plaintext_records(payloads: &[Payload], pieces: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
    let (first, chain) = wire::encode_payloads(payloads);
    let whole = [&[first, 0, 0][..], &chain].concat();
    let size = chain.len().div_ceil(pieces);
    let total = u8::try_from(chain.chunks(size).count()).expect("few fragments");
    let mut fragments: Vec<Vec<u8>> = chain
        .chunks(size)
        .zip(1u8..)
        .map(|(piece, number)| {
            let first_inner = if number == 1 { first } else { 0 };
            [&[first_inner, number, total][..], piece].concat()
        })
        .collect();
    fragments.reverse();
    (whole, fragments)
}

/// The gateway's packets of one EAP-MSCHAPv2 conversation between the RFC 2759 peer and
/// `server`, up to the end of the conversation.
fn eap_conversation(mut server: EapServer) -> Vec<Vec<u8>> {
    let mut peer = rfc_peer(RFC_USER);
    let mut sent = vec![server.start()];
    while sent.len() < 8 {
        let Ok(EapStep::Respond(response)) = peer.handle(sent.last().expect("not empty")) else {
            break;
        };
        sent.push(server.handle(&response));
    }
    sent
}

/// Answers of a gateway that knows [`PSK`]: complete, without a CHILD SA, and a refusal.
fn psk_replies(compat: bool) -> [Vec<Payload>; 3] {
    let (session, _) = auth_session(compat, true, false);
    let idr = GatewayId::parse(CAPTURE_GATEWAY_ID)
        .expect("the capture gateway name parses")
        .idr();
    let octets = session.responder_octets(&idr);
    let proof = [
        Payload::IdR(idr),
        Payload::Auth {
            method: METHOD_SHARED_KEY,
            data: shared_key_auth(Prf::HmacSha256, PSK.as_bytes(), &octets).to_vec(),
        },
    ];
    let selector = |start: [u8; 4], end: [u8; 4]| {
        vec![TrafficSelector {
            ip_protocol: 0,
            start_port: 0,
            end_port: 65535,
            start: IpAddr::from(start),
            end: IpAddr::from(end),
        }]
    };
    let mut offer = proposal::esp_offer([0xc1, 0xc2, 0xc3, 0xc4]);
    offer.truncate(1);
    // The first algorithm of each kind.
    let mut kinds = Vec::new();
    offer[0].transforms.retain(|t| {
        let new = !kinds.contains(&t.kind);
        kinds.push(t.kind);
        new
    });
    let complete = proof.iter().cloned().chain([
        Payload::Cp(Configuration {
            cfg_type: cfg::REPLY,
            attributes: vec![
                (cfg::INTERNAL_IP4_ADDRESS, vec![10, 209, 0, 2]),
                (cfg::INTERNAL_IP4_NETMASK, vec![255; 4]),
                (cfg::INTERNAL_IP4_DNS, vec![10, 209, 0, 1]),
                (
                    cfg::INTERNAL_IP4_SUBNET,
                    vec![10, 209, 0, 0, 255, 255, 0, 0],
                ),
            ],
        }),
        Payload::Sa(offer),
        Payload::TsI(selector([10, 209, 0, 2], [10, 209, 0, 2])),
        Payload::TsR(selector([10, 209, 0, 0], [10, 209, 255, 255])),
    ]);
    [
        complete.collect(),
        proof.to_vec(),
        vec![Payload::Notify(Notify::new(
            notify::AUTHENTICATION_FAILED,
            Vec::new(),
        ))],
    ]
}

/// `(target name, input)` pairs from the committed captures and the unit-test vectors,
/// for every entry point here; the seal-first targets have seeds in both modes.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();

    // ike_message: every payload kind, the captured IKE_SA_INIT replies, an SK message.
    let header = wire_header(exchange::IKE_AUTH, flags::INITIATOR, 1);
    out.push((
        "ike_message",
        wire::encode_message(&header, &every_payload()),
    ));
    let (first, chain) = wire::encode_payloads(&every_payload());
    out.push(("ike_message", [&[first][..], &chain].concat()));
    for capture in CAPTURES {
        out.push(("ike_message", capture_init_reply(capture)));
    }
    let (_, mut sender) = sk_pair();
    let sealed = sender.seal(&header, &every_payload()).expect("seals");
    out.push(("ike_message", sealed));

    #[cfg(feature = "l2tp")]
    for input in crate::ikev1::fuzz::seeds() {
        out.push(("ikev1_message", input));
    }

    // ike_sk_open: AES-GCM and AES-CBC with HMAC-SHA2-256, both modes, whole and in
    // fragments.
    let header = wire_header(exchange::IKE_AUTH, flags::RESPONSE, 1);
    for suite in [0u8, 0b10] {
        let (_, mut sender) = sk_suite(suite);
        let whole = sender.seal(&header, &every_payload()).expect("seals");
        out.push(("ike_sk_open", framed(suite, &[whole])));
        let mut fragments = sender
            .seal_fragments(&header, &every_payload(), 200)
            .expect("seals");
        fragments.reverse();
        out.push(("ike_sk_open", framed(suite, &fragments)));
        let (whole, fragments) = plaintext_records(&every_payload(), 3);
        out.push(("ike_sk_open", framed(suite | SEAL_FIRST, &[whole])));
        out.push(("ike_sk_open", framed(suite | SEAL_FIRST, &fragments)));
    }

    // ike_auth_reply: the captured gateway authentications, sealed by us or as received,
    // and the captured IKE_SA_INIT replies.
    for compat in [0u8, AUTH_COMPAT] {
        let (_, mut gateway) = auth_session(compat != 0, false, false);
        let (spi_i, spi_r) = PINNED_SPIS;
        let header = Header {
            spi_i,
            spi_r,
            exchange: exchange::IKE_AUTH,
            flags: flags::RESPONSE,
            message_id: 1,
        };
        for (n, capture) in CAPTURES.iter().enumerate() {
            let payloads = capture_auth_payloads(capture);
            let (whole, fragments) = plaintext_records(&payloads, 3);
            out.push(("ike_auth_reply", framed(compat | SEAL_FIRST, &[whole])));
            if n == 0 {
                out.push(("ike_auth_reply", framed(compat | SEAL_FIRST, &fragments)));
                let sealed = gateway.seal(&header, &payloads).expect("seals");
                out.push(("ike_auth_reply", framed(compat, &[sealed])));
            }
        }
        let replies: Vec<Vec<u8>> = CAPTURES.iter().map(|c| capture_init_reply(c)).collect();
        out.push(("ike_auth_reply", framed(compat | AUTH_INIT_REPLY, &replies)));
    }

    // The pre-shared key's AUTH with an address, DNS, a route and a CHILD SA; then without
    // the CHILD SA, and refused.
    for suite in [0u8, AUTH_COMPAT] {
        for payloads in psk_replies(suite != 0) {
            let (whole, _) = plaintext_records(&payloads, 1);
            out.push((
                "ike_auth_reply",
                framed(suite | SEAL_FIRST | AUTH_PSK, &[whole]),
            ));
        }
    }

    // The same address, DNS and route attributes with their IPv6 counterparts.
    let [mut dual, _, _] = psk_replies(false);
    let address = |last: u8| {
        let mut a = [0u8; 16];
        (a[0], a[15]) = (0xfd, last);
        a
    };
    for payload in &mut dual {
        let selector = |start: [u8; 16], end: [u8; 16]| TrafficSelector {
            ip_protocol: 0,
            start_port: 0,
            end_port: 65535,
            start: IpAddr::from(start),
            end: IpAddr::from(end),
        };
        match payload {
            Payload::Cp(c) => c.attributes.extend([
                (cfg::INTERNAL_IP6_ADDRESS, [&address(2)[..], &[64]].concat()),
                (cfg::INTERNAL_IP6_DNS, address(1).to_vec()),
                (cfg::INTERNAL_IP6_SUBNET, [&address(0)[..], &[64]].concat()),
            ]),
            Payload::TsI(ts) => ts.push(selector(address(2), address(2))),
            Payload::TsR(ts) => ts.push(selector(address(0), address(255))),
            _ => {}
        }
    }
    let (whole, _) = plaintext_records(&dual, 1);
    out.push((
        "ike_auth_reply",
        framed(SEAL_FIRST | AUTH_PSK | AUTH_IPV6, &[whole]),
    ));

    // ike_gateway_id: the captured name, the configuration builder's, addresses, and a
    // wildcard that is refused.
    let profile = config(gateway_addr(), String::new());
    for id in [
        CAPTURE_GATEWAY_ID,
        profile.gateway_id.as_str(),
        "192.0.2.1",
        "fd00::1",
        "*.example.test",
    ] {
        out.push(("ike_gateway_id", id.as_bytes().to_vec()));
    }

    // eap_mschapv2: the RFC 2759 conversation with and without the Identity round, a
    // wrong password, and a gateway that gets the authenticator response wrong.
    let challenge = super::arr(super::RFC_AUTH_CHALLENGE);
    for server in [
        rfc_server(RFC_USER, RFC_PASSWORD),
        EapServer::new(RFC_USER, RFC_PASSWORD, true).with_challenge(challenge),
        rfc_server(RFC_USER, "wrong"),
        rfc_server(RFC_USER, RFC_PASSWORD).corrupt_authenticator(),
    ] {
        let packets = eap_conversation(server);
        let mut input = Vec::new();
        for packet in &packets {
            input.extend(record(packet));
        }
        out.push(("eap_mschapv2", input));
    }

    // esp_open: packets as received (in order, then a replay), and seal-first records.
    for suite in [0u8, 0b10] {
        let (_, mut gateway) = esp_suite(suite);
        let mut packets = Vec::new();
        for len in [20, 21, 40] {
            let mut packet = Vec::new();
            gateway.seal(&ipv4(len), &mut packet).expect("seals");
            packets.push(packet);
        }
        packets.push(packets[0].clone());
        out.push(("esp_open", framed(suite, &packets)));
        let sealed_records: Vec<Vec<u8>> = if suite == 0 {
            let mut plain = Vec::new();
            push_plaintext(&mut plain, &ipv4(21), 4);
            let mut dummy = plain.clone();
            *dummy.last_mut().expect("a trailer") = 59;
            vec![
                [&1u32.to_be_bytes()[..], &plain].concat(),
                [&2u32.to_be_bytes()[..], &dummy].concat(),
                [&2u32.to_be_bytes()[..], &plain].concat(),
            ]
        } else {
            vec![ipv4(20), ipv4(40)]
        };
        out.push(("esp_open", framed(suite | SEAL_FIRST, &sealed_records)));
    }

    // esp_open: IPv6 inside, with the right next header and with the one of IPv4.
    let mut plain = Vec::new();
    push_plaintext(&mut plain, &ipv6(40), 4);
    let mut mislabelled = plain.clone();
    *mislabelled.last_mut().expect("a trailer") = 4;
    let sealed_records = [
        [&1u32.to_be_bytes()[..], &plain].concat(),
        [&2u32.to_be_bytes()[..], &mislabelled].concat(),
    ];
    out.push(("esp_open", framed(SEAL_FIRST, &sealed_records)));

    // esp_transport_open: sealed L2TP frames as received (then a replay), and seal-first
    // frames and raw UDP datagrams.
    #[cfg(feature = "l2tp-transport")]
    {
        use crate::esp::transport::Transport;
        use vpn_l2tp::EspTransport;
        let (_, gateway) = esp_suite(0);
        let mut gateway = Transport::fixed(gateway, TRANSPORT_REMOTE, TRANSPORT_LOCAL);
        let frames: [&[u8]; 3] = [
            &[0xc8, 2, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0],
            &[2, 0, 0, 0],
            &[],
        ];
        let mut packets: Vec<Vec<u8>> = frames
            .iter()
            .map(|f| gateway.seal(f).expect("seals"))
            .collect();
        packets.push(packets[0].clone());
        out.push(("esp_transport_open", framed(0, &packets)));
        let owned: Vec<Vec<u8>> = frames.iter().map(|f| f.to_vec()).collect();
        out.push(("esp_transport_open", framed(SEAL_FIRST, &owned)));
        let udp = |len: u16, checksum: u16| {
            let mut d = vec![0x06, 0xa5, 0x06, 0xa5];
            d.extend(len.to_be_bytes());
            d.extend(checksum.to_be_bytes());
            d.extend(std::iter::repeat_n(
                0xab,
                usize::from(len.saturating_sub(8)),
            ));
            d
        };
        out.push((
            "esp_transport_open",
            framed(
                SEAL_FIRST | RAW_UDP | 0b10,
                &[udp(12, 0), udp(12, 1), udp(9, 0x1234)],
            ),
        ));
    }

    // ike_create_child_sa: the gateway's rekey requests, and every payload kind.
    for input in rekey_seeds() {
        out.push(("ike_create_child_sa", input));
    }
    out.push(("ike_create_child_sa", rekey_input(1, &every_payload())));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Inputs no target may panic on.
    fn adversarial() -> Vec<Vec<u8>> {
        let mut inputs = vec![Vec::new(), vec![0], vec![1], vec![0xff; 64]];
        for mode in 0u8..8 {
            inputs.push(vec![mode; 64]);
            inputs.push([&[mode][..], &[0xff, 0xff], &[0xff; 40]].concat());
            inputs.push([&[mode, 0, 3], &[1u8, 1, 1][..], &[0, 0]].concat());
        }
        inputs
    }

    fn run(target: &str, entry: fn(&[u8])) -> usize {
        let seeds: Vec<Vec<u8>> = seeds()
            .into_iter()
            .filter(|(name, _)| *name == target)
            .map(|(_, input)| input)
            .collect();
        for input in seeds.iter().chain(&adversarial()) {
            entry(input);
        }
        seeds.len()
    }

    #[test]
    fn ike_message_survives_seeds_and_garbage() {
        assert!(run("ike_message", ike_message) >= 10);
    }

    #[cfg(feature = "l2tp")]
    #[test]
    fn ikev1_message_survives_seeds_and_garbage() {
        assert_eq!(run("ikev1_message", ikev1_message), 6);
    }

    #[test]
    fn ike_sk_open_survives_seeds_and_garbage() {
        assert_eq!(run("ike_sk_open", ike_sk_open), 8);
    }

    #[test]
    fn ike_auth_reply_survives_seeds_and_garbage() {
        assert!(run("ike_auth_reply", ike_auth_reply) >= 10);
    }

    #[test]
    fn a_pre_shared_key_seed_completes_the_exchange() {
        for compat in [false, true] {
            let (mut session, mut gateway) = auth_session(compat, true, false);
            let (spi_i, spi_r) = PINNED_SPIS;
            let header = Header {
                spi_i,
                spi_r,
                exchange: exchange::IKE_AUTH,
                flags: flags::RESPONSE,
                message_id: 1,
            };
            let [complete, _, _] = psk_replies(compat);
            let message = gateway.seal(&header, &complete).expect("seals");
            assert!(matches!(session.on_response(&message), AuthStep::Done(_)));
        }
    }

    /// The dual-stack seed reaches the IPv6 routes, or the fuzzer never sees them.
    #[test]
    fn a_dual_stack_seed_becomes_ipv6_routes() {
        let (_, input) = seeds()
            .into_iter()
            .find(|(name, input)| *name == "ike_auth_reply" && input[0] & AUTH_IPV6 != 0)
            .expect("a dual-stack seed");
        let (mut session, mut gateway) = auth_session(false, true, true);
        let (spi_i, spi_r) = PINNED_SPIS;
        let header = Header {
            spi_i,
            spi_r,
            exchange: exchange::IKE_AUTH,
            flags: flags::RESPONSE,
            message_id: 1,
        };
        let record = records(&input[1..]).next().expect("a record");
        let message = seal_record(&mut gateway, &header, record).expect("seals");
        let AuthStep::Done(sa) = session.on_response(&message) else {
            panic!("the seed is refused");
        };
        let (config, _) = crate::engine::tunnel_config(&sa.tunnel, 1400, true).expect("routes");
        assert!(
            config.routes.iter().any(|r| r.addr().is_ipv6()),
            "{config:?}"
        );
    }

    #[test]
    fn ike_gateway_id_survives_seeds_and_garbage() {
        assert_eq!(run("ike_gateway_id", ike_gateway_id), 5);
        ike_gateway_id(&[0xff, 0xfe]);
    }

    #[test]
    fn eap_mschapv2_survives_seeds_and_garbage() {
        assert_eq!(run("eap_mschapv2", eap_mschapv2), 4);
    }

    #[test]
    fn esp_open_survives_seeds_and_garbage() {
        assert_eq!(run("esp_open", esp_open), 5);
    }

    #[cfg(feature = "l2tp-transport")]
    #[test]
    fn esp_transport_open_survives_seeds_and_garbage() {
        assert_eq!(run("esp_transport_open", esp_transport_open), 3);
    }

    #[test]
    fn ike_create_child_sa_survives_seeds_and_garbage() {
        assert_eq!(run("ike_create_child_sa", ike_create_child_sa), 10);
    }

    /// The rekey seeds reach an accepted answer, or the fuzzer starts at the refusals.
    #[test]
    fn rekey_seeds_are_accepted() {
        let rng = SystemRandom::new();
        for input in rekey_seeds() {
            let payloads = wire::decode_payloads(input[1], &input[2..]).unwrap();
            let ctx = rekey::Context {
                suite: REKEY_SUITE,
                sk_d: &REKEY_SK_D,
            };
            let accepted = match rekey::parse(&payloads).unwrap() {
                rekey::Request::Child(req) => {
                    rekey::answer_child(&req, ctx, REKEY_SUITE.cipher, |_| false, &rng).is_ok()
                }
                rekey::Request::Ike(req) => rekey::answer_ike(&req, ctx, &rng).is_ok(),
                rekey::Request::NewChild => true,
            };
            assert!(accepted, "{payloads:?}");
        }
    }

    #[test]
    fn records_split_on_length_prefixes_and_stop_at_the_end() {
        let input = [0, 2, 7, 8, 0, 0, 0, 5, 9];
        let got: Vec<&[u8]> = records(&input).collect();
        assert_eq!(got, [&[7u8, 8][..], &[], &[9]]);
        assert_eq!(records(&[1]).count(), 0);
    }

    /// Seeds must reach past the integrity check, or the fuzzer starts blind.
    #[test]
    fn sealed_seeds_open_and_reassemble() {
        let header = wire_header(exchange::IKE_AUTH, flags::RESPONSE, 1);
        for suite in [0u8, 0b10] {
            let (receiver, mut sender) = sk_suite(suite);
            let (whole, fragments) = plaintext_records(&every_payload(), 3);
            let msg = seal_record(&mut sender, &header, &whole).unwrap();
            assert_eq!(receiver.open(&msg).unwrap().1, every_payload());
            let mut reassembly = Reassembly::default();
            let mut done = None;
            for f in &fragments {
                let msg = seal_record(&mut sender, &header, f).unwrap();
                done = reassembly.add(receiver.open_fragment(&msg).unwrap().1);
            }
            let (first, chain) = done.expect("all fragments in");
            assert_eq!(
                wire::decode_payloads(first, &chain).unwrap(),
                every_payload()
            );
        }
    }

    /// The captured gateway authentication passes decryption and the certificate chain
    /// in the pinned session and fails only at AUTH, whose signed octets differ.
    #[test]
    fn captured_gateway_authentication_reaches_the_auth_check() {
        for compat in [false, true] {
            let (mut session, mut gateway) = auth_session(compat, false, false);
            let (spi_i, spi_r) = PINNED_SPIS;
            let header = Header {
                spi_i,
                spi_r,
                exchange: exchange::IKE_AUTH,
                flags: flags::RESPONSE,
                message_id: 1,
            };
            let msg = gateway
                .seal(&header, &capture_auth_payloads(CAPTURES[0]))
                .unwrap();
            let AuthStep::Failed(failure) = session.on_response(&msg) else {
                panic!("the captured AUTH cannot verify in another session");
            };
            let text = format!("{failure:?}");
            assert!(text.contains("gateway AUTH"), "{text}");
        }
    }

    #[test]
    fn eap_seed_conversation_reaches_eap_success() {
        let packets = eap_conversation(rfc_server(RFC_USER, RFC_PASSWORD));
        let mut peer = rfc_peer(RFC_USER);
        let last = packets.len() - 1;
        for (i, packet) in packets.iter().enumerate() {
            let step = peer.handle(packet).unwrap();
            assert_eq!(matches!(step, EapStep::Success(_)), i == last);
        }
    }

    #[test]
    fn esp_handles_open_what_they_seal_once() {
        let mut gcm = EspGcmHandle::new();
        let packet = gcm.seal(&ipv4(40));
        assert!(gcm.open(&packet));
        assert!(!gcm.open(&packet), "a replay is refused");
        let mut cbc = EspCbcHandle::default();
        let packet = cbc.seal(&ipv4(40));
        assert!(cbc.open(&packet));
        assert!(!cbc.open(&packet[..packet.len() - 1]));
    }

    #[test]
    fn esp_seal_first_seeds_are_accepted() {
        let (mut ours, mut gateway) = esp_suite(0);
        let mut plain = Vec::new();
        push_plaintext(&mut plain, &ipv4(21), 4);
        let packet = seal_raw(&mut gateway, 1, &plain);
        assert!(ours.open(&packet, base_instant()).is_ok());
    }
}

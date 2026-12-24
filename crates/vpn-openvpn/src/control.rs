//! Sans-I/O OpenVPN control channel (client side).
//!
//! Takes UDP datagrams from `HARD_RESET_CLIENT_V2` through TLS, key method 2 and
//! `PUSH_REQUEST`/`PUSH_REPLY` to a validated [`PushOptions`] plus 256 bytes of TLS-EKM
//! key material, then keeps running for the lifetime of the tunnel (ACKs, pushes after
//! setup, `AUTH_FAILED`/`RESTART`/`HALT`, renegotiations).
//!
//! Key method 2 carries the session's [`Credentials`] when it has any: the password,
//! or the server's `auth-token` once one is pushed (see `user_auth`). A `PUSH_REPLY`
//! after setup only updates that token; the tunnel never changes.
//!
//! Every key id has its own [`KeySlot`]: a reliability layer whose message ids start at
//! 0, a TLS session and a key method 2 exchange. The first slot is key id 0; each
//! renegotiation opens a slot with the next key id on the same session ids (see
//! `rekey`).
//!
//! With tls-auth or tls-crypt every datagram is unwrapped by the session's single
//! [`ControlAuth`] before it is decoded, and every packet of every key id is wrapped by
//! it after encoding, so one packet id sequence and one replay window span all key ids.
//! A datagram that fails authentication or the replay check is dropped and counted; it
//! never reaches a reliability layer or TLS. Without a static key, control packets are
//! not authenticated. Either way, the first server packet that acknowledges our reset (a
//! `HARD_RESET_SERVER_V2` carrying the acknowledgement, or a separate `ACK_V1`) pins the
//! server session id, and every later packet from a different session, or acknowledging
//! a session other than ours, is dropped and counted.

use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use vpn_core::{LegacyMechanism, LegacyReporter, SecurityPolicy, VpnError};
use zeroize::Zeroizing;

use crate::control_auth::{ControlAuth, UnwrapError};
use crate::legacy_keys::{self, CLIENT_RANDOM_LEN, SERVER_RANDOM_LEN};
use crate::push::{self, AuthTokenPush, CIPHER, PushOptions};
use crate::reliable::{Received, Reliable};
use crate::tls::EmsWatch;
use crate::wire::{
    ACK_V1, CONTROL_V1, ControlPacket, HARD_RESET_CLIENT_V2, HARD_RESET_SERVER_V2, Reader,
    SOFT_RESET_V1, SessionId,
};

mod rekey;
mod user_auth;

pub(crate) use rekey::{KeyEvent, RekeyTimers};
pub(crate) use user_auth::Credentials;

/// Size of the TLS-EKM output: 2 x (cipher 64 + hmac 64).
pub(crate) const KEY_MATERIAL_LEN: usize = 256;
/// RFC 5705 label used by openvpn (`ssl_backend.h`); exported without a context.
const EKM_LABEL: &[u8] = b"EXPORTER-OpenVPN-datakeys";
/// Largest reassembled control-channel plaintext message.
pub(crate) const MAX_CONTROL_MESSAGE: usize = 4096;
/// Largest TLS payload put into one `CONTROL_V1` message without wrapping; keeps
/// datagrams below openvpn's default `tls-mtu` of 1250. tls-auth and tls-crypt take
/// their overhead from it, so wrapped datagrams are no larger.
const MAX_CONTROL_PAYLOAD: usize = 1100;
/// Interval between `PUSH_REQUEST` retries.
const PUSH_REQUEST_INTERVAL: Duration = Duration::from_secs(2);
/// Key method 2 header: u32 zero, method byte, server random1 and random2.
const KM2_SERVER_HEADER: usize = 4 + 1 + SERVER_RANDOM_LEN;
/// Longest server reason kept in an error message.
const MAX_REASON: usize = 128;
/// Options string sent for openvpn's consistency check; informational on 2.6 servers.
const OCC_OPTIONS: &str = "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto UDPv4,\
cipher AES-256-GCM,auth [null-digest],keysize 256,key-method 2,tls-client";
/// [`OCC_OPTIONS`] over TCP, where a packet also carries its length.
const OCC_OPTIONS_TCP: &str = "V4,dev-type tun,link-mtu 1551,tun-mtu 1500,proto TCPv4_CLIENT,\
cipher AES-256-GCM,auth [null-digest],keysize 256,key-method 2,tls-client";
/// `IV_PROTO` bits: DATA_V2 / peer-id (1 << 1) and TLS key export (1 << 3).
/// Push-without-request (1 << 2) is not advertised, so `PUSH_REQUEST` triggers replies.
const IV_PROTO: u32 = (1 << 1) | (1 << 3);

/// Key material exported after the push, zeroized on drop.
pub(crate) type KeyMaterial = Zeroizing<[u8; KEY_MATERIAL_LEN]>;

/// Result of a completed handshake.
pub(crate) struct Established {
    /// Validated push options.
    pub(crate) push: PushOptions,
    /// TLS-EKM output for the data channel.
    pub(crate) keys: KeyMaterial,
    /// Negotiated TLS version, for diagnostics.
    pub(crate) tls_version: Option<rustls::ProtocolVersion>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Waiting for the server's reset: `HARD_RESET_SERVER_V2` for key id 0,
    /// `SOFT_RESET_V1` for a renegotiation.
    Reset,
    /// TLS handshake in progress.
    Tls,
    /// Our key method 2 message is sent; waiting for the server's.
    KeyMethod,
    /// Waiting for `PUSH_REPLY` (key id 0 only).
    Push,
    /// Keys exported: after the push for key id 0, after key method 2 for a renegotiation.
    Established,
}

/// Where a session's data-channel keys come from. The server settles it in the push of
/// key id 0, for every later key too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum KeyDerivation {
    /// The TLS exporter (RFC 5705).
    #[default]
    Exporter,
    /// The TLS 1.0 PRF over the key method 2 randoms.
    Tls1Prf,
}

/// Packets dropped by the control channel, for diagnostics.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ControlDrops {
    /// Malformed control packets.
    pub(crate) malformed: u64,
    /// Packets from another session, acknowledging another session, or a second reset.
    pub(crate) foreign_session: u64,
    /// Message ids outside the receive window.
    pub(crate) out_of_window: u64,
    /// Packets for a key id with no slot, including soft resets with an unexpected key id.
    pub(crate) unknown_key: u64,
    /// Lame ducks whose control exchange failed: their control state was dropped while
    /// their data keys stay until their end of life.
    pub(crate) lame_duck_failed: u64,
    /// Datagrams whose tls-auth HMAC or tls-crypt tag did not verify.
    pub(crate) unauthenticated: u64,
    /// Authentic datagrams whose tls-auth or tls-crypt packet id was replayed.
    pub(crate) replayed: u64,
    /// Options other than the session token in `PUSH_REPLY`s after setup, ignored.
    pub(crate) push_options_ignored: u64,
    /// Malformed `PUSH_REPLY`s after setup, ignored.
    pub(crate) push_malformed: u64,
}

/// Why processing a key slot failed.
enum SlotError {
    /// The server ended the session (`AUTH_FAILED`, `HALT`, `RESTART`): fatal on any key.
    Server(VpnError),
    /// This key's TLS or key method exchange failed: fatal during the first handshake,
    /// a lost tunnel on the current key once established, the end of that attempt on a
    /// renegotiation.
    Exchange(VpnError),
    /// The server sent `AUTH_FAILED` with this sanitized reason: a refusal during the
    /// first exchange, a lost tunnel once the session was established.
    AuthFailed(String),
}

impl From<VpnError> for SlotError {
    fn from(e: VpnError) -> Self {
        Self::Exchange(e)
    }
}

/// Control state of one key id.
struct KeySlot {
    key_id: u8,
    phase: Phase,
    reliable: Reliable,
    tls: ClientConnection,
    /// Largest TLS payload per `CONTROL_V1` message, after the wrapping overhead.
    max_payload: usize,
    /// Our options string.
    options: &'static str,
    /// The legacy mechanisms this connection may use.
    policy: SecurityPolicy,
    derivation: KeyDerivation,
    /// The randoms of our key method 2 message, once sent, kept until the keys exist.
    client_randoms: Option<Zeroizing<[u8; CLIENT_RANDOM_LEN]>>,
    /// The randoms of the server's, likewise.
    server_randoms: Option<Zeroizing<[u8; SERVER_RANDOM_LEN]>>,
    ems: EmsWatch,
    /// The server's options string names our cipher.
    options_cipher: bool,
    /// Plaintext received from TLS and not yet parsed.
    plaintext: Vec<u8>,
    /// In-order messages consumed so far (message 0 is the server's reset).
    delivered: u64,
    /// When the slot was opened; a renegotiation's `hand-window` counts from here.
    opened: Instant,
    /// When the key was established; the client's renegotiation timer counts from here.
    established_at: Option<Instant>,
    /// End of life, set once a renegotiation starts to replace this key.
    must_die: Option<Instant>,
    push_request_at: Option<Instant>,
    /// Handshake result of key id 0, until handed out.
    established: Option<Established>,
    /// Data keys of a renegotiated key, until handed out.
    keys: Option<KeyMaterial>,
    /// Our key method 2 carried the `auth-token` rather than the password.
    sent_token: bool,
    /// Token options of a push on this key, until the channel takes them.
    auth_token: Option<AuthTokenPush>,
}

/// How far the TLS session of a key is when it fails.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TlsStage {
    /// The server cannot have seen our certificate.
    Opening,
    Handshaking,
    Done,
}

impl TlsStage {
    fn of(tls: &ClientConnection) -> Self {
        if !tls.is_handshaking() {
            Self::Done
        } else if tls.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_2) {
            Self::Handshaking
        } else {
            // The server has not answered, or speaks TLS 1.3: there the client sends its
            // certificate as its handshake ends.
            Self::Opening
        }
    }
}

/// Maps a rustls failure.
///
/// A certificate this client refuses and a connection its policy refuses are terminal:
/// another attempt would meet the same server. During the first handshake neither is proven
/// to come from the real server, so an attacker on the path can end a connect this way.
///
/// An alert that refuses our certificate is authenticated only once the handshake is done.
/// Before, it is an authentication failure that the session's rules may retry, and other
/// remotes are still tried; and while the server cannot have seen our certificate it says
/// nothing. Any other failure while the handshake runs, such
/// as a damaged record or a general alert, is retried.
fn tls_error(e: rustls::Error, stage: TlsStage) -> VpnError {
    use rustls::AlertDescription as Alert;
    let unproven = format!("tls: {e} (before the server was authenticated)");
    match e {
        rustls::Error::InvalidCertificate(_)
        | rustls::Error::PeerIncompatible(_)
        | rustls::Error::NoCertificatesPresented => VpnError::Rejected(format!("tls: {e}")),
        rustls::Error::AlertReceived(_) if stage == TlsStage::Done => {
            VpnError::Rejected(format!("tls: {e}"))
        }
        rustls::Error::AlertReceived(
            Alert::BadCertificate
            | Alert::UnsupportedCertificate
            | Alert::CertificateRevoked
            | Alert::CertificateExpired
            | Alert::CertificateUnknown
            | Alert::UnknownCA
            | Alert::AccessDenied
            | Alert::CertificateRequired,
        ) if stage == TlsStage::Handshaking => VpnError::AuthenticationFailed(unproven),
        _ if stage == TlsStage::Done => VpnError::Handshake(format!("tls: {e}")),
        _ => VpnError::Handshake(unproven),
    }
}

/// Printable ASCII only, at most [`MAX_REASON`] bytes.
pub(crate) fn sanitize(reason: &str) -> String {
    vpn_core::sanitize_text(reason.as_bytes(), MAX_REASON)
}

fn peer_info() -> String {
    let plat = if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "mac"
    } else if cfg!(windows) {
        "win"
    } else {
        "unknown"
    };
    format!("IV_VER=2.6.0\nIV_PLAT={plat}\nIV_TCPNL=1\nIV_PROTO={IV_PROTO}\nIV_CIPHERS={CIPHER}\n")
}

fn write_string(out: &mut Vec<u8>, s: &str) {
    let len = u16::try_from(s.len() + 1).expect("control strings are short");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

/// The client's key method 2 message (openvpn `key_method_2_write`): u32 zero, method
/// 2, pre-master 48, random1 32, random2 32, options, username and password, peer info.
/// `randoms` are those three values, unused with TLS-EKM but always present. Without
/// credentials the username and password are absent: length 0 and no bytes. Also returns
/// whether the password string carried the `auth-token`.
fn key_method_2(
    credentials: Option<&Credentials>,
    randoms: &[u8; CLIENT_RANDOM_LEN],
    options: &str,
) -> (Zeroizing<Vec<u8>>, bool) {
    let peer_info = peer_info();
    // Exact, so that no reallocation leaves a copy of the secrets behind.
    let len = 4 + 1 + CLIENT_RANDOM_LEN + 4 * 3 + options.len() + peer_info.len();
    let len = len + credentials.map_or(0, Credentials::text_len);
    let mut m = Zeroizing::new(Vec::with_capacity(len));
    m.extend_from_slice(&0u32.to_be_bytes());
    m.push(2);
    m.extend_from_slice(randoms);
    write_string(&mut m, options);
    let sent_token = match credentials {
        Some(c) => c.write(&mut m),
        None => {
            m.extend_from_slice(&0u16.to_be_bytes());
            m.extend_from_slice(&0u16.to_be_bytes());
            false
        }
    };
    write_string(&mut m, &peer_info);
    debug_assert!(m.len() <= len);
    (m, sent_token)
}

/// Length of a complete server key method 2 message at the start of `buf`, `Ok(None)`
/// when more bytes are needed. `buf` ends where a TLS record ended.
///
/// The username, password and peer info after the options are optional: openvpn reads
/// what the record holds, and MikroTik RouterOS ends its message after the options. A
/// record that ends there therefore ends the message. Should the empty strings follow in
/// a record of their own, they read as empty text messages, which are ignored.
pub(crate) fn server_key_method_2_len(buf: &[u8]) -> Result<Option<usize>, VpnError> {
    let mut r = Reader(buf);
    let Ok(head) = r.take(KM2_SERVER_HEADER) else {
        return Ok(None);
    };
    if head[..4] != [0, 0, 0, 0] || head[4] != 2 {
        return Err(VpnError::Handshake("server key method is not 2".into()));
    }
    // options, username, password, peer info
    for i in 0..4 {
        if i > 0 && r.0.is_empty() {
            break;
        }
        let Ok(len) = r.u16() else { return Ok(None) };
        if r.take(usize::from(len)).is_err() {
            return Ok(None);
        }
    }
    Ok(Some(buf.len() - r.0.len()))
}

/// Whether the options string of the complete server key method 2 message `m` names the
/// one cipher this client uses. Servers without cipher negotiation push no cipher and
/// say only here which one they use (openvpn's options consistency check).
pub(crate) fn options_name_our_cipher(m: &[u8]) -> bool {
    let mut r = Reader(m.get(KM2_SERVER_HEADER..).unwrap_or_default());
    let Ok(options) = r.u16().and_then(|len| r.take(usize::from(len))) else {
        return false;
    };
    let options = options.strip_suffix(&[0]).unwrap_or(options);
    let mut ciphers = options
        .split(|b| *b == b',')
        .filter_map(|o| o.strip_prefix(b"cipher "));
    ciphers.next() == Some(CIPHER.as_bytes()) && ciphers.next().is_none()
}

fn oversized() -> VpnError {
    VpnError::Handshake(format!(
        "control message exceeds {MAX_CONTROL_MESSAGE} bytes"
    ))
}

impl KeySlot {
    /// Opens the slot of `key_id` and queues our reset: `HARD_RESET_CLIENT_V2` for the
    /// first key (`remote_sid` unknown), `SOFT_RESET_V1` for a renegotiation.
    /// `wrap_overhead` is what tls-auth or tls-crypt adds to each packet.
    fn new(
        config: Arc<ClientConfig>,
        server: IpAddr,
        local_sid: SessionId,
        remote_sid: Option<SessionId>,
        key_id: u8,
        wrap_overhead: usize,
        now: Instant,
    ) -> Result<Self, VpnError> {
        let tls = ClientConnection::new(config, ServerName::IpAddress(server.into()))
            .map_err(|e| tls_error(e, TlsStage::Done))?;
        let mut reliable = Reliable::for_key(local_sid, key_id);
        let reset = match remote_sid {
            Some(sid) => {
                reliable.set_remote_session(sid);
                SOFT_RESET_V1
            }
            None => HARD_RESET_CLIENT_V2,
        };
        reliable.queue(reset, Vec::new());
        Ok(Self {
            key_id,
            phase: Phase::Reset,
            reliable,
            tls,
            max_payload: MAX_CONTROL_PAYLOAD - wrap_overhead,
            options: OCC_OPTIONS,
            policy: SecurityPolicy::STRICT,
            derivation: KeyDerivation::default(),
            client_randoms: None,
            server_randoms: None,
            ems: EmsWatch::default(),
            options_cipher: false,
            plaintext: Vec::new(),
            delivered: 0,
            opened: now,
            established_at: None,
            must_die: None,
            push_request_at: None,
            established: None,
            keys: None,
            sent_token: false,
            auth_token: None,
        })
    }

    /// Opcode of the server's first message on this key.
    fn server_reset(&self) -> u8 {
        if self.key_id == 0 {
            HARD_RESET_SERVER_V2
        } else {
            SOFT_RESET_V1
        }
    }

    /// Feeds one packet of this key id through the reliability layer, TLS and the
    /// plaintext messages. Returns true when TLS-authenticated plaintext arrived.
    fn receive(
        &mut self,
        p: ControlPacket,
        now: Instant,
        drops: &mut ControlDrops,
        credentials: Option<&Credentials>,
    ) -> Result<bool, SlotError> {
        self.reliable.on_acks(&p.acks);
        if let Some(id) = p.message_id
            && self.reliable.on_message(id, p.payload) == Received::OutOfWindow
        {
            drops.out_of_window += 1;
        }
        let mut authenticated = false;
        while let Some(payload) = self.reliable.pop_in_order() {
            self.delivered += 1;
            if self.delivered == 1 {
                // The server's reset: the TLS handshake starts now.
                if self.phase == Phase::Reset {
                    self.phase = Phase::Tls;
                }
                continue;
            }
            self.ems.feed(&payload);
            let mut rd = &payload[..];
            while !rd.is_empty() {
                let taken = self
                    .tls
                    .read_tls(&mut rd)
                    .map_err(|e| VpnError::Handshake(format!("tls read: {e}")))?;
                if taken == 0 {
                    // rustls takes nothing more after a close_notify.
                    return Err(
                        VpnError::Handshake("server sent data after closing TLS".into()).into(),
                    );
                }
                let stage = TlsStage::of(&self.tls);
                let state = self
                    .tls
                    .process_new_packets()
                    .map_err(|e| tls_error(e, stage))?;
                if state.plaintext_bytes_to_read() > 0 {
                    authenticated = true;
                    self.read_plaintext(state.plaintext_bytes_to_read())?;
                    // Parse per record so the size cap applies to one message, not
                    // to a batch released by a filled receive gap.
                    self.process_messages(now, drops)?;
                }
            }
        }
        if self.phase == Phase::Tls && !self.tls.is_handshaking() {
            let mut randoms = Zeroizing::new([0u8; CLIENT_RANDOM_LEN]);
            getrandom::fill(randoms.as_mut_slice())
                .map_err(|e| VpnError::Engine(format!("rng: {e}")))?;
            let (km2, sent_token) = key_method_2(credentials, &randoms, self.options);
            self.client_randoms = Some(randoms);
            self.tls
                .writer()
                .write_all(&km2)
                .map_err(|e| VpnError::Handshake(format!("tls write: {e}")))?;
            self.sent_token = sent_token;
            self.phase = Phase::KeyMethod;
        }
        self.process_messages(now, drops)?;
        if self.phase != Phase::Reset {
            // Our ClientHello follows the server's reset, never precedes it.
            self.flush_tls()?;
        }
        Ok(authenticated)
    }

    fn read_plaintext(&mut self, n: usize) -> Result<(), VpnError> {
        if self.plaintext.len() + n > MAX_CONTROL_MESSAGE * 2 {
            return Err(oversized());
        }
        let start = self.plaintext.len();
        self.plaintext.resize(start + n, 0);
        self.tls
            .reader()
            .read_exact(&mut self.plaintext[start..])
            .map_err(|e| VpnError::Handshake(format!("tls plaintext: {e}")))
    }

    /// Parses complete plaintext messages for the current phase.
    fn process_messages(
        &mut self,
        now: Instant,
        drops: &mut ControlDrops,
    ) -> Result<(), SlotError> {
        loop {
            match self.phase {
                Phase::Reset | Phase::Tls => return Ok(()),
                Phase::KeyMethod => {
                    let Some(len) = server_key_method_2_len(&self.plaintext)? else {
                        if self.plaintext.len() > MAX_CONTROL_MESSAGE {
                            return Err(oversized().into());
                        }
                        return Ok(());
                    };
                    let mut randoms = Zeroizing::new([0u8; SERVER_RANDOM_LEN]);
                    randoms.copy_from_slice(
                        &self.plaintext[KM2_SERVER_HEADER - SERVER_RANDOM_LEN..KM2_SERVER_HEADER],
                    );
                    self.server_randoms = Some(randoms);
                    self.options_cipher = options_name_our_cipher(&self.plaintext[..len]);
                    self.plaintext[..len].fill(0);
                    self.plaintext.drain(..len);
                    if self.key_id == 0 {
                        self.phase = Phase::Push;
                        self.send_push_request(now)?;
                    } else {
                        // A renegotiation sends no PUSH_REQUEST: the options stay, and
                        // the keys come from the new TLS session.
                        self.keys = Some(self.derive_keys()?);
                        self.phase = Phase::Established;
                    }
                }
                Phase::Push | Phase::Established => {
                    let Some(end) = self.plaintext.iter().position(|b| *b == 0) else {
                        if self.plaintext.len() > MAX_CONTROL_MESSAGE {
                            return Err(oversized().into());
                        }
                        return Ok(());
                    };
                    if end > MAX_CONTROL_MESSAGE {
                        return Err(oversized().into());
                    }
                    let msg: Vec<u8> = self.plaintext.drain(..=end).take(end).collect();
                    let text = String::from_utf8_lossy(&msg);
                    self.handle_text(&text, drops)?;
                }
            }
        }
    }

    /// The data-channel keys of this key id, by the session's derivation. The randoms
    /// are dropped either way.
    fn derive_keys(&mut self) -> Result<KeyMaterial, VpnError> {
        let randoms = (self.client_randoms.take(), self.server_randoms.take());
        match (self.derivation, randoms) {
            (KeyDerivation::Exporter, _) => self.export_keys(),
            (KeyDerivation::Tls1Prf, (Some(client), Some(server))) => {
                let (local, remote) = self
                    .reliable
                    .sessions()
                    .ok_or_else(|| VpnError::Engine("keys before the server session".into()))?;
                Ok(legacy_keys::derive(&client, &server, local, remote))
            }
            (KeyDerivation::Tls1Prf, _) => Err(VpnError::Engine("keys before key method 2".into())),
        }
    }

    /// The legacy mechanisms this key's TLS session and key derivation use.
    fn legacy(&self) -> impl Iterator<Item = LegacyMechanism> + use<> {
        // Without the opt-in rustls already refused such a server. Before the handshake
        // ends the ServerHello may be anyone's.
        let without_ems = !self.tls.is_handshaking()
            && self.policy.allows(LegacyMechanism::OpenVpnTls12WithoutEms)
            && self.tls.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_2)
            && self.ems.acknowledged() != Some(true);
        let prf = self.derivation == KeyDerivation::Tls1Prf;
        without_ems
            .then_some(LegacyMechanism::OpenVpnTls12WithoutEms)
            .into_iter()
            .chain(prf.then_some(LegacyMechanism::OpenVpnTls1PrfDataKeys))
    }

    fn export_keys(&self) -> Result<KeyMaterial, VpnError> {
        self.tls
            .export_keying_material(Zeroizing::new([0u8; KEY_MATERIAL_LEN]), EKM_LABEL, None)
            .map_err(|e| tls_error(e, TlsStage::Done))
    }

    fn handle_text(&mut self, text: &str, drops: &mut ControlDrops) -> Result<(), SlotError> {
        let name = text.split([',', ' ', ':']).next().unwrap_or_default();
        match name {
            "PUSH_REPLY" if self.phase == Phase::Push => {
                let mut push = push::parse(text).map_err(VpnError::from)?;
                if !push.tls_ekm {
                    if !self.policy.allows(LegacyMechanism::OpenVpnTls1PrfDataKeys) {
                        return Err(VpnError::Rejected(format!(
                            "server did not agree to TLS-EKM key derivation (OpenVPN 2.5 or \
                             later required, or the {} opt-in)",
                            LegacyMechanism::OpenVpnTls1PrfDataKeys
                        ))
                        .into());
                    }
                    self.derivation = KeyDerivation::Tls1Prf;
                }
                // Only a server too old for TLS-EKM may leave the cipher out of the push.
                let named = push.cipher_pushed
                    || (self.derivation == KeyDerivation::Tls1Prf && self.options_cipher);
                if !named {
                    return Err(
                        VpnError::Rejected("server pushed no data-channel cipher".into()).into(),
                    );
                }
                self.auth_token = Some(std::mem::take(&mut push.auth_token));
                let keys = self.derive_keys()?;
                self.established = Some(Established {
                    push,
                    keys,
                    tls_version: self.tls.protocol_version(),
                });
                self.phase = Phase::Established;
                self.push_request_at = None;
            }
            // A repeated reply, or the server's token refresh after a renegotiation:
            // only the token is taken, never a change to the tunnel.
            "PUSH_REPLY" => match push::parse_update(text) {
                Ok(update) => {
                    if update.ignored > 0 {
                        // Warn once per session: a server that answers a retried
                        // PUSH_REQUEST twice repeats its whole reply.
                        let first = drops.push_options_ignored == 0;
                        drops.push_options_ignored += u64::from(update.ignored);
                        const MSG: &str = "ignoring options of a PUSH_REPLY after setup; the tunnel does not change";
                        if first {
                            tracing::warn!(
                                ignored = update.ignored,
                                total = drops.push_options_ignored,
                                "{MSG}"
                            );
                        } else {
                            tracing::debug!(
                                ignored = update.ignored,
                                total = drops.push_options_ignored,
                                "{MSG}"
                            );
                        }
                    }
                    self.auth_token = Some(update.auth_token);
                }
                Err(e) => {
                    // Once per session, or a server could fill the log.
                    drops.push_malformed += 1;
                    const MSG: &str = "ignoring a malformed PUSH_REPLY after setup";
                    if drops.push_malformed == 1 {
                        tracing::warn!(error = %e, "{MSG}");
                    } else {
                        tracing::debug!(error = %e, total = drops.push_malformed, "{MSG}");
                    }
                }
            },
            "AUTH_FAILED" => {
                let reason = text.strip_prefix("AUTH_FAILED").unwrap_or_default();
                if reason.trim_start_matches([',', ' ']).starts_with("CRV1") {
                    // The challenge text names the user and a server state: not echoed.
                    return Err(SlotError::Server(VpnError::Rejected(
                        "server asked for challenge authentication (CRV1), which is not supported"
                            .into(),
                    )));
                }
                return Err(SlotError::AuthFailed(sanitize(reason)));
            }
            "AUTH_PENDING" => {
                return Err(SlotError::Server(VpnError::Rejected(
                    "server asked for pending (web) authentication, which is not supported".into(),
                )));
            }
            "HALT" => {
                return Err(SlotError::Server(VpnError::Rejected(format!(
                    "server: {}",
                    sanitize(text)
                ))));
            }
            // Any key after the first belongs to an established session.
            "RESTART" if self.phase == Phase::Established || self.key_id != 0 => {
                return Err(SlotError::Server(VpnError::TunnelLost(format!(
                    "server: {}",
                    sanitize(text)
                ))));
            }
            // Another attempt may find the server back.
            "RESTART" => {
                return Err(SlotError::Server(VpnError::Handshake(format!(
                    "server: {}",
                    sanitize(text)
                ))));
            }
            other => tracing::debug!(message = %sanitize(other), "ignoring control message"),
        }
        Ok(())
    }

    fn send_push_request(&mut self, now: Instant) -> Result<(), VpnError> {
        self.tls
            .writer()
            .write_all(b"PUSH_REQUEST\0")
            .map_err(|e| VpnError::Handshake(format!("tls write: {e}")))?;
        self.push_request_at = Some(now + PUSH_REQUEST_INTERVAL);
        Ok(())
    }

    /// Moves pending TLS records into reliable messages.
    fn flush_tls(&mut self) -> Result<(), VpnError> {
        let mut out = Vec::new();
        while self.tls.wants_write() {
            self.tls
                .write_tls(&mut out)
                .map_err(|e| VpnError::Handshake(format!("tls write: {e}")))?;
        }
        for chunk in out.chunks(self.max_payload) {
            self.reliable.queue(CONTROL_V1, chunk.to_vec());
        }
        Ok(())
    }

    /// Next packet of this key to send at `now`; also retries `PUSH_REQUEST`.
    fn poll_transmit(&mut self, now: Instant) -> Result<Option<ControlPacket>, VpnError> {
        if self.push_request_at.is_some_and(|t| t <= now) {
            if self.reliable.has_unacked() {
                // Earlier messages are still in flight: retry later instead of piling up
                // requests, and keep the deadline in the future.
                self.push_request_at = Some(now + PUSH_REQUEST_INTERVAL);
            } else {
                self.send_push_request(now)?;
                self.flush_tls()?;
            }
        }
        Ok(self.reliable.poll_transmit(now))
    }

    fn next_timeout(&self) -> Option<Instant> {
        [self.reliable.next_timeout(), self.push_request_at]
            .into_iter()
            .flatten()
            .min()
    }
}

/// The slot of `key_id`, from disjoint fields so the caller keeps its other fields.
fn find_slot<'a>(
    current: &'a mut KeySlot,
    lame_duck: &'a mut Option<KeySlot>,
    pending: &'a mut Option<KeySlot>,
    key_id: u8,
) -> Option<&'a mut KeySlot> {
    if current.key_id == key_id {
        return Some(current);
    }
    [lame_duck.as_mut(), pending.as_mut()]
        .into_iter()
        .flatten()
        .find(|s| s.key_id == key_id)
}

/// Client control channel for one OpenVPN session.
pub(crate) struct ControlChannel {
    tls_config: Arc<ClientConfig>,
    server: IpAddr,
    local_sid: SessionId,
    remote_sid: Option<SessionId>,
    /// A server reset that acknowledged nothing, until an ACK names its session.
    early_reset: Option<Vec<u8>>,
    /// The key in use: key id 0 until the first renegotiation completes.
    current: KeySlot,
    /// The key the current one replaced; still opens inbound until its end of life.
    lame_duck: Option<KeySlot>,
    /// A renegotiation in progress.
    pending: Option<KeySlot>,
    /// tls-auth or tls-crypt state shared by every key id.
    auth: ControlAuth,
    rekey: rekey::Rekey,
    drops: ControlDrops,
    /// Username and password or token for every key method 2; `None` sends none.
    credentials: Option<Credentials>,
    /// The legacy mechanisms every key of this session may use.
    policy: SecurityPolicy,
    /// Told about each one a key uses, before anything is sent under that key.
    legacy: Option<LegacyReporter>,
}

impl ControlChannel {
    /// Starts a session: queues `HARD_RESET_CLIENT_V2` for the first
    /// [`ControlChannel::poll_transmit`]. `auth` wraps and unwraps every control packet.
    pub(crate) fn new(
        config: Arc<ClientConfig>,
        server: IpAddr,
        auth: ControlAuth,
    ) -> Result<Self, VpnError> {
        let mut local_sid = [0u8; 8];
        getrandom::fill(&mut local_sid).map_err(|e| VpnError::Engine(format!("rng: {e}")))?;
        Self::with_session_id(config, server, local_sid, auth)
    }

    /// [`ControlChannel::new`] with a chosen local session id instead of a random one,
    /// so a fuzzer can echo it and a crash input reproduces.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn with_pinned_session_id(
        config: Arc<ClientConfig>,
        server: IpAddr,
        local_sid: SessionId,
    ) -> Result<Self, VpnError> {
        Self::with_session_id(config, server, local_sid, ControlAuth::none())
    }

    /// A channel whose key id 0 counts as established without a handshake, with the
    /// server session pinned to `remote_sid`, so a fuzzer reaches renegotiation: TLS
    /// cannot complete on arbitrary input. Its key 0 TLS session never ran, so traffic on
    /// key 0 fails as it would on a real channel fed garbage.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn established_for_fuzzing(
        config: Arc<ClientConfig>,
        server: IpAddr,
        local_sid: SessionId,
        remote_sid: SessionId,
        timers: RekeyTimers,
        now: Instant,
    ) -> Result<Self, VpnError> {
        let mut c = Self::with_session_id(config, server, local_sid, ControlAuth::none())?;
        c.remote_sid = Some(remote_sid);
        c.current.reliable.set_remote_session(remote_sid);
        c.current.phase = Phase::Established;
        c.set_rekey_timers(timers);
        c.on_first_key(now);
        Ok(c)
    }

    fn with_session_id(
        config: Arc<ClientConfig>,
        server: IpAddr,
        local_sid: SessionId,
        auth: ControlAuth,
    ) -> Result<Self, VpnError> {
        let current = KeySlot::new(
            config.clone(),
            server,
            local_sid,
            None,
            0,
            auth.overhead(),
            Instant::now(),
        )?;
        Ok(Self {
            tls_config: config,
            server,
            local_sid,
            remote_sid: None,
            early_reset: None,
            current,
            lame_duck: None,
            pending: None,
            auth,
            rekey: rekey::Rekey::new(),
            drops: ControlDrops::default(),
            credentials: None,
            policy: SecurityPolicy::STRICT,
            legacy: None,
        })
    }

    /// Sends `credentials` in every key method 2 from now on; call before the handshake.
    pub(crate) fn set_credentials(&mut self, credentials: Credentials) {
        self.credentials = Some(credentials);
    }

    /// Names TCP rather than UDP in the options string of every key; call before the
    /// handshake.
    pub(crate) fn set_stream(&mut self, stream: bool) {
        self.current.options = if stream { OCC_OPTIONS_TCP } else { OCC_OPTIONS };
    }

    /// Allows the legacy mechanisms of `policy` and reports those used to `legacy`; call
    /// before the handshake.
    pub(crate) fn set_security_policy(&mut self, policy: SecurityPolicy, legacy: LegacyReporter) {
        self.policy = policy;
        self.current.policy = policy;
        self.legacy = Some(legacy);
    }

    /// The session's credentials, for tests.
    #[cfg(test)]
    pub(crate) fn credentials(&self) -> Option<&Credentials> {
        self.credentials.as_ref()
    }

    /// True until a valid server reset arrives: nothing authenticated the server yet.
    pub(crate) fn awaiting_server(&self) -> bool {
        self.remote_sid.is_none()
    }

    /// True once the push is accepted and keys are exported.
    pub(crate) fn is_established(&self) -> bool {
        self.current.phase == Phase::Established
    }

    /// Hands out the handshake result once.
    pub(crate) fn take_established(&mut self) -> Option<Established> {
        self.current.established.take()
    }

    /// Drop counters.
    pub(crate) fn drops(&self) -> ControlDrops {
        self.drops
    }

    fn slots(&self) -> impl Iterator<Item = &KeySlot> {
        std::iter::once(&self.current)
            .chain(self.lame_duck.as_ref())
            .chain(self.pending.as_ref())
    }

    /// Retransmissions so far, over the live key slots.
    pub(crate) fn retransmits(&self) -> u64 {
        self.slots().map(|s| s.reliable.stats().retransmits).sum()
    }

    /// Processes one control datagram. Unauthenticated garbage is dropped and counted;
    /// only protocol failures of the pinned session return an error, and a failed
    /// renegotiation leaves the current key in use. Returns true when TLS-authenticated
    /// plaintext arrived.
    pub(crate) fn handle_datagram(
        &mut self,
        datagram: &[u8],
        now: Instant,
    ) -> Result<bool, VpnError> {
        let mut scratch = Zeroizing::new(Vec::new());
        // The packet id is recorded only after the session checks below: an authentic
        // packet of another session must leave the replay window unchanged.
        let (packet, packet_id) = match self.auth.verify(datagram, &mut scratch) {
            Ok(verified) => verified,
            Err(UnwrapError::Malformed) => {
                self.drops.malformed += 1;
                return Ok(false);
            }
            Err(UnwrapError::Unauthenticated) => {
                self.drops.unauthenticated += 1;
                return Ok(false);
            }
            Err(UnwrapError::Replayed) => {
                self.drops.replayed += 1;
                return Ok(false);
            }
        };
        let Ok(p) = ControlPacket::decode(packet) else {
            self.drops.malformed += 1;
            return Ok(false);
        };
        if p.ack_session_id.is_some_and(|sid| sid != self.local_sid) {
            self.drops.foreign_session += 1;
            return Ok(false);
        }
        match self.remote_sid {
            None => {
                // Pin only a packet that acknowledges our own reset (also checked above:
                // the acknowledged session must be ours); a blind spoofer cannot know our
                // random session id. Most servers put that acknowledgement on their reset,
                // message 0. MikroTik RouterOS sends its reset without one and a separate
                // ACK_V1: the ACK pins the session, and only then the reset, kept until
                // here, counts. Over UDP a retransmitted one would do; over TCP the server
                // sends it once.
                let acks_our_reset =
                    p.key_id == 0 && p.ack_session_id.is_some() && p.acks.contains(&0);
                let pins = match p.opcode {
                    HARD_RESET_SERVER_V2 => p.message_id == Some(0),
                    ACK_V1 => p.message_id.is_none(),
                    _ => false,
                };
                if !(acks_our_reset && pins) {
                    if p.opcode == HARD_RESET_SERVER_V2
                        && p.key_id == 0
                        && p.message_id == Some(0)
                        && p.acks.is_empty()
                    {
                        self.early_reset = Some(datagram.to_vec());
                    }
                    self.drops.foreign_session += 1;
                    return Ok(false);
                }
                self.remote_sid = Some(p.session_id);
                self.current.reliable.set_remote_session(p.session_id);
                if p.opcode == ACK_V1
                    && let Some(reset) = self.early_reset.take()
                {
                    self.handle_datagram(datagram, now)?;
                    return self.handle_datagram(&reset, now);
                }
                self.early_reset = None;
            }
            Some(sid) if sid != p.session_id => {
                self.drops.foreign_session += 1;
                if p.opcode == HARD_RESET_SERVER_V2 && p.key_id == 0 && p.message_id == Some(0) {
                    self.on_new_server_session(now);
                }
                return Ok(false);
            }
            Some(_) => self.on_session_acks(&p.acks, now),
        }
        let known = self.slots().any(|s| s.key_id == p.key_id);
        if !known && !self.accepts_soft_reset(&p) {
            self.drops.unknown_key += 1;
            return Ok(false);
        }
        // Our session, on a key id we have or the server's start of a renegotiation.
        self.auth.commit(packet_id);
        if !known {
            // The server starts a renegotiation: answer on the same key id.
            self.open_slot(now)?;
        }
        let pending = self.pending.as_ref().is_some_and(|s| s.key_id == p.key_id);
        let lame_duck = self
            .lame_duck
            .as_ref()
            .is_some_and(|s| s.key_id == p.key_id);
        let was_established = self.is_established();
        let Some(slot) = find_slot(
            &mut self.current,
            &mut self.lame_duck,
            &mut self.pending,
            p.key_id,
        ) else {
            self.drops.unknown_key += 1;
            return Ok(false);
        };
        let reset = slot.server_reset();
        if p.message_id.is_some() && p.opcode != CONTROL_V1 && p.opcode != reset {
            self.drops.malformed += 1;
            return Ok(false);
        }
        // Message 0 of a key is the server's reset, and nothing else is; a retransmitted
        // one is re-acknowledged by the reliability layer.
        if (p.opcode == reset) != (p.message_id == Some(0)) {
            self.drops.foreign_session += 1;
            return Ok(false);
        }
        let received = slot.receive(p, now, &mut self.drops, self.credentials.as_ref());
        if let Some(legacy) = &self.legacy {
            slot.legacy().for_each(|m| legacy.report(m));
        }
        match received {
            Ok(authenticated) => {
                self.take_auth_tokens();
                if !was_established && self.is_established() {
                    self.on_first_key(now);
                }
                self.promote(now);
                Ok(authenticated)
            }
            Err(SlotError::AuthFailed(reason)) => Err(self.auth_failed(was_established, &reason)),
            Err(SlotError::Exchange(e)) if pending => {
                self.fail_renegotiation(now, &e);
                Ok(false)
            }
            Err(SlotError::Exchange(e)) if lame_duck => {
                self.drop_lame_duck_control(now, &e);
                Ok(false)
            }
            // Without tls-auth or tls-crypt one injected record can end the current
            // key's exchange; it has taken the server's message id, so the channel
            // cannot recover. Once a key is up that loses the tunnel, so a rebinding
            // session reconnects; during the first handshake it stays a failed attempt.
            Err(SlotError::Exchange(e)) if was_established => Err(VpnError::TunnelLost(format!(
                "control channel failed on the current key: {e}"
            ))),
            Err(SlotError::Server(e) | SlotError::Exchange(e)) => Err(e),
        }
    }

    /// Applies the token options any key received to the credentials. Without
    /// credentials a token is dropped: there is no password for it to replace.
    fn take_auth_tokens(&mut self) {
        let slots = std::iter::once(&mut self.current)
            .chain(self.lame_duck.as_mut())
            .chain(self.pending.as_mut());
        for slot in slots {
            if let (Some(push), Some(credentials)) = (slot.auth_token.take(), &mut self.credentials)
            {
                credentials.apply(push);
            }
        }
    }

    /// Maps the server's `AUTH_FAILED`. During the first exchange it is a refusal.
    /// Later, on a renegotiation, a refused token loses the tunnel: a fresh connect attempt
    /// starts over with the configured password or a new prompt. A refused password is an
    /// authentication failure, which the session's rules may retry or not.
    fn auth_failed(&self, was_established: bool, reason: &str) -> VpnError {
        if !was_established {
            return VpnError::Rejected(format!("server: AUTH_FAILED{reason}"));
        }
        let newest = self.pending.as_ref().unwrap_or(&self.current);
        if newest.sent_token {
            VpnError::TunnelLost("auth-token rejected".into())
        } else {
            VpnError::AuthenticationFailed("credentials rejected on renegotiation".into())
        }
    }

    /// Next datagram to send at `now`; call until `None`. Also retries `PUSH_REQUEST`.
    pub(crate) fn poll_transmit(&mut self, now: Instant) -> Result<Option<Vec<u8>>, VpnError> {
        let slots = std::iter::once(&mut self.current)
            .chain(self.lame_duck.as_mut())
            .chain(self.pending.as_mut());
        for slot in slots {
            if let Some(p) = slot.poll_transmit(now)? {
                let mut out = Vec::with_capacity(128 + p.payload.len());
                p.encode(&mut out);
                return self.auth.wrap(out).map(Some);
            }
        }
        if let Some(p) = self.poll_server_check(now) {
            let mut out = Vec::with_capacity(128);
            p.encode(&mut out);
            return self.auth.wrap(out).map(Some);
        }
        Ok(None)
    }

    /// Earliest time [`ControlChannel::poll_transmit`] or
    /// [`ControlChannel::handle_timeout`] has something to do.
    pub(crate) fn next_timeout(&self) -> Option<Instant> {
        self.slots()
            .filter_map(KeySlot::next_timeout)
            .chain(self.rekey_timeout())
            .min()
    }
}

#[cfg(test)]
pub(crate) mod tests;

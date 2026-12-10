//! Sans-I/O OpenVPN control channel (client side).
//!
//! Takes UDP datagrams from `HARD_RESET_CLIENT_V2` through TLS, key method 2 and
//! `PUSH_REQUEST`/`PUSH_REPLY` to a validated [`PushOptions`] plus 256 bytes of TLS-EKM
//! key material, then keeps running for the lifetime of the tunnel (ACKs, repeated
//! pushes, `RESTART`/`HALT`, renegotiation requests).
//!
//! Control packets are not authenticated (no tls-auth or tls-crypt): the first valid
//! `HARD_RESET_SERVER_V2` pins the server session id and every later packet from a
//! different session, or acknowledging a session other than ours, is dropped and counted.

use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use vpn_core::VpnError;
use zeroize::Zeroizing;

use crate::push::{self, CIPHER, PushOptions};
use crate::reliable::{Received, Reliable};
use crate::wire::{
    CONTROL_V1, ControlPacket, HARD_RESET_CLIENT_V2, HARD_RESET_SERVER_V2, Reader, SOFT_RESET_V1,
    SessionId,
};

/// Size of the TLS-EKM output: 2 x (cipher 64 + hmac 64).
pub(crate) const KEY_MATERIAL_LEN: usize = 256;
/// RFC 5705 label used by openvpn (`ssl_backend.h`); exported without a context.
const EKM_LABEL: &[u8] = b"EXPORTER-OpenVPN-datakeys";
/// Largest reassembled control-channel plaintext message.
pub(crate) const MAX_CONTROL_MESSAGE: usize = 4096;
/// Largest TLS payload put into one `CONTROL_V1` message; keeps datagrams below
/// openvpn's default `tls-mtu` of 1250.
const MAX_CONTROL_PAYLOAD: usize = 1100;
/// Interval between `PUSH_REQUEST` retries.
const PUSH_REQUEST_INTERVAL: Duration = Duration::from_secs(2);
/// Key method 2 header: u32 zero, method byte, server random1 and random2.
const KM2_SERVER_HEADER: usize = 4 + 1 + 32 + 32;
/// Longest server reason kept in an error message.
const MAX_REASON: usize = 128;
/// Options string sent for openvpn's consistency check; informational on 2.6 servers.
const OCC_OPTIONS: &str = "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto UDPv4,\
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
    /// Waiting for `HARD_RESET_SERVER_V2`.
    Reset,
    /// TLS handshake in progress.
    Tls,
    /// Our key method 2 message is sent; waiting for the server's.
    KeyMethod,
    /// Waiting for `PUSH_REPLY`.
    Push,
    /// Push accepted and keys exported.
    Established,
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
}

/// Client control channel for one OpenVPN session.
pub(crate) struct ControlChannel {
    phase: Phase,
    local_sid: SessionId,
    remote_sid: Option<SessionId>,
    reliable: Reliable,
    tls: ClientConnection,
    /// Plaintext received from TLS and not yet parsed.
    plaintext: Vec<u8>,
    /// In-order messages consumed so far (message 0 is the server reset).
    delivered: u64,
    push_request_at: Option<Instant>,
    established: Option<Established>,
    drops: ControlDrops,
}

/// Maps a rustls failure.
///
/// Every failure while the TLS handshake is still running is retryable: until the
/// server has authenticated, an on-path attacker can forge an alert, a ServerHello
/// rustls refuses, or a certificate chain from its own CA, and a terminal error would
/// let that attacker stop every retry. A genuinely misconfigured server fails the same
/// way on each attempt and ends the session when the retry budget runs out. After the
/// handshake, certificate and policy problems are terminal refusals.
fn tls_error(e: rustls::Error, handshaking: bool) -> VpnError {
    if handshaking {
        return VpnError::Handshake(format!("tls: {e} (before the server was authenticated)"));
    }
    match e {
        rustls::Error::InvalidCertificate(_)
        | rustls::Error::PeerIncompatible(_)
        | rustls::Error::AlertReceived(_)
        | rustls::Error::NoCertificatesPresented => VpnError::Rejected(format!("tls: {e}")),
        e => VpnError::Handshake(format!("tls: {e}")),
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
/// 2, pre-master 48, random1 32, random2 32, options, empty username and password,
/// peer info. The randoms are unused with TLS-EKM but must be present.
fn key_method_2() -> Result<Zeroizing<Vec<u8>>, VpnError> {
    let mut randoms = Zeroizing::new([0u8; 48 + 32 + 32]);
    getrandom::fill(randoms.as_mut()).map_err(|e| VpnError::Engine(format!("rng: {e}")))?;
    let mut m = Zeroizing::new(Vec::with_capacity(512));
    m.extend_from_slice(&0u32.to_be_bytes());
    m.push(2);
    m.extend_from_slice(randoms.as_ref());
    write_string(&mut m, OCC_OPTIONS);
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    write_string(&mut m, &peer_info());
    Ok(m)
}

/// Length of a complete server key method 2 message at the start of `buf`, `Ok(None)`
/// when more bytes are needed.
pub(crate) fn server_key_method_2_len(buf: &[u8]) -> Result<Option<usize>, VpnError> {
    let mut r = Reader(buf);
    let Ok(head) = r.take(KM2_SERVER_HEADER) else {
        return Ok(None);
    };
    if head[..4] != [0, 0, 0, 0] || head[4] != 2 {
        return Err(VpnError::Handshake("server key method is not 2".into()));
    }
    // options, username, password, peer info
    for _ in 0..4 {
        let Ok(len) = r.u16() else { return Ok(None) };
        if r.take(usize::from(len)).is_err() {
            return Ok(None);
        }
    }
    Ok(Some(buf.len() - r.0.len()))
}

impl ControlChannel {
    /// Starts a session: queues `HARD_RESET_CLIENT_V2` for the first
    /// [`ControlChannel::poll_transmit`].
    pub(crate) fn new(config: Arc<ClientConfig>, server: IpAddr) -> Result<Self, VpnError> {
        let mut local_sid = [0u8; 8];
        getrandom::fill(&mut local_sid).map_err(|e| VpnError::Engine(format!("rng: {e}")))?;
        Self::with_session_id(config, server, local_sid)
    }

    /// [`ControlChannel::new`] with a chosen local session id instead of a random one,
    /// so a fuzzer can echo it and a crash input reproduces.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn with_pinned_session_id(
        config: Arc<ClientConfig>,
        server: IpAddr,
        local_sid: SessionId,
    ) -> Result<Self, VpnError> {
        Self::with_session_id(config, server, local_sid)
    }

    fn with_session_id(
        config: Arc<ClientConfig>,
        server: IpAddr,
        local_sid: SessionId,
    ) -> Result<Self, VpnError> {
        let tls = ClientConnection::new(config, ServerName::IpAddress(server.into()))
            .map_err(|e| tls_error(e, false))?;
        let mut reliable = Reliable::new(local_sid);
        reliable.queue(HARD_RESET_CLIENT_V2, Vec::new());
        Ok(Self {
            phase: Phase::Reset,
            local_sid,
            remote_sid: None,
            reliable,
            tls,
            plaintext: Vec::new(),
            delivered: 0,
            push_request_at: None,
            established: None,
            drops: ControlDrops::default(),
        })
    }

    /// True once the push is accepted and keys are exported.
    pub(crate) fn is_established(&self) -> bool {
        self.phase == Phase::Established
    }

    /// Hands out the handshake result once.
    pub(crate) fn take_established(&mut self) -> Option<Established> {
        self.established.take()
    }

    /// Drop counters.
    pub(crate) fn drops(&self) -> ControlDrops {
        self.drops
    }

    /// Retransmissions so far.
    pub(crate) fn retransmits(&self) -> u64 {
        self.reliable.stats().retransmits
    }

    /// Processes one control datagram. Unauthenticated garbage is dropped and counted;
    /// only protocol failures of the pinned session return an error. Returns true when
    /// TLS-authenticated plaintext arrived.
    pub(crate) fn handle_datagram(
        &mut self,
        datagram: &[u8],
        now: Instant,
    ) -> Result<bool, VpnError> {
        let Ok(p) = ControlPacket::decode(datagram) else {
            self.drops.malformed += 1;
            return Ok(false);
        };
        if p.ack_session_id.is_some_and(|sid| sid != self.local_sid) {
            self.drops.foreign_session += 1;
            return Ok(false);
        }
        match self.remote_sid {
            None => {
                // Pin only a reset that is message 0 and acknowledges our own reset
                // (also checked above: the acknowledged session must be ours). A blind
                // spoofer cannot know our random session id.
                if p.opcode != HARD_RESET_SERVER_V2
                    || p.key_id != 0
                    || p.message_id != Some(0)
                    || p.ack_session_id.is_none()
                    || !p.acks.contains(&0)
                {
                    self.drops.foreign_session += 1;
                    return Ok(false);
                }
                self.remote_sid = Some(p.session_id);
                self.reliable.set_remote_session(p.session_id);
                self.phase = Phase::Tls;
            }
            Some(sid) if sid != p.session_id => {
                self.drops.foreign_session += 1;
                return Ok(false);
            }
            Some(_) => {
                if p.opcode == SOFT_RESET_V1 {
                    return Err(VpnError::TunnelLost(
                        "server started a renegotiation (reneg-sec), which this client does not support"
                            .into(),
                    ));
                }
                // Only message 0 of the pinned session is a reset; a retransmitted one
                // is re-acknowledged below, any other is dropped.
                if p.opcode == HARD_RESET_SERVER_V2 && p.message_id != Some(0) {
                    self.drops.foreign_session += 1;
                    return Ok(false);
                }
                if p.key_id != 0
                    || (p.opcode != CONTROL_V1
                        && p.opcode != HARD_RESET_SERVER_V2
                        && p.message_id.is_some())
                {
                    self.drops.malformed += 1;
                    return Ok(false);
                }
            }
        }
        self.reliable.on_acks(&p.acks);
        if let Some(id) = p.message_id
            && self.reliable.on_message(id, p.payload) == Received::OutOfWindow
        {
            self.drops.out_of_window += 1;
        }
        let mut authenticated = false;
        while let Some(payload) = self.reliable.pop_in_order() {
            self.delivered += 1;
            if self.delivered == 1 || payload.is_empty() {
                continue;
            }
            let mut rd = &payload[..];
            while !rd.is_empty() {
                self.tls
                    .read_tls(&mut rd)
                    .map_err(|e| VpnError::Handshake(format!("tls read: {e}")))?;
                let handshaking = self.tls.is_handshaking();
                let state = self
                    .tls
                    .process_new_packets()
                    .map_err(|e| tls_error(e, handshaking))?;
                if state.plaintext_bytes_to_read() > 0 {
                    authenticated = true;
                    self.read_plaintext(state.plaintext_bytes_to_read())?;
                    // Parse per record so the size cap applies to one message, not
                    // to a batch released by a filled receive gap.
                    self.process_messages(now)?;
                }
            }
        }
        if self.phase == Phase::Tls && !self.tls.is_handshaking() {
            let km2 = key_method_2()?;
            self.tls
                .writer()
                .write_all(&km2)
                .map_err(|e| VpnError::Handshake(format!("tls write: {e}")))?;
            self.phase = Phase::KeyMethod;
        }
        self.process_messages(now)?;
        self.flush_tls()?;
        Ok(authenticated)
    }

    fn read_plaintext(&mut self, n: usize) -> Result<(), VpnError> {
        if self.plaintext.len() + n > MAX_CONTROL_MESSAGE * 2 {
            return Err(VpnError::Handshake(format!(
                "control message exceeds {MAX_CONTROL_MESSAGE} bytes"
            )));
        }
        let start = self.plaintext.len();
        self.plaintext.resize(start + n, 0);
        self.tls
            .reader()
            .read_exact(&mut self.plaintext[start..])
            .map_err(|e| VpnError::Handshake(format!("tls plaintext: {e}")))
    }

    /// Parses complete plaintext messages for the current phase.
    fn process_messages(&mut self, now: Instant) -> Result<(), VpnError> {
        loop {
            match self.phase {
                Phase::Reset | Phase::Tls => return Ok(()),
                Phase::KeyMethod => {
                    let Some(len) = server_key_method_2_len(&self.plaintext)? else {
                        if self.plaintext.len() > MAX_CONTROL_MESSAGE {
                            return Err(VpnError::Handshake(format!(
                                "control message exceeds {MAX_CONTROL_MESSAGE} bytes"
                            )));
                        }
                        return Ok(());
                    };
                    self.plaintext.drain(..len);
                    self.phase = Phase::Push;
                    self.send_push_request(now)?;
                }
                Phase::Push | Phase::Established => {
                    let Some(end) = self.plaintext.iter().position(|b| *b == 0) else {
                        if self.plaintext.len() > MAX_CONTROL_MESSAGE {
                            return Err(VpnError::Handshake(format!(
                                "control message exceeds {MAX_CONTROL_MESSAGE} bytes"
                            )));
                        }
                        return Ok(());
                    };
                    if end > MAX_CONTROL_MESSAGE {
                        return Err(VpnError::Handshake(format!(
                            "control message exceeds {MAX_CONTROL_MESSAGE} bytes"
                        )));
                    }
                    let msg: Vec<u8> = self.plaintext.drain(..=end).take(end).collect();
                    let text = String::from_utf8_lossy(&msg);
                    self.handle_text(&text)?;
                }
            }
        }
    }

    fn handle_text(&mut self, text: &str) -> Result<(), VpnError> {
        let name = text.split([',', ' ', ':']).next().unwrap_or_default();
        match name {
            "PUSH_REPLY" if self.phase == Phase::Push => {
                let push = push::parse(text)?;
                let keys = self
                    .tls
                    .export_keying_material(
                        Zeroizing::new([0u8; KEY_MATERIAL_LEN]),
                        EKM_LABEL,
                        None,
                    )
                    .map_err(|e| tls_error(e, false))?;
                self.established = Some(Established {
                    push,
                    keys,
                    tls_version: self.tls.protocol_version(),
                });
                self.phase = Phase::Established;
                self.push_request_at = None;
            }
            "PUSH_REPLY" => tracing::debug!("ignoring repeated PUSH_REPLY"),
            "AUTH_FAILED" => {
                let reason = text.strip_prefix("AUTH_FAILED").unwrap_or_default();
                return Err(VpnError::Rejected(format!(
                    "server: AUTH_FAILED{}",
                    sanitize(reason)
                )));
            }
            "HALT" => return Err(VpnError::Rejected(format!("server: {}", sanitize(text)))),
            "RESTART" if self.phase == Phase::Established => {
                return Err(VpnError::TunnelLost(format!("server: {}", sanitize(text))));
            }
            "RESTART" => return Err(VpnError::Rejected(format!("server: {}", sanitize(text)))),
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
        for chunk in out.chunks(MAX_CONTROL_PAYLOAD) {
            self.reliable.queue(CONTROL_V1, chunk.to_vec());
        }
        Ok(())
    }

    /// Next datagram to send at `now`; call until `None`. Also retries `PUSH_REQUEST`.
    pub(crate) fn poll_transmit(&mut self, now: Instant) -> Result<Option<Vec<u8>>, VpnError> {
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
        Ok(self.reliable.poll_transmit(now).map(|p| {
            let mut out = Vec::with_capacity(64 + p.payload.len());
            p.encode(&mut out);
            out
        }))
    }

    /// Earliest time [`ControlChannel::poll_transmit`] has something to do.
    pub(crate) fn next_timeout(&self) -> Option<Instant> {
        [self.reliable.next_timeout(), self.push_request_at]
            .into_iter()
            .flatten()
            .min()
    }
}

#[cfg(test)]
pub(crate) mod tests;

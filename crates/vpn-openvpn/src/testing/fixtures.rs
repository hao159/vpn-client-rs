//! In-test OpenVPN server: just enough of the server side (reset, TLS with client
//! certificates, key method 2, push, renegotiation) to drive the client offline. It
//! shares the wire and reliability code with the client, so it proves internal
//! consistency only; the lab server provides the independent evidence.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Instant;

use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{RootCertStore, ServerConfig, ServerConnection, SupportedProtocolVersion};
use zeroize::Zeroizing;

use crate::control::{KEY_MATERIAL_LEN, KeyMaterial};
use crate::reliable::Reliable;
use crate::tls::provider;
use crate::tls::tests::{Leaf, TestCa};
use crate::wire::{
    CONTROL_V1, ControlPacket, HARD_RESET_CLIENT_V2, HARD_RESET_SERVER_V2, Reader, SOFT_RESET_V1,
};

/// Push reply of the lab server's shape for `10.208.0.2/24`, peer id 3.
pub(crate) const PUSH_REPLY: &str = "PUSH_REPLY,route-gateway 10.208.0.1,topology subnet,\
ping 10,ping-restart 60,dhcp-option DNS 10.208.0.1,ifconfig 10.208.0.2 255.255.255.0,\
peer-id 3,cipher AES-256-GCM,protocol-flags cc-exit tls-ekm dyn-tls-crypt,tun-mtu 1500";

/// Client credentials and the CA for a test PKI.
pub(crate) struct Pki {
    pub(crate) ca: TestCa,
    pub(crate) server: Leaf,
    pub(crate) client: Leaf,
}

impl Pki {
    pub(crate) fn new() -> Self {
        let ca = TestCa::new("ca");
        let server = ca.server();
        let client = ca.client();
        Self { ca, server, client }
    }

    /// Client TLS config trusting this CA.
    pub(crate) fn client_config(&self) -> Arc<rustls::ClientConfig> {
        crate::tls::client_config(
            std::slice::from_ref(&self.ca.cert),
            vec![self.client.cert.clone()],
            self.client.key_der(),
            Some("server".into()),
        )
        .unwrap()
    }

    /// Server TLS config requiring client certificates from this CA. `signing` replaces
    /// the server's handshake signing key (to simulate a stolen certificate).
    pub(crate) fn server_config(
        &self,
        versions: &[&'static SupportedProtocolVersion],
        signing: Option<&Leaf>,
    ) -> Arc<ServerConfig> {
        let provider: Arc<CryptoProvider> = provider();
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.cert.clone()).unwrap();
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(roots.into(), provider.clone())
                .build()
                .unwrap();
        let key = signing.unwrap_or(&self.server).key_der();
        let signer = provider.key_provider.load_private_key(key).unwrap();
        let certified = CertifiedKey::new(vec![self.server.cert.clone()], signer);
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        Arc::new(cfg)
    }
}

/// Server state of one key id.
struct ServerSlot {
    key_id: u8,
    reliable: Reliable,
    tls: ServerConnection,
    plaintext: Vec<u8>,
    delivered: u64,
    km2_done: bool,
}

/// Server half of one session. Key id 0 starts with the client's hard reset; every later
/// key id with a `SOFT_RESET_V1` from either side, as openvpn does.
pub(crate) struct TestServer {
    pub(crate) sid: [u8; 8],
    client_sid: Option<[u8; 8]>,
    config: Arc<ServerConfig>,
    /// Slots by age; a slot is dropped only when its key id is reused.
    slots: Vec<ServerSlot>,
    next_key_id: u8,
    reset_sent: bool,
    /// Text sent in reply to each `PUSH_REQUEST`.
    pub(crate) push_reply: String,
    /// `PUSH_REPLY`s sent so far.
    pub(crate) pushes_sent: u32,
    /// Strip the Extended Master Secret extension from the ServerHello.
    pub(crate) strip_ems: bool,
    /// Server-side TLS-EKM output after the push.
    pub(crate) keys: Option<KeyMaterial>,
    /// Key id and TLS-EKM output of each completed renegotiation, in order.
    pub(crate) renegotiated: Vec<(u8, KeyMaterial)>,
    /// Silently drop every packet of a key id other than 0, as a server that never
    /// answers a renegotiation.
    pub(crate) ignore_renegotiation: bool,
    /// On the client's first renegotiation packet, reset the session: from then on every
    /// control packet of the old session is refused (dropped), and nothing more is sent.
    /// Data keys are the caller's and keep working.
    pub(crate) reset_on_renegotiation: bool,
    session_reset: bool,
}

impl TestServer {
    pub(crate) fn new(config: Arc<ServerConfig>) -> Self {
        let sid = [0x5e; 8];
        Self {
            sid,
            client_sid: None,
            slots: vec![ServerSlot::new(&config, sid, 0)],
            config,
            next_key_id: 1,
            reset_sent: false,
            push_reply: PUSH_REPLY.to_owned(),
            pushes_sent: 0,
            strip_ems: false,
            keys: None,
            renegotiated: Vec::new(),
            ignore_renegotiation: false,
            reset_on_renegotiation: false,
            session_reset: false,
        }
    }

    /// Starts a renegotiation on the next key id and returns that key id.
    pub(crate) fn start_renegotiation(&mut self) -> u8 {
        self.open_slot()
    }

    fn open_slot(&mut self) -> u8 {
        let key_id = self.next_key_id;
        // openvpn `ssl.c` `key_state_soft_reset`, written out here rather than shared
        // with the client so a wrong wrap on either side shows up as a mismatch.
        self.next_key_id = if key_id == 7 { 1 } else { key_id + 1 };
        let mut slot = ServerSlot::new(&self.config, self.sid, key_id);
        if let Some(c) = self.client_sid {
            slot.reliable.set_remote_session(c);
        }
        slot.reliable.queue(SOFT_RESET_V1, Vec::new());
        // After a wrap from 7 to 1 the key id names the new slot, not the old one.
        self.slots.retain(|s| s.key_id != key_id);
        self.slots.push(slot);
        key_id
    }

    /// Server keys of `key_id`, once negotiated.
    pub(crate) fn keys_for(&self, key_id: u8) -> Option<&KeyMaterial> {
        if key_id == 0 {
            return self.keys.as_ref();
        }
        self.renegotiated
            .iter()
            .rev()
            .find(|(id, _)| *id == key_id)
            .map(|(_, k)| k)
    }

    /// Queues a text control message (`RESTART`, `HALT`, another push, ...) on the
    /// newest key whose exchange completed.
    pub(crate) fn send_text(&mut self, text: &str) {
        let strip_ems = &mut self.strip_ems;
        let slot = self
            .slots
            .iter_mut()
            .rev()
            .find(|s| s.km2_done)
            .expect("an established key");
        slot.tls.writer().write_all(text.as_bytes()).unwrap();
        slot.tls.writer().write_all(&[0]).unwrap();
        slot.flush(strip_ems);
    }

    /// Processes one datagram from the client. Errors are test failures.
    pub(crate) fn handle(&mut self, datagram: &[u8]) -> Result<(), String> {
        let p = ControlPacket::decode(datagram).map_err(|e| e.to_string())?;
        if p.opcode == HARD_RESET_CLIENT_V2 && self.client_sid.is_none() {
            self.client_sid = Some(p.session_id);
            self.slots[0].reliable.set_remote_session(p.session_id);
        }
        if Some(p.session_id) != self.client_sid {
            return Err("unexpected client session".into());
        }
        if self.session_reset {
            return Ok(());
        }
        if p.key_id != 0 && self.reset_on_renegotiation {
            // As openvpn 2.6 after a failed renegotiation: the session is re-initialised
            // and the old session id refused on the control channel, while the old data
            // key lives on as a lame duck.
            self.session_reset = true;
            return Ok(());
        }
        if p.key_id != 0 && self.ignore_renegotiation {
            return Ok(());
        }
        let index = if p.opcode == SOFT_RESET_V1 && p.key_id == self.next_key_id {
            // The client starts a renegotiation.
            self.open_slot();
            self.slots.len() - 1
        } else {
            self.slots
                .iter()
                .position(|s| s.key_id == p.key_id)
                .ok_or_else(|| format!("unexpected key id {}", p.key_id))?
        };
        let slot = &mut self.slots[index];
        slot.reliable.on_acks(&p.acks);
        if let Some(id) = p.message_id {
            slot.reliable.on_message(id, p.payload);
        }
        if slot.key_id == 0 && !self.reset_sent {
            slot.reliable.queue(HARD_RESET_SERVER_V2, Vec::new());
            self.reset_sent = true;
        }
        slot.receive()?;
        let slot = &mut self.slots[index];
        if !slot.km2_done && slot.parse_key_method()? {
            let keys = slot.export()?;
            if slot.key_id != 0 {
                // A renegotiation has no push: its keys exist once key method 2 is done.
                self.renegotiated.push((slot.key_id, keys));
            }
        }
        let slot = &mut self.slots[index];
        while slot.km2_done
            && let Some(end) = slot.plaintext.iter().position(|b| *b == 0)
        {
            let msg: Vec<u8> = slot.plaintext.drain(..=end).take(end).collect();
            if msg == b"PUSH_REQUEST" {
                let reply = self.push_reply.clone();
                slot.tls.writer().write_all(reply.as_bytes()).unwrap();
                slot.tls.writer().write_all(&[0]).unwrap();
                self.pushes_sent += 1;
                self.keys = Some(slot.export()?);
            }
        }
        slot.flush(&mut self.strip_ems);
        Ok(())
    }

    pub(crate) fn poll_transmit(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.session_reset {
            return None;
        }
        self.slots.iter_mut().find_map(|s| {
            s.reliable.poll_transmit(now).map(|p| {
                let mut out = Vec::new();
                p.encode(&mut out);
                out
            })
        })
    }

    /// Earliest retransmission deadline over all key ids.
    pub(crate) fn next_timeout(&self) -> Option<Instant> {
        self.slots
            .iter()
            .filter_map(|s| s.reliable.next_timeout())
            .min()
    }
}

impl ServerSlot {
    fn new(config: &Arc<ServerConfig>, sid: [u8; 8], key_id: u8) -> Self {
        Self {
            key_id,
            reliable: Reliable::for_key(sid, key_id),
            tls: ServerConnection::new(config.clone()).unwrap(),
            plaintext: Vec::new(),
            delivered: 0,
            km2_done: false,
        }
    }

    /// Feeds in-order messages after the client's reset to TLS.
    fn receive(&mut self) -> Result<(), String> {
        while let Some(payload) = self.reliable.pop_in_order() {
            self.delivered += 1;
            if self.delivered == 1 {
                continue;
            }
            let mut rd = &payload[..];
            while !rd.is_empty() {
                self.tls.read_tls(&mut rd).map_err(|e| e.to_string())?;
                let st = self.tls.process_new_packets().map_err(|e| e.to_string())?;
                let n = st.plaintext_bytes_to_read();
                if n > 0 {
                    let start = self.plaintext.len();
                    self.plaintext.resize(start + n, 0);
                    self.tls
                        .reader()
                        .read_exact(&mut self.plaintext[start..])
                        .unwrap();
                }
            }
        }
        Ok(())
    }

    /// Consumes the client's key method 2 message and answers with the server's; true
    /// when that happened now.
    fn parse_key_method(&mut self) -> Result<bool, String> {
        let mut r = Reader(&self.plaintext);
        if r.take(4 + 1 + 48 + 64).is_err() {
            return Ok(false);
        }
        for _ in 0..4 {
            let Ok(len) = r.u16() else { return Ok(false) };
            if r.take(usize::from(len)).is_err() {
                return Ok(false);
            }
        }
        let used = self.plaintext.len() - r.0.len();
        self.plaintext.drain(..used);
        let mut m = vec![0, 0, 0, 0, 2];
        m.extend_from_slice(&[0x77; 64]);
        let options = b"V4,dev-type tun,tls-server\0";
        m.extend_from_slice(&(options.len() as u16).to_be_bytes());
        m.extend_from_slice(options);
        m.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        self.tls.writer().write_all(&m).unwrap();
        self.km2_done = true;
        Ok(true)
    }

    fn export(&self) -> Result<KeyMaterial, String> {
        self.tls
            .export_keying_material(
                Zeroizing::new([0u8; KEY_MATERIAL_LEN]),
                b"EXPORTER-OpenVPN-datakeys",
                None,
            )
            .map_err(|e| e.to_string())
    }

    fn flush(&mut self, strip_ems: &mut bool) {
        let mut out = Vec::new();
        while self.tls.wants_write() {
            self.tls.write_tls(&mut out).unwrap();
        }
        if *strip_ems && !out.is_empty() {
            strip_ems_from_server_hello(&mut out);
            *strip_ems = false;
        }
        for chunk in out.chunks(1100) {
            self.reliable.queue(CONTROL_V1, chunk.to_vec());
        }
    }
}

/// Removes the extended_master_secret extension (type 23) from the ServerHello at the
/// start of `flight`, fixing the record, handshake and extension lengths.
fn strip_ems_from_server_hello(flight: &mut Vec<u8>) {
    assert_eq!(flight[0], 0x16, "handshake record");
    assert_eq!(flight[5], 0x02, "ServerHello");
    let body = 9;
    let sid_len = usize::from(flight[body + 34]);
    let ext_len_at = body + 35 + sid_len + 3;
    let ext_len = usize::from(u16::from_be_bytes([
        flight[ext_len_at],
        flight[ext_len_at + 1],
    ]));
    let mut at = ext_len_at + 2;
    let end = at + ext_len;
    while at < end {
        let ty = u16::from_be_bytes([flight[at], flight[at + 1]]);
        let len = usize::from(u16::from_be_bytes([flight[at + 2], flight[at + 3]]));
        if ty == 23 {
            flight.drain(at..at + 4 + len);
            let shrink = 4 + len;
            let fix16 = |f: &mut Vec<u8>, i: usize| {
                let v = u16::from_be_bytes([f[i], f[i + 1]]) as usize - shrink;
                f[i..i + 2].copy_from_slice(&(v as u16).to_be_bytes());
            };
            fix16(flight, 3);
            fix16(flight, ext_len_at);
            let hs = u32::from_be_bytes([0, flight[6], flight[7], flight[8]]) as usize - shrink;
            flight[6..9].copy_from_slice(&(hs as u32).to_be_bytes()[1..]);
            return;
        }
        at += 4 + len;
    }
    panic!("ServerHello carries no extended_master_secret extension");
}

/// Runs client and server against each other over an in-memory pipe until the client is
/// established or `rounds` pass. `drop_every` drops every n-th datagram in each
/// direction (0 = lossless). Returns the client error, if any.
pub(crate) fn run_handshake(
    client: &mut crate::control::ControlChannel,
    server: &mut TestServer,
    drop_every: u32,
    rounds: usize,
) -> Result<Instant, vpn_core::VpnError> {
    let mut now = Instant::now();
    let mut n = 0u32;
    let lose = |n: &mut u32| {
        *n += 1;
        drop_every != 0 && n.is_multiple_of(drop_every)
    };
    for _ in 0..rounds {
        while let Some(d) = client.poll_transmit(now)? {
            if !lose(&mut n) {
                server
                    .handle(&d)
                    .expect("server rejected a client datagram");
            }
        }
        while let Some(d) = server.poll_transmit(now) {
            if !lose(&mut n) {
                client.handle_datagram(&d, now)?;
            }
        }
        if client.is_established() {
            // Let the final ACKs reach the server.
            while let Some(d) = client.poll_transmit(now)? {
                let _ = server.handle(&d);
            }
            return Ok(now);
        }
        let next = [client.next_timeout(), server.next_timeout()]
            .into_iter()
            .flatten()
            .min();
        now = next
            .unwrap_or(now + std::time::Duration::from_millis(50))
            .max(now);
    }
    Err(vpn_core::VpnError::Timeout {
        operation: "test handshake",
        after: std::time::Duration::ZERO,
    })
}

//! In-test OpenVPN server: just enough of the server side (reset, TLS with or without
//! client certificates, key method 2 with username/password and `auth-gen-token`
//! tokens, push, renegotiation, tls-auth and tls-crypt) to drive the client offline. It shares the wire and reliability code with the client, so it
//! proves internal consistency only there; its tls-auth and tls-crypt wrapping
//! ([`ServerWrap`]) is written separately. The lab server provides the independent
//! evidence.

use std::collections::HashSet;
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
            Some((vec![self.client.cert.clone()], self.client.key_der())),
            Some("server".into()),
            vpn_core::SecurityPolicy::STRICT,
        )
        .unwrap()
    }

    /// Client TLS config trusting this CA, with no client certificate.
    pub(crate) fn client_config_without_certificate(&self) -> Arc<rustls::ClientConfig> {
        crate::tls::client_config(
            std::slice::from_ref(&self.ca.cert),
            None,
            Some("server".into()),
            vpn_core::SecurityPolicy::STRICT,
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
        self.build_server_config(versions, signing, true)
    }

    /// Server TLS config that asks for no client certificate (`verify-client-cert none`).
    pub(crate) fn server_config_without_client_auth(&self) -> Arc<ServerConfig> {
        self.build_server_config(&[&rustls::version::TLS13], None, false)
    }

    fn build_server_config(
        &self,
        versions: &[&'static SupportedProtocolVersion],
        signing: Option<&Leaf>,
        client_auth: bool,
    ) -> Arc<ServerConfig> {
        let provider: Arc<CryptoProvider> = provider();
        let key = signing.unwrap_or(&self.server).key_der();
        let signer = provider.key_provider.load_private_key(key).unwrap();
        let certified = CertifiedKey::new(vec![self.server.cert.clone()], signer);
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .unwrap();
        let builder = if client_auth {
            let mut roots = RootCertStore::empty();
            roots.add(self.ca.cert.clone()).unwrap();
            let client_verifier =
                WebPkiClientVerifier::builder_with_provider(roots.into(), provider)
                    .build()
                    .unwrap();
            builder.with_client_cert_verifier(client_verifier)
        } else {
            builder.with_no_client_auth()
        };
        Arc::new(builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))))
    }
}

/// How the test server protects control packets.
#[derive(Clone, Copy)]
pub(crate) enum ServerWrapMode {
    /// tls-crypt v1: HMAC-SHA256 tag, AES-256-CTR with the tag as IV.
    TlsCrypt,
    /// tls-auth with this HMAC.
    TlsAuth(ring::hmac::Algorithm),
}

/// Server side of tls-auth or tls-crypt, written out from the openvpn 2.6 sources
/// (`tls_crypt.c:146-320`, `ssl_pkt.c:60-243`, `crypto.c:247-277`) without the client's
/// `control_auth` code, so a layout or key-direction mistake on either side shows up
/// as a mismatch. It enforces the wrapping: a client datagram that does not verify, or
/// repeats a packet id, is dropped and counted.
pub(crate) struct ServerWrap {
    mode: ServerWrapMode,
    key: Zeroizing<[u8; 256]>,
    /// Key set the server sends with: `keys[0]` (openvpn's normal key direction).
    send_set: usize,
    /// Key set the server receives with: `keys[1]`.
    recv_set: usize,
    last_sent_id: u32,
    /// Time sent in every packet id.
    pub(crate) time: u32,
    seen: HashSet<(u32, u32)>,
    /// Packet ids of the authenticated client datagrams, in arrival order.
    pub(crate) received_ids: Vec<u32>,
    /// Packet ids the server sent, in order.
    pub(crate) sent_ids: Vec<u32>,
    /// Client datagrams dropped for failing authentication or the replay check.
    pub(crate) rejected: u32,
}

impl ServerWrap {
    pub(crate) fn new(mode: ServerWrapMode, key: [u8; 256]) -> Self {
        Self {
            mode,
            key: Zeroizing::new(key),
            send_set: 0,
            recv_set: 1,
            last_sent_id: 0,
            time: 0x6000_0000,
            seen: HashSet::new(),
            received_ids: Vec::new(),
            sent_ids: Vec::new(),
            rejected: 0,
        }
    }

    /// A server with the key directions the wrong way round (as the client's).
    pub(crate) fn reversed(mut self) -> Self {
        std::mem::swap(&mut self.send_set, &mut self.recv_set);
        self
    }

    fn cipher_key(&self, set: usize) -> &[u8] {
        &self.key[set * 128..set * 128 + 32]
    }

    fn hmac_key(&self, set: usize) -> ring::hmac::Key {
        let algorithm = match self.mode {
            ServerWrapMode::TlsCrypt => ring::hmac::HMAC_SHA256,
            ServerWrapMode::TlsAuth(a) => a,
        };
        let len = algorithm.digest_algorithm().output_len();
        ring::hmac::Key::new(algorithm, &self.key[set * 128 + 64..set * 128 + 64 + len])
    }

    fn ctr(&self, set: usize, tag: &[u8]) -> ctr::Ctr128BE<aes::Aes256> {
        use ctr::cipher::KeyIvInit;
        ctr::Ctr128BE::<aes::Aes256>::new_from_slices(self.cipher_key(set), &tag[..16])
            .expect("32-byte key and 16-byte iv")
    }

    /// Wraps one encoded control packet.
    pub(crate) fn wrap(&mut self, packet: &[u8]) -> Vec<u8> {
        use ctr::cipher::StreamCipher;
        self.last_sent_id += 1;
        self.sent_ids.push(self.last_sent_id);
        let mut pid = self.last_sent_id.to_be_bytes().to_vec();
        pid.extend_from_slice(&self.time.to_be_bytes());
        let (head, body) = packet.split_at(9);
        let key = self.hmac_key(self.send_set);
        match self.mode {
            ServerWrapMode::TlsCrypt => {
                let tag = ring::hmac::sign(&key, &[head, &pid, body].concat());
                let mut ct = body.to_vec();
                self.ctr(self.send_set, tag.as_ref())
                    .apply_keystream(&mut ct);
                [head, &pid, tag.as_ref(), &ct].concat()
            }
            ServerWrapMode::TlsAuth(_) => {
                let tag = ring::hmac::sign(&key, &[&pid, head, body].concat());
                [head, tag.as_ref(), &pid, body].concat()
            }
        }
    }

    /// Verifies and unwraps one client datagram; `None` when it is dropped.
    pub(crate) fn unwrap(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        use ctr::cipher::StreamCipher;
        let key = self.hmac_key(self.recv_set);
        let tag_len = key.algorithm().digest_algorithm().output_len();
        if datagram.len() < 9 + 8 + tag_len {
            self.rejected += 1;
            return None;
        }
        let head = &datagram[..9];
        let (pid, plain) = match self.mode {
            ServerWrapMode::TlsCrypt => {
                let pid = &datagram[9..17];
                let tag = &datagram[17..49];
                let mut body = datagram[49..].to_vec();
                self.ctr(self.recv_set, tag).apply_keystream(&mut body);
                if ring::hmac::verify(&key, &[head, pid, &body].concat(), tag).is_err() {
                    self.rejected += 1;
                    return None;
                }
                (pid, [head, &body].concat())
            }
            ServerWrapMode::TlsAuth(_) => {
                let tag = &datagram[9..9 + tag_len];
                let pid = &datagram[9 + tag_len..17 + tag_len];
                let body = &datagram[17 + tag_len..];
                if ring::hmac::verify(&key, &[pid, head, body].concat(), tag).is_err() {
                    self.rejected += 1;
                    return None;
                }
                (pid, [head, body].concat())
            }
        };
        let id = u32::from_be_bytes(pid[..4].try_into().unwrap());
        let time = u32::from_be_bytes(pid[4..].try_into().unwrap());
        if id == 0 || !self.seen.insert((id, time)) {
            self.rejected += 1;
            return None;
        }
        self.received_ids.push(id);
        Some(plain)
    }
}

/// Username/password checking of the test server (`auth-user-pass-verify`).
pub(crate) struct ServerAuth {
    pub(crate) username: String,
    pub(crate) password: String,
    /// Push a fresh `auth-token` with the first push and after each renegotiation
    /// (`auth-gen-token`); a valid token is accepted instead of the password.
    pub(crate) gen_token: bool,
    /// Refuse every token, as a server that lost its token key.
    pub(crate) reject_tokens: bool,
    tokens: Vec<String>,
}

impl ServerAuth {
    pub(crate) fn new(username: &str, password: &str) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            gen_token: false,
            reject_tokens: false,
            tokens: Vec::new(),
        }
    }

    fn accepts(&self, username: &str, password: &str) -> bool {
        username == self.username
            && (password == self.password
                || (!self.reject_tokens && self.tokens.iter().any(|t| t == password)))
    }

    /// A fresh token, remembered as valid.
    fn issue(&mut self) -> String {
        let token = format!("SESS_ID_AT_{}", self.tokens.len() + 1);
        self.tokens.push(token.clone());
        token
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
    /// The client's key method 2 passed the username/password check.
    auth_ok: bool,
    /// The client's key method 2 randoms.
    client_randoms: [u8; 112],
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
    /// Options string of the server's key method 2.
    pub(crate) options: &'static str,
    /// End key method 2 after the options, as MikroTik RouterOS does.
    pub(crate) short_key_method: bool,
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
    /// tls-auth or tls-crypt on every control packet, both ways.
    pub(crate) wrap: Option<ServerWrap>,
    /// Check the username and password of every key method 2; `None` accepts any.
    pub(crate) auth: Option<ServerAuth>,
    /// Send the token refresh after a renegotiation on the previous key rather than the
    /// new one.
    pub(crate) token_on_old_key: bool,
    /// Key id, username and password of every client key method 2, in order. An absent
    /// string (length 0) reads as empty.
    pub(crate) credentials_seen: Vec<(u8, String, String)>,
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
            options: "V4,dev-type tun,tls-server",
            short_key_method: false,
            keys: None,
            renegotiated: Vec::new(),
            ignore_renegotiation: false,
            reset_on_renegotiation: false,
            session_reset: false,
            wrap: None,
            auth: None,
            token_on_old_key: false,
            credentials_seen: Vec::new(),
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

    /// Ends TLS on the newest established key, then queues one more control message on it.
    pub(crate) fn send_after_close_notify(&mut self) {
        let slot = self
            .slots
            .iter_mut()
            .rev()
            .find(|s| s.km2_done)
            .expect("an established key");
        slot.tls.send_close_notify();
        slot.flush(&mut self.strip_ems);
        slot.reliable.queue(CONTROL_V1, vec![0]);
    }

    /// Processes one datagram from the client. Errors are test failures.
    pub(crate) fn handle(&mut self, datagram: &[u8]) -> Result<(), String> {
        let unwrapped;
        let datagram = match self.wrap.as_mut() {
            None => datagram,
            Some(wrap) => match wrap.unwrap(datagram) {
                // Dropped and counted, as openvpn drops it.
                None => return Ok(()),
                Some(plain) => {
                    unwrapped = plain;
                    &unwrapped[..]
                }
            },
        };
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
        // A server that pushes no TLS-EKM derives its keys the old way.
        let prf = (!self.push_reply.contains("tls-ekm"))
            .then(|| (self.client_sid.expect("set above"), self.sid));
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
        if !slot.km2_done
            && let Some((username, password)) =
                slot.parse_key_method(self.options, self.short_key_method)?
        {
            let ok = self
                .auth
                .as_ref()
                .is_none_or(|a| a.accepts(&username, &password));
            slot.auth_ok = ok;
            self.credentials_seen
                .push((slot.key_id, username, password));
            if slot.key_id != 0 {
                if ok {
                    // A renegotiation has no push: its keys exist once key method 2 is
                    // done, and `auth-gen-token` sends the next token unsolicited.
                    self.renegotiated.push((slot.key_id, slot.keys(prf)?));
                    if let Some(a) = self.auth.as_mut().filter(|a| a.gen_token) {
                        let text = format!("PUSH_REPLY,auth-token {}", a.issue());
                        let new_key = slot.key_id;
                        let old = self
                            .slots
                            .iter()
                            .rposition(|s| s.km2_done && s.key_id != new_key)
                            .filter(|_| self.token_on_old_key);
                        match old {
                            // As openvpn 2.6 `send_push_reply_auth_token`: on the
                            // primary key, which is still the old one.
                            Some(old) => {
                                let strip_ems = &mut self.strip_ems;
                                self.slots[old].write_text(&text);
                                self.slots[old].flush(strip_ems);
                            }
                            None => self.slots[index].write_text(&text),
                        }
                    }
                } else {
                    slot.write_text("AUTH_FAILED,token expired");
                }
            }
        }
        let slot = &mut self.slots[index];
        while slot.km2_done
            && let Some(end) = slot.plaintext.iter().position(|b| *b == 0)
        {
            let msg: Vec<u8> = slot.plaintext.drain(..=end).take(end).collect();
            if msg == b"PUSH_REQUEST" {
                if !slot.auth_ok {
                    slot.write_text("AUTH_FAILED,bad credentials");
                    continue;
                }
                let mut reply = self.push_reply.clone();
                if let Some(a) = self.auth.as_mut().filter(|a| a.gen_token) {
                    reply = format!("{reply},auth-token {}", a.issue());
                }
                slot.write_text(&reply);
                self.pushes_sent += 1;
                self.keys = Some(slot.keys(prf)?);
            }
        }
        slot.flush(&mut self.strip_ems);
        Ok(())
    }

    pub(crate) fn poll_transmit(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.session_reset {
            return None;
        }
        let out = self.slots.iter_mut().find_map(|s| {
            s.reliable.poll_transmit(now).map(|p| {
                let mut out = Vec::new();
                p.encode(&mut out);
                out
            })
        })?;
        Some(match self.wrap.as_mut() {
            Some(wrap) => wrap.wrap(&out),
            None => out,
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
            auth_ok: false,
            client_randoms: [0; 112],
        }
    }

    /// Queues a NUL-terminated text message on this key's TLS session.
    fn write_text(&mut self, text: &str) {
        self.tls.writer().write_all(text.as_bytes()).unwrap();
        self.tls.writer().write_all(&[0]).unwrap();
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

    /// Consumes the client's key method 2 message and answers with the server's; the
    /// client's username and password when that happened now.
    fn parse_key_method(
        &mut self,
        options: &str,
        short: bool,
    ) -> Result<Option<(String, String)>, String> {
        let mut r = Reader(&self.plaintext);
        let Ok(head) = r.take(4 + 1 + 48 + 64) else {
            return Ok(None);
        };
        self.client_randoms.copy_from_slice(&head[5..]);
        let mut strings = Vec::new();
        for _ in 0..4 {
            let Ok(len) = r.u16() else { return Ok(None) };
            let Ok(s) = r.take(usize::from(len)) else {
                return Ok(None);
            };
            // openvpn `read_string`: the length counts a trailing NUL; 0 is absent.
            match s.split_last() {
                None => strings.push(String::new()),
                Some((0, text)) => strings.push(String::from_utf8_lossy(text).into_owned()),
                Some(_) => return Err("key method 2 string without a NUL".into()),
            }
        }
        let credentials = (strings[1].clone(), strings[2].clone());
        let used = self.plaintext.len() - r.0.len();
        self.plaintext.drain(..used);
        let mut m = vec![0, 0, 0, 0, 2];
        m.extend_from_slice(&[0x77; 64]);
        m.extend_from_slice(&(options.len() as u16 + 1).to_be_bytes());
        m.extend_from_slice(options.as_bytes());
        m.push(0);
        if !short {
            m.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
        self.tls.writer().write_all(&m).unwrap();
        self.km2_done = true;
        Ok(Some(credentials))
    }

    /// The keys of this key id: from the TLS exporter, or from key method 2 when `prf`
    /// names the client and server session ids, as an openvpn before 2.5 derives them.
    fn keys(&self, prf: Option<([u8; 8], [u8; 8])>) -> Result<KeyMaterial, String> {
        match prf {
            None => self.export(),
            Some((client, server)) => Ok(crate::legacy_keys::derive(
                &self.client_randoms,
                &[0x77; 64],
                client,
                server,
            )),
        }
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

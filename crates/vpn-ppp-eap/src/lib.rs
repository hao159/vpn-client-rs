//! EAP-TLS 1.3 peer, fresh mutually authenticated handshakes only (RFC 9190).
//! Internal to the workspace. The parent link owns timeouts and retransmissions.
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, SignatureScheme,
    client::{ResolvesClientCert, WebPkiServerVerifier},
    crypto::CryptoProvider,
    pki_types::ServerName,
    sign::CertifiedKey,
};
use std::io::{Error, ErrorKind, Read, Result};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;

/// The expected TLS identity and its *only* trust anchor. No DNS lookup is
/// performed.
pub struct Gateway {
    /// DNS name or IP used for certificate verification.
    pub name: String,
    /// Issuing CA in DER form.
    pub ca: CertificateDer<'static>,
}

/// Client and server identities for the inner, mutually authenticated EAP-TLS
/// handshake. This profile never falls back to password authentication.
pub struct EapTls {
    /// Outer EAP identity, normally a pseudonym or anonymous realm identity.
    pub identity: String,
    /// EAP authentication server, which may differ from the outer VPN peer.
    pub server: Gateway,
    /// Client certificate chain in DER form, leaf first.
    pub chain: Vec<CertificateDer<'static>>,
    /// Private key matching the leaf.
    pub private_key: PrivateKeyDer<'static>,
}

const BAD: ErrorKind = ErrorKind::InvalidData;
const L: u8 = 0x80;
const M: u8 = 0x40;
const START: u8 = 0x20;
const TYPE: u8 = 13;
const MAX_FLIGHT: usize = 65536;
const CHUNK: usize = 512;

/// The ring provider, passed explicitly so this library neither depends on nor
/// installs the process-wide default (which panics when both rustls providers are
/// compiled in). rustls deprecates ring for lacking post-quantum key exchange; the
/// workspace keeps it to avoid the aws-lc-rs C toolchain (ADR 0006).
#[expect(deprecated, reason = "workspace uses the ring provider; see ADR 0006")]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

// Require the server to request a usable client certificate, not merely to
// finish its side of TLS with server authentication only.
struct Resolver {
    inner: Arc<dyn ResolvesClientCert>,
    selected: AtomicBool,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EapTlsCertificate(..)")
    }
}

impl ResolvesClientCert for Resolver {
    fn has_certs(&self) -> bool {
        self.inner.has_certs()
    }

    fn resolve(&self, hints: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        let cert = self.inner.resolve(hints, schemes)?;
        cert.key.choose_scheme(schemes)?;
        self.selected.store(true, Ordering::Relaxed);
        Some(cert)
    }
}

/// Outcome of processing one EAP input.
pub enum Action {
    /// EAP response; return it over the same protected PPP link.
    Reply(Vec<u8>),
    /// First 32 bytes of the MSK, for links requiring crypto binding (SSTP).
    Authenticated(Zeroizing<[u8; 32]>),
}

/// Single-use EAP state. Discard the peer on any error or after success.
pub struct Peer {
    identity: String,
    tls: ClientConnection,
    resolver: Arc<Resolver>,
    started: bool,
    last_id: Option<u8>,
    success: bool,
    incoming: Vec<u8>,
    expected: Option<usize>,
    outgoing: Vec<u8>,
    offset: usize,
}

/// Validated, immutable credentials for fresh, independent EAP handshakes.
/// This stores the signing configuration, never an in-progress TLS connection,
/// selected-certificate flag, transcript, exporter, or resumable TLS session.
pub struct PeerFactory {
    identity: String,
    name: ServerName<'static>,
    config: ClientConfig,
}

impl PeerFactory {
    /// Validate the identities, trust root and signing key once.
    pub fn new(auth: EapTls) -> Result<Self> {
        if auth.identity.is_empty()
            || auth.identity.len() > 253
            || auth.identity.chars().any(char::is_control)
        {
            return Err(Error::from(ErrorKind::InvalidInput));
        }
        let name = ServerName::try_from(auth.server.name).map_err(|_| Error::from(BAD))?;
        let mut roots = RootCertStore::empty();
        roots.add(auth.server.ca).map_err(|_| Error::from(BAD))?;
        let provider = provider();
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|_| Error::from(BAD))?;
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error::from(BAD))?
            .with_webpki_verifier(verifier)
            .with_client_auth_cert(auth.chain, auth.private_key)
            .map_err(|_| Error::from(ErrorKind::InvalidInput))?;
        cfg.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            identity: auth.identity,
            name,
            config: cfg,
        })
    }

    /// Construct a fresh, full mutual TLS handshake for a new PPP channel.
    pub fn start(&self) -> Result<Peer> {
        let mut cfg = self.config.clone();
        let resolver = Arc::new(Resolver {
            inner: cfg.client_auth_cert_resolver,
            selected: AtomicBool::new(false),
        });
        cfg.client_auth_cert_resolver = resolver.clone();
        let tls = ClientConnection::new(Arc::new(cfg), self.name.clone())
            .map_err(|_| Error::from(BAD))?;
        Ok(Peer {
            identity: self.identity.clone(),
            tls,
            resolver,
            started: false,
            last_id: None,
            success: false,
            incoming: vec![],
            expected: None,
            outgoing: vec![],
            offset: 0,
        })
    }
}

impl Peer {
    /// Validate identities and prepare a fresh TLS 1.3 session.
    pub fn new(auth: EapTls) -> Result<Self> {
        PeerFactory::new(auth)?.start()
    }

    // RFC 5216 §2.1.5: each more-fragments flag requires one empty reply.
    fn next_fragment(&mut self, id: u8) -> Action {
        let end = (self.offset + CHUNK).min(self.outgoing.len());
        let mut body = vec![0];
        if end < self.outgoing.len() {
            body[0] = M;
            if self.offset == 0 {
                body[0] |= L;
                body.extend_from_slice(&(self.outgoing.len() as u32).to_be_bytes());
            }
        }
        body.extend_from_slice(&self.outgoing[self.offset..end]);
        self.offset = end;
        reply(id, TYPE, &body)
    }

    fn flush(&mut self, id: u8) -> Result<Action> {
        self.outgoing.clear();
        self.offset = 0;
        while self.tls.wants_write() {
            if self.tls.write_tls(&mut self.outgoing)? == 0 || self.outgoing.len() > MAX_FLIGHT {
                return Err(Error::from(BAD));
            }
        }
        Ok(self.next_fragment(id))
    }

    /// Process an EAP packet, excluding the PPP protocol header.
    pub fn step(&mut self, request: &[u8]) -> Result<Action> {
        if request.len() < 4
            || u16::from_be_bytes([request[2], request[3]]) as usize != request.len()
        {
            return Err(Error::from(BAD));
        }
        let id = request[1];
        if self.success {
            if request != [3, id, 0, 4] || self.last_id != Some(id) {
                return Err(Error::from(BAD));
            }
            // RFC 9190 §2.3: length is part of TLS 1.3 exporter derivation.
            // Client-to-authenticator key: the first 32 bytes of the MSK.
            let mut material = Zeroizing::new([0; 128]);
            self.tls
                .export_keying_material(
                    &mut material[..],
                    b"EXPORTER_EAP_TLS_Key_Material",
                    Some(&[TYPE]),
                )
                .map_err(|_| Error::from(BAD))?;
            let mut hlak = Zeroizing::new([0; 32]);
            hlak.copy_from_slice(&material[..32]);
            return Ok(Action::Authenticated(hlak));
        }
        if request[0] != 1 || self.last_id == Some(id) {
            return Err(Error::from(BAD));
        }
        let first = self.last_id.is_none();
        self.last_id = Some(id);
        if first && request.get(4) == Some(&1) {
            return Ok(reply(id, 1, self.identity.as_bytes()));
        }
        if request.get(4) != Some(&TYPE) || request.len() < 6 {
            return Err(Error::from(BAD));
        }
        let flags = request[5];
        let mut data = &request[6..];
        if !self.started {
            if flags != START || !data.is_empty() {
                return Err(Error::from(BAD));
            }
            self.started = true;
            return self.flush(id);
        }
        if self.offset != self.outgoing.len() {
            if flags != 0 || !data.is_empty() {
                return Err(Error::from(BAD));
            }
            return Ok(self.next_fragment(id));
        }
        if flags & !(L | M) != 0 {
            return Err(Error::from(BAD));
        }
        if flags & L != 0 {
            if self.expected.is_some() {
                return Err(Error::from(BAD));
            }
            let (len, more) = data.split_first_chunk().ok_or(Error::from(BAD))?;
            let size = u32::from_be_bytes(*len) as usize;
            if size > MAX_FLIGHT {
                return Err(Error::from(BAD));
            }
            self.expected = Some(size);
            data = more;
        }
        if data.is_empty() || self.incoming.len() + data.len() > self.expected.unwrap_or(MAX_FLIGHT)
        {
            return Err(Error::from(BAD));
        }
        self.incoming.extend_from_slice(data);
        if flags & M != 0 {
            if self.expected.is_none_or(|n| self.incoming.len() >= n) {
                return Err(Error::from(BAD));
            }
            return Ok(reply(id, TYPE, &[0]));
        }
        if self
            .expected
            .take()
            .is_some_and(|n| self.incoming.len() != n)
        {
            return Err(Error::from(BAD));
        }
        let client_finished = !self.tls.is_handshaking();
        let mut input = &self.incoming[..];
        while !input.is_empty() {
            if self.tls.read_tls(&mut input)? == 0 {
                return Err(Error::from(BAD));
            }
            let state = self
                .tls
                .process_new_packets()
                .map_err(|_| Error::from(BAD))?;
            if state.peer_has_closed() {
                return Err(Error::from(BAD));
            }
            if state.plaintext_bytes_to_read() > 0 {
                let mut byte = [1];
                if !client_finished
                    || self.success
                    || state.plaintext_bytes_to_read() != 1
                    || !input.is_empty()
                    || !self.resolver.selected.load(Ordering::Relaxed)
                    || self.tls.wants_write()
                {
                    return Err(Error::from(BAD));
                }
                self.tls.reader().read_exact(&mut byte)?;
                if byte != [0] {
                    return Err(Error::from(BAD));
                }
                self.success = true;
            }
        }
        self.incoming.clear();
        self.flush(id)
    }
}

fn reply(id: u8, kind: u8, data: &[u8]) -> Action {
    let mut packet = vec![2, id];
    packet.extend_from_slice(&((5 + data.len()) as u16).to_be_bytes());
    packet.push(kind);
    packet.extend_from_slice(data);
    Action::Reply(packet)
}

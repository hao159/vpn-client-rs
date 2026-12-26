//! EAP-TLS 1.3 peer, fresh mutually authenticated handshakes only (RFC 9190).
//! An explicit [`EapTlsPolicy`] may also allow TLS 1.2 (RFC 5216) and one
//! authenticator quirk; the default policy allows neither.
//! [`ChapPeer`] is the separate MS-CHAPv2 opt-in for PPP peers without EAP.
//! Internal to the workspace. The parent link owns timeouts and retransmissions.
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, ProtocolVersion, SignatureScheme,
    SupportedCipherSuite, client::ResolvesClientCert, crypto::CryptoProvider,
    pki_types::ServerName, sign::CertifiedKey,
};
use std::io::{Error, ErrorKind, Read, Result};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use vpn_trust::{TrustStore, append_crls, server_verifier};
use zeroize::Zeroizing;

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;

#[cfg(test)]
mod tests;

mod chap;
pub mod mschapv2;
pub use chap::{ChapAction, ChapCredentials, ChapError, ChapPeer, PppAuth};

/// The expected TLS identity and its *only* trust anchor. No DNS lookup is
/// performed.
#[derive(Clone, Debug)]
pub struct Gateway {
    /// DNS name or IP used for certificate verification.
    pub name: String,
    /// Issuing CA in DER form. The revocation lists of [`Self::with_crls`] follow it in
    /// the same bytes, so replacing the CA also drops them.
    pub ca: CertificateDer<'static>,
}

impl Gateway {
    /// Adds certificate revocation lists. With at least one, every certificate of the
    /// server's chain needs a list of its issuer that is not past its nextUpdate and does
    /// not name it; an unknown status refuses the server. The lists are never refreshed:
    /// build a new configuration with new ones.
    ///
    /// Fails with [`ErrorKind::InvalidData`] if the CA or a list is unusable.
    pub fn with_crls(
        mut self,
        crls: impl IntoIterator<Item = CertificateRevocationListDer<'static>>,
    ) -> Result<Self> {
        self.ca = append_crls(&self.ca, crls)
            .map_err(|e| Error::new(BAD, e))?
            .into();
        Ok(self)
    }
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

/// Tolerances for EAP-TLS authenticators that depart from RFC 9190. Both are off
/// by default, which keeps the peer to mutual TLS 1.3 with the protected success
/// indication and an EAP-Success id equal to the last response id. TLS sessions
/// are never resumed under any policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EapTlsPolicy {
    /// Also offer TLS 1.2 (RFC 5216), restricted to ECDHE suites with AEAD
    /// ciphers. Under TLS 1.2 the server must request a client certificate,
    /// there is no protected success indication, and keys come from the
    /// `client EAP encryption` label. TLS 1.3 still requires the indication.
    pub allow_tls12: bool,
    /// Also accept an EAP-Success whose id is the last response id plus one,
    /// modulo 256, as pppd sends it. Only after mutual TLS has completed.
    pub success_id_plus_one: bool,
}

/// TLS 1.2 suites offered under [`EapTlsPolicy::allow_tls12`]: ephemeral ECDH
/// key exchange and AEAD record protection only.
const TLS12_SUITES: [CipherSuite; 6] = [
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

const BAD: ErrorKind = ErrorKind::InvalidData;
const L: u8 = 0x80;
const M: u8 = 0x40;
const START: u8 = 0x20;
const TYPE: u8 = 13;
const NAK: u8 = 3;
const MAX_FLIGHT: usize = 65536;
const CHUNK: usize = 512;

/// The ring provider, passed explicitly so this library neither depends on nor
/// installs the process-wide default (which panics when both rustls providers are
/// compiled in). rustls deprecates ring for lacking post-quantum key exchange; the
/// workspace keeps it to avoid the aws-lc-rs C toolchain (ADR 0006).
/// TLS 1.2 suites outside [`TLS12_SUITES`] are removed whatever the policy.
#[expect(deprecated, reason = "workspace uses the ring provider; see ADR 0006")]
fn provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites.retain(|suite| match suite {
        SupportedCipherSuite::Tls13(_) => true,
        SupportedCipherSuite::Tls12(suite) => TLS12_SUITES.contains(&suite.common.suite),
    });
    Arc::new(provider)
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
    /// The 64-byte MSK. IKEv2 authenticates with all of it; links requiring crypto
    /// binding (SSTP) use the first 32 bytes.
    Authenticated(Zeroizing<[u8; 64]>),
}

impl Clone for EapTls {
    fn clone(&self) -> Self {
        Self {
            identity: self.identity.clone(),
            server: self.server.clone(),
            chain: self.chain.clone(),
            private_key: self.private_key.clone_key(),
        }
    }
}

impl std::fmt::Debug for EapTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EapTls")
            .field("identity", &self.identity)
            .field("server_name", &self.server.name)
            .field("certificates", &self.chain.len())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// Single-use EAP state. Discard the peer on any error or after success.
pub struct Peer {
    identity: String,
    tls: ClientConnection,
    resolver: Arc<Resolver>,
    policy: EapTlsPolicy,
    started: bool,
    last_id: Option<u8>,
    // The server offered another method and was asked for EAP-TLS.
    naked: bool,
    // Mutual TLS has completed and only an EAP-Success may follow.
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
    policy: EapTlsPolicy,
}

impl PeerFactory {
    /// Validate the identities, trust root and signing key once, under the
    /// strict default [`EapTlsPolicy`].
    pub fn new(auth: EapTls) -> Result<Self> {
        Self::with_policy(auth, EapTlsPolicy::default())
    }

    /// Validate the identities, trust root and signing key once, under `policy`.
    pub fn with_policy(auth: EapTls, policy: EapTlsPolicy) -> Result<Self> {
        if auth.identity.is_empty()
            || auth.identity.len() > 253
            || auth.identity.chars().any(char::is_control)
        {
            return Err(Error::from(ErrorKind::InvalidInput));
        }
        let name = ServerName::try_from(auth.server.name).map_err(|_| Error::from(BAD))?;
        let trust = TrustStore::from_der(&auth.server.ca).map_err(|e| Error::new(BAD, e))?;
        let provider = provider();
        let verifier = server_verifier(Arc::new(trust), provider.clone());
        let versions: &[&rustls::SupportedProtocolVersion] = if policy.allow_tls12 {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13]
        };
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|_| Error::from(BAD))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(auth.chain, auth.private_key)
            .map_err(|_| Error::from(ErrorKind::InvalidInput))?;
        cfg.resumption = rustls::client::Resumption::disabled();
        // TLS 1.2 keys that are not bound to the handshake would let a server relay the
        // session (RFC 7627); the MSK must not rest on them.
        cfg.require_ems = true;
        Ok(Self {
            identity: auth.identity,
            name,
            config: cfg,
            policy,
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
            policy: self.policy,
            started: false,
            last_id: None,
            naked: false,
            success: false,
            incoming: vec![],
            expected: None,
            outgoing: vec![],
            offset: 0,
        })
    }
}

impl Peer {
    /// Validate identities and prepare a fresh TLS 1.3 session under the strict
    /// default [`EapTlsPolicy`].
    pub fn new(auth: EapTls) -> Result<Self> {
        PeerFactory::new(auth)?.start()
    }

    /// Validate identities and prepare a fresh TLS session under `policy`.
    pub fn with_policy(auth: EapTls, policy: EapTlsPolicy) -> Result<Self> {
        PeerFactory::with_policy(auth, policy)?.start()
    }

    // RFC 3748 §4.2 gives the Success the id of the last response. A missing
    // last id is refused, never defaulted.
    fn success_id_matches(&self, id: u8) -> bool {
        self.last_id.is_some_and(|last| {
            id == last || (self.policy.success_id_plus_one && id == last.wrapping_add(1))
        })
    }

    // Exported keying material: the MSK, then the EMSK.
    fn key_material(&self) -> Result<Zeroizing<[u8; 128]>> {
        let mut material = Zeroizing::new([0; 128]);
        let (label, context): (&[u8], Option<&[u8]>) = match self.tls.protocol_version() {
            // RFC 9190 §2.3: length is part of TLS 1.3 exporter derivation.
            Some(ProtocolVersion::TLSv1_3) => (b"EXPORTER_EAP_TLS_Key_Material", Some(&[TYPE])),
            // RFC 5216 §2.3: TLS-PRF(master secret, label, client.random ||
            // server.random), which is the exporter with no context.
            Some(ProtocolVersion::TLSv1_2) if self.policy.allow_tls12 => {
                (b"client EAP encryption", None)
            }
            _ => return Err(Error::from(BAD)),
        };
        self.tls
            .export_keying_material(&mut material[..], label, context)
            .map_err(|_| Error::from(BAD))?;
        Ok(material)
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
            if request != [3, id, 0, 4] || !self.success_id_matches(id) {
                return Err(Error::from(BAD));
            }
            // RFC 5216 §2.3: the MSK, then the EMSK, which nothing here uses.
            let material = self.key_material()?;
            let mut msk = Zeroizing::new([0; 64]);
            msk.copy_from_slice(&material[..64]);
            return Ok(Action::Authenticated(msk));
        }
        if request[0] != 1 || self.last_id == Some(id) {
            return Err(Error::from(BAD));
        }
        let first = self.last_id.is_none();
        self.last_id = Some(id);
        if first && request.get(4) == Some(&1) {
            return Ok(reply(id, 1, self.identity.as_bytes()));
        }
        // RFC 3748 §5.3.1: a server may lead with another method of its own. Ask once
        // for the only one this peer has; it never answers the other.
        if !self.started
            && !self.naked
            && request
                .get(4)
                .is_some_and(|kind| *kind >= 4 && *kind != TYPE)
        {
            self.naked = true;
            return Ok(reply(id, NAK, &[TYPE]));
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
            let (len, more) = data.split_first_chunk().ok_or(Error::from(BAD))?;
            let size = u32::from_be_bytes(*len) as usize;
            // FreeRADIUS repeats the length in every fragment; it may not change.
            if size > MAX_FLIGHT || self.expected.is_some_and(|n| n != size) {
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
                .map_err(|e| Error::new(BAD, e))?;
            if state.peer_has_closed() {
                return Err(Error::from(BAD));
            }
            if state.plaintext_bytes_to_read() > 0 {
                let mut byte = [1];
                // RFC 9190 §2.1.1 protected success indication; TLS 1.2 has none.
                if !client_finished
                    || self.success
                    || self.tls.protocol_version() != Some(ProtocolVersion::TLSv1_3)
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
        // RFC 5216: the server's Finished ends a TLS 1.2 handshake, with no
        // protected success indication. It counts only if the server requested,
        // and this peer sent, a client certificate.
        if !client_finished
            && !self.tls.is_handshaking()
            && self.tls.protocol_version() == Some(ProtocolVersion::TLSv1_2)
        {
            if !self.policy.allow_tls12
                || self.success
                || !self.resolver.selected.load(Ordering::Relaxed)
                || self.tls.wants_write()
            {
                return Err(Error::from(BAD));
            }
            self.success = true;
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

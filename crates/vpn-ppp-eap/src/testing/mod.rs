//! Throwaway EAP-TLS identities for tests and fuzzing. Nothing here is a real credential:
//! the CA and both leaves are generated once per process.

pub mod fuzz;

use std::sync::{Arc, OnceLock};

use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, SupportedProtocolVersion};

use zeroize::Zeroizing;

use crate::mschapv2::{
    CHALLENGE_LEN, NT_RESPONSE_LEN, RESPONSE_VALUE_LEN, challenge_username, mschapv2,
    nt_password_hash,
};
use crate::{EapTls, Gateway};

/// The authentication server name the client credentials expect.
pub const SERVER_NAME: &str = "auth.test";

struct Pki {
    ca: CertificateDer<'static>,
    client: (CertificateDer<'static>, PrivateKeyDer<'static>),
    server: (CertificateDer<'static>, PrivateKeyDer<'static>),
    issuer: Issuer<'static, KeyPair>,
}

/// What is wrong with the certificate of a [`rogue_server`].
#[derive(Clone, Copy, Debug)]
pub enum Rogue {
    /// Issued by a CA the client does not trust.
    OtherCa,
    /// Issued by the trusted CA, but past its validity.
    Expired,
    /// Issued by the trusted CA for another name.
    OtherName,
}

fn leaf(
    issuer: &Issuer<'_, KeyPair>,
    name: &str,
    usage: ExtendedKeyUsagePurpose,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    leaf_until(issuer, name, usage, 4096)
}

fn leaf_until(
    issuer: &Issuer<'_, KeyPair>,
    name: &str,
    usage: ExtendedKeyUsagePurpose,
    year: i32,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().expect("generate a leaf key");
    let mut params = CertificateParams::new(vec![name.into()]).expect("leaf parameters");
    params.not_after = rcgen::date_time_ymd(year, 1, 1);
    params.extended_key_usages = vec![usage];
    let cert = params.signed_by(&key, issuer).expect("sign a leaf");
    let key = PrivateKeyDer::try_from(key.serialize_der()).expect("a PKCS#8 leaf key");
    (cert.der().clone(), key)
}

fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let key = KeyPair::generate().expect("generate a CA key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = params
            .self_signed(&key)
            .expect("self-sign the CA")
            .der()
            .clone();
        let issuer = Issuer::new(params, key);
        Pki {
            ca,
            client: leaf(&issuer, "client.test", ExtendedKeyUsagePurpose::ClientAuth),
            server: leaf(&issuer, SERVER_NAME, ExtendedKeyUsagePurpose::ServerAuth),
            issuer,
        }
    })
}

/// Client credentials for a mutual EAP-TLS handshake with [`server`].
pub fn credentials() -> EapTls {
    let pki = pki();
    EapTls {
        identity: "anonymous".into(),
        server: Gateway {
            name: SERVER_NAME.into(),
            ca: pki.ca.clone(),
        },
        chain: vec![pki.client.0.clone()],
        private_key: pki.client.1.clone_key(),
    }
}

/// A certificate revocation list of the CA the client trusts, with its nextUpdate in
/// `days` days. `revoked` lists the certificate of [`server`].
pub fn server_crl(revoked: bool, days: i64) -> CertificateRevocationListDer<'static> {
    let pki = pki();
    let server: &[u8] = &pki.server.0;
    let listed = if revoked { &[server][..] } else { &[] };
    vpn_trust::testing::crl(&pki.issuer, listed, days).into()
}

/// A TLS 1.3 authentication server that requires the [`credentials`] client certificate
/// and issues no session tickets.
pub fn server() -> ServerConnection {
    server_with(&rustls::version::TLS13, true)
}

/// An authentication server for `version` alone that issues no session tickets. When
/// `mutual`, it requires the [`credentials`] client certificate; otherwise it requests
/// none.
pub fn server_with(version: &'static SupportedProtocolVersion, mutual: bool) -> ServerConnection {
    let (chain, key) = &pki().server;
    connection(version, mutual, chain.clone(), key.clone_key())
}

/// A TLS 1.3 authentication server with a certificate the client must refuse.
pub fn rogue_server(rogue: Rogue) -> ServerConnection {
    let usage = ExtendedKeyUsagePurpose::ServerAuth;
    let (chain, key) = match rogue {
        Rogue::OtherCa => {
            let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_key = KeyPair::generate().expect("generate a CA key");
            leaf(&Issuer::new(params, ca_key), SERVER_NAME, usage)
        }
        Rogue::Expired => leaf_until(&pki().issuer, SERVER_NAME, usage, 2020),
        Rogue::OtherName => leaf(&pki().issuer, "other.test", usage),
    };
    connection(&rustls::version::TLS13, true, chain, key)
}

fn connection(
    version: &'static SupportedProtocolVersion,
    mutual: bool,
    chain: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> ServerConnection {
    let pki = pki();
    let provider = crate::provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .expect("protocol version");
    let builder = if mutual {
        let mut roots = RootCertStore::empty();
        roots.add(pki.ca.clone()).expect("trust the test CA");
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .expect("client certificate verifier");
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut config = builder
        .with_single_cert(vec![chain], key)
        .expect("server certificate");
    config.send_tls13_tickets = 0;
    ServerConnection::new(Arc::new(config)).expect("server connection")
}

/// The MS-CHAPv2 authenticator of a PPP link, for one user.
pub struct ChapServer {
    username: String,
    nt_hash: Zeroizing<[u8; 16]>,
    challenge: [u8; CHALLENGE_LEN],
    /// The client's MPPE start keys, once it proved the password.
    pub keys: Option<Zeroizing<[u8; 32]>>,
}

impl ChapServer {
    /// An authenticator that expects `username` with `password`.
    pub fn new(username: &str, password: &str) -> Self {
        let mut challenge = [0; CHALLENGE_LEN];
        getrandom::fill(&mut challenge).expect("system random generator");
        Self {
            username: username.into(),
            nt_hash: nt_password_hash(password),
            challenge,
            keys: None,
        }
    }

    /// The Challenge `id`, the same on every call.
    pub fn challenge(&self, id: u8) -> Vec<u8> {
        let body = [&[CHALLENGE_LEN as u8][..], &self.challenge, b"router"].concat();
        chap(1, id, &body)
    }

    /// The Success or Failure that answers `response`.
    pub fn verdict(&mut self, response: &[u8]) -> Vec<u8> {
        let id = response[1];
        assert_eq!(response[0], 2, "a Response");
        assert_eq!(usize::from(response[4]), RESPONSE_VALUE_LEN);
        let value = &response[5..];
        let out = mschapv2(
            &self.nt_hash,
            &self.challenge,
            value.first_chunk().expect("a peer challenge"),
            challenge_username(&self.username),
        );
        let proof = &value[CHALLENGE_LEN + 8..][..NT_RESPONSE_LEN];
        if proof != out.nt_response || value[RESPONSE_VALUE_LEN..] != *self.username.as_bytes() {
            return chap(4, id, b"E=691 R=0 C=00 V=3 M=bad username or password");
        }
        self.keys = Some(out.keys);
        let hex: String = out
            .authenticator
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        chap(3, id, format!("S={hex} M=welcome").as_bytes())
    }
}

fn chap(code: u8, id: u8, body: &[u8]) -> Vec<u8> {
    let len = (4 + body.len()) as u16;
    [&[code, id][..], &len.to_be_bytes(), body].concat()
}

/// The authenticator of one EAP-TLS conversation, driven one packet at a time.
pub struct EapTlsServer {
    tls: ServerConnection,
    id: u8,
    /// Offer EAP-MSCHAPv2 first, as a RADIUS server with that default type does.
    pub other_method_first: bool,
    /// Repeat the TLS message length in every fragment, as FreeRADIUS does.
    pub repeat_length: bool,
    incoming: Vec<u8>,
    outgoing: Vec<Vec<u8>>,
    stage: Stage,
}

#[derive(Clone, Copy, PartialEq)]
enum Stage {
    Identity,
    Nak,
    Tls,
    Finished,
    Success,
}

/// Smaller than any flight, so flights arrive in several fragments.
const FRAGMENT: usize = 700;

impl EapTlsServer {
    /// An authenticator over a fresh connection of [`server_with`].
    pub fn new(tls: ServerConnection) -> Self {
        Self {
            tls,
            id: 1,
            other_method_first: false,
            repeat_length: false,
            incoming: Vec::new(),
            outgoing: Vec::new(),
            stage: Stage::Identity,
        }
    }

    fn request(&mut self, kind: u8, data: &[u8]) -> Vec<u8> {
        self.id = self.id.wrapping_add(1);
        let len = (5 + data.len()) as u16;
        [&[1, self.id][..], &len.to_be_bytes(), &[kind], data].concat()
    }

    /// The Identity request.
    pub fn start(&mut self) -> Vec<u8> {
        self.request(1, &[])
    }

    /// The next packet after `response`: a request, EAP-Success, or EAP-Failure.
    pub fn handle(&mut self, response: &[u8]) -> Vec<u8> {
        self.step(response)
            .unwrap_or_else(|| vec![4, self.id, 0, 4])
    }

    /// The MSK, once the client proved its certificate.
    pub fn msk(&self) -> Option<Vec<u8>> {
        if self.stage != Stage::Success {
            return None;
        }
        let mut material = [0; 128];
        let (label, context): (&[u8], _) = match self.tls.protocol_version()? {
            rustls::ProtocolVersion::TLSv1_3 => {
                (b"EXPORTER_EAP_TLS_Key_Material", Some(&[13u8][..]))
            }
            _ => (b"client EAP encryption", None),
        };
        self.tls
            .export_keying_material(&mut material[..], label, context)
            .ok()?;
        Some(material[..64].to_vec())
    }

    fn step(&mut self, response: &[u8]) -> Option<Vec<u8>> {
        if response.len() < 5 || response[..2] != [2, self.id] {
            return None;
        }
        match (self.stage, response[4]) {
            (Stage::Identity, 1) if self.other_method_first => {
                self.stage = Stage::Nak;
                Some(self.request(26, &[1, 1, 0, 5, 0]))
            }
            (Stage::Identity, 1) => {
                self.stage = Stage::Tls;
                Some(self.request(13, &[0x20]))
            }
            (Stage::Nak, 3) if response[5..] == [13] => {
                self.stage = Stage::Tls;
                Some(self.request(13, &[0x20]))
            }
            (Stage::Tls | Stage::Finished, 13) => self.tls_packet(&response[5..]),
            _ => None,
        }
    }

    fn tls_packet(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let (&flags, mut data) = data.split_first()?;
        if data.is_empty() {
            // The acknowledgement of a fragment, or of the last flight.
            if let Some(next) = (!self.outgoing.is_empty()).then(|| self.outgoing.remove(0)) {
                return Some(self.request(13, &next));
            }
            if self.stage != Stage::Finished {
                return None;
            }
            self.stage = Stage::Success;
            return Some(vec![3, self.id, 0, 4]);
        }
        if flags & 0x80 != 0 {
            data = data.get(4..)?;
        }
        self.incoming.extend_from_slice(data);
        if flags & 0x40 != 0 {
            return Some(self.request(13, &[0]));
        }
        let flight = std::mem::take(&mut self.incoming);
        let mut input = flight.as_slice();
        while !input.is_empty() {
            self.tls.read_tls(&mut input).ok()?;
            self.tls.process_new_packets().ok()?;
        }
        if !self.tls.is_handshaking() {
            if self.tls.protocol_version()? == rustls::ProtocolVersion::TLSv1_3 {
                std::io::Write::write_all(&mut self.tls.writer(), &[0]).ok()?;
            }
            self.stage = Stage::Finished;
        }
        let mut flight = Vec::new();
        while self.tls.wants_write() {
            self.tls.write_tls(&mut flight).ok()?;
        }
        let total = (flight.len() as u32).to_be_bytes();
        let parts = flight.chunks(FRAGMENT).count();
        self.outgoing = flight
            .chunks(FRAGMENT)
            .enumerate()
            .map(
                |(n, part)| match (n == 0 || self.repeat_length, n + 1 < parts) {
                    (true, true) => [&[0xc0][..], &total, part].concat(),
                    (true, false) if self.repeat_length => [&[0x80][..], &total, part].concat(),
                    (_, more) => [&[if more { 0x40 } else { 0 }][..], part].concat(),
                },
            )
            .collect();
        let first = (!self.outgoing.is_empty()).then(|| self.outgoing.remove(0))?;
        Some(self.request(13, &first))
    }
}

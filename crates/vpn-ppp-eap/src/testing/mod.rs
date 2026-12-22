//! Throwaway EAP-TLS identities for tests and fuzzing. Nothing here is a real credential:
//! the CA and both leaves are generated once per process.

pub mod fuzz;

use std::sync::{Arc, OnceLock};

use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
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
}

fn leaf(
    issuer: &Issuer<'_, KeyPair>,
    name: &str,
    usage: ExtendedKeyUsagePurpose,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().expect("generate a leaf key");
    let mut params = CertificateParams::new(vec![name.into()]).expect("leaf parameters");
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

/// A TLS 1.3 authentication server that requires the [`credentials`] client certificate
/// and issues no session tickets.
pub fn server() -> ServerConnection {
    server_with(&rustls::version::TLS13, true)
}

/// An authentication server for `version` alone that issues no session tickets. When
/// `mutual`, it requires the [`credentials`] client certificate; otherwise it requests
/// none.
pub fn server_with(version: &'static SupportedProtocolVersion, mutual: bool) -> ServerConnection {
    let pki = pki();
    let builder = ServerConfig::builder_with_protocol_versions(&[version]);
    let builder = if mutual {
        let mut roots = RootCertStore::empty();
        roots.add(pki.ca.clone()).expect("trust the test CA");
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .expect("client certificate verifier");
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut config = builder
        .with_single_cert(vec![pki.server.0.clone()], pki.server.1.clone_key())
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

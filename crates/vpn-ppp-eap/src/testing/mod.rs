//! Throwaway EAP-TLS identities for tests and fuzzing. Nothing here is a real credential:
//! the CA and both leaves are generated once per process.

pub mod fuzz;

use std::sync::{Arc, OnceLock};

use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, SupportedProtocolVersion};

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

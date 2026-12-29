//! Disposable EAP-TLS authenticator used with the L2TP test double and with
//! the negotiated ESP transport. The callback exchanges complete EAP packets.

use super::{EapTls, Gateway};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::{
    RootCertStore, ServerConfig, ServerConnection,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
};
use std::{io::Write, sync::Arc};

/// The provider the client uses, so that no test depends on a process-wide default.
#[expect(deprecated, reason = "use the same ring provider as the client")]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn credential(
    issuer: &Issuer<'_, KeyPair>,
    name: &str,
    usage: ExtendedKeyUsagePurpose,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.into()]).unwrap();
    params.extended_key_usages = vec![usage];
    let leaf = params.signed_by(&key, issuer).unwrap();
    (
        leaf.der().clone(),
        PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
    )
}

pub(super) fn identities(mutual: bool) -> (EapTls, ServerConnection) {
    let (auth, server) = repeatable(mutual);
    (auth, ServerConnection::new(server).unwrap())
}

/// The client identities and the authenticator's configuration, from which each call
/// starts its own server connection under the same authority.
pub(super) fn repeatable(mutual: bool) -> (EapTls, Arc<ServerConfig>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = params.self_signed(&key).unwrap().der().clone();
    let issuer = Issuer::new(params, key);
    let (server, secret) = credential(&issuer, "auth.test", ExtendedKeyUsagePurpose::ServerAuth);
    let (client, private_key) =
        credential(&issuer, "client.test", ExtendedKeyUsagePurpose::ClientAuth);
    let mut roots = RootCertStore::empty();
    roots.add(ca.clone()).unwrap();
    let builder = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap();
    let builder = if mutual {
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut server = builder.with_single_cert(vec![server], secret).unwrap();
    server.send_tls13_tickets = 0;
    let auth = EapTls {
        identity: "anonymous".into(),
        server: Gateway {
            name: "auth.test".into(),
            ca,
        },
        chain: vec![client],
        private_key,
    };
    (auth, Arc::new(server))
}

pub(super) fn handshake<E>(
    tls: &mut ServerConnection,
    eap: impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<u8, E> {
    handshake_ending_at(tls, None, eap)
}

/// [handshake], but the last request, the one the EAP-Success follows, takes
/// the identifier `last` when given, so a test can make the Success id wrap.
pub(super) fn handshake_ending_at<E>(
    tls: &mut ServerConnection,
    last: Option<u8>,
    mut eap: impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<u8, E> {
    let mut id = 2;
    let start = [1, id, 0, 6, 13, 32];
    let mut reply = eap(&start)?;
    assert_eq!(eap(&start)?, reply);
    while tls.is_handshaking() {
        let mut flight = vec![];
        loop {
            let offset = if reply[5] & 0x80 != 0 { 10 } else { 6 };
            flight.extend_from_slice(&reply[offset..]);
            if reply[5] & 0x40 == 0 {
                break;
            }
            id += 1;
            reply = eap(&[1, id, 0, 6, 13, 0])?;
        }
        let mut bytes = &flight[..];
        assert!(!bytes.is_empty());
        while !bytes.is_empty() {
            assert_ne!(tls.read_tls(&mut bytes).unwrap(), 0);
            tls.process_new_packets().unwrap();
        }
        if !tls.is_handshaking() {
            tls.writer().write_all(&[0]).unwrap();
        }
        let mut outgoing = vec![];
        while tls.wants_write() {
            tls.write_tls(&mut outgoing).unwrap();
        }
        for (n, part) in outgoing.chunks(113).enumerate() {
            id += 1;
            let more = (n + 1) * 113 < outgoing.len();
            if !more
                && !tls.is_handshaking()
                && let Some(last) = last
            {
                id = last;
            }
            let mut request = vec![1, id, 0, 0, 13, if more { 0x40 } else { 0 }];
            if n == 0 && more {
                request[5] |= 0x80;
                request.extend_from_slice(&(outgoing.len() as u32).to_be_bytes());
            }
            request.extend_from_slice(part);
            let len = (request.len() as u16).to_be_bytes();
            request[2..4].copy_from_slice(&len);
            reply = eap(&request)?;
            if more || !tls.is_handshaking() {
                assert_eq!(reply, [2, id, 0, 6, 13, 0]);
            }
        }
    }
    Ok(id)
}

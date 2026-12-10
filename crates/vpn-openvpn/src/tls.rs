//! TLS client configuration and the OpenVPN server certificate verifier.
//!
//! OpenVPN server certificates do not name the server's host, so webpki's hostname
//! check cannot be used. [`ServerVerifier`] instead requires a chain to the configured
//! CA only, the serverAuth extended key usage (openvpn `remote-cert-tls server`), and
//! optionally an exact subject common name (`verify-x509-name <name> name`). Handshake
//! signatures are checked with the provider's algorithms. This verifier is
//! security-critical.

use std::sync::Arc;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, TrustAnchor, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, OtherError, SignatureScheme};
use vpn_core::VpnError;
use webpki::{EndEntityCert, KeyUsage};

/// DER contents of the serverAuth key purpose OID 1.3.6.1.5.5.7.3.1.
const EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// DER contents of the commonName attribute OID 2.5.4.3.
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// The ring provider used for every TLS operation of this crate. rustls deprecates it
/// because ring has no post-quantum key exchange; it is kept because the default
/// aws-lc-rs provider needs a C/CMake toolchain and a license exception (ADR 0006).
#[allow(deprecated)]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Why a server certificate was refused.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VerifyError {
    /// The end-entity certificate could not be parsed.
    #[error("server certificate is malformed")]
    Encoding,
    /// Chain, validity period, CA flag or extended key usage check failed.
    #[error("server certificate rejected: {0}")]
    Chain(webpki::Error),
    /// The subject common name differs from `verify_x509_name`.
    #[error("server certificate common name does not match")]
    NameMismatch,
}

impl From<VerifyError> for rustls::Error {
    fn from(e: VerifyError) -> Self {
        let kind = match e {
            VerifyError::Encoding => CertificateError::BadEncoding,
            VerifyError::NameMismatch => CertificateError::NotValidForName,
            VerifyError::Chain(webpki::Error::UnknownIssuer) => CertificateError::UnknownIssuer,
            VerifyError::Chain(webpki::Error::CertExpired { .. }) => CertificateError::Expired,
            VerifyError::Chain(webpki::Error::CertNotValidYet { .. }) => {
                CertificateError::NotValidYet
            }
            VerifyError::Chain(webpki::Error::RequiredEkuNotFoundContext(_)) => {
                CertificateError::InvalidPurpose
            }
            VerifyError::Chain(other) => CertificateError::Other(OtherError(Arc::new(other))),
        };
        rustls::Error::InvalidCertificate(kind)
    }
}

/// Verifies OpenVPN server certificates against one configured CA.
#[derive(Debug)]
pub(crate) struct ServerVerifier {
    roots: Vec<TrustAnchor<'static>>,
    expected_cn: Option<String>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerVerifier {
    /// Builds a verifier trusting only `ca`.
    pub(crate) fn new(
        ca: &[CertificateDer<'_>],
        expected_cn: Option<String>,
        provider: &CryptoProvider,
    ) -> Result<Self, VpnError> {
        let roots = ca
            .iter()
            .map(|c| {
                webpki::anchor_from_trusted_cert(c)
                    .map(|a| a.to_owned())
                    .map_err(|e| VpnError::Config(format!("ca certificate unusable: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            roots,
            expected_cn,
            algs: provider.signature_verification_algorithms,
        })
    }

    /// Chain to the CA, validity at `now`, leaf not a CA, serverAuth EKU required, then
    /// the optional common name on the already validated certificate.
    pub(crate) fn verify_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), VerifyError> {
        let cert = EndEntityCert::try_from(end_entity).map_err(|_| VerifyError::Encoding)?;
        cert.verify_for_usage(
            self.algs.all,
            &self.roots,
            intermediates,
            now,
            KeyUsage::required(EKU_SERVER_AUTH),
            None,
            None,
        )
        .map_err(VerifyError::Chain)?;
        if let Some(expected) = &self.expected_cn {
            let cn = common_name(cert.subject()).ok_or(VerifyError::NameMismatch)?;
            if cn != expected.as_bytes() {
                return Err(VerifyError::NameMismatch);
            }
        }
        Ok(())
    }
}

impl ServerCertVerifier for ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.verify_chain(end_entity, intermediates, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Reads one DER TLV: returns (tag, contents, rest). Supports definite lengths up to
/// four length bytes.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The single commonName value in a Name's contents (a sequence of RDN sets). `None`
/// when there is no common name or more than one.
fn common_name(mut name: &[u8]) -> Option<&[u8]> {
    const SET: u8 = 0x31;
    const SEQUENCE: u8 = 0x30;
    const OID: u8 = 0x06;
    let mut found = None;
    while !name.is_empty() {
        let (tag, mut set, rest) = tlv(name)?;
        if tag != SET {
            return None;
        }
        name = rest;
        while !set.is_empty() {
            let (tag, atv, rest) = tlv(set)?;
            if tag != SEQUENCE {
                return None;
            }
            set = rest;
            let (tag, oid, value) = tlv(atv)?;
            if tag != OID {
                return None;
            }
            if oid == OID_COMMON_NAME {
                // UTF8String, PrintableString, IA5String, ...: compare the raw bytes.
                let (_, v, trailing) = tlv(value)?;
                if !trailing.is_empty() || found.replace(v).is_some() {
                    return None;
                }
            }
        }
    }
    found
}

/// TLS client configuration for one OpenVPN connection: ring provider, TLS 1.3 and
/// 1.2, Extended Master Secret required for 1.2, no resumption (every key negotiation
/// authenticates in full), client certificate authentication, and [`ServerVerifier`].
pub(crate) fn client_config(
    ca: &[CertificateDer<'static>],
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    expected_cn: Option<String>,
) -> Result<Arc<ClientConfig>, VpnError> {
    build_client_config(ca, expected_cn, |b| {
        b.with_client_auth_cert(chain, key)
            .map_err(|e| VpnError::Config(format!("client certificate or key: {e}")))
    })
}

/// [`client_config`] without a client certificate, for fuzzing the server-side
/// messages without a PKI. A server that requests a certificate gets an empty one.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn client_config_without_certificate(
    ca: &[CertificateDer<'static>],
    expected_cn: Option<String>,
) -> Result<Arc<ClientConfig>, VpnError> {
    build_client_config(ca, expected_cn, |b| Ok(b.with_no_client_auth()))
}

/// The shared policy of [`client_config`]; `client_auth` chooses the client credentials.
fn build_client_config(
    ca: &[CertificateDer<'static>],
    expected_cn: Option<String>,
    client_auth: impl FnOnce(
        rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>,
    ) -> Result<ClientConfig, VpnError>,
) -> Result<Arc<ClientConfig>, VpnError> {
    let provider = provider();
    let verifier = Arc::new(ServerVerifier::new(ca, expected_cn, &provider)?);
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| VpnError::Config(format!("tls: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = client_auth(builder)?;
    cfg.resumption = Resumption::disabled();
    cfg.require_ems = true;
    cfg.enable_sni = false;
    Ok(Arc::new(cfg))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };

    use super::*;

    /// A throwaway CA that issues test certificates.
    pub(crate) struct TestCa {
        pub(crate) cert: CertificateDer<'static>,
        pub(crate) pem: String,
        issuer: Issuer<'static, KeyPair>,
    }

    /// A certificate and its key.
    pub(crate) struct Leaf {
        pub(crate) cert: CertificateDer<'static>,
        pub(crate) pem: String,
        pub(crate) key: KeyPair,
    }

    impl Leaf {
        pub(crate) fn key_der(&self) -> PrivateKeyDer<'static> {
            PrivateKeyDer::try_from(self.key.serialize_der()).unwrap()
        }
    }

    impl TestCa {
        pub(crate) fn new(cn: &str) -> Self {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let cert = p.self_signed(&key).unwrap();
            Self {
                cert: cert.der().clone(),
                pem: cert.pem(),
                issuer: Issuer::new(p, key),
            }
        }

        pub(crate) fn issue(
            &self,
            cn: &str,
            eku: &[ExtendedKeyUsagePurpose],
            ca: bool,
            days: i64,
        ) -> Leaf {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            p.extended_key_usages = eku.to_vec();
            if ca {
                p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            }
            let now = time_now();
            p.not_before = now - time::Duration::days(1);
            p.not_after = now + time::Duration::days(days);
            let cert = p.signed_by(&key, &self.issuer).unwrap();
            Leaf {
                cert: cert.der().clone(),
                pem: cert.pem(),
                key,
            }
        }

        pub(crate) fn server(&self) -> Leaf {
            self.issue("server", &[ExtendedKeyUsagePurpose::ServerAuth], false, 2)
        }

        pub(crate) fn client(&self) -> Leaf {
            self.issue("client", &[ExtendedKeyUsagePurpose::ClientAuth], false, 2)
        }
    }

    fn time_now() -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc()
    }

    fn verifier(ca: &TestCa, cn: Option<&str>) -> ServerVerifier {
        ServerVerifier::new(
            std::slice::from_ref(&ca.cert),
            cn.map(String::from),
            &provider(),
        )
        .unwrap()
    }

    fn now() -> UnixTime {
        UnixTime::now()
    }

    #[test]
    fn valid_server_is_accepted() {
        let ca = TestCa::new("ca");
        let leaf = ca.server();
        verifier(&ca, None)
            .verify_chain(&leaf.cert, &[], now())
            .unwrap();
        verifier(&ca, Some("server"))
            .verify_chain(&leaf.cert, &[], now())
            .unwrap();
    }

    #[test]
    fn client_certificate_as_server_is_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.client();
        assert!(matches!(
            verifier(&ca, None).verify_chain(&leaf.cert, &[], now()),
            Err(VerifyError::Chain(
                webpki::Error::RequiredEkuNotFoundContext(_)
            ))
        ));
    }

    #[test]
    fn certificate_without_eku_is_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.issue("server", &[], false, 2);
        assert!(matches!(
            verifier(&ca, None).verify_chain(&leaf.cert, &[], now()),
            Err(VerifyError::Chain(
                webpki::Error::RequiredEkuNotFoundContext(_)
            ))
        ));
    }

    #[test]
    fn ca_flagged_leaf_is_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.issue("server", &[ExtendedKeyUsagePurpose::ServerAuth], true, 2);
        assert!(matches!(
            verifier(&ca, None).verify_chain(&leaf.cert, &[], now()),
            Err(VerifyError::Chain(webpki::Error::CaUsedAsEndEntity))
        ));
    }

    #[test]
    fn other_ca_is_rejected() {
        let ca = TestCa::new("ca");
        let other = TestCa::new("other");
        let leaf = other.server();
        assert!(matches!(
            verifier(&ca, None).verify_chain(&leaf.cert, &[], now()),
            Err(VerifyError::Chain(webpki::Error::UnknownIssuer))
        ));
    }

    #[test]
    fn expired_certificate_is_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.server();
        let later = UnixTime::since_unix_epoch(
            now()
                .as_secs()
                .checked_add(10 * 86_400)
                .map(Duration::from_secs)
                .unwrap(),
        );
        assert!(matches!(
            verifier(&ca, None).verify_chain(&leaf.cert, &[], later),
            Err(VerifyError::Chain(webpki::Error::CertExpired { .. }))
        ));
        let earlier = UnixTime::since_unix_epoch(Duration::from_secs(now().as_secs() - 3 * 86_400));
        assert!(matches!(
            verifier(&ca, None).verify_chain(&leaf.cert, &[], earlier),
            Err(VerifyError::Chain(webpki::Error::CertNotValidYet { .. }))
        ));
    }

    #[test]
    fn common_name_mismatch_is_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.server();
        assert!(matches!(
            verifier(&ca, Some("serve")).verify_chain(&leaf.cert, &[], now()),
            Err(VerifyError::NameMismatch)
        ));
        assert!(matches!(
            verifier(&ca, Some("server2")).verify_chain(&leaf.cert, &[], now()),
            Err(VerifyError::NameMismatch)
        ));
    }

    #[test]
    fn garbage_certificate_is_rejected() {
        let ca = TestCa::new("ca");
        assert!(matches!(
            verifier(&ca, None).verify_chain(&CertificateDer::from(vec![0x30, 0x00]), &[], now()),
            Err(VerifyError::Encoding)
        ));
    }

    #[test]
    fn common_name_parser_handles_multi_attribute_names() {
        // SEQUENCE contents: SET{SEQ{OID O, "x"}}, SET{SEQ{OID CN, "abc"}}
        let name = [
            0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x01, b'x', 0x31, 0x0c,
            0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x03, b'a', b'b', b'c',
        ];
        assert_eq!(common_name(&name), Some(&b"abc"[..]));
        assert_eq!(common_name(&name[..12]), None);
        assert_eq!(common_name(&name[..20]), None);
    }
}

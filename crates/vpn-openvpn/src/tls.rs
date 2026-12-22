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
use vpn_core::{LegacyMechanism, SecurityPolicy, VpnError};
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
/// 1.2, Extended Master Secret required for 1.2 unless `policy` allows a server without
/// it, no resumption (every key negotiation
/// authenticates in full), and [`ServerVerifier`]. With `client_cert` (chain and key)
/// the client authenticates with that certificate; without it, a server that requests
/// a certificate gets an empty one, as from openvpn without `cert` and `key`.
pub(crate) fn client_config(
    ca: &[CertificateDer<'static>],
    client_cert: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    expected_cn: Option<String>,
    policy: SecurityPolicy,
) -> Result<Arc<ClientConfig>, VpnError> {
    let provider = provider();
    let verifier = Arc::new(ServerVerifier::new(ca, expected_cn, &provider)?);
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| VpnError::Config(format!("tls: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = match client_cert {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|e| VpnError::Config(format!("client certificate or key: {e}")))?,
        None => builder.with_no_client_auth(),
    };
    cfg.resumption = Resumption::disabled();
    cfg.require_ems = !policy.allows(LegacyMechanism::OpenVpnTls12WithoutEms);
    cfg.enable_sni = false;
    Ok(Arc::new(cfg))
}

/// Watches the start of the server's first TLS flight for whether its ServerHello
/// acknowledges the Extended Master Secret, which rustls does not report. The answer is
/// only as good as the handshake: use it after the handshake completed, which proves the
/// ServerHello was not altered.
#[derive(Debug, Default)]
pub(crate) struct EmsWatch {
    seen: Vec<u8>,
    acknowledged: Option<bool>,
}

impl EmsWatch {
    /// Most bytes kept while waiting for the end of the ServerHello.
    const LIMIT: usize = 2048;

    /// Takes the next bytes the server sent.
    pub(crate) fn feed(&mut self, data: &[u8]) {
        if self.acknowledged.is_some() || self.seen.len() >= Self::LIMIT {
            return;
        }
        self.seen.extend_from_slice(data);
        self.acknowledged = server_hello_ems(&self.seen);
    }

    /// Whether the ServerHello carried the extension; `None` if it was not understood.
    pub(crate) fn acknowledged(&self) -> Option<bool> {
        self.acknowledged
    }
}

/// Whether the ServerHello at the start of `flight` (TLS records) has the
/// extended_master_secret extension (RFC 7627 §5.1); `None` until it is complete.
fn server_hello_ems(flight: &[u8]) -> Option<bool> {
    const HANDSHAKE: u8 = 22;
    const SERVER_HELLO: u8 = 2;
    const EXTENDED_MASTER_SECRET: u16 = 23;
    let u16_at = |b: &[u8]| Some(u16::from_be_bytes(*b.first_chunk()?));
    // A ServerHello may span records: join their payloads.
    let (mut handshake, mut rest) = (Vec::new(), flight);
    while let [HANDSHAKE, _, _, hi, lo, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        handshake.extend_from_slice(tail.get(..len)?);
        rest = &tail[len..];
        let [SERVER_HELLO, a, b, c, body @ ..] = handshake.as_slice() else {
            continue;
        };
        let len = usize::try_from(u32::from_be_bytes([0, *a, *b, *c])).ok()?;
        let Some(body) = body.get(..len) else {
            continue;
        };
        // legacy_version 2, random 32, session id, cipher suite 2, compression 1.
        let after_id = body.get(35 + usize::from(*body.get(34)?)..)?;
        let extensions = after_id.get(3..)?;
        if extensions.is_empty() {
            return Some(false);
        }
        let mut list = extensions.get(2..2 + usize::from(u16_at(extensions)?))?;
        while !list.is_empty() {
            if u16_at(list)? == EXTENDED_MASTER_SECRET {
                return Some(true);
            }
            list = list.get(4 + usize::from(u16_at(list.get(2..)?)?)..)?;
        }
        return Some(false);
    }
    None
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

    /// Runs `config` against `openssl s_server` over TLS 1.2 with `extra` options: the
    /// handshake result, and what the ServerHello said about the Extended Master Secret.
    #[cfg(unix)]
    fn against_openssl(policy: SecurityPolicy, extra: &[&str]) -> (Result<(), String>, EmsWatch) {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::process::{Command, Stdio};

        let ca = TestCa::new("ca");
        let leaf = ca.server();
        let dir =
            std::env::temp_dir().join(format!("vpnrs-ems-{}-{}", std::process::id(), extra.len()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cert, &leaf.pem).unwrap();
        std::fs::write(&key, leaf.key.serialize_pem()).unwrap();
        let mut server = Command::new("openssl")
            .args([
                "s_server",
                "-accept",
                "127.0.0.1:0",
                "-tls1_2",
                "-naccept",
                "1",
            ])
            .args(extra)
            .arg("-cert")
            .arg(&cert)
            .arg("-key")
            .arg(&key)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("openssl is installed");
        let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
        let port = lines
            .by_ref()
            .map_while(Result::ok)
            .find_map(|l| {
                l.strip_prefix("ACCEPT ")?
                    .rsplit(':')
                    .next()?
                    .parse::<u16>()
                    .ok()
            })
            .expect("the listening port");

        let config = client_config(
            std::slice::from_ref(&ca.cert),
            None,
            Some("server".into()),
            policy,
        )
        .unwrap();
        let name = ServerName::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]).into());
        let mut tls = rustls::ClientConnection::new(config, name).unwrap();
        let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut watch = EmsWatch::default();
        let mut run = || {
            while tls.is_handshaking() {
                let mut out = Vec::new();
                while tls.wants_write() {
                    tls.write_tls(&mut out).unwrap();
                }
                tcp.write_all(&out).map_err(|e| e.to_string())?;
                let mut buf = [0; 997];
                let n = tcp.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("closed".to_owned());
                }
                watch.feed(&buf[..n]);
                let mut rd = &buf[..n];
                while !rd.is_empty() {
                    tls.read_tls(&mut rd).unwrap();
                    tls.process_new_packets().map_err(|e| e.to_string())?;
                }
            }
            Ok(())
        };
        let result = run();
        drop(tcp);
        let _ = server.kill();
        let _ = server.wait();
        let _ = std::fs::remove_dir_all(&dir);
        (result, watch)
    }

    #[cfg(unix)]
    #[test]
    fn a_tls12_server_without_ems_needs_the_opt_in() {
        let allowed = SecurityPolicy::STRICT.allow(LegacyMechanism::OpenVpnTls12WithoutEms);
        let other = SecurityPolicy::STRICT.allow(LegacyMechanism::OpenVpnTls1PrfDataKeys);
        for refused in [SecurityPolicy::STRICT, other] {
            let error = against_openssl(refused, &["-no_ems"]).0.unwrap_err();
            assert!(error.contains("ExtendedMasterSecret"), "{error}");
        }
        let (result, watch) = against_openssl(allowed, &["-no_ems"]);
        assert_eq!(result, Ok(()));
        assert_eq!(watch.acknowledged(), Some(false));
        // With the opt-in a server that can do better still does.
        let (result, watch) = against_openssl(allowed, &[]);
        assert_eq!(result, Ok(()));
        assert_eq!(watch.acknowledged(), Some(true));
    }

    #[test]
    fn a_partial_or_foreign_flight_says_nothing_about_ems() {
        for flight in [
            &[][..],
            &[22, 3, 3],
            &[22, 3, 3, 0, 4, 1, 0, 0, 0],
            &[21, 3, 3, 0, 2, 2, 40],
        ] {
            let mut watch = EmsWatch::default();
            watch.feed(flight);
            assert_eq!(watch.acknowledged(), None, "{flight:?}");
        }
        let mut watch = EmsWatch::default();
        for _ in 0..100 {
            watch.feed(&[22; 100]);
        }
        assert!(watch.seen.len() <= EmsWatch::LIMIT + 100);
    }
}

//! Gateway authentication (RFC 7296 §2.15, RFC 7427): the gateway's certificate chain,
//! its binding to the configured gateway identity, and the AUTH signature.
//!
//! The certificate must chain to the profile CA only (never system roots), the leaf must
//! be an end entity, and an EKU extension, if present, must contain serverAuth or
//! `id-kp-ipsecIKE`. The configured identity must equal IDr and be named by the
//! certificate's subject alternative names. AUTH must use the Digital Signature method
//! with ECDSA P-256/SHA-256 or P-384/SHA-384. This verifier is security-critical.

use std::fmt;
use std::net::IpAddr;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, DnsName, ServerName, TrustAnchor, UnixTime};
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage};

use crate::wire::{Identification, id_type};

/// AUTH method: Digital Signature (RFC 7427 §3).
pub(crate) const AUTH_DIGITAL_SIGNATURE: u8 = 14;

/// DER contents of the serverAuth key purpose OID 1.3.6.1.5.5.7.3.1.
const EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// DER contents of the `id-kp-ipsecIKE` key purpose OID 1.3.6.1.5.5.7.3.17 (RFC 4945).
const EKU_IPSEC_IKE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x11];

/// AlgorithmIdentifier DER for ecdsa-with-SHA256 (RFC 7427 Appendix A.3.1).
const ALG_ECDSA_SHA256: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];
/// AlgorithmIdentifier DER for ecdsa-with-SHA384 (RFC 7427 Appendix A.3.2).
const ALG_ECDSA_SHA384: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
];

/// Why the gateway was not authenticated. Every variant is terminal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum VerifyError {
    /// The profile CA PEM holds no usable certificate.
    #[error("gateway CA certificate is unusable")]
    BadCaPem,
    /// The configured gateway identity is neither an IP literal nor a DNS name.
    #[error("gateway identity is not an IP address or DNS name")]
    BadGatewayId,
    /// The gateway sent no certificate.
    #[error("gateway sent no certificate")]
    NoCertificate,
    /// The gateway's end-entity certificate could not be parsed.
    #[error("gateway certificate is malformed")]
    BadCertificate,
    /// The certificate does not chain to the profile CA.
    #[error("gateway certificate is not issued by the profile CA")]
    UnknownIssuer,
    /// The certificate has expired.
    #[error("gateway certificate has expired")]
    Expired,
    /// The certificate is not valid yet.
    #[error("gateway certificate is not valid yet")]
    NotYetValid,
    /// The end-entity certificate is a CA certificate.
    #[error("gateway certificate is a CA certificate")]
    CaUsedAsEndEntity,
    /// Any other chain failure, as reported by webpki.
    #[error("gateway certificate rejected: {0}")]
    Chain(String),
    /// The EKU extension contains neither serverAuth nor `id-kp-ipsecIKE`.
    #[error("gateway certificate extended key usage does not allow IKE")]
    Eku,
    /// IDr differs from the configured gateway identity.
    #[error("gateway IDr does not match the configured gateway")]
    IdentityMismatch,
    /// The certificate does not name the configured gateway identity.
    #[error("gateway certificate does not name the configured gateway")]
    NameMismatch,
    /// The AUTH method is not Digital Signature.
    #[error("gateway AUTH method {0} is not allowed")]
    AuthMethod(u8),
    /// The AUTH data is too short to hold an AlgorithmIdentifier and a signature.
    #[error("gateway AUTH data is malformed")]
    MalformedAuth,
    /// The signature algorithm is not ECDSA P-256/SHA-256 or P-384/SHA-384 matching the
    /// certificate's key.
    #[error("gateway AUTH signature algorithm is not allowed")]
    SignatureAlgorithm,
    /// The AUTH signature does not verify.
    #[error("gateway AUTH signature is invalid")]
    Signature,
}

/// The trust anchors for gateway certificates: the profile CA certificate(s) only.
#[derive(Clone)]
pub(crate) struct GatewayTrust {
    anchors: Vec<TrustAnchor<'static>>,
}

impl fmt::Debug for GatewayTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayTrust")
            .field("anchors", &self.anchors.len())
            .finish()
    }
}

impl GatewayTrust {
    /// Trust anchors from every certificate in `ca_pem`; at least one is required.
    pub(crate) fn from_pem(ca_pem: &str) -> Result<Self, VerifyError> {
        let certs = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| VerifyError::BadCaPem)?;
        if certs.is_empty() {
            return Err(VerifyError::BadCaPem);
        }
        let anchors = certs
            .iter()
            .map(|c| {
                webpki::anchor_from_trusted_cert(c)
                    .map(|a| a.to_owned())
                    .map_err(|_| VerifyError::BadCaPem)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { anchors })
    }

    /// CERTREQ data: the SHA-1 hash of each CA's complete SubjectPublicKeyInfo, outer
    /// SEQUENCE included (RFC 7296 §3.7), concatenated. webpki keeps only the SEQUENCE's
    /// contents, so they are wrapped again here.
    pub(crate) fn certreq_hashes(&self) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(20 * self.anchors.len());
        for anchor in &self.anchors {
            let contents = anchor.subject_public_key_info.as_ref();
            let mut spki = vec![0x30];
            der_length(contents.len(), &mut spki);
            spki.extend_from_slice(contents);
            out.extend_from_slice(
                ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &spki).as_ref(),
            );
        }
        (!out.is_empty()).then_some(out)
    }
}

/// Appends a DER definite length.
fn der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

/// The configured gateway identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GatewayId {
    /// A DNS name, sent and matched as `ID_FQDN`.
    Dns(String),
    /// An IP address, sent and matched as `ID_IPV4_ADDR` or `ID_IPV6_ADDR`.
    Ip(IpAddr),
}

impl GatewayId {
    /// An IP literal becomes [`GatewayId::Ip`]; anything else must be a valid DNS name
    /// without wildcards.
    pub(crate) fn parse(s: &str) -> Result<Self, VerifyError> {
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        if s.contains('*') || DnsName::try_from(s).is_err() {
            return Err(VerifyError::BadGatewayId);
        }
        Ok(Self::Dns(s.to_owned()))
    }

    /// The IDr payload body the initiator sends for this identity.
    pub(crate) fn idr(&self) -> Identification {
        match self {
            Self::Dns(name) => Identification::new(id_type::FQDN, name.as_bytes().to_vec()),
            Self::Ip(IpAddr::V4(a)) => Identification::new(id_type::IPV4_ADDR, a.octets().into()),
            Self::Ip(IpAddr::V6(a)) => Identification::new(id_type::IPV6_ADDR, a.octets().into()),
        }
    }

    /// Whether the responder's IDr names this identity: FQDNs compare ASCII
    /// case-insensitively, addresses by their bytes. Other ID types never match.
    pub(crate) fn matches(&self, idr: &Identification) -> bool {
        match self {
            Self::Dns(name) => {
                idr.id_type == id_type::FQDN && idr.data.eq_ignore_ascii_case(name.as_bytes())
            }
            Self::Ip(IpAddr::V4(a)) => idr.id_type == id_type::IPV4_ADDR && idr.data == a.octets(),
            Self::Ip(IpAddr::V6(a)) => idr.id_type == id_type::IPV6_ADDR && idr.data == a.octets(),
        }
    }

    fn server_name(&self) -> Result<ServerName<'static>, VerifyError> {
        match self {
            Self::Dns(name) => DnsName::try_from(name.clone())
                .map(ServerName::DnsName)
                .map_err(|_| VerifyError::BadGatewayId),
            Self::Ip(ip) => Ok(ServerName::IpAddress((*ip).into())),
        }
    }
}

/// A gateway certificate that passed [`verify_gateway`].
#[derive(Debug, Clone)]
pub(crate) struct VerifiedGateway {
    leaf: Vec<u8>,
}

/// EKU policy: no EKU extension, or one containing serverAuth or `id-kp-ipsecIKE`.
struct IkeGatewayEku;

impl ExtendedKeyUsageValidator for IkeGatewayEku {
    fn validate(&self, iter: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        let server_auth = webpki::KeyPurposeId::new(EKU_SERVER_AUTH);
        let ipsec_ike = webpki::KeyPurposeId::new(EKU_IPSEC_IKE);
        let mut present = Vec::new();
        for id in iter {
            let id = id?;
            if id == server_auth || id == ipsec_ike {
                return Ok(());
            }
            present.push(id.to_decoded_oid());
        }
        if present.is_empty() {
            return Ok(());
        }
        Err(webpki::Error::RequiredEkuNotFoundContext(
            webpki::RequiredEkuNotFoundContext {
                required: KeyUsage::required_if_present(EKU_IPSEC_IKE),
                present,
            },
        ))
    }
}

/// Verifies the gateway's certificates (leaf first, then intermediates) at `now`:
/// chain to `trust`, end-entity leaf, EKU policy, then `id` equal to `idr` and named by
/// the leaf's subject alternative names.
pub(crate) fn verify_gateway(
    trust: &GatewayTrust,
    certs: &[Vec<u8>],
    id: &GatewayId,
    idr: &Identification,
    now: UnixTime,
) -> Result<VerifiedGateway, VerifyError> {
    let (leaf, rest) = certs.split_first().ok_or(VerifyError::NoCertificate)?;
    let leaf_der = CertificateDer::from(leaf.as_slice());
    let cert = EndEntityCert::try_from(&leaf_der).map_err(|_| VerifyError::BadCertificate)?;
    let intermediates: Vec<CertificateDer<'_>> = rest
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    cert.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &trust.anchors,
        &intermediates,
        now,
        IkeGatewayEku,
        None,
        None,
    )
    .map_err(chain_error)?;
    if !id.matches(idr) {
        return Err(VerifyError::IdentityMismatch);
    }
    cert.verify_is_valid_for_subject_name(&id.server_name()?)
        .map_err(|_| VerifyError::NameMismatch)?;
    Ok(VerifiedGateway { leaf: leaf.clone() })
}

fn chain_error(e: webpki::Error) -> VerifyError {
    match e {
        webpki::Error::UnknownIssuer => VerifyError::UnknownIssuer,
        webpki::Error::CertExpired { .. } => VerifyError::Expired,
        webpki::Error::CertNotValidYet { .. } => VerifyError::NotYetValid,
        webpki::Error::CaUsedAsEndEntity => VerifyError::CaUsedAsEndEntity,
        webpki::Error::RequiredEkuNotFoundContext(_) => VerifyError::Eku,
        other => VerifyError::Chain(format!("{other:?}")),
    }
}

impl VerifiedGateway {
    /// AUTH payload method and data, verified over the responder's signed octets.
    ///
    /// `data` is `L | AlgorithmIdentifier (L bytes) | signature` (RFC 7427 §3), and the
    /// signature is a DER `ECDSA-Sig-Value`.
    pub(crate) fn verify_auth(
        &self,
        method: u8,
        data: &[u8],
        signed_octets: &[u8],
    ) -> Result<(), VerifyError> {
        if method != AUTH_DIGITAL_SIGNATURE {
            return Err(VerifyError::AuthMethod(method));
        }
        let (&len, rest) = data.split_first().ok_or(VerifyError::MalformedAuth)?;
        let len = usize::from(len);
        if rest.len() <= len {
            return Err(VerifyError::MalformedAuth);
        }
        let (alg_id, signature) = rest.split_at(len);
        let alg = match alg_id {
            ALG_ECDSA_SHA256 => webpki::ring::ECDSA_P256_SHA256,
            ALG_ECDSA_SHA384 => webpki::ring::ECDSA_P384_SHA384,
            _ => return Err(VerifyError::SignatureAlgorithm),
        };
        let leaf = CertificateDer::from(self.leaf.as_slice());
        let cert = EndEntityCert::try_from(&leaf).map_err(|_| VerifyError::BadCertificate)?;
        cert.verify_signature(alg, signed_octets, signature)
            .map_err(|e| match e {
                webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
                    VerifyError::SignatureAlgorithm
                }
                _ => VerifyError::Signature,
            })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SignatureAlgorithm,
    };
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
        EcdsaSigningAlgorithm,
    };

    use super::*;

    pub(crate) const GATEWAY: &str = "vpn.example.com";
    const SIGNED: &[u8] = b"responder signed octets";

    /// A throwaway CA that issues test certificates.
    pub(crate) struct TestCa {
        pub(crate) pem: String,
        issuer: Issuer<'static, KeyPair>,
    }

    /// A gateway certificate and its key.
    pub(crate) struct Leaf {
        pub(crate) der: Vec<u8>,
        key: KeyPair,
    }

    /// What to put in a test certificate.
    pub(crate) struct Spec<'a> {
        pub(crate) sans: &'a [&'a str],
        eku: Vec<ExtendedKeyUsagePurpose>,
        ca: bool,
        alg: &'static SignatureAlgorithm,
        days: i64,
    }

    impl Default for Spec<'_> {
        fn default() -> Self {
            Self {
                sans: &[GATEWAY],
                eku: vec![ExtendedKeyUsagePurpose::ServerAuth],
                ca: false,
                alg: &rcgen::PKCS_ECDSA_P256_SHA256,
                days: 2,
            }
        }
    }

    impl TestCa {
        pub(crate) fn new(cn: &str) -> Self {
            let key = KeyPair::generate().unwrap();
            let params = ca_params(cn);
            let cert = params.self_signed(&key).unwrap();
            Self {
                pem: cert.pem(),
                issuer: Issuer::new(params, key),
            }
        }

        /// An intermediate CA issued by this CA, and its DER.
        fn intermediate(&self, cn: &str) -> (Self, Vec<u8>) {
            let key = KeyPair::generate().unwrap();
            let params = ca_params(cn);
            let cert = params.signed_by(&key, &self.issuer).unwrap();
            let der = cert.der().to_vec();
            let ca = Self {
                pem: cert.pem(),
                issuer: Issuer::new(params, key),
            };
            (ca, der)
        }

        pub(crate) fn trust(&self) -> GatewayTrust {
            GatewayTrust::from_pem(&self.pem).unwrap()
        }

        pub(crate) fn issue(&self, spec: Spec<'_>) -> Leaf {
            let key = KeyPair::generate_for(spec.alg).unwrap();
            let sans: Vec<String> = spec.sans.iter().map(|s| (*s).to_owned()).collect();
            let mut p = CertificateParams::new(sans).unwrap();
            p.distinguished_name.push(DnType::CommonName, "gateway");
            p.extended_key_usages = spec.eku;
            if spec.ca {
                p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            }
            let now = time::OffsetDateTime::now_utc();
            p.not_before = now - time::Duration::days(1);
            p.not_after = now + time::Duration::days(spec.days);
            let cert = p.signed_by(&key, &self.issuer).unwrap();
            Leaf {
                der: cert.der().to_vec(),
                key,
            }
        }

        pub(crate) fn gateway(&self) -> Leaf {
            self.issue(Spec::default())
        }
    }

    fn ca_params(cn: &str) -> CertificateParams {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p
    }

    impl Leaf {
        /// RFC 7427 AUTH data over `msg` with the given AlgorithmIdentifier.
        fn auth(
            &self,
            alg_id: &[u8],
            signing: &'static EcdsaSigningAlgorithm,
            msg: &[u8],
        ) -> Vec<u8> {
            let rng = SystemRandom::new();
            let pair = EcdsaKeyPair::from_pkcs8(signing, &self.key.serialize_der(), &rng).unwrap();
            let sig = pair.sign(&rng, msg).unwrap();
            let mut out = vec![u8::try_from(alg_id.len()).unwrap()];
            out.extend_from_slice(alg_id);
            out.extend_from_slice(sig.as_ref());
            out
        }

        pub(crate) fn auth_p256(&self, msg: &[u8]) -> Vec<u8> {
            self.auth(ALG_ECDSA_SHA256, &ECDSA_P256_SHA256_ASN1_SIGNING, msg)
        }
    }

    fn dns_id() -> GatewayId {
        GatewayId::parse(GATEWAY).unwrap()
    }

    fn now() -> UnixTime {
        UnixTime::now()
    }

    fn verify(
        ca: &TestCa,
        certs: &[Vec<u8>],
        id: &GatewayId,
    ) -> Result<VerifiedGateway, VerifyError> {
        verify_gateway(&ca.trust(), certs, id, &id.idr(), now())
    }

    #[test]
    fn valid_p256_gateway_is_accepted() {
        let ca = TestCa::new("ca");
        let leaf = ca.gateway();
        let id = dns_id();
        let verified = verify(&ca, std::slice::from_ref(&leaf.der), &id).unwrap();
        verified
            .verify_auth(AUTH_DIGITAL_SIGNATURE, &leaf.auth_p256(SIGNED), SIGNED)
            .unwrap();
    }

    #[test]
    fn p384_key_with_sha384_is_accepted() {
        let ca = TestCa::new("ca");
        let leaf = ca.issue(Spec {
            alg: &rcgen::PKCS_ECDSA_P384_SHA384,
            ..Spec::default()
        });
        let verified = verify(&ca, std::slice::from_ref(&leaf.der), &dns_id()).unwrap();
        let auth = leaf.auth(ALG_ECDSA_SHA384, &ECDSA_P384_SHA384_ASN1_SIGNING, SIGNED);
        verified
            .verify_auth(AUTH_DIGITAL_SIGNATURE, &auth, SIGNED)
            .unwrap();
    }

    #[test]
    fn chain_through_intermediate_is_accepted() {
        let ca = TestCa::new("ca");
        let (sub, sub_der) = ca.intermediate("sub");
        let leaf = sub.gateway();
        verify(&ca, &[leaf.der.clone(), sub_der], &dns_id()).unwrap();
        assert_eq!(
            verify(&ca, &[leaf.der], &dns_id()).unwrap_err(),
            VerifyError::UnknownIssuer
        );
    }

    #[test]
    fn ip_address_gateway_is_accepted() {
        let ca = TestCa::new("ca");
        for addr in ["192.0.2.7", "2001:db8::7"] {
            let leaf = ca.issue(Spec {
                sans: &[addr],
                ..Spec::default()
            });
            let id = GatewayId::parse(addr).unwrap();
            let verified = verify(&ca, std::slice::from_ref(&leaf.der), &id).unwrap();
            verified
                .verify_auth(AUTH_DIGITAL_SIGNATURE, &leaf.auth_p256(SIGNED), SIGNED)
                .unwrap();
        }
    }

    #[test]
    fn absent_eku_is_accepted() {
        let ca = TestCa::new("ca");
        let leaf = ca.issue(Spec {
            eku: Vec::new(),
            ..Spec::default()
        });
        verify(&ca, &[leaf.der], &dns_id()).unwrap();
    }

    #[test]
    fn ipsec_ike_only_eku_is_accepted() {
        let ca = TestCa::new("ca");
        let leaf = ca.issue(Spec {
            eku: vec![ExtendedKeyUsagePurpose::Other(vec![
                1, 3, 6, 1, 5, 5, 7, 3, 17,
            ])],
            ..Spec::default()
        });
        verify(&ca, &[leaf.der], &dns_id()).unwrap();
    }

    #[test]
    fn client_auth_only_eku_is_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.issue(Spec {
            eku: vec![ExtendedKeyUsagePurpose::ClientAuth],
            ..Spec::default()
        });
        assert_eq!(
            verify(&ca, &[leaf.der], &dns_id()).unwrap_err(),
            VerifyError::Eku
        );
    }

    #[test]
    fn other_ca_is_rejected() {
        let ca = TestCa::new("ca");
        let other = TestCa::new("other");
        let leaf = other.gateway();
        assert_eq!(
            verify(&ca, &[leaf.der], &dns_id()).unwrap_err(),
            VerifyError::UnknownIssuer
        );
        // A different CA that copies the profile CA's name fails on the issuer signature.
        let impostor = TestCa::new("ca");
        let leaf = impostor.gateway();
        assert_eq!(
            verify(&ca, &[leaf.der], &dns_id()).unwrap_err(),
            VerifyError::Chain("InvalidSignatureForPublicKey".into())
        );
    }

    #[test]
    fn expired_and_not_yet_valid_are_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.gateway();
        let id = dns_id();
        let at = |secs: u64| UnixTime::since_unix_epoch(Duration::from_secs(secs));
        let later = at(now().as_secs() + 10 * 86_400);
        let earlier = at(now().as_secs() - 3 * 86_400);
        let certs = [leaf.der];
        assert_eq!(
            verify_gateway(&ca.trust(), &certs, &id, &id.idr(), later).unwrap_err(),
            VerifyError::Expired
        );
        assert_eq!(
            verify_gateway(&ca.trust(), &certs, &id, &id.idr(), earlier).unwrap_err(),
            VerifyError::NotYetValid
        );
    }

    #[test]
    fn ca_flagged_leaf_is_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.issue(Spec {
            ca: true,
            ..Spec::default()
        });
        assert_eq!(
            verify(&ca, &[leaf.der], &dns_id()).unwrap_err(),
            VerifyError::CaUsedAsEndEntity
        );
    }

    #[test]
    fn san_mismatch_is_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.issue(Spec {
            sans: &["other.example.com"],
            ..Spec::default()
        });
        assert_eq!(
            verify(&ca, &[leaf.der], &dns_id()).unwrap_err(),
            VerifyError::NameMismatch
        );
        // An IP gateway is not satisfied by a DNS SAN, nor by its own common name.
        let leaf = ca.gateway();
        let ip = GatewayId::parse("192.0.2.7").unwrap();
        assert_eq!(
            verify(&ca, &[leaf.der], &ip).unwrap_err(),
            VerifyError::NameMismatch
        );
    }

    #[test]
    fn idr_mismatch_with_valid_san_is_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.issue(Spec {
            sans: &[GATEWAY, "other.example.com"],
            ..Spec::default()
        });
        let id = dns_id();
        let trust = ca.trust();
        let certs = [leaf.der];
        for idr in [
            GatewayId::parse("other.example.com").unwrap().idr(),
            GatewayId::parse("192.0.2.7").unwrap().idr(),
            Identification::new(id_type::RFC822_ADDR, GATEWAY.as_bytes().to_vec()),
        ] {
            assert_eq!(
                verify_gateway(&trust, &certs, &id, &idr, now()).unwrap_err(),
                VerifyError::IdentityMismatch
            );
        }
    }

    #[test]
    fn same_ca_certificate_for_another_identity_is_rejected() {
        let ca = TestCa::new("ca");
        let impostor = ca.issue(Spec {
            sans: &["other.example.com"],
            ..Spec::default()
        });
        let id = dns_id();
        let other_idr = GatewayId::parse("other.example.com").unwrap().idr();
        let trust = ca.trust();
        let certs = [impostor.der];
        // Claiming its own identity in IDr does not help.
        assert_eq!(
            verify_gateway(&trust, &certs, &id, &other_idr, now()).unwrap_err(),
            VerifyError::IdentityMismatch
        );
        assert_eq!(
            verify_gateway(&trust, &certs, &id, &id.idr(), now()).unwrap_err(),
            VerifyError::NameMismatch
        );
    }

    #[test]
    fn bad_auth_signature_is_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.gateway();
        let verified = verify(&ca, std::slice::from_ref(&leaf.der), &dns_id()).unwrap();
        let mut auth = leaf.auth_p256(SIGNED);
        let last = auth.len() - 1;
        auth[last] ^= 0x01;
        assert_eq!(
            verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &auth, SIGNED),
            Err(VerifyError::Signature)
        );
        let other = leaf.auth_p256(b"other octets");
        assert_eq!(
            verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &other, SIGNED),
            Err(VerifyError::Signature)
        );
        // A valid signature by a different key from the same CA.
        let stranger = ca.gateway().auth_p256(SIGNED);
        assert_eq!(
            verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &stranger, SIGNED),
            Err(VerifyError::Signature)
        );
    }

    #[test]
    fn non_signature_auth_methods_are_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.gateway();
        let verified = verify(&ca, std::slice::from_ref(&leaf.der), &dns_id()).unwrap();
        let auth = leaf.auth_p256(SIGNED);
        // RSA signature, shared key MIC, RFC 4754 ECDSA P-256/P-384/P-521.
        for method in [1, 2, 9, 10, 11] {
            assert_eq!(
                verified.verify_auth(method, &auth, SIGNED),
                Err(VerifyError::AuthMethod(method))
            );
        }
    }

    #[test]
    fn disallowed_signature_algorithms_are_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.gateway();
        let verified = verify(&ca, std::slice::from_ref(&leaf.der), &dns_id()).unwrap();
        // sha256WithRSAEncryption and RSASSA-PSS AlgorithmIdentifiers.
        let rsa: &[u8] = &[
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
            0x00,
        ];
        let pss: &[u8] = &[
            0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
        ];
        for alg_id in [rsa, pss] {
            let auth = leaf.auth(alg_id, &ECDSA_P256_SHA256_ASN1_SIGNING, SIGNED);
            assert_eq!(
                verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &auth, SIGNED),
                Err(VerifyError::SignatureAlgorithm)
            );
        }
        // ecdsa-with-SHA384 over a P-256 key.
        let auth = leaf.auth(ALG_ECDSA_SHA384, &ECDSA_P256_SHA256_ASN1_SIGNING, SIGNED);
        assert_eq!(
            verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &auth, SIGNED),
            Err(VerifyError::SignatureAlgorithm)
        );
    }

    #[test]
    fn truncated_auth_data_is_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.gateway();
        let verified = verify(&ca, std::slice::from_ref(&leaf.der), &dns_id()).unwrap();
        let auth = leaf.auth_p256(SIGNED);
        let alg_end = 1 + ALG_ECDSA_SHA256.len();
        for cut in [0, 1, 5, alg_end] {
            assert_eq!(
                verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &auth[..cut], SIGNED),
                Err(VerifyError::MalformedAuth),
                "cut at {cut}"
            );
        }
        assert_eq!(
            verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &auth[..alg_end + 4], SIGNED),
            Err(VerifyError::Signature)
        );
    }

    #[test]
    fn missing_or_garbage_certificate_is_rejected() {
        let ca = TestCa::new("ca");
        assert_eq!(
            verify(&ca, &[], &dns_id()).unwrap_err(),
            VerifyError::NoCertificate
        );
        for garbage in [vec![0x30, 0x00], vec![0xff; 40], Vec::new()] {
            assert_eq!(
                verify(&ca, &[garbage], &dns_id()).unwrap_err(),
                VerifyError::BadCertificate
            );
        }
    }

    #[test]
    fn ca_pem_must_hold_a_certificate() {
        assert_eq!(
            GatewayTrust::from_pem("").unwrap_err(),
            VerifyError::BadCaPem
        );
        assert_eq!(
            GatewayTrust::from_pem("-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n")
                .unwrap_err(),
            VerifyError::BadCaPem
        );
        let two = format!("{}{}", TestCa::new("a").pem, TestCa::new("b").pem);
        assert_eq!(GatewayTrust::from_pem(&two).unwrap().anchors.len(), 2);
    }

    #[test]
    fn gateway_id_parses_and_matches() {
        assert_eq!(
            GatewayId::parse("192.0.2.7").unwrap(),
            GatewayId::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
        );
        assert_eq!(
            GatewayId::parse("2001:db8::7").unwrap(),
            GatewayId::Ip(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)))
        );
        for bad in ["", "*.example.com", "bad name", "a..b", "-"] {
            assert_eq!(
                GatewayId::parse(bad),
                Err(VerifyError::BadGatewayId),
                "{bad:?}"
            );
        }

        let id = dns_id();
        assert_eq!(
            id.idr(),
            Identification::new(id_type::FQDN, GATEWAY.as_bytes().to_vec())
        );
        assert!(id.matches(&Identification::new(
            id_type::FQDN,
            b"VPN.Example.COM".to_vec()
        )));
        assert!(!id.matches(&Identification::new(
            id_type::FQDN,
            b"vpn.example.co".to_vec()
        )));
        assert!(!id.matches(&Identification::new(
            id_type::RFC822_ADDR,
            GATEWAY.as_bytes().to_vec()
        )));

        let v4 = GatewayId::parse("192.0.2.7").unwrap();
        assert_eq!(
            v4.idr(),
            Identification::new(id_type::IPV4_ADDR, vec![192, 0, 2, 7])
        );
        assert!(v4.matches(&v4.idr()));
        assert!(!v4.matches(&Identification::new(id_type::FQDN, b"192.0.2.7".to_vec())));
        assert!(!v4.matches(&Identification::new(id_type::IPV4_ADDR, vec![192, 0, 2, 8])));

        let v6 = GatewayId::parse("2001:db8::7").unwrap();
        assert_eq!(v6.idr().id_type, id_type::IPV6_ADDR);
        assert_eq!(v6.idr().data.len(), 16);
        assert!(v6.matches(&v6.idr()));
        assert!(!v6.matches(&v4.idr()));
    }

    #[test]
    fn certreq_hashes_the_complete_ca_spki() {
        let key = KeyPair::generate().unwrap();
        let spki = rcgen::PublicKeyData::subject_public_key_info(&key);
        let pem = ca_params("certreq ca").self_signed(&key).unwrap().pem();
        let trust = GatewayTrust::from_pem(&pem).unwrap();
        let expected = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &spki);
        assert_eq!(trust.certreq_hashes().unwrap(), expected.as_ref());
        let mut long = Vec::new();
        der_length(300, &mut long);
        assert_eq!(long, vec![0x82, 0x01, 0x2c]);
    }
}

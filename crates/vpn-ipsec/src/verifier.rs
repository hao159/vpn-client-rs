//! Gateway authentication (RFC 7296 §2.15, RFC 7427): the gateway's certificate chain,
//! its binding to the configured gateway identity, and the AUTH signature.
//!
//! The certificate must chain to the profile CA only (never system roots), which must be
//! valid itself; when the CA file holds revocation lists, no certificate of the chain may
//! be revoked or of unknown status (see [`vpn_trust`]). The leaf must be an end entity, and an EKU extension, if present, must contain serverAuth or
//! `id-kp-ipsecIKE`. The configured identity must equal IDr and be named by the
//! certificate's subject alternative names. Exactly one CERT payload may be such a leaf;
//! other certificates are intermediates or ignored roots.
//!
//! AUTH may use the Digital Signature method (RFC 7427) or RFC 4754 ECDSA (methods 9 and
//! 10), with ECDSA P-256/SHA-256 or P-384/SHA-384, and, only with the `ike-rsa-sha1-auth` opt-in,
//! the legacy RSA method 1 (PKCS#1 v1.5 with SHA-1, see [`crate::legacy_sig`]). This
//! verifier is security-critical.

use std::net::IpAddr;
use std::sync::Arc;

use rustls_pki_types::{CertificateDer, DnsName, ServerName, UnixTime};
use vpn_trust::{CaNotValid, TrustError, TrustStore};
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage};

use crate::wire::{Identification, id_type};

/// AUTH method: Digital Signature (RFC 7427 §3).
pub(crate) const AUTH_DIGITAL_SIGNATURE: u8 = 14;
/// AUTH method: RSA Digital Signature, PKCS#1 v1.5 with SHA-1 (RFC 7296 §3.8).
/// Most CERT payloads accepted from the gateway: a leaf, intermediates and stray roots.
pub(crate) const MAX_CERTS: usize = 8;
pub(crate) const AUTH_RSA_SHA1: u8 = 1;
/// AUTH method: ECDSA with SHA-256 on P-256 (RFC 4754).
pub(crate) const AUTH_ECDSA_P256: u8 = 9;
/// AUTH method: ECDSA with SHA-384 on P-384 (RFC 4754).
pub(crate) const AUTH_ECDSA_P384: u8 = 10;
/// AUTH method: ECDSA with SHA-512 on P-521 (RFC 4754); ring has no P-521.
pub(crate) const AUTH_ECDSA_P521: u8 = 11;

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
    /// The profile CA PEM holds no certificate, or a certificate or revocation list that
    /// is unusable.
    #[error(transparent)]
    BadCa(#[from] TrustError),
    /// No profile CA certificate is valid now.
    #[error(transparent)]
    CaNotValid(#[from] CaNotValid),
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
    /// The issuer revoked a certificate of the chain.
    #[error("gateway certificate is revoked")]
    Revoked,
    /// No supplied revocation list covers a certificate of the chain.
    #[error("gateway certificate has an unknown revocation status")]
    RevocationUnknown,
    /// A needed revocation list is past its nextUpdate.
    #[error("certificate revocation list of the gateway's CA has expired")]
    CrlExpired,
    /// The end-entity certificate is a CA certificate.
    #[error("gateway certificate is a CA certificate")]
    CaUsedAsEndEntity,
    /// Any other chain failure, as reported by webpki.
    #[error("gateway certificate rejected: {0}")]
    Chain(String),
    /// The EKU extension contains neither serverAuth nor `id-kp-ipsecIKE`.
    #[error("gateway certificate extended key usage does not allow IKE")]
    Eku,
    /// IDr names neither the configured gateway nor the certificate's own subject.
    #[error("gateway IDr does not match the configured gateway")]
    IdentityMismatch,
    /// The certificate does not name the configured gateway identity.
    #[error("gateway certificate does not name the configured gateway")]
    NameMismatch,
    /// The AUTH method is not one this client verifies.
    #[error("gateway AUTH method {0} is not allowed")]
    AuthMethod(u8),
    /// The legacy RSA method needs the connection's `ike-rsa-sha1-auth` opt-in.
    #[error("gateway AUTH method 1 (RSA with SHA-1) needs the ike-rsa-sha1-auth opt-in")]
    RsaNotAllowed,
    /// More than one certificate qualifies as the gateway's leaf.
    #[error("more than one gateway certificate names the configured gateway")]
    AmbiguousLeaf,
    /// More CERT payloads than a gateway chain needs; each would be tried as the leaf.
    #[error("gateway sent {0} certificates, more than {MAX_CERTS}")]
    TooManyCertificates(usize),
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

/// What gateway certificates are checked against: the profile CA certificate(s) only, and
/// the revocation lists beside them.
#[derive(Clone, Debug)]
pub(crate) struct GatewayTrust {
    store: Arc<TrustStore>,
}

impl GatewayTrust {
    /// No trust anchor, so no certificate ever verifies: for a pre-shared key.
    pub(crate) fn none() -> Self {
        Self {
            store: Arc::default(),
        }
    }

    /// Trust anchors from every certificate in `ca_pem`, of which at least one is
    /// required, and its revocation lists.
    pub(crate) fn from_pem(ca_pem: &str) -> Result<Self, VerifyError> {
        Ok(Self {
            store: Arc::new(TrustStore::from_pem(ca_pem)?),
        })
    }

    /// CERTREQ data: the SHA-1 hash of each CA's complete SubjectPublicKeyInfo, outer
    /// SEQUENCE included (RFC 7296 §3.7), concatenated. webpki keeps only the SEQUENCE's
    /// contents, so they are wrapped again here.
    pub(crate) fn certreq_hashes(&self) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(20 * self.store.anchors().len());
        for anchor in self.store.anchors() {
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

/// Verifies the gateway's certificates at `now` and picks its leaf: exactly one CERT
/// payload must chain to `trust` (the others serving as intermediates), be an end entity
/// that passes the EKU policy, and be named `id` by its subject alternative names. `idr`
/// must name `id`, or be that certificate's own subject DN. Certificates that do not
/// qualify, such as an extra self-signed root, are ignored; when none qualifies, the
/// first certificate's failure is reported.
pub(crate) fn verify_gateway(
    trust: &GatewayTrust,
    certs: &[Vec<u8>],
    id: &GatewayId,
    idr: &Identification,
    now: UnixTime,
) -> Result<VerifiedGateway, VerifyError> {
    if certs.is_empty() {
        return Err(VerifyError::NoCertificate);
    }
    // Every certificate is tried as the leaf with the rest as intermediates, before the
    // gateway is authenticated: bound the chain builds.
    if certs.len() > MAX_CERTS {
        return Err(VerifyError::TooManyCertificates(certs.len()));
    }
    let all: Vec<CertificateDer<'_>> = certs
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let mut leaf = None;
    let mut first_error = None;
    for (i, der) in all.iter().enumerate() {
        let others: Vec<CertificateDer<'_>> = all
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, c)| c.clone())
            .collect();
        match qualify_leaf(trust, der, &others, id, idr, now) {
            Ok(()) if leaf.is_some() => return Err(VerifyError::AmbiguousLeaf),
            Ok(()) => leaf = Some(i),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    match leaf {
        Some(i) => Ok(VerifiedGateway {
            leaf: certs[i].clone(),
        }),
        None => Err(first_error.unwrap_or(VerifyError::NoCertificate)),
    }
}

/// Whether `der` is a valid gateway leaf with `intermediates`: chain, end entity, EKU,
/// IDr, then the name.
fn qualify_leaf(
    trust: &GatewayTrust,
    der: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    id: &GatewayId,
    idr: &Identification,
    now: UnixTime,
) -> Result<(), VerifyError> {
    let cert = EndEntityCert::try_from(der).map_err(|_| VerifyError::BadCertificate)?;
    trust
        .store
        .verify(
            &cert,
            webpki::ALL_VERIFICATION_ALGS,
            intermediates,
            now,
            IkeGatewayEku,
        )
        .map_err(chain_error)?;
    if !id.matches(idr) && !names_own_subject(&cert, idr) {
        return Err(VerifyError::IdentityMismatch);
    }
    cert.verify_is_valid_for_subject_name(&id.server_name()?)
        .map_err(|_| VerifyError::NameMismatch)
}

/// Whether `idr` is an `ID_DER_ASN1_DN` equal, byte for byte, to the certificate's own
/// subject. A FortiGate sends that IDr by default. It adds no identity claim: the
/// certificate must still be named by the configured `gateway_id` in its subject
/// alternative names.
fn names_own_subject(cert: &EndEntityCert<'_>, idr: &Identification) -> bool {
    if idr.id_type != id_type::DER_ASN1_DN {
        return false;
    }
    let contents = cert.subject();
    let mut name = vec![0x30];
    der_length(contents.len(), &mut name);
    name.extend_from_slice(contents);
    idr.data == name
}

fn chain_error(e: vpn_trust::VerifyError) -> VerifyError {
    let e = match e {
        vpn_trust::VerifyError::Ca(e) => return e.into(),
        vpn_trust::VerifyError::Certificate(e) => e,
    };
    match e {
        webpki::Error::CertRevoked => VerifyError::Revoked,
        webpki::Error::UnknownRevocationStatus => VerifyError::RevocationUnknown,
        webpki::Error::CrlExpired { .. } => VerifyError::CrlExpired,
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
    /// - Method 14: `data` is `L | AlgorithmIdentifier (L bytes) | signature` (RFC 7427
    ///   §3), and the signature is a DER `ECDSA-Sig-Value`.
    /// - Methods 9 and 10: `data` is the fixed-length `r ‖ s` (RFC 4754 §7).
    /// - Method 1, only when `allow_rsa_sha1`: `data` is a PKCS#1 v1.5 SHA-1 signature.
    pub(crate) fn verify_auth(
        &self,
        method: u8,
        data: &[u8],
        signed_octets: &[u8],
        allow_rsa_sha1: bool,
    ) -> Result<(), VerifyError> {
        let leaf = CertificateDer::from(self.leaf.as_slice());
        let cert = EndEntityCert::try_from(&leaf).map_err(|_| VerifyError::BadCertificate)?;
        let check = |alg: &dyn rustls_pki_types::SignatureVerificationAlgorithm, sig: &[u8]| {
            cert.verify_signature(alg, signed_octets, sig)
                .map_err(|e| match e {
                    webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
                        VerifyError::SignatureAlgorithm
                    }
                    _ => VerifyError::Signature,
                })
        };
        match method {
            AUTH_DIGITAL_SIGNATURE => {}
            AUTH_ECDSA_P256 | AUTH_ECDSA_P384 => {
                let (alg, scalar_len) = if method == AUTH_ECDSA_P256 {
                    (webpki::ring::ECDSA_P256_SHA256, 32)
                } else {
                    (webpki::ring::ECDSA_P384_SHA384, 48)
                };
                let der = crate::legacy_sig::fixed_to_der(data, scalar_len)
                    .ok_or(VerifyError::MalformedAuth)?;
                return check(alg, &der);
            }
            AUTH_RSA_SHA1 if allow_rsa_sha1 => {
                return check(&crate::legacy_sig::RSA_PKCS1_SHA1, data);
            }
            AUTH_RSA_SHA1 => return Err(VerifyError::RsaNotAllowed),
            other => return Err(VerifyError::AuthMethod(other)),
        }
        let (&len, rest) = data.split_first().ok_or(VerifyError::MalformedAuth)?;
        let len = usize::from(len);
        if rest.len() <= len {
            return Err(VerifyError::MalformedAuth);
        }
        let (alg_id, signature) = rest.split_at(len);
        // The hash is the responder's choice from our SIGNATURE_HASH_ALGORITHMS and need
        // not follow the curve: try the leaf's curve, P-256 then P-384.
        let algs = match alg_id {
            ALG_ECDSA_SHA256 => [
                webpki::ring::ECDSA_P256_SHA256,
                webpki::ring::ECDSA_P384_SHA256,
            ],
            ALG_ECDSA_SHA384 => [
                webpki::ring::ECDSA_P256_SHA384,
                webpki::ring::ECDSA_P384_SHA384,
            ],
            _ => return Err(VerifyError::SignatureAlgorithm),
        };
        match check(algs[0], signature) {
            Err(VerifyError::SignatureAlgorithm) => check(algs[1], signature),
            other => other,
        }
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
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
        ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        EcdsaSigningAlgorithm,
    };
    use rustls_pki_types::pem::PemObject;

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
        /// An organizational unit added to the subject, to lengthen it.
        unit: Option<&'a str>,
    }

    impl Default for Spec<'_> {
        fn default() -> Self {
            Self {
                sans: &[GATEWAY],
                eku: vec![ExtendedKeyUsagePurpose::ServerAuth],
                ca: false,
                alg: &rcgen::PKCS_ECDSA_P256_SHA256,
                days: 2,
                unit: None,
            }
        }
    }

    impl TestCa {
        pub(crate) fn new(cn: &str) -> Self {
            Self::valid(cn, -10, 3650)
        }

        /// A CA valid from `from` to `to` days from now.
        fn valid(cn: &str, from: i64, to: i64) -> Self {
            let key = KeyPair::generate().unwrap();
            let mut params = ca_params(cn);
            let now = time::OffsetDateTime::now_utc();
            params.not_before = now + time::Duration::days(from);
            params.not_after = now + time::Duration::days(to);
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

        /// The PEM CRL of this CA listing `revoked`, with its nextUpdate in `days` days.
        pub(crate) fn crl(&self, revoked: &[&[u8]], days: i64) -> String {
            vpn_trust::testing::crl(&self.issuer, revoked, days)
                .pem()
                .unwrap()
        }

        pub(crate) fn trust(&self) -> GatewayTrust {
            GatewayTrust::from_pem(&self.pem).unwrap()
        }

        pub(crate) fn issue(&self, spec: Spec<'_>) -> Leaf {
            let key = KeyPair::generate_for(spec.alg).unwrap();
            let sans: Vec<String> = spec.sans.iter().map(|s| (*s).to_owned()).collect();
            let mut p = CertificateParams::new(sans).unwrap();
            p.distinguished_name.push(DnType::CommonName, "gateway");
            if let Some(unit) = spec.unit {
                p.distinguished_name
                    .push(DnType::OrganizationalUnitName, unit);
            }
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

        /// A valid server certificate from this CA for `name` instead of the gateway.
        pub(crate) fn server_named(&self, name: &str) -> Leaf {
            self.issue(Spec {
                sans: &[name],
                ..Spec::default()
            })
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
            .verify_auth(
                AUTH_DIGITAL_SIGNATURE,
                &leaf.auth_p256(SIGNED),
                SIGNED,
                false,
            )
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
            .verify_auth(AUTH_DIGITAL_SIGNATURE, &auth, SIGNED, false)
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

    /// Verifies `certs` against the CA bundle `ca_pem`.
    fn verify_with(ca_pem: &str, certs: &[Vec<u8>], id: &GatewayId) -> Result<(), VerifyError> {
        let trust = GatewayTrust::from_pem(ca_pem)?;
        verify_gateway(&trust, certs, id, &id.idr(), now()).map(drop)
    }

    #[test]
    fn revocation_lists_in_the_ca_bundle_are_enforced() {
        let ca = TestCa::new("ca");
        let (leaf, other) = (ca.gateway().der, ca.gateway().der);
        let certs = [leaf.clone()];
        let with = |crl: String| verify_with(&format!("{}{crl}", ca.pem), &certs, &dns_id());
        with(ca.crl(&[&other], 5)).unwrap();
        assert_eq!(with(ca.crl(&[&leaf], 5)), Err(VerifyError::Revoked));
        assert_eq!(
            with(TestCa::new("other").crl(&[], 5)),
            Err(VerifyError::RevocationUnknown)
        );
        assert_eq!(with(ca.crl(&[], -1)), Err(VerifyError::CrlExpired));
        // The same issuer name, signed by another key.
        assert_eq!(
            with(TestCa::new("ca").crl(&[], 5)),
            Err(VerifyError::Chain("InvalidCrlSignatureForPublicKey".into()))
        );
        assert!(matches!(
            with(ca.pem.replace("CERTIFICATE", "X509 CRL")),
            Err(VerifyError::BadCa(TrustError::Crl(_)))
        ));
        // The name is still checked.
        assert_eq!(
            verify_with(
                &format!("{}{}", ca.pem, ca.crl(&[], 5)),
                &certs,
                &GatewayId::parse("other.example.com").unwrap()
            ),
            Err(VerifyError::NameMismatch)
        );
    }

    #[test]
    fn a_revoked_intermediate_is_refused() {
        let ca = TestCa::new("ca");
        let (sub, sub_der) = ca.intermediate("sub");
        let certs = [sub.gateway().der, sub_der.clone()];
        let with = |root_crl: String| {
            let bundle = format!("{}{root_crl}{}", ca.pem, sub.crl(&[], 5));
            verify_with(&bundle, &certs, &dns_id())
        };
        with(ca.crl(&[], 5)).unwrap();
        assert_eq!(with(ca.crl(&[&sub_der], 5)), Err(VerifyError::Revoked));
        assert_eq!(with(String::new()), Err(VerifyError::RevocationUnknown));
    }

    #[test]
    fn a_ca_outside_its_validity_is_refused_unless_the_bundle_has_a_valid_one() {
        let valid = TestCa::new("new");
        for (from, to) in [(-10, -1), (1, 10)] {
            let ca = TestCa::valid("old", from, to);
            let certs = [ca.gateway().der];
            let error = verify_with(&ca.pem, &certs, &dns_id()).unwrap_err();
            assert_eq!(error, VerifyError::CaNotValid(CaNotValid));
            assert!(error.to_string().contains("CA certificate has expired"));
            let bundle = format!("{}{}", ca.pem, valid.pem);
            verify_with(&bundle, &[valid.gateway().der], &dns_id()).unwrap();
            assert_eq!(
                verify_with(&bundle, &certs, &dns_id()),
                Err(VerifyError::UnknownIssuer)
            );
        }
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
                .verify_auth(
                    AUTH_DIGITAL_SIGNATURE,
                    &leaf.auth_p256(SIGNED),
                    SIGNED,
                    false,
                )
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

    /// The DER Name of a certificate's subject, as an `ID_DER_ASN1_DN` IDr carries it.
    fn subject_idr(der: &[u8]) -> Identification {
        let der = CertificateDer::from(der);
        let cert = EndEntityCert::try_from(&der).unwrap();
        let mut name = vec![0x30];
        der_length(cert.subject().len(), &mut name);
        name.extend_from_slice(cert.subject());
        Identification::new(id_type::DER_ASN1_DN, name)
    }

    #[test]
    fn a_dn_idr_must_be_the_leaf_subject_and_the_san_must_name_the_gateway() {
        let ca = TestCa::new("ca");
        let leaf = ca.gateway();
        let impostor = ca.issue(Spec {
            sans: &["other.example.com"],
            ..Spec::default()
        });
        let trust = ca.trust();
        let id = dns_id();
        verify_gateway(
            &trust,
            std::slice::from_ref(&leaf.der),
            &id,
            &subject_idr(&leaf.der),
            now(),
        )
        .unwrap();
        // The impostor's own DN passes the IDr check, not the name check.
        assert_eq!(
            verify_gateway(
                &trust,
                std::slice::from_ref(&impostor.der),
                &id,
                &subject_idr(&impostor.der),
                now()
            )
            .unwrap_err(),
            VerifyError::NameMismatch
        );
        // A subject of 128 bytes or more takes the long DER length form.
        let long = ca.issue(Spec {
            unit: Some(&"remote access gateways ".repeat(6)),
            ..Spec::default()
        });
        let long_idr = subject_idr(&long.der);
        assert_eq!(long_idr.data[1], 0x81);
        verify_gateway(
            &trust,
            std::slice::from_ref(&long.der),
            &id,
            &long_idr,
            now(),
        )
        .unwrap();
        // The CA's DN is not the leaf's subject.
        let ca_der = CertificateDer::pem_slice_iter(ca.pem.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .to_vec();
        let ca_name = subject_idr(&ca_der);
        assert_eq!(
            verify_gateway(
                &trust,
                std::slice::from_ref(&leaf.der),
                &id,
                &ca_name,
                now()
            )
            .unwrap_err(),
            VerifyError::IdentityMismatch
        );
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
            verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &auth, SIGNED, false),
            Err(VerifyError::Signature)
        );
        let other = leaf.auth_p256(b"other octets");
        assert_eq!(
            verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &other, SIGNED, false),
            Err(VerifyError::Signature)
        );
        // A valid signature by a different key from the same CA.
        let stranger = ca.gateway().auth_p256(SIGNED);
        assert_eq!(
            verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &stranger, SIGNED, false),
            Err(VerifyError::Signature)
        );
    }

    #[test]
    fn auth_methods_outside_the_envelope_are_rejected() {
        let ca = TestCa::new("ca");
        let leaf = ca.gateway();
        let verified = verify(&ca, std::slice::from_ref(&leaf.der), &dns_id()).unwrap();
        let auth = leaf.auth_p256(SIGNED);
        // Shared key MIC (the PSK method) and RFC 4754 ECDSA P-521.
        for method in [2, 11, 0, 255] {
            assert_eq!(
                verified.verify_auth(method, &auth, SIGNED, true),
                Err(VerifyError::AuthMethod(method))
            );
        }
        // RSA with SHA-1 only with its opt-in.
        assert_eq!(
            verified.verify_auth(AUTH_RSA_SHA1, &auth, SIGNED, false),
            Err(VerifyError::RsaNotAllowed)
        );
        // RFC 7427 data is not a fixed-length RFC 4754 signature.
        for method in [AUTH_ECDSA_P256, AUTH_ECDSA_P384] {
            assert_eq!(
                verified.verify_auth(method, &auth, SIGNED, false),
                Err(VerifyError::MalformedAuth)
            );
        }
    }

    fn fixed_signature(leaf: &Leaf, alg: &'static EcdsaSigningAlgorithm, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(alg, &leaf.key.serialize_der(), &rng).unwrap();
        pair.sign(&rng, msg).unwrap().as_ref().to_vec()
    }

    #[test]
    fn rfc4754_ecdsa_verifies_and_enforces_the_curve() {
        let ca = TestCa::new("ca");
        let p256 = ca.gateway();
        let p384 = ca.issue(Spec {
            alg: &rcgen::PKCS_ECDSA_P384_SHA384,
            ..Spec::default()
        });
        let v256 = verify(&ca, std::slice::from_ref(&p256.der), &dns_id()).unwrap();
        let v384 = verify(&ca, std::slice::from_ref(&p384.der), &dns_id()).unwrap();
        let sig256 = fixed_signature(&p256, &ECDSA_P256_SHA256_FIXED_SIGNING, SIGNED);
        let sig384 = fixed_signature(&p384, &ECDSA_P384_SHA384_FIXED_SIGNING, SIGNED);
        assert_eq!(sig256.len(), 64);
        assert_eq!(sig384.len(), 96);
        v256.verify_auth(AUTH_ECDSA_P256, &sig256, SIGNED, false)
            .unwrap();
        v384.verify_auth(AUTH_ECDSA_P384, &sig384, SIGNED, false)
            .unwrap();
        // Method 9 names P-256; a P-384 key cannot satisfy it, whatever the length.
        assert_eq!(
            v384.verify_auth(AUTH_ECDSA_P256, &sig384[..64], SIGNED, false),
            Err(VerifyError::SignatureAlgorithm)
        );
        assert_eq!(
            v256.verify_auth(
                AUTH_ECDSA_P384,
                &[sig256.clone(), vec![1; 32]].concat(),
                SIGNED,
                false
            ),
            Err(VerifyError::SignatureAlgorithm)
        );
        let mut forged = sig256.clone();
        forged[63] ^= 1;
        assert_eq!(
            v256.verify_auth(AUTH_ECDSA_P256, &forged, SIGNED, false),
            Err(VerifyError::Signature)
        );
        assert_eq!(
            v256.verify_auth(AUTH_ECDSA_P256, &sig256, b"other octets", false),
            Err(VerifyError::Signature)
        );
    }

    /// An independent known answer made with OpenSSL 3.5 (`openssl dgst -sha1 -sign`
    /// over [`SIGNED`]): an ECDSA root and intermediate and two RSA gateway leaves for
    /// [`GATEWAY`], valid for 100 years. The private keys were discarded.
    mod legacy_rsa {
        pub(super) const CA_PEM: &str = include_str!("../tests/fixtures/legacy-rsa/ca.pem");
        pub(super) const INTERMEDIATE: &[u8] =
            include_bytes!("../tests/fixtures/legacy-rsa/intermediate.der");
        pub(super) const LEAF_2048: &[u8] =
            include_bytes!("../tests/fixtures/legacy-rsa/leaf-2048.der");
        pub(super) const SIG_2048: &[u8] =
            include_bytes!("../tests/fixtures/legacy-rsa/leaf-2048-sha1.sig");
        pub(super) const LEAF_1024: &[u8] =
            include_bytes!("../tests/fixtures/legacy-rsa/leaf-1024.der");
        pub(super) const SIG_1024: &[u8] =
            include_bytes!("../tests/fixtures/legacy-rsa/leaf-1024-sha1.sig");
    }

    #[test]
    fn legacy_rsa_auth_needs_its_opt_in_and_a_2048_bit_key() {
        let trust = GatewayTrust::from_pem(legacy_rsa::CA_PEM).unwrap();
        let id = dns_id();
        let chain = |leaf: &[u8]| {
            verify_gateway(
                &trust,
                &[leaf.to_vec(), legacy_rsa::INTERMEDIATE.to_vec()],
                &id,
                &id.idr(),
                now(),
            )
            .unwrap()
        };
        let v2048 = chain(legacy_rsa::LEAF_2048);
        v2048
            .verify_auth(AUTH_RSA_SHA1, legacy_rsa::SIG_2048, SIGNED, true)
            .unwrap();
        assert_eq!(
            v2048.verify_auth(AUTH_RSA_SHA1, legacy_rsa::SIG_2048, SIGNED, false),
            Err(VerifyError::RsaNotAllowed)
        );
        let mut forged = legacy_rsa::SIG_2048.to_vec();
        forged[100] ^= 1;
        assert_eq!(
            v2048.verify_auth(AUTH_RSA_SHA1, &forged, SIGNED, true),
            Err(VerifyError::Signature)
        );
        // An RSA key cannot satisfy an ECDSA method.
        assert_eq!(
            v2048.verify_auth(AUTH_ECDSA_P256, &[1u8; 64], SIGNED, true),
            Err(VerifyError::SignatureAlgorithm)
        );
        // The chain is fine, but ring refuses SHA-1 RSA keys under 2048 bits.
        let v1024 = chain(legacy_rsa::LEAF_1024);
        assert_eq!(
            v1024.verify_auth(AUTH_RSA_SHA1, legacy_rsa::SIG_1024, SIGNED, true),
            Err(VerifyError::Signature)
        );
    }

    /// The 1024-bit fixture signature is genuine: an algorithm that allows 1024-bit keys
    /// accepts it, so the refusal above comes from the 2048-bit minimum alone.
    #[test]
    fn the_1024_bit_signature_is_valid_and_only_its_key_size_is_refused() {
        #[derive(Debug)]
        struct RsaSha1Allowing1024;
        impl rustls_pki_types::SignatureVerificationAlgorithm for RsaSha1Allowing1024 {
            fn verify_signature(
                &self,
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), rustls_pki_types::InvalidSignature> {
                ring::signature::UnparsedPublicKey::new(
                    &ring::signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
                    public_key,
                )
                .verify(message, signature)
                .map_err(|_| rustls_pki_types::InvalidSignature)
            }
            fn public_key_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
                crate::legacy_sig::RSA_PKCS1_SHA1.public_key_alg_id()
            }
            fn signature_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
                crate::legacy_sig::RSA_PKCS1_SHA1.signature_alg_id()
            }
        }

        let der = rustls_pki_types::CertificateDer::from(legacy_rsa::LEAF_1024);
        let cert = EndEntityCert::try_from(&der).expect("leaf parses");
        cert.verify_signature(&RsaSha1Allowing1024, SIGNED, legacy_rsa::SIG_1024)
            .expect("the fixture is a valid 1024-bit signature over SIGNED");
        assert!(
            cert.verify_signature(
                &crate::legacy_sig::RSA_PKCS1_SHA1,
                SIGNED,
                legacy_rsa::SIG_1024
            )
            .is_err()
        );
    }

    #[test]
    fn the_leaf_is_the_one_certificate_naming_the_gateway() {
        let ca = TestCa::new("ca");
        let (sub, sub_der) = ca.intermediate("sub");
        let leaf = sub.gateway();
        let stranger = TestCa::new("stranger");
        let stranger_root = CertificateDer::pem_slice_iter(stranger.pem.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .to_vec();
        let own_root = CertificateDer::pem_slice_iter(ca.pem.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .to_vec();
        // Extra self-signed roots, in any order, are ignored.
        for certs in [
            vec![leaf.der.clone(), sub_der.clone(), stranger_root.clone()],
            vec![stranger_root.clone(), sub_der.clone(), leaf.der.clone()],
            vec![own_root.clone(), leaf.der.clone(), sub_der.clone()],
        ] {
            let v = verify(&ca, &certs, &dns_id()).unwrap();
            v.verify_auth(
                AUTH_DIGITAL_SIGNATURE,
                &leaf.auth_p256(SIGNED),
                SIGNED,
                false,
            )
            .unwrap();
        }
        // Two certificates that both qualify are refused.
        let twin = sub.gateway();
        assert_eq!(
            verify(
                &ca,
                &[leaf.der.clone(), sub_der.clone(), twin.der],
                &dns_id()
            )
            .unwrap_err(),
            VerifyError::AmbiguousLeaf
        );
        // One that names another gateway does not qualify, and none is left.
        let other = sub.issue(Spec {
            sans: &["other.example.com"],
            ..Spec::default()
        });
        assert_eq!(
            verify(&ca, &[other.der, sub_der], &dns_id()).unwrap_err(),
            VerifyError::NameMismatch
        );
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
                verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &auth, SIGNED, false),
                Err(VerifyError::SignatureAlgorithm)
            );
        }
        // ecdsa-with-SHA384 is accepted over a P-256 key (a FortiGate signs that way), so
        // a SHA-256 signature labelled SHA-384 fails as a signature.
        let auth = leaf.auth(ALG_ECDSA_SHA384, &ECDSA_P256_SHA256_ASN1_SIGNING, SIGNED);
        assert_eq!(
            verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &auth, SIGNED, false),
            Err(VerifyError::Signature)
        );
        // ecdsa-with-SHA512, which ring cannot verify and the client does not offer.
        let sha512: &[u8] = &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04,
        ];
        let auth = leaf.auth(sha512, &ECDSA_P256_SHA256_ASN1_SIGNING, SIGNED);
        assert_eq!(
            verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &auth, SIGNED, false),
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
                verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &auth[..cut], SIGNED, false),
                Err(VerifyError::MalformedAuth),
                "cut at {cut}"
            );
        }
        assert_eq!(
            verified.verify_auth(AUTH_DIGITAL_SIGNATURE, &auth[..alg_end + 4], SIGNED, false),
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
            VerifyError::BadCa(TrustError::NoCertificate)
        );
        assert_eq!(
            GatewayTrust::from_pem("-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n")
                .unwrap_err(),
            VerifyError::BadCa(TrustError::Pem)
        );
        let two = format!("{}{}", TestCa::new("a").pem, TestCa::new("b").pem);
        assert_eq!(
            GatewayTrust::from_pem(&two).unwrap().store.anchors().len(),
            2
        );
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

    #[test]
    fn too_many_certificates_are_refused_before_any_chain_is_built() {
        let ca = TestCa::new("ca");
        let leaf = ca.gateway();
        let certs = vec![leaf.der.clone(); MAX_CERTS + 1];
        assert_eq!(
            verify(&ca, &certs, &dns_id()).unwrap_err(),
            VerifyError::TooManyCertificates(MAX_CERTS + 1)
        );
    }

    /// Gateway authentication captured from a FortiGate-VM (FortiOS 7.4.14) by
    /// `scripts/interop/m4-capture.sh`: what a stock strongSwan initiator received and
    /// verified. Throwaway certificates, valid for three days from the capture.
    mod fortigate {
        use crate::testing::GatewayCapture;

        pub(super) const CA_ECDSA: &str =
            include_str!("../tests/fixtures/fortigate-7.4/ca-ecdsa.pem");
        pub(super) const CA_RSA: &str = include_str!("../tests/fixtures/fortigate-7.4/ca-rsa.pem");

        pub(super) fn capture(name: &str) -> GatewayCapture {
            let text = match name {
                "ecdsa-method9" => {
                    include_str!("../tests/fixtures/fortigate-7.4/ecdsa-method9.txt")
                }
                "ecdsa-method14" => {
                    include_str!("../tests/fixtures/fortigate-7.4/ecdsa-method14.txt")
                }
                "ecdsa-method14-sha512" => {
                    include_str!("../tests/fixtures/fortigate-7.4/ecdsa-method14-sha512.txt")
                }
                "rsa-method1" => include_str!("../tests/fixtures/fortigate-7.4/rsa-method1.txt"),
                "rsa-method14" => include_str!("../tests/fixtures/fortigate-7.4/rsa-method14.txt"),
                "ecdsa-dn-idr" => include_str!("../tests/fixtures/fortigate-7.4/ecdsa-dn-idr.txt"),
                "rsa4096-nofrag" => {
                    include_str!("../tests/fixtures/fortigate-7.4/rsa4096-nofrag.txt")
                }
                other => panic!("no capture {other}"),
            };
            GatewayCapture::parse(text).expect("committed capture matches the schema")
        }
    }

    /// Verifies a capture's chain at its capture time, with its own IDr.
    fn verify_capture(c: &GatewayCapture, ca_pem: &str) -> Result<VerifiedGateway, VerifyError> {
        let trust = GatewayTrust::from_pem(ca_pem).unwrap();
        let id = GatewayId::parse(&c.gateway_id).unwrap();
        let idr = Identification::new(c.idr_type, c.idr.clone());
        verify_gateway(
            &trust,
            &c.certs,
            &id,
            &idr,
            UnixTime::since_unix_epoch(Duration::from_secs(c.captured_at)),
        )
    }

    use crate::testing::GatewayCapture;

    #[test]
    fn a_fortigate_ecdsa_gateway_verifies_with_classic_and_digital_signature_auth() {
        // Under RFC 7427 the P-256 key signs with SHA-384, the first hash of FortiGate's
        // default list that the client offers.
        let alg_id = |c: &GatewayCapture| c.auth_data[1..=usize::from(c.auth_data[0])].to_vec();
        assert_eq!(
            alg_id(&fortigate::capture("ecdsa-method14")),
            ALG_ECDSA_SHA384
        );
        for (name, method) in [
            ("ecdsa-method9", AUTH_ECDSA_P256),
            ("ecdsa-method14", AUTH_DIGITAL_SIGNATURE),
        ] {
            let c = fortigate::capture(name);
            assert_eq!(c.auth_method, method, "{name}");
            assert_eq!(c.idr_type, id_type::FQDN, "{name}");
            // FortiGate sends the leaf, then the issuing root it holds.
            assert_eq!(c.certs.len(), 2, "{name}");
            let v = verify_capture(&c, fortigate::CA_ECDSA).unwrap();
            for allowed in [false, true] {
                v.verify_auth(c.auth_method, &c.auth_data, &c.octets, allowed)
                    .unwrap_or_else(|e| panic!("{name} (RSA-SHA1 {allowed}): {e:?}"));
            }
            let mut forged = c.octets.clone();
            forged[0] ^= 1;
            assert_eq!(
                v.verify_auth(c.auth_method, &c.auth_data, &forged, false),
                Err(VerifyError::Signature),
                "{name}"
            );
        }
    }

    #[test]
    fn a_fortigate_rsa_gateway_signs_with_sha1_and_needs_the_opt_in() {
        // RSA-2048, and RSA-4096, whose first IKE_AUTH response exceeds 1280 bytes.
        for (name, bytes) in [("rsa-method1", 1200..1280), ("rsa4096-nofrag", 1700..1800)] {
            let c = fortigate::capture(name);
            assert_eq!(c.auth_method, AUTH_RSA_SHA1);
            assert_eq!(c.certs.len(), 1, "FortiGate sends only the RSA leaf");
            assert!(
                bytes.contains(&c.auth_response_bytes),
                "{name}: {}",
                c.auth_response_bytes
            );
            let v = verify_capture(&c, fortigate::CA_RSA).unwrap();
            v.verify_auth(c.auth_method, &c.auth_data, &c.octets, true)
                .unwrap();
            assert_eq!(
                v.verify_auth(c.auth_method, &c.auth_data, &c.octets, false),
                Err(VerifyError::RsaNotAllowed)
            );
        }
    }

    #[test]
    fn a_fortigate_ecdsa_signature_with_sha512_is_refused() {
        // What FortiGate sends to a client that lists SHA-512, as this one no longer does.
        let c = fortigate::capture("ecdsa-method14-sha512");
        let v = verify_capture(&c, fortigate::CA_ECDSA).unwrap();
        assert_eq!(
            v.verify_auth(c.auth_method, &c.auth_data, &c.octets, true),
            Err(VerifyError::SignatureAlgorithm)
        );
    }

    #[test]
    fn a_fortigate_rsa_gateway_with_digital_signature_auth_is_refused() {
        // RFC 7427 with an RSA key signs PKCS#1 v1.5 with SHA-2, which the verifier
        // does not accept under method 14.
        let c = fortigate::capture("rsa-method14");
        assert_eq!(c.auth_method, AUTH_DIGITAL_SIGNATURE);
        let v = verify_capture(&c, fortigate::CA_RSA).unwrap();
        for allowed in [false, true] {
            assert_eq!(
                v.verify_auth(c.auth_method, &c.auth_data, &c.octets, allowed),
                Err(VerifyError::SignatureAlgorithm)
            );
        }
    }

    #[test]
    fn a_fortigate_default_identity_the_certificate_subject_dn_is_accepted() {
        let c = fortigate::capture("ecdsa-dn-idr");
        assert_eq!(c.idr_type, id_type::DER_ASN1_DN);
        let subject = EndEntityCert::try_from(&CertificateDer::from(c.certs[0].as_slice()))
            .map(|cert| cert.subject().to_vec())
            .unwrap();
        // IDr carries the DER Name, tag and length included; webpki's subject is its contents.
        assert_eq!(&c.idr[2..], subject.as_slice());
        // The DN IDr is accepted because it is the leaf's own subject, and the leaf's
        // subject alternative name is the configured gateway.
        let v = verify_capture(&c, fortigate::CA_ECDSA).unwrap();
        v.verify_auth(c.auth_method, &c.auth_data, &c.octets, false)
            .unwrap();
        // Any other DN is refused.
        let mut other = c.idr.clone();
        *other.last_mut().unwrap() ^= 1;
        let trust = GatewayTrust::from_pem(fortigate::CA_ECDSA).unwrap();
        assert_eq!(
            verify_gateway(
                &trust,
                &c.certs,
                &GatewayId::parse(&c.gateway_id).unwrap(),
                &Identification::new(id_type::DER_ASN1_DN, other),
                UnixTime::since_unix_epoch(Duration::from_secs(c.captured_at)),
            )
            .unwrap_err(),
            VerifyError::IdentityMismatch
        );
    }
}

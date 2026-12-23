//! Which CA certificates and certificate revocation lists (CRLs) a peer certificate is
//! checked against. Internal to the workspace.
//!
//! webpki trust anchors carry no validity period, so a [`TrustStore`] remembers it and
//! offers webpki only the anchors that are valid when a certificate is verified. When the
//! caller supplied at least one CRL, every certificate below the anchor needs a current
//! CRL of its issuer: revoked, no matching CRL and a CRL past its nextUpdate all refuse
//! the certificate. Nothing is ever fetched. Chain, extended key usage, signature and
//! name checks stay with webpki and rustls. This crate is security-critical.

use std::fmt;
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::{PemObject, SectionKind};
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, ServerName, SignatureVerificationAlgorithm,
    TrustAnchor, UnixTime,
};
use rustls::{CertificateError, DigitallySignedStruct, OtherError, RootCertStore, SignatureScheme};
use webpki::{
    CertRevocationList, EndEntityCert, ExpirationPolicy, ExtendedKeyUsageValidator,
    OwnedCertRevocationList, RevocationCheckDepth, RevocationOptionsBuilder, UnknownStatusPolicy,
};

mod der;
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;

/// How a PEM block starts, up to its label.
/// Without its other dashes, so that a damaged marker counts as one too.
const PEM_BEGIN: &str = "-BEGIN ";

/// Whether a PEM block with this upper-case label holds no revocation list. Such blocks
/// stand beside certificates in files that other programs share.
fn holds_no_list(label: &str) -> bool {
    label.ends_with("CERTIFICATE")
        || label.ends_with("CERTIFICATE REQUEST")
        || label.ends_with("PARAMETERS")
        || label.contains("KEY")
}

/// Whether `pem` has text outside complete PEM blocks that may be a part of one: Base64, the
/// label of a revocation list, or data in another encoding. PEM readers skip a block whose
/// marker is damaged as if it were a comment, so a list could go missing without a word.
pub fn has_stray_pem(pem: &[u8]) -> bool {
    let mut inside = false;
    for line in pem.split(|b| matches!(b, b'\r' | b'\n')) {
        let line = line.trim_ascii();
        if inside {
            inside = !line.starts_with(b"-----END ");
        } else if line.starts_with(b"-----BEGIN ") {
            inside = true;
        } else if is_stray(line) {
            return true;
        }
    }
    inside
}

/// Whether a comment line of a PEM file looks like a part of a block.
fn is_stray(line: &[u8]) -> bool {
    let line = line.to_ascii_uppercase();
    let has = |text: &[u8]| line.windows(text.len()).any(|w| w == text);
    // DER and UTF-16 hold bytes that no text does.
    line.iter().any(|&b| b < b' ' && !matches!(b, b'\t' | 0x0c))
        || has(b"X509 CRL")
        || (has(b"BEGIN") && has(b"X509") && has(b"CRL"))
        || line.split(u8::is_ascii_whitespace).any(|word| {
            let data = word.iter().position(|&b| b == b'=').unwrap_or(word.len());
            let (data, padding) = word.split_at(data);
            // Fingerprints are hexadecimal, and may be as long.
            data.len() >= 32
                && padding.len() <= 2
                && padding.iter().all(|&b| b == b'=')
                && data
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
                && !data.iter().all(u8::is_ascii_hexdigit)
        })
}

/// Whether a block that is ignored for its label holds a revocation list all the same.
/// `block` starts with the label and may run into the next block.
fn mislabelled_list(block: &str) -> bool {
    let Some((_, body)) = block.split_once("-----") else {
        return false;
    };
    let body = body.split("-----END ").next().unwrap_or_default();
    let list = format!("-----BEGIN X509 CRL-----{body}-----END X509 CRL-----\n");
    CertificateRevocationListDer::from_pem_slice(list.as_bytes()).is_ok_and(|der| {
        match OwnedCertRevocationList::from_der(&der) {
            Ok(_) => true,
            // A certificate request has a version number of its own.
            Err(webpki::Error::UnsupportedCrlVersion) => !der::is_request(&der),
            Err(_) => false,
        }
    })
}

/// How many blocks of `pem` are, or may be, revocation lists, by their labels. `None` if
/// there may be one that a PEM reader does not see.
pub fn supplied_lists(pem: &str) -> Option<usize> {
    let mut supplied = 0;
    for (at, _) in pem.to_ascii_uppercase().match_indices(PEM_BEGIN) {
        let block = &pem[at + PEM_BEGIN.len()..];
        let label = block.split(['-', '\r', '\n']).next().unwrap_or_default();
        if !holds_no_list(label.to_ascii_uppercase().trim()) {
            supplied += 1;
        } else if label != "CERTIFICATE" && mislabelled_list(block) {
            return None;
        }
    }
    (!has_stray_pem(pem.as_bytes())).then_some(supplied)
}

/// Why CA certificates or CRLs cannot be used. A configuration error.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TrustError {
    /// The PEM text is malformed.
    #[error("invalid PEM certificate or certificate revocation list")]
    Pem,
    /// There is no CA certificate.
    #[error("no certificate")]
    NoCertificate,
    /// A CA certificate cannot be used as a trust anchor.
    #[error("certificate unusable: {0}")]
    Certificate(webpki::Error),
    /// A CRL cannot be used.
    #[error("certificate revocation list unusable: {0}")]
    Crl(webpki::Error),
    /// A list beside a CA certificate revokes it. As a trust anchor it would be accepted
    /// all the same, so it must leave the configuration.
    #[error("a certificate revocation list revokes one of the CA certificates")]
    RevokedCa,
}

/// No configured CA certificate is valid now.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CaNotValid;

impl fmt::Display for CaNotValid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the CA certificate has expired or is not valid yet")
    }
}

// rustls formats a wrapped error with `Debug` only, so both must explain it.
impl fmt::Debug for CaNotValid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for CaNotValid {}

impl From<CaNotValid> for rustls::Error {
    fn from(e: CaNotValid) -> Self {
        CertificateError::Other(OtherError(Arc::new(e))).into()
    }
}

/// Why [`TrustStore::verify`] refused a certificate.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// No configured CA certificate is valid now.
    #[error(transparent)]
    Ca(#[from] CaNotValid),
    /// webpki refused the chain, a validity period, the key usage or the revocation status.
    #[error("{0}")]
    Certificate(webpki::Error),
}

struct Anchor {
    anchor: TrustAnchor<'static>,
    not_before: UnixTime,
    not_after: UnixTime,
}

/// CA certificates and the CRLs to enforce below them. The [`Default`] store trusts
/// nothing.
#[derive(Default)]
pub struct TrustStore {
    anchors: Vec<Anchor>,
    /// Newest first: webpki consults only the first list that covers a certificate, and an
    /// older one could still omit a revocation. For webpki and, as DER, for rustls.
    crls: Vec<(
        CertRevocationList<'static>,
        CertificateRevocationListDer<'static>,
    )>,
}

impl fmt::Debug for TrustStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustStore")
            .field("anchors", &self.anchors.len())
            .field("crls", &self.crls.len())
            .finish()
    }
}

impl TrustStore {
    /// Every `CERTIFICATE` and `X509 CRL` block of `pem`, in any order; at least one
    /// certificate is required. Keys, parameters and certificates of another form are
    /// ignored; any other block is refused, because it may be a list.
    pub fn from_pem(pem: &str) -> Result<Self, TrustError> {
        let (mut certs, mut crls) = (Vec::new(), Vec::new());
        for section in <(SectionKind, Vec<u8>)>::pem_slice_iter(pem.as_bytes()) {
            match section.map_err(|_| TrustError::Pem)? {
                (SectionKind::Certificate, der) => certs.push(der),
                (SectionKind::Crl, der) => crls.push(der),
                _ => {}
            }
        }
        // The PEM reader skips a block it does not recognize as one, for example an
        // indented one, and one with another label. A list the caller supplied must not go
        // missing that way.
        if supplied_lists(pem) != Some(crls.len()) {
            return Err(TrustError::Pem);
        }
        Self::new(certs.iter().map(Vec::as_slice), crls)
    }

    /// One DER CA certificate, followed by any number of DER CRLs, as [`append_crls`]
    /// joins them.
    pub fn from_der(ca: &[u8]) -> Result<Self, TrustError> {
        let bad = TrustError::Certificate(webpki::Error::BadDer);
        let (cert, mut rest) = der::split_sequence(ca).ok_or(bad)?;
        let mut crls = Vec::new();
        while !rest.is_empty() {
            let (crl, more) =
                der::split_sequence(rest).ok_or(TrustError::Crl(webpki::Error::BadDer))?;
            crls.push(crl.to_vec());
            rest = more;
        }
        Self::new([cert], crls)
    }

    fn new<'a>(
        certs: impl IntoIterator<Item = &'a [u8]>,
        crls: Vec<Vec<u8>>,
    ) -> Result<Self, TrustError> {
        let certs: Vec<_> = certs.into_iter().collect();
        let anchors = certs
            .iter()
            .copied()
            .map(|der| {
                let cert = CertificateDer::from(der);
                let anchor = webpki::anchor_from_trusted_cert(&cert)
                    .map_err(TrustError::Certificate)?
                    .to_owned();
                let (not_before, not_after) =
                    der::validity(der).ok_or(TrustError::Certificate(webpki::Error::BadDerTime))?;
                Ok(Anchor {
                    anchor,
                    not_before,
                    not_after,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if anchors.is_empty() {
            return Err(TrustError::NoCertificate);
        }
        let mut dated = crls
            .into_iter()
            .map(|der| {
                let crl = parse_crl(&der)?;
                let issued =
                    der::this_update(&der).ok_or(TrustError::Crl(webpki::Error::BadDerTime))?;
                Ok((issued, (crl.into(), der.into())))
            })
            .collect::<Result<Vec<_>, _>>()?;
        dated.sort_by_key(|(issued, _)| std::cmp::Reverse(issued.as_secs()));
        let store = Self {
            anchors,
            crls: dated.into_iter().map(|(_, crl)| crl).collect(),
        };
        for cert in certs {
            match store.check_listed(cert) {
                Ok(()) => {}
                Err(webpki::Error::CertRevoked) => return Err(TrustError::RevokedCa),
                Err(e) => return Err(TrustError::Crl(e)),
            }
        }
        Ok(store)
    }

    /// Refuses the DER certificate `cert` if any list of its issuer names it. webpki
    /// consults one list for each certificate: with partitioned lists that can be one
    /// whose scope leaves the certificate out.
    fn check_listed(&self, cert: &[u8]) -> Result<(), webpki::Error> {
        let (issuer, serial) = der::issuer_and_serial(cert).ok_or(webpki::Error::BadDer)?;
        for (crl, _) in self.crls.iter().filter(|(crl, _)| crl.issuer() == issuer) {
            if crl.find_serial(serial)?.is_some() {
                return Err(webpki::Error::CertRevoked);
            }
        }
        Ok(())
    }

    /// [`Self::check_listed`] for a leaf that webpki accepted, and for every certificate
    /// sent with it, whether the accepted chain used it or not.
    fn check_all_listed(
        &self,
        leaf: &[u8],
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), webpki::Error> {
        if self.crls.is_empty() {
            return Ok(());
        }
        self.check_listed(leaf)?;
        intermediates.iter().try_for_each(|c| self.check_listed(c))
    }

    /// Every trust anchor, valid now or not.
    pub fn anchors(&self) -> impl ExactSizeIterator<Item = &TrustAnchor<'static>> {
        self.anchors.iter().map(|a| &a.anchor)
    }

    /// The anchors valid at `now`; an error if there are anchors but none is valid.
    fn valid_anchors(&self, now: UnixTime) -> Result<Vec<TrustAnchor<'static>>, CaNotValid> {
        let valid: Vec<_> = self
            .anchors
            .iter()
            .filter(|a| a.not_before <= now && now <= a.not_after)
            .map(|a| a.anchor.clone())
            .collect();
        if valid.is_empty() && !self.anchors.is_empty() {
            return Err(CaNotValid);
        }
        Ok(valid)
    }

    /// Whether any CA certificate is valid at `now`, for a caller that wants to say so
    /// before it connects. Verification checks it again.
    pub fn check_validity(&self, now: UnixTime) -> Result<(), CaNotValid> {
        self.valid_anchors(now).map(drop)
    }

    /// Verifies `cert` at `now`: a chain to a CA certificate valid at that time, `usage`,
    /// and, with CRLs, the revocation status of every certificate in the chain. Names are
    /// left to the caller.
    pub fn verify(
        &self,
        cert: &CertificateDer<'_>,
        algorithms: &[&dyn SignatureVerificationAlgorithm],
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
        usage: impl ExtendedKeyUsageValidator,
    ) -> Result<(), VerifyError> {
        let anchors = self.valid_anchors(now)?;
        let crls: Vec<_> = self.crls.iter().map(|(crl, _)| crl).collect();
        // The builder fails only without a CRL, and then nothing is checked.
        let revocation = RevocationOptionsBuilder::new(&crls).ok().map(|options| {
            options
                .with_depth(RevocationCheckDepth::Chain)
                .with_status_policy(UnknownStatusPolicy::Deny)
                .with_expiration_policy(ExpirationPolicy::Enforce)
                .build()
        });
        EndEntityCert::try_from(cert)
            .and_then(|parsed| {
                parsed
                    .verify_for_usage(
                        algorithms,
                        &anchors,
                        intermediates,
                        now,
                        usage,
                        revocation,
                        None,
                    )
                    .map(drop)
            })
            .and_then(|()| self.check_all_listed(cert, intermediates))
            .map_err(VerifyError::Certificate)
    }
}

fn parse_crl(der: &[u8]) -> Result<OwnedCertRevocationList, TrustError> {
    OwnedCertRevocationList::from_der(der).map_err(TrustError::Crl)
}

/// `ca`, a DER CA certificate that CRLs may already follow, with `crls` appended, in the
/// form [`TrustStore::from_der`] reads. Fails if any part is unusable, so an empty or
/// truncated list cannot go unnoticed.
pub fn append_crls(
    ca: &[u8],
    crls: impl IntoIterator<Item = impl AsRef<[u8]>>,
) -> Result<Vec<u8>, TrustError> {
    let mut joined = ca.to_vec();
    for crl in crls {
        parse_crl(crl.as_ref())?;
        joined.extend_from_slice(crl.as_ref());
    }
    TrustStore::from_der(&joined)?;
    Ok(joined)
}

/// rustls' own server certificate verifier over the CA certificates valid at each
/// handshake and the store's CRLs.
#[derive(Debug)]
struct ServerVerifier {
    store: Arc<TrustStore>,
    provider: Arc<CryptoProvider>,
}

/// A verifier for `ClientConfig` that checks chain, serverAuth usage (when the certificate
/// has the extension), server name and, with CRLs, revocation against `store`.
pub fn server_verifier(
    store: Arc<TrustStore>,
    provider: Arc<CryptoProvider>,
) -> Arc<dyn ServerCertVerifier> {
    Arc::new(ServerVerifier { store, provider })
}

/// rustls reports a CRL with a bad signature or issuer as an error of its own kind. It is
/// a refusal of the certificate like any other, and the engines treat only certificate
/// errors as final.
fn as_certificate_error(e: rustls::Error) -> rustls::Error {
    match e {
        rustls::Error::InvalidCertRevocationList(_) => {
            CertificateError::Other(OtherError(Arc::new(e))).into()
        }
        other => other,
    }
}

impl ServerCertVerifier for ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let roots = RootCertStore {
            roots: self.store.valid_anchors(now)?,
        };
        // The builder checks the whole chain and refuses an unknown status by default, but
        // ignores nextUpdate unless told.
        let verified =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .with_crls(self.store.crls.iter().map(|(_, der)| der.clone()))
                .enforce_revocation_expiration()
                .build()
                .map_err(|e| rustls::Error::from(CertificateError::Other(OtherError(Arc::new(e)))))?
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .map_err(as_certificate_error)?;
        self.store
            .check_all_listed(end_entity, intermediates)
            .map_err(|e| match e {
                webpki::Error::CertRevoked => CertificateError::Revoked,
                e => CertificateError::Other(OtherError(Arc::new(e))),
            })?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests;

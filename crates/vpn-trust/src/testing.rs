//! Signed CRLs for the tests of every crate that verifies certificates, and the fuzz
//! entry point.

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationList,
    CertificateRevocationListParams, IsCa, Issuer, KeyIdMethod, KeyPair, RevocationReason,
    RevokedCertParams, SerialNumber,
};
use time::{Duration, OffsetDateTime};

pub mod fuzz;

/// A self-signed CA certificate that expired yesterday.
pub fn expired_ca() -> Certificate {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.not_after = OffsetDateTime::now_utc() - Duration::days(1);
    params
        .self_signed(&KeyPair::generate().expect("generate a CA key"))
        .expect("self-sign the CA")
}

/// A CRL of `issuer` that lists the DER certificates `revoked`. It was issued ten days
/// before its nextUpdate, which is `days` from now.
pub fn crl(
    issuer: &Issuer<'_, KeyPair>,
    revoked: &[&[u8]],
    days: i64,
) -> CertificateRevocationList {
    let next_update = OffsetDateTime::now_utc() + Duration::days(days);
    let this_update = next_update - Duration::days(10);
    CertificateRevocationListParams {
        this_update,
        next_update,
        crl_number: SerialNumber::from(1),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|cert| RevokedCertParams {
                serial_number: SerialNumber::from_slice(
                    crate::der::serial(cert).expect("a certificate"),
                ),
                revocation_time: this_update,
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(issuer)
    .expect("sign a CRL")
}

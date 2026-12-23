//! Fuzz entry point: CA certificates and CRLs as a caller supplies them. The oracle is
//! that nothing panics and that an accepted store keeps every list it was given.

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, date_time_ymd};
use rustls::pki_types::UnixTime;

use crate::{TrustStore, append_crls};

/// `data` as a PEM bundle (lossy UTF-8) and as a DER certificate followed by DER CRLs.
pub fn trust_bundle(data: &[u8]) {
    let pem = String::from_utf8_lossy(data);
    for store in [TrustStore::from_pem(&pem), TrustStore::from_der(data)]
        .into_iter()
        .flatten()
    {
        assert!(store.anchors().len() > 0);
        let _ = store.check_validity(UnixTime::now());
    }
    if let Ok(store) = TrustStore::from_pem(&pem) {
        assert_eq!(
            store.crls.len(),
            pem.matches("-----BEGIN X509 CRL-----").count()
        );
    }
}

/// Bundles in both forms: a CA alone, with CRLs, expired, and damaged.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let authority = |year: i32| {
        let key = KeyPair::generate().expect("generate a CA key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.not_after = date_time_ymd(year, 1, 1);
        let ca = params.self_signed(&key).expect("self-sign a CA");
        (ca, Issuer::new(params, key))
    };
    let (ca, issuer) = authority(2040);
    let (expired, _) = authority(2020);
    let (late, _) = authority(2060);
    let empty = super::crl(&issuer, &[], 5);
    // The PEM bundle below holds the certificate this one revokes, and is refused for it.
    let listed = super::crl(&issuer, &[late.der()], -5);
    let (empty_pem, listed_pem) = (
        empty.pem().expect("PEM of a CRL"),
        listed.pem().expect("PEM of a CRL"),
    );
    let der = append_crls(ca.der(), [empty.der(), listed.der()]).expect("a valid bundle");
    [
        ca.pem().into_bytes(),
        [expired.pem(), empty_pem.clone(), late.pem(), listed_pem]
            .concat()
            .into_bytes(),
        format!("{} {empty_pem}", ca.pem()).into_bytes(),
        empty_pem.into_bytes(),
        late.der().to_vec(),
        der[..der.len() - 1].to_vec(),
        der,
    ]
    .into_iter()
    .map(|input| ("trust_bundle", input))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_and_their_truncations_and_bit_flips_do_not_panic() {
        for (_, seed) in seeds() {
            trust_bundle(&seed);
            for n in (0..seed.len()).step_by(7) {
                trust_bundle(&seed[..n]);
                let mut flipped = seed.clone();
                flipped[n] ^= 0x41;
                trust_bundle(&flipped);
            }
        }
    }
}

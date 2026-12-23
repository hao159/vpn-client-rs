use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use time::{Duration, OffsetDateTime};
use webpki::{Error, KeyUsage};

use super::testing::crl;
use super::*;

const NAME: &str = "server.test";

struct Ca {
    cert: Certificate,
    issuer: Issuer<'static, KeyPair>,
}

/// CA parameters valid from `from` to `to` days from now.
fn ca_params(name: &str, from: i64, to: i64) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let now = OffsetDateTime::now_utc();
    params.not_before = now + Duration::days(from);
    params.not_after = now + Duration::days(to);
    params
}

impl Ca {
    fn new(name: &str) -> Self {
        Self::valid(name, -10, 10)
    }

    fn valid(name: &str, from: i64, to: i64) -> Self {
        let key = KeyPair::generate().unwrap();
        let params = ca_params(name, from, to);
        Self {
            cert: params.self_signed(&key).unwrap(),
            issuer: Issuer::new(params, key),
        }
    }

    fn intermediate(&self, name: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let params = ca_params(name, -1, 5);
        Self {
            cert: params.signed_by(&key, &self.issuer).unwrap(),
            issuer: Issuer::new(params, key),
        }
    }

    fn leaf(&self) -> CertificateDer<'static> {
        let mut params = CertificateParams::new(vec![NAME.to_owned()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params
            .signed_by(&KeyPair::generate().unwrap(), &self.issuer)
            .unwrap()
            .der()
            .clone()
    }

    fn crl(&self, revoked: &[&[u8]], days: i64) -> String {
        crl(&self.issuer, revoked, days).pem().unwrap()
    }
}

#[expect(deprecated, reason = "the workspace uses the ring provider")]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn check_named(
    pem: &str,
    leaf: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    name: &str,
) -> Result<(), rustls::Error> {
    let store = Arc::new(TrustStore::from_pem(pem).unwrap());
    server_verifier(store, provider())
        .verify_server_cert(
            leaf,
            intermediates,
            &ServerName::try_from(name).unwrap(),
            &[],
            UnixTime::now(),
        )
        .map(drop)
}

/// Checks `leaf` directly with webpki and through the rustls verifier, which must agree.
fn check(
    pem: &str,
    leaf: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Result<(), VerifyError> {
    let direct = TrustStore::from_pem(pem).unwrap().verify(
        leaf,
        provider().signature_verification_algorithms.all,
        intermediates,
        UnixTime::now(),
        KeyUsage::server_auth(),
    );
    let tls = check_named(pem, leaf, intermediates, NAME);
    assert_eq!(direct.is_ok(), tls.is_ok(), "{direct:?} but {tls:?}");
    if let Err(e) = tls {
        // Certificate failures are what every engine treats as final.
        assert!(matches!(e, rustls::Error::InvalidCertificate(_)), "{e:?}");
    }
    direct
}

fn refusal(pem: &str, leaf: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>]) -> Error {
    match check(pem, leaf, intermediates).unwrap_err() {
        VerifyError::Certificate(e) => e,
        VerifyError::Ca(e) => panic!("{e}"),
    }
}

#[test]
fn a_fresh_crl_that_does_not_list_the_certificate_accepts_it() {
    let ca = Ca::new("ca");
    let (leaf, other) = (ca.leaf(), ca.leaf());
    check(&ca.cert.pem(), &leaf, &[]).unwrap();
    for crl in [ca.crl(&[], 5), ca.crl(&[&other], 5)] {
        // The blocks may come in any order.
        check(&format!("{}{crl}", ca.cert.pem()), &leaf, &[]).unwrap();
        check(&format!("{crl}{}", ca.cert.pem()), &leaf, &[]).unwrap();
    }
}

#[test]
fn revoked_unknown_stale_and_forged_are_refused() {
    let ca = Ca::new("ca");
    let leaf = ca.leaf();
    let with = |crl: String| refusal(&format!("{}{crl}", ca.cert.pem()), &leaf, &[]);
    assert_eq!(with(ca.crl(&[&leaf], 5)), Error::CertRevoked);
    assert_eq!(
        with(Ca::new("other").crl(&[], 5)),
        Error::UnknownRevocationStatus
    );
    assert!(matches!(with(ca.crl(&[], -1)), Error::CrlExpired { .. }));
    // The right issuer name, but another key.
    assert_eq!(
        with(Ca::new("ca").crl(&[], 5)),
        Error::InvalidCrlSignatureForPublicKey
    );
}

#[test]
fn every_certificate_of_the_chain_needs_its_crl() {
    let root = Ca::new("root");
    let sub = root.intermediate("sub");
    let leaf = sub.leaf();
    let chain = [sub.cert.der().clone()];
    let root_pem = root.cert.pem();
    check(&root_pem, &leaf, &chain).unwrap();
    let with = |root_crl: &str, sub_crl: &str| {
        check(&format!("{root_pem}{root_crl}{sub_crl}"), &leaf, &chain)
    };
    let (root_ok, sub_ok) = (root.crl(&[], 5), sub.crl(&[], 5));
    with(&root_ok, &sub_ok).unwrap();
    let refused = |e| Err(VerifyError::Certificate(e));
    assert_eq!(
        with(&root.crl(&[&chain[0]], 5), &sub_ok),
        refused(Error::CertRevoked)
    );
    assert_eq!(
        with(&root_ok, &sub.crl(&[&leaf], 5)),
        refused(Error::CertRevoked)
    );
    assert_eq!(with(&root_ok, ""), refused(Error::UnknownRevocationStatus));
    assert_eq!(with("", &sub_ok), refused(Error::UnknownRevocationStatus));
}

#[test]
fn the_newest_crl_of_an_issuer_decides_whatever_the_order() {
    let ca = Ca::new("ca");
    let leaf = ca.leaf();
    let (older, newer) = (ca.crl(&[], 3), ca.crl(&[&leaf], 5));
    let stale = ca.crl(&[], -1);
    let good = ca.crl(&[], 7);
    let pem = ca.cert.pem();
    for bundle in [
        format!("{pem}{older}{newer}"),
        format!("{pem}{newer}{older}"),
    ] {
        assert_eq!(refusal(&bundle, &leaf, &[]), Error::CertRevoked);
    }
    check(&format!("{pem}{stale}{good}"), &leaf, &[]).unwrap();
}

/// A list of one partition is the newest but says nothing about the certificate; another
/// list revokes it.
#[test]
fn a_newer_partition_does_not_hide_a_revocation() {
    let ca = Ca::new("ca");
    let leaf = ca.leaf();
    let pem = ca.cert.pem();
    let partition = |revoked: &[&[u8]], days| {
        testing::partitioned_crl(&ca.issuer, revoked, days, "http://crl.test/1")
            .pem()
            .unwrap()
    };
    check(&format!("{pem}{}", partition(&[], 7)), &leaf, &[]).unwrap();
    for revoking in [ca.crl(&[&leaf], 5), partition(&[&leaf], 5)] {
        let bundle = format!("{pem}{}{revoking}", partition(&[], 7));
        assert_eq!(refusal(&bundle, &leaf, &[]), Error::CertRevoked);
        assert!(matches!(
            check_named(&bundle, &leaf, &[], NAME),
            Err(rustls::Error::InvalidCertificate(CertificateError::Revoked))
        ));
    }
}

/// The same for a certificate between the CA and the server's.
#[test]
fn a_newer_partition_does_not_hide_a_revoked_intermediate() {
    let root = Ca::new("root");
    let sub = root.intermediate("sub");
    let sent = [sub.cert.der().clone()];
    let leaf = sub.leaf();
    let partition = testing::partitioned_crl(&root.issuer, &[], 7, "http://crl.test/1")
        .pem()
        .unwrap();
    let bundle = |revoked: &[&[u8]]| {
        let (list, sub_list) = (root.crl(revoked, 5), sub.crl(&[], 5));
        format!("{}{partition}{list}{sub_list}", root.cert.pem())
    };
    check(&bundle(&[]), &leaf, &sent).unwrap();
    let revoked = bundle(&[sub.cert.der()]);
    assert_eq!(refusal(&revoked, &leaf, &sent), Error::CertRevoked);
}

/// As a trust anchor, an intermediate CA ends the chain before webpki looks at its status.
#[test]
fn a_bundle_with_a_revoked_ca_is_refused() {
    let root = Ca::new("root");
    let sub = root.intermediate("sub");
    let bundle = |root_crl: String| {
        let (root, sub_crl) = (root.cert.pem(), sub.crl(&[], 5));
        TrustStore::from_pem(&format!("{root}{}{root_crl}{sub_crl}", sub.cert.pem()))
    };
    bundle(root.crl(&[], 5)).unwrap();
    assert_eq!(
        bundle(root.crl(&[sub.cert.der()], 5)).unwrap_err(),
        TrustError::RevokedCa
    );
}

#[test]
fn a_ca_outside_its_validity_is_refused() {
    for (from, to) in [(-10, -1), (1, 10)] {
        let ca = Ca::valid("ca", from, to);
        let leaf = ca.leaf();
        let error = check(&ca.cert.pem(), &leaf, &[]).unwrap_err();
        assert_eq!(error, VerifyError::Ca(CaNotValid));
        let tls = check_named(&ca.cert.pem(), &leaf, &[], NAME).unwrap_err();
        for text in [error.to_string(), tls.to_string()] {
            assert!(
                text.contains("CA certificate has expired or is not valid yet"),
                "{text}"
            );
        }
    }
}

#[test]
fn validity_is_checked_at_each_verification() {
    let ca = Ca::valid("ca", -2, 2);
    let store = TrustStore::from_pem(&ca.cert.pem()).unwrap();
    let at = |days: i64| {
        let time = OffsetDateTime::now_utc() + Duration::days(days);
        store.check_validity(UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            time.unix_timestamp().try_into().unwrap(),
        )))
    };
    assert_eq!([at(-3), at(3)], [Err(CaNotValid); 2]);
    assert_eq!(at(0), Ok(()));
}

#[test]
fn an_expired_ca_in_a_bundle_is_ignored() {
    let (expired, valid) = (Ca::valid("old", -10, -1), Ca::new("new"));
    let bundle = format!("{}{}", expired.cert.pem(), valid.cert.pem());
    check(&bundle, &valid.leaf(), &[]).unwrap();
    assert_eq!(refusal(&bundle, &expired.leaf(), &[]), Error::UnknownIssuer);
}

#[test]
fn the_server_name_is_still_checked_with_crls() {
    let ca = Ca::new("ca");
    let bundle = format!("{}{}", ca.cert.pem(), ca.crl(&[], 5));
    let leaf = ca.leaf();
    check_named(&bundle, &leaf, &[], NAME).unwrap();
    assert!(matches!(
        check_named(&bundle, &leaf, &[], "other.test"),
        Err(rustls::Error::InvalidCertificate(
            CertificateError::NotValidForNameContext { .. }
        ))
    ));
}

#[test]
fn an_unusable_crl_is_never_ignored() {
    let ca = Ca::new("ca");
    let pem = ca.cert.pem();
    let good = ca.crl(&[], 5);
    let indented = good.replace("-----BEGIN", " -----BEGIN");
    let unterminated = good.replace("-----END X509 CRL-----", "");
    let swallowed = format!("{unterminated}{pem}");
    let relabelled = [
        "CRL",
        "CERTIFICATE REVOCATION LIST",
        "PKCS7",
        "x509 crl",
        "X509 CRL ",
    ]
    .map(|label| good.replace("X509 CRL", label));
    let short_marker = good.replace("-----BEGIN", "----BEGIN");
    let bad = [&indented, &unterminated, &swallowed, &short_marker];
    for bad in bad.into_iter().chain(&relabelled) {
        assert_eq!(
            TrustStore::from_pem(&format!("{pem}{bad}")).unwrap_err(),
            TrustError::Pem,
            "{bad}"
        );
    }
    // Files shared with other programs also hold these.
    for label in ["PRIVATE KEY", "DH PARAMETERS", "TRUSTED CERTIFICATE"] {
        let other = pem.replace("CERTIFICATE", label);
        TrustStore::from_pem(&format!("{other}{pem}{good}")).unwrap();
    }
    let mislabelled = pem.replace("CERTIFICATE", "X509 CRL");
    let empty = "-----BEGIN X509 CRL-----\n-----END X509 CRL-----\n";
    for bad in [mislabelled.as_str(), empty] {
        assert!(matches!(
            TrustStore::from_pem(&format!("{pem}{bad}")),
            Err(TrustError::Crl(_))
        ));
    }
    assert_eq!(
        TrustStore::from_pem(&good).unwrap_err(),
        TrustError::NoCertificate
    );
}

#[test]
fn der_crls_follow_the_ca() {
    let ca = Ca::new("ca");
    let leaf = ca.leaf();
    let list = |revoked: &[&[u8]]| crl(&ca.issuer, revoked, 5).der().to_vec();
    let der = ca.cert.der();
    let status = |crls: &[Vec<u8>]| {
        TrustStore::from_der(&append_crls(der, crls).unwrap())
            .unwrap()
            .verify(
                &leaf,
                webpki::ALL_VERIFICATION_ALGS,
                &[],
                UnixTime::now(),
                KeyUsage::server_auth(),
            )
    };
    status(&[]).unwrap();
    status(&[list(&[])]).unwrap();
    assert_eq!(
        status(&[list(&[&leaf])]),
        Err(VerifyError::Certificate(Error::CertRevoked))
    );
    // Lists may be added in several steps.
    let once = append_crls(der, [list(&[])]).unwrap();
    let twice = append_crls(&once, [list(&[])]).unwrap();
    assert_eq!(TrustStore::from_der(&twice).unwrap().crls.len(), 2);

    let good = list(&[]);
    for bad in [&[][..], &good[..good.len() - 1], der, b"text"] {
        assert!(matches!(append_crls(der, [bad]), Err(TrustError::Crl(_))));
        if !bad.is_empty() {
            assert!(matches!(
                TrustStore::from_der(&[der, bad].concat()),
                Err(TrustError::Crl(_))
            ));
        }
    }
    assert!(matches!(
        append_crls(b"text", [&good]),
        Err(TrustError::Certificate(_))
    ));
}

#[test]
fn validity_and_serial_match_the_certificate() {
    let ca = Ca::valid("ca", -3, 4);
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (from, to) = der::validity(ca.cert.der()).unwrap();
    let near =
        |time: UnixTime, days: i64| (time.as_secs() as i64 - (now + days * 86_400)).abs() < 60;
    assert!(near(from, -3) && near(to, 4), "{from:?} {to:?}");
    assert!(der::issuer_and_serial(ca.cert.der()).is_some_and(|(_, s)| !s.is_empty()));
}

/// A version 1 certificate has no version field, which shifts the validity.
#[test]
fn a_version_1_ca_has_a_validity_too() {
    let ca = Ca::valid("ca", -10, -1);
    let (signed, _) = der::split_sequence(ca.cert.der()).unwrap();
    // SEQUENCE (4 header bytes), tbs SEQUENCE (4), then `[0] { INTEGER 2 }` (5).
    assert_eq!(&signed[8..13], &[0xa0, 3, 2, 1, 2]);
    let mut v1 = [&signed[..8], &signed[13..]].concat();
    for at in [2, 6] {
        let len = u16::from_be_bytes([v1[at], v1[at + 1]]) - 5;
        v1[at..at + 2].copy_from_slice(&len.to_be_bytes());
    }
    assert_eq!(der::validity(&v1), der::validity(ca.cert.der()));
}

/// A list whose marker an editor or mail program changed, or that stands under a label
/// that is ignored, is refused and never dropped: without it a revoked server is accepted.
#[test]
fn a_damaged_or_mislabelled_list_is_refused() {
    let ca = Ca::new("ca");
    let leaf = ca.leaf();
    let list = ca.crl(&[&leaf], 5);
    let ca_pem = ca.cert.pem();
    let intact = format!("{ca_pem}{list}");
    assert_eq!(refusal(&intact, &leaf, &[]), Error::CertRevoked);
    let begin = "-----BEGIN X509 CRL-----";
    let end = "-----END X509 CRL-----";
    let (_, headless) = list.split_once('\n').unwrap();
    let mut damaged: Vec<String> = [
        "----- BEGIN X509 CRL-----",
        "-----BEGINX509 CRL-----",
        "-----BEGIN\tX509 CRL-----",
        "-----BEGIN\u{a0}X509 CRL-----",
        "\u{2014}\u{2014}BEGIN X509 CRL\u{2014}\u{2014}",
        "BEGIN X509 CRL",
        "-----BEGN X509 CRL-----",
        "",
    ]
    .iter()
    .map(|marker| list.replace(begin, marker))
    .collect();
    damaged.push(headless.to_owned());
    // Neither marker is left, only the Base64 lines.
    damaged.push(headless.replace(end, ""));
    // Quoted by a mail program, or encoded by a web form.
    damaged.push(headless.replace(end, "").replace('\n', "\n> "));
    damaged.push(list.replace(' ', "%20").replace('\n', "%0A") + "\n");
    // Appended by a program that writes UTF-16.
    damaged.push(list.chars().flat_map(|c| [c, '\0']).collect::<String>() + "\n");
    for label in [
        "TRUSTED CERTIFICATE",
        "PUBLIC KEY",
        "DH PARAMETERS",
        "certificate",
        "CERTIFICATE ",
    ] {
        damaged.push(list.replace("X509 CRL", label));
    }
    // A kind of list that is not supported, by its structure: version, algorithm, issuer, time.
    let unsupported = "MAwwCgIBATAAMAAXATA=";
    damaged.push(format!(
        "-----BEGIN PUBLIC KEY-----\n{unsupported}\n-----END PUBLIC KEY-----\n"
    ));
    for block in &damaged {
        for pem in [format!("{ca_pem}{block}"), format!("{block}\n{ca_pem}")] {
            assert!(
                matches!(TrustStore::from_pem(&pem), Err(TrustError::Pem)),
                "{pem}"
            );
        }
    }
}

/// A DER list appended to a PEM file.
#[test]
fn binary_data_between_blocks_counts_as_stray() {
    let ca = Ca::new("ca");
    let list = CertificateRevocationListDer::from_pem_slice(ca.crl(&[], 5).as_bytes()).unwrap();
    let ca_pem = ca.cert.pem();
    assert!(!has_stray_pem(ca_pem.as_bytes()));
    assert!(has_stray_pem(&[ca_pem.as_bytes(), &list].concat()));
}

/// A certificate request starts with a version, like a list, and is none.
#[test]
fn a_certificate_request_beside_a_ca_is_ignored() {
    let ca = Ca::new("ca");
    let key = rcgen::KeyPair::generate().unwrap();
    let request = rcgen::CertificateParams::new(vec![NAME.to_owned()])
        .unwrap()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    assert!(request.contains("CERTIFICATE REQUEST"));
    let pem = format!("{}{request}{}", ca.cert.pem(), ca.crl(&[], 5));
    assert_eq!(TrustStore::from_pem(&pem).unwrap().crls.len(), 1);
}

/// What other programs write around their blocks does not make a bundle unusable.
#[test]
fn comments_and_other_blocks_beside_a_list_are_fine() {
    let ca = Ca::new("ca");
    let pem = format!(
        "# Lab CA, CRLs appended below\n\
         SHA-256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n\
         X509v3 CRL Distribution Points: URI:http://crl.example.test/a/long/path/of/a/list.crl\n\
         subject=CN = ca\n\n{}\nBag Attributes\n    \
         localKeyID: 01 02 03\n{}",
        ca.cert.pem(),
        ca.crl(&[], 5)
    );
    let store = TrustStore::from_pem(&pem).unwrap();
    assert_eq!((store.anchors.len(), store.crls.len()), (1, 1));
    let windows = pem.replace('\n', "\r\n") + "\x1a";
    assert_eq!(TrustStore::from_pem(&windows).unwrap().crls.len(), 1);
}

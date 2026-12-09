use super::*;

/// A throwaway CA certificate and a client certificate with its key, as PEM.
pub(crate) fn test_pems() -> (String, String, String) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["client".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    (ca_cert.pem(), leaf.pem(), key.serialize_pem())
}

fn config(ca_pem: &str, auth: Auth) -> FortiSslConfig {
    FortiSslConfig {
        gateway: Gateway {
            host: "vpn.example.test".into(),
            port: 443,
        },
        ca_pem: ca_pem.into(),
        server_name: "vpn.example.test".into(),
        auth,
        ..FortiSslConfig::default()
    }
}

fn password(username: &str, password: &str, otp: OtpMode) -> Auth {
    Auth::Password {
        username: username.into(),
        password: SecretString::from(password.to_owned()),
        otp,
    }
}

#[test]
fn a_complete_configuration_is_valid() {
    let (ca, chain, key) = test_pems();
    let mut cfg = config(&ca, password("alice", "p&ss=w+rd%;", OtpMode::None));
    cfg.realm = Some("r&a=l+m%;".into());
    cfg.validate().unwrap();
    cfg.client_certificate = Some(ClientCertificate {
        cert_chain_pem: chain,
        key_pem: SecretString::from(key),
    });
    cfg.validate().unwrap();
    for auth in [
        Auth::Saml {
            callback_port: DEFAULT_SAML_PORT,
            paste: false,
        },
        Auth::Cookie(SecretString::from("0123abcd-._~!#$".to_owned())),
    ] {
        config(&ca, auth).validate().unwrap();
    }
}

#[test]
fn unusable_fields_are_refused() {
    let (ca, chain, _) = test_pems();
    let ok = || config(&ca, password("alice", "secret", OtpMode::None));
    let refused = |cfg: FortiSslConfig| assert!(matches!(cfg.validate(), Err(VpnError::Config(_))));
    refused(FortiSslConfig {
        ca_pem: "not pem".into(),
        ..ok()
    });
    refused(FortiSslConfig {
        server_name: "bad name!".into(),
        ..ok()
    });
    refused(FortiSslConfig {
        gateway: Gateway {
            host: "vpn.example.test".into(),
            port: 0,
        },
        ..ok()
    });
    refused(FortiSslConfig {
        gateway: Gateway::default(),
        ..ok()
    });
    refused(FortiSslConfig { mru: 575, ..ok() });
    refused(FortiSslConfig {
        idle: Duration::from_secs(1),
        ..ok()
    });
    for push_wait in [Duration::from_secs(4), Duration::from_secs(121)] {
        refused(FortiSslConfig { push_wait, ..ok() });
    }
    refused(config(
        &ca,
        Auth::Saml {
            callback_port: 0,
            paste: false,
        },
    ));
    refused(config(&ca, password("", "secret", OtpMode::None)));
    refused(config(&ca, password("alice", "", OtpMode::None)));
    refused(FortiSslConfig {
        client_certificate: Some(ClientCertificate {
            cert_chain_pem: chain,
            key_pem: SecretString::from("no key".to_owned()),
        }),
        ..ok()
    });
}

#[test]
fn line_breaks_and_nul_are_refused_everywhere() {
    let (ca, _, _) = test_pems();
    for bad in ["a\rb", "a\nb", "a\0b"] {
        assert!(
            config(&ca, password(bad, "secret", OtpMode::None))
                .validate()
                .is_err()
        );
        assert!(
            config(&ca, password("alice", bad, OtpMode::None))
                .validate()
                .is_err()
        );
        let mut cfg = config(&ca, password("alice", "secret", OtpMode::None));
        cfg.realm = Some(bad.into());
        assert!(cfg.validate().is_err());
        let mut cfg = config(&ca, password("alice", "secret", OtpMode::None));
        cfg.gateway.host = bad.into();
        assert!(cfg.validate().is_err());
    }
}

#[test]
fn an_injected_cookie_must_be_a_cookie_value() {
    let (ca, _, _) = test_pems();
    for bad in ["", "a b", "a;b", "a,b", "a\"b", "a\\b", "a\r\nb", "\u{e9}"] {
        let cfg = config(&ca, Auth::Cookie(SecretString::from(bad.to_owned())));
        assert!(cfg.validate().is_err(), "{bad:?}");
    }
}

#[test]
fn needs_prompter_follows_the_login_style() {
    let (ca, _, _) = test_pems();
    let cases = [
        (password("a", "b", OtpMode::None), false),
        (password("a", "b", OtpMode::Append), true),
        (
            Auth::Saml {
                callback_port: 8020,
                paste: false,
            },
            false,
        ),
        (
            Auth::Saml {
                callback_port: 8020,
                paste: true,
            },
            true,
        ),
        (Auth::Cookie(SecretString::from("c".to_owned())), false),
    ];
    for (auth, expected) in cases {
        assert_eq!(config(&ca, auth).needs_prompter(), expected);
    }
}

#[test]
fn debug_shows_no_secret() {
    let (ca, chain, key) = test_pems();
    let mut cfg = config(&ca, password("alice", "hunter2-password", OtpMode::Append));
    cfg.client_certificate = Some(ClientCertificate {
        cert_chain_pem: chain,
        key_pem: SecretString::from(key.clone()),
    });
    let text = format!("{cfg:?}");
    assert!(!text.contains("hunter2"), "{text}");
    assert!(!text.contains(&key), "{text}");
    assert!(text.contains("alice"));
    let cookie = Auth::Cookie(SecretString::from("cookie-secret-value".to_owned()));
    assert_eq!(format!("{cookie:?}"), "Cookie(<redacted>)");
}

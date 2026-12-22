//! The L2TP profile boundary, with only throwaway certificates in a temporary directory.
use super::{PASSWORD, eap_tls};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::fs;
use tempfile::TempDir;
use vpn_client::{
    ConnectConfig, Error, L2tpSection, NewFile, Profile, ProfileSection, write_profile,
};
use zeroize::Zeroizing;

const IKE_CA: &str = include_str!("../../../vpn-ipsec/tests/fixtures/legacy-rsa/ca.pem");

fn pem(label: &str, bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2 + 128));
    out.push_str(&format!("-----BEGIN {label}-----\n"));
    STANDARD.encode_string(bytes, &mut out);
    out.push_str(&format!("\n-----END {label}-----\n"));
    out
}

fn section() -> L2tpSection {
    L2tpSection {
        gateway: "192.0.2.1:4500".into(),
        gateway_id: "gw.example.test".into(),
        ike_version: None,
        ca_file: Some("ike-ca.pem".into()),
        psk_file: None,
        eap_identity: "user@example.test".into(),
        password_file: Some("ike.password".into()),
        dpd_interval_secs: Some(45),
        ppp_identity: Some("anonymous".into()),
        eap_server_name: Some("auth.test".into()),
        eap_ca_file: Some("eap.pem".into()),
        cert_file: Some("client.pem".into()),
        key_file: Some("client.key".into()),
        ppp_username: None,
        ppp_password_file: None,
        allow_legacy: Vec::new(),
        routes: vec!["198.51.100.0/24".parse().unwrap()],
        local_port: Some(1702),
    }
}

/// Writes profile `test` holding `section` and its files into a fresh directory, and
/// checks it loads back as written.
fn files(section: L2tpSection) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let (auth, _) = eap_tls::identities(true);
    let section = ProfileSection::L2tp(section);
    let eap = pem("CERTIFICATE", &auth.server.ca);
    let cert = pem("CERTIFICATE", &auth.chain[0]);
    let key = pem("PRIVATE KEY", auth.private_key.secret_der());
    let profile = write_profile(
        dir.path(),
        "test",
        &section,
        &[
            NewFile {
                name: "ike-ca.pem",
                contents: IKE_CA.as_bytes(),
            },
            NewFile {
                name: "ike.password",
                contents: PASSWORD.as_bytes(),
            },
            NewFile {
                name: "eap.pem",
                contents: eap.as_bytes(),
            },
            NewFile {
                name: "client.pem",
                contents: cert.as_bytes(),
            },
            NewFile {
                name: "client.key",
                contents: key.as_bytes(),
            },
        ],
        false,
    )
    .unwrap();
    let text = fs::read_to_string(profile).unwrap();
    assert!(text.starts_with("protocol = \"l2tp\"\n"), "{text}");
    assert!(!text.contains("-----BEGIN"));
    assert!(!text.contains(PASSWORD));
    let loaded = Profile::load(dir.path(), "test").unwrap();
    assert_eq!(loaded.section(), &section);
    assert_eq!(loaded.protocol, "l2tp");
    assert_eq!(format!("{section:?}"), "L2tp(L2tpSection(<redacted>))");
    dir
}

fn convert(dir: &TempDir) -> Result<ConnectConfig, Error> {
    Profile::load(dir.path(), "test")?.into_connect_config()
}

fn refusal(dir: &TempDir) -> String {
    let err = convert(dir).expect_err("unexpected L2TP profile acceptance");
    for message in [err.to_string(), format!("{err:?}")] {
        assert!(!message.contains("DO_NOT_PRINT"));
        assert!(!message.contains(PASSWORD));
        assert!(!message.contains("-----BEGIN"));
    }
    err.to_string()
}

/// Replaces `from` with `to` in the profile text, which must change it.
fn rewrite(dir: &TempDir, from: &str, to: &str) {
    let path = dir.path().join("test.toml");
    let valid = fs::read_to_string(&path).unwrap();
    let bad = valid.replacen(from, to, 1);
    assert_ne!(bad, valid, "{from:?} is not in the profile");
    fs::write(&path, bad).unwrap();
}

#[test]
fn a_new_address_is_accepted_only_when_the_profile_says_so() {
    let dir = files(section());
    let accepts = || {
        Profile::load(dir.path(), "test")
            .map(|p| p.connect_options().session.accept_new_tunnel_config)
    };
    assert!(!accepts().unwrap());
    let head = "protocol = \"l2tp\"\n";
    rewrite(&dir, head, &format!("{head}accept_new_address = true\n"));
    assert!(accepts().unwrap());
    convert(&dir).unwrap();
    rewrite(
        &dir,
        "accept_new_address = true",
        "accept_new_address = false",
    );
    assert!(!accepts().unwrap());
    rewrite(
        &dir,
        "accept_new_address = false",
        "accept_new_address = \"yes\"",
    );
    assert!(accepts().is_err());
}

#[test]
fn ikev1_is_chosen_by_name_and_opted_into() {
    // A 0600 file of the profile serves as the key; its text does not matter.
    let ikev1 = |version, allowed: &[&str]| L2tpSection {
        ike_version: Some(version),
        ca_file: None,
        password_file: None,
        eap_identity: String::new(),
        psk_file: Some("ike.password".into()),
        allow_legacy: allowed.iter().map(ToString::to_string).collect(),
        ..section()
    };
    let both = ["ikev1", "ike-preshared-key"];
    let ConnectConfig::L2tp(config) = convert(&files(ikev1(1, &both))).unwrap() else {
        panic!("not an L2TP configuration");
    };
    assert_eq!(config.ike_version, vpn_client::IkeVersion::V1);
    let ConnectConfig::L2tp(config) = convert(&files(ikev1(2, &both[1..]))).unwrap() else {
        panic!("not an L2TP configuration");
    };
    assert_eq!(config.ike_version, vpn_client::IkeVersion::V2);
    for (section, reason) in [
        (ikev1(1, &both[1..]), "allow_legacy = [\"ikev1\"]"),
        (ikev1(1, &both[..1]), "ike-preshared-key"),
        (ikev1(3, &both), "ike_version"),
        (
            L2tpSection {
                ike_version: Some(1),
                allow_legacy: vec!["ikev1".into()],
                ..section()
            },
            "set psk",
        ),
    ] {
        let why = refusal(&files(section));
        assert!(why.contains(reason), "{why}");
    }
}

#[test]
fn checked_profile_round_trips() {
    let dir = files(section());
    let config = convert(&dir).unwrap();
    assert!(!config.needs_prompter());
    let ConnectConfig::L2tp(config) = config else {
        panic!("not an L2TP configuration");
    };
    assert_eq!(config.ipsec.gateway, "192.0.2.1:4500");
    assert_eq!(config.ipsec.gateway_id, "gw.example.test");
    assert_eq!(config.ipsec.ca_pem, IKE_CA);
    assert_eq!(config.ipsec.eap_identity, "user@example.test");
    assert!(config.ipsec.eap_password.is_some());
    assert_eq!(config.ipsec.dpd_interval.as_secs(), 45);
    let vpn_client::L2tpPppAuth::EapTls(ppp) = &config.ppp else {
        panic!("not EAP-TLS");
    };
    assert_eq!(ppp.identity, "anonymous");
    assert_eq!(ppp.server.name, "auth.test");
    assert_eq!(ppp.chain.len(), 1);
    assert_eq!(config.routes, section().routes);
    assert_eq!(config.local_port, 1702);
    assert!(!format!("{config:?}").contains(PASSWORD));

    // Without the optional fields: the password is prompted and the port is 1701.
    let dir = files(L2tpSection {
        password_file: None,
        dpd_interval_secs: None,
        local_port: None,
        ..section()
    });
    let config = convert(&dir).unwrap();
    assert!(config.needs_prompter());
    let ConnectConfig::L2tp(config) = config else {
        panic!("not an L2TP configuration");
    };
    assert_eq!(config.local_port, 1701);
    assert_eq!(
        config.ipsec.dpd_interval,
        vpn_client::IpsecConfig::default().dpd_interval
    );
}

#[test]
fn ppp_mschapv2_is_chosen_by_the_profile_and_needs_its_opt_in() {
    let mschapv2 = || L2tpSection {
        ppp_identity: None,
        eap_server_name: None,
        eap_ca_file: None,
        cert_file: None,
        key_file: None,
        ppp_username: Some("ppp-user".into()),
        ppp_password_file: Some("ike.password".into()),
        allow_legacy: vec!["ppp-mschapv2".into()],
        ..section()
    };
    let ConnectConfig::L2tp(config) = convert(&files(mschapv2())).unwrap() else {
        panic!("not an L2TP configuration");
    };
    let vpn_client::L2tpPppAuth::Mschapv2(credentials) = &config.ppp else {
        panic!("not MS-CHAPv2");
    };
    assert_eq!(credentials.username(), "ppp-user");

    let without = L2tpSection {
        allow_legacy: Vec::new(),
        ..mschapv2()
    };
    assert!(refusal(&files(without)).contains("ppp-mschapv2"));
    // Never both, and never half of one: the gateway does not get to choose.
    for mixed in [
        L2tpSection {
            ppp_username: Some("ppp-user".into()),
            ppp_password_file: Some("ike.password".into()),
            ..section()
        },
        L2tpSection {
            ppp_password_file: None,
            ..mschapv2()
        },
        L2tpSection {
            key_file: None,
            ..section()
        },
    ] {
        assert!(refusal(&files(mixed)).contains("PPP authentication needs either"));
    }
}

#[cfg(unix)]
#[test]
fn world_readable_key_is_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = files(section());
    for secret in ["client.key", "ike.password"] {
        let path = dir.path().join(secret);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o604)).unwrap();
        assert!(refusal(&dir).contains("group/others"), "{secret}");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let cert = dir.path().join("eap.pem");
    fs::set_permissions(&cert, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(refusal(&dir).contains("writable"));
    fs::set_permissions(&cert, fs::Permissions::from_mode(0o600)).unwrap();
    let key = dir.path().join("client.key");
    fs::rename(&key, dir.path().join("moved.key")).unwrap();
    symlink("moved.key", &key).unwrap();
    refusal(&dir);
}

#[test]
fn empty_routes_are_refused() {
    let dir = files(section());
    rewrite(&dir, "routes = [\"198.51.100.0/24\"]", "routes = []");
    assert!(refusal(&dir).contains("explicit IPv4 split networks"));
    rewrite(
        &dir,
        "routes = []",
        "routes = [\"0.0.0.0/1\", \"128.0.0.0/1\"]",
    );
    assert!(refusal(&dir).contains("explicit IPv4 split networks"));
    rewrite(&dir, "routes = [\"0.0.0.0/1\", \"128.0.0.0/1\"]\n", "");
    assert!(refusal(&dir).contains("parse error"));
}

#[test]
fn unknown_field_is_refused() {
    let dir = files(section());
    let path = dir.path().join("test.toml");
    let valid = fs::read_to_string(&path).unwrap();
    for bad in [
        format!("{valid}password = \"DO_NOT_PRINT\"\n"),
        format!("{valid}private_key = \"DO_NOT_PRINT\"\n"),
        format!("{valid}otp = \"append\"\n"),
        format!("{valid}mtu = 1400\n"),
        format!("{valid}insecure = true\n"),
        valid.replacen("\n[l2tp]", "\nextra = 1\n[l2tp]", 1),
        valid.replacen("ppp_identity", "eap_outer_identity", 1),
    ] {
        assert_ne!(bad, valid);
        fs::write(&path, bad).unwrap();
        assert!(refusal(&dir).contains("parse error"));
    }
    fs::write(&path, &valid).unwrap();
    rewrite(&dir, "local_port = 1702", "local_port = 0");
    assert!(refusal(&dir).contains("local_port"));
}

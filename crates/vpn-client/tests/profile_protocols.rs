//! OpenVPN and IPsec profiles: loading, the checks on every file they name, redaction,
//! and the profile writer.

#![cfg(any(feature = "openvpn", feature = "ipsec"))]

use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use vpn_client::{ConnectConfig, Error, Profile};

/// The password every fixture holds; no error may contain it.
const PASSWORD: &str = "hunter2-SECRET";

// Certificates and keys are generated per run, so no private key is checked in.
fn ca_pem() -> &'static str {
    &vpn_client::testing::pki::profile_pki().ca_pem
}

fn crl_pem() -> &'static str {
    &vpn_client::testing::pki::profile_pki().crl_pem
}

fn client_pem() -> &'static str {
    &vpn_client::testing::pki::profile_pki().client_cert_pem
}

fn client_key() -> &'static str {
    &vpn_client::testing::pki::profile_pki().client_key_pem
}

fn static_key() -> &'static str {
    &vpn_client::testing::pki::profile_pki().static_key
}

fn chmod(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// A profiles directory with profile `company` and the files it names.
struct Fixture {
    dir: TempDir,
}

impl Fixture {
    /// `profile` with `files` beside it: (name, contents, mode).
    fn new(profile: &str, files: &[(&str, &[u8], u32)]) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        chmod(dir.path(), 0o755);
        let f = Fixture { dir };
        for (name, contents, mode) in files {
            f.write(name, contents, *mode);
        }
        f.write("company.toml", profile.as_bytes(), 0o644);
        f
    }

    fn path(&self, file: &str) -> PathBuf {
        self.dir.path().join(file)
    }

    fn write(&self, file: &str, contents: &[u8], mode: u32) {
        let path = self.path(file);
        fs::write(&path, contents).expect("write file");
        chmod(&path, mode);
    }

    fn convert(&self) -> Result<ConnectConfig, Error> {
        Profile::load(self.dir.path(), "company")?.into_connect_config()
    }

    /// The conversion's error, checked to hold no secret.
    fn error(&self) -> String {
        let err = self.convert().expect_err("profile accepted");
        let (text, debug) = (err.to_string(), format!("{err:?}"));
        for shown in [&text, &debug] {
            assert!(!shown.contains("SECRET"), "{shown}");
            assert!(!shown.contains("BEGIN"), "{shown}");
            assert!(!shown.contains(&static_key()[120..150]), "{shown}");
        }
        text
    }
}

fn password_file() -> Vec<u8> {
    format!("{PASSWORD}\n").into_bytes()
}

#[cfg(feature = "openvpn")]
mod openvpn {
    use vpn_client::ProfileSection;

    use super::*;

    const PROFILE: &str = r#"protocol = "openvpn"

[openvpn]
remotes = ["vpn1.example.com:1194", "203.0.113.7:1194"]
ca_file = "company-ca.pem"
cert_file = "client.pem"
key_file = "client.key"
verify_x509_name = "vpn.example.com"
tls_crypt_key_file = "tc.key"
reneg_sec = 600
mtu = 1380

[openvpn.user_auth]
username = "alice"
password_file = "alice.pass"
"#;

    fn fixture(profile: &str) -> Fixture {
        let password = password_file();
        Fixture::new(
            profile,
            &[
                ("company-ca.pem", ca_pem().as_bytes(), 0o644),
                ("client.pem", client_pem().as_bytes(), 0o644),
                ("client.key", client_key().as_bytes(), 0o600),
                ("tc.key", static_key().as_bytes(), 0o600),
                ("ta.key", static_key().as_bytes(), 0o600),
                ("alice.pass", &password, 0o600),
            ],
        )
    }

    fn openvpn(config: ConnectConfig) -> vpn_client::OpenVpnConfig {
        match config {
            ConnectConfig::OpenVpn(c) => c,
            other => panic!("not OpenVPN: {other:?}"),
        }
    }

    #[test]
    fn legacy_mechanisms_are_allowed_by_name_and_only_where_they_apply() {
        use vpn_client::LegacyMechanism;
        let with = |list: &str| {
            fixture(&PROFILE.replace("mtu = 1380", &format!("allow_legacy = {list}"))).convert()
        };
        let strict = openvpn(fixture(PROFILE).convert().expect("convert"));
        assert_eq!(strict.security, vpn_client::SecurityPolicy::STRICT);
        // Two mechanisms, each allowed on its own.
        for (name, mechanism) in [
            (
                "openvpn-tls12-without-ems",
                LegacyMechanism::OpenVpnTls12WithoutEms,
            ),
            (
                "openvpn-tls1-prf-data-keys",
                LegacyMechanism::OpenVpnTls1PrfDataKeys,
            ),
        ] {
            let config = openvpn(with(&format!("[\"{name}\"]")).expect("convert"));
            assert_eq!(config.security.allowed().collect::<Vec<_>>(), [mechanism]);
        }
        for (list, needle) in [
            ("[\"all\"]", "unknown mechanism"),
            ("[\"ppp-mschapv2\"]", "does not apply"),
        ] {
            let Err(error) = with(list) else {
                panic!("{list} accepted")
            };
            let error = error.to_string();
            assert!(error.contains(needle), "{list}: {error}");
        }
    }

    #[test]
    fn an_openvpn_profile_loads_every_file() {
        let f = fixture(PROFILE);
        let profile = Profile::load(f.dir.path(), "company").expect("load");
        assert_eq!(profile.protocol, "openvpn");
        assert!(matches!(profile.section(), ProfileSection::OpenVpn(_)));
        let config = openvpn(profile.into_connect_config().expect("convert"));
        assert_eq!(
            config.remotes,
            ["vpn1.example.com:1194", "203.0.113.7:1194"]
        );
        assert_eq!(config.ca_pem, ca_pem());
        assert_eq!(
            config.client_cert.as_ref().unwrap().cert_chain_pem,
            client_pem()
        );
        assert_eq!(config.verify_x509_name.as_deref(), Some("vpn.example.com"));
        assert_eq!(config.mtu, 1380);
        assert_eq!(config.reneg_sec, std::time::Duration::from_secs(600));
        assert!(!config.redirect_gateway && !config.redirect_gateway_ipv6);
        assert!(matches!(
            config.control_auth,
            vpn_client::ControlAuthConfig::TlsCrypt(_)
        ));
        let auth = config.user_auth.as_ref().unwrap();
        assert_eq!(auth.username, "alice");
        assert!(auth.password.is_some());
        assert!(!config.needs_prompter());
        let shown = format!("{:?}", ConnectConfig::OpenVpn(config));
        assert!(
            !shown.contains("SECRET") && !shown.contains("BEGIN"),
            "{shown}"
        );
    }

    #[test]
    fn a_password_file_outside_the_profiles_directory_needs_the_callers_consent() {
        let elsewhere = tempfile::tempdir().expect("tempdir");
        let outside = elsewhere.path().join("token");
        fs::write(&outside, "SECRET-token\n").expect("write");
        chmod(&outside, 0o600);
        // A missing file is refused the same way: the path is not even looked at.
        let missing = elsewhere.path().join("missing");
        let named = |path: &str| fixture(&PROFILE.replace("\"alice.pass\"", &format!("'{path}'")));
        for path in [
            outside.to_str().unwrap(),
            missing.to_str().unwrap(),
            "../token",
            "sub/../../token",
        ] {
            let error = named(path).error();
            assert!(error.contains("inside the profiles directory"), "{error}");
            assert!(error.contains("user_auth.password_file"), "{error}");
        }
        let f = named(outside.to_str().unwrap());
        let profile = Profile::load(f.dir.path(), "company").expect("load");
        let config = profile.allow_outside_secrets(true).into_connect_config();
        assert!(
            openvpn(config.expect("allowed"))
                .user_auth
                .unwrap()
                .password
                .is_some()
        );
        // A linked folder inside leads outside.
        #[cfg(unix)]
        {
            let f = named("sub/token");
            std::os::unix::fs::symlink(elsewhere.path(), f.path("sub")).expect("link");
            assert!(f.error().contains("inside the profiles directory"));
        }
        // Inside, an absolute path is as good as a relative one.
        let f = fixture(PROFILE);
        let inside = f.path("alice.pass");
        let text = PROFILE.replace("\"alice.pass\"", &format!("'{}'", inside.display()));
        f.write("company.toml", text.as_bytes(), 0o644);
        assert!(f.convert().is_ok());
        // So it is when the caller names the directory by another path.
        #[cfg(unix)]
        {
            let link = elsewhere.path().join("profiles");
            std::os::unix::fs::symlink(f.dir.path(), &link).expect("link");
            let profile = Profile::load(&link, "company").expect("load");
            assert!(profile.into_connect_config().is_ok());
        }
    }

    #[test]
    fn a_username_only_profile_without_a_password_file_is_prompted() {
        let f = fixture(
            r#"protocol = "openvpn"
[openvpn]
remotes = ["vpn.example.com:1194"]
ca_file = "company-ca.pem"
verify_x509_name = "vpn.example.com"
tls_auth_key_file = "ta.key"
tls_auth_digest = "sha512"
[openvpn.user_auth]
username = "alice"
"#,
        );
        let config = openvpn(f.convert().expect("convert"));
        assert!(config.client_cert.is_none());
        assert!(config.needs_prompter());
        assert!(matches!(
            config.control_auth,
            vpn_client::ControlAuthConfig::TlsAuth {
                digest: vpn_client::TlsAuthDigest::Sha512,
                ..
            }
        ));
        assert!(format!("{:?}", ConnectConfig::OpenVpn(config)).contains("<prompt>"));
    }

    #[test]
    fn user_auth_without_a_pinned_server_name_is_refused_unless_waived() {
        let unpinned = PROFILE.replace("verify_x509_name = \"vpn.example.com\"\n", "");
        let text = fixture(&unpinned).error();
        assert!(text.contains("verify_x509_name"), "{text}");
        let waived = unpinned.replace(
            "reneg_sec = 600",
            "reneg_sec = 600\ninsecure_any_server_name = true",
        );
        fixture(&waived).convert().expect("waived pinning refused");
    }

    #[test]
    fn inconsistent_fields_are_refused_by_name() {
        for (from, to, needle) in [
            ("key_file = \"client.key\"\n", "", "cert_file and key_file"),
            (
                "tls_crypt_key_file = \"tc.key\"",
                "tls_crypt_key_file = \"tc.key\"\ntls_auth_key_file = \"ta.key\"",
                "not both",
            ),
            (
                "mtu = 1380",
                "mtu = 1380\ntls_auth_digest = \"SHA256\"",
                "tls_auth_digest needs tls_auth_key_file",
            ),
            (
                "tls_crypt_key_file = \"tc.key\"",
                "tls_auth_key_file = \"ta.key\"\ntls_auth_digest = \"MD5\"",
                "tls_auth_digest must be",
            ),
            ("mtu = 1380", "mtu = 100", "mtu"),
            ("\"203.0.113.7:1194\"", "\"no-port\"", "expected host:port"),
            ("remotes = [", "remotes = [] #", "remotes"),
        ] {
            let text = fixture(&PROFILE.replace(from, to)).error();
            assert!(text.contains(needle), "{needle}: {text}");
            assert!(text.contains("invalid profile company"), "{text}");
        }
    }

    #[test]
    fn unknown_and_inline_secret_fields_are_refused_without_echo() {
        let inline = PROFILE.replace(
            "password_file = \"alice.pass\"",
            "password = \"hunter2-SECRET\"",
        );
        let text = fixture(&inline).error();
        assert!(text.contains("parse error at byte"), "{text}");
        let text =
            fixture(&PROFILE.replace("mtu = 1380", "mtu = 1380\ncipher = \"AES-128-CBC\"")).error();
        assert!(text.contains("parse error at byte"), "{text}");
        let text = fixture(&format!("{PROFILE}\n[wireguard]\nmtu = 1\n")).error();
        assert!(text.contains("parse error at byte"), "{text}");
    }

    #[test]
    fn password_files_hold_one_bounded_line() {
        let longest = "p".repeat(127);
        for ok in [
            format!("{longest}\n"),
            format!("{longest}\r\n"),
            longest.clone(),
            "pass word\u{e9}\n".to_owned(),
        ] {
            let f = fixture(PROFILE);
            f.write("alice.pass", ok.as_bytes(), 0o600);
            f.convert().unwrap_or_else(|e| panic!("{ok:?}: {e}"));
        }
        for (bad, needle) in [
            (format!("{longest}p-SECRET\n"), "holds more than 127 bytes"),
            ("\n".to_owned(), "is empty"),
            (String::new(), "is empty"),
            ("hun\0ter2-SECRET\n".to_owned(), "NUL byte"),
            ("hunter2-SECRET\nsecond\n".to_owned(), "one line"),
            ("x".repeat(4000), "holds more than 127 bytes"),
        ] {
            let f = fixture(PROFILE);
            f.write("alice.pass", bad.as_bytes(), 0o600);
            let text = f.error();
            assert!(text.contains(needle), "{needle}: {text}");
            assert!(text.contains("password file"), "{text}");
        }
        let f = fixture(PROFILE);
        f.write("alice.pass", &[0xff, 0xfe, b'\n'], 0o600);
        assert!(f.error().contains("not UTF-8"));
    }

    #[test]
    fn unreadable_certificates_and_keys_are_named_by_their_profile_field() {
        for (file, mode, field) in [
            ("company-ca.pem", 0o644, "ca_file:"),
            ("client.pem", 0o644, "cert_file:"),
            ("client.key", 0o600, "key_file:"),
        ] {
            let f = fixture(PROFILE);
            f.write(file, b"not PEM at all", mode);
            let text = f.error();
            assert!(text.contains(field), "{field}: {text}");
        }
    }

    #[test]
    fn a_garbled_static_key_is_refused_without_echo() {
        let f = fixture(PROFILE);
        f.write("tc.key", &static_key().as_bytes()[..300], 0o600);
        let text = f.error();
        assert!(text.contains("tc.key"), "{text}");
    }

    #[test]
    fn missing_files_are_named_by_field() {
        for (file, field) in [
            ("company-ca.pem", "ca_file"),
            ("client.pem", "cert_file"),
            ("client.key", "key_file"),
            ("tc.key", "tls_crypt_key_file"),
            ("alice.pass", "user_auth.password_file"),
        ] {
            let f = fixture(PROFILE);
            fs::remove_file(f.path(file)).expect("remove");
            let text = f.error();
            assert!(text.contains(field), "{field}: {text}");
        }
    }

    #[test]
    fn oversized_files_are_refused_before_parsing() {
        for (file, needle) in [
            ("company-ca.pem", "larger than 65536 bytes"),
            ("client.key", "larger than 16384 bytes"),
            ("tc.key", "larger than 4096 bytes"),
        ] {
            let f = fixture(PROFILE);
            let mode = if file.ends_with(".pem") { 0o644 } else { 0o600 };
            f.write(file, &vec![b'#'; 70 * 1024], mode);
            let text = f.error();
            assert!(text.contains(needle), "{file}: {text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_must_be_owner_only_and_not_symlinks() {
        for file in ["client.key", "tc.key", "alice.pass"] {
            let f = fixture(PROFILE);
            chmod(&f.path(file), 0o640);
            let text = f.error();
            assert!(text.contains("chmod 600") && text.contains(file), "{text}");

            let f = fixture(PROFILE);
            fs::rename(f.path(file), f.path("real")).expect("rename");
            std::os::unix::fs::symlink(f.path("real"), f.path(file)).expect("symlink");
            let text = f.error();
            assert!(text.contains("symlink"), "{file}: {text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn certificate_files_follow_the_profile_file_rules() {
        for file in ["company-ca.pem", "client.pem"] {
            let f = fixture(PROFILE);
            chmod(&f.path(file), 0o664);
            let text = f.error();
            assert!(text.contains("chmod go-w") && text.contains(file), "{text}");
        }
        // Readable by others, and reached through a symlink, like the profile itself.
        let f = fixture(PROFILE);
        fs::rename(f.path("company-ca.pem"), f.path("real-ca.pem")).expect("rename");
        std::os::unix::fs::symlink(f.path("real-ca.pem"), f.path("company-ca.pem"))
            .expect("symlink");
        f.convert().expect("symlinked CA refused");
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_in_place_of_a_certificate_does_not_block() {
        let f = fixture(PROFILE);
        fs::remove_file(f.path("company-ca.pem")).expect("remove");
        let status = std::process::Command::new("mkfifo")
            .args(["-m", "644"])
            .arg(f.path("company-ca.pem"))
            .status()
            .expect("run mkfifo");
        assert!(status.success());
        assert!(f.error().contains("regular file"));
    }

    #[test]
    fn absolute_and_parent_relative_paths_resolve_like_key_paths() {
        let f = fixture(PROFILE);
        let sub = f.path("profiles");
        fs::create_dir(&sub).expect("mkdir");
        chmod(&sub, 0o755);
        let absolute = f.path("alice.pass").display().to_string();
        let text = PROFILE
            .replace("\"company-ca.pem\"", "'../company-ca.pem'")
            .replace("\"client.pem\"", "'../client.pem'")
            .replace("\"client.key\"", "'../client.key'")
            .replace("\"tc.key\"", "'../tc.key'")
            .replace("\"alice.pass\"", &format!("'{absolute}'"));
        fs::write(sub.join("company.toml"), text).expect("write profile");
        chmod(&sub.join("company.toml"), 0o644);
        // The password file alone needs the caller's consent.
        let load = || Profile::load(&sub, "company").expect("load");
        let refused = load()
            .into_connect_config()
            .expect_err("outside")
            .to_string();
        assert!(
            refused.contains("password_file must name a file inside"),
            "{refused}"
        );
        load()
            .allow_outside_secrets(true)
            .into_connect_config()
            .expect("parent-relative and absolute paths refused");
    }
}

#[cfg(feature = "ipsec")]
mod ipsec {
    use super::*;

    const PROFILE: &str = r#"protocol = "ipsec"

[ipsec]
gateway = "vpn.example.com:4500"
gateway_id = "vpn.example.com"
ca_file = "gw-ca.pem"
eap_identity = "alice@example.com"
password_file = "alice.pass"
otp = "append"
dpd_interval_secs = 45
mtu = 1380
"#;

    fn fixture(profile: &str) -> Fixture {
        let password = password_file();
        Fixture::new(
            profile,
            &[
                ("gw-ca.pem", ca_pem().as_bytes(), 0o644),
                ("alice.pass", &password, 0o600),
            ],
        )
    }

    fn ipsec(config: ConnectConfig) -> vpn_client::IpsecConfig {
        match config {
            ConnectConfig::Ipsec(c) => c,
            other => panic!("not IPsec: {other:?}"),
        }
    }

    #[test]
    fn an_ipsec_profile_loads_its_files_and_keeps_the_host_name() {
        let config = ipsec(fixture(PROFILE).convert().expect("convert"));
        assert_eq!(config.gateway, "vpn.example.com:4500");
        assert_eq!(config.gateway_id, "vpn.example.com");
        assert_eq!(config.eap_identity, "alice@example.com");
        assert!(config.eap_password.is_some());
        assert_eq!(config.otp, vpn_client::OtpMode::Append);
        assert_eq!(config.dpd_interval, std::time::Duration::from_secs(45));
        assert_eq!(config.mtu, 1380);
        assert!(!config.ipv6 && !config.fortigate_compat);
        assert_eq!(config.security, vpn_client::SecurityPolicy::STRICT);
        assert!(config.needs_prompter(), "the one-time code is prompted");
        let shown = format!("{:?}", ConnectConfig::Ipsec(config));
        assert!(!shown.contains("SECRET"), "{shown}");
    }

    #[test]
    fn legacy_mechanisms_are_allowed_by_name_and_only_where_they_apply() {
        use vpn_client::LegacyMechanism;
        let with = |list: &str| {
            fixture(&PROFILE.replace("otp = \"append\"", &format!("allow_legacy = {list}")))
                .convert()
        };
        let config = ipsec(with("[\"ike-rsa-sha1-auth\"]").expect("convert"));
        assert_eq!(
            config.security.allowed().collect::<Vec<_>>(),
            [LegacyMechanism::IkeRsaSha1Auth]
        );
        for (list, needle) in [
            ("[\"all\"]", "unknown mechanism"),
            ("[\"ppp-mschapv1\"]", "unknown mechanism"),
            ("[\"ppp-mschapv2\"]", "does not apply to an IKEv2 tunnel"),
            ("[\"openvpn-tls1-prf-data-keys\"]", "does not apply"),
        ] {
            let Err(error) = with(list) else {
                panic!("{list} accepted")
            };
            let error = error.to_string();
            assert!(error.contains(needle), "{list}: {error}");
        }
    }

    #[test]
    fn an_eap_tls_profile_loads_a_certificate_instead_of_a_password() {
        let fields = "eap_server_name = \"radius.example.com\"\neap_ca_file = \"gw-ca.pem\"\n\
                      cert_file = \"client.pem\"\nkey_file = \"client.key\"";
        let text = PROFILE
            .replace("password_file = \"alice.pass\"\n", "")
            .replace("otp = \"append\"", fields);
        let load = |text: &str| {
            let f = fixture(text);
            f.write("client.pem", client_pem().as_bytes(), 0o644);
            f.write("client.key", client_key().as_bytes(), 0o600);
            f
        };
        let config = ipsec(load(&text).convert().expect("convert"));
        let tls = config.eap_tls.as_ref().expect("EAP-TLS");
        assert_eq!(tls.identity, "alice@example.com");
        assert_eq!(tls.server.name, "radius.example.com");
        assert!(config.eap_password.is_none() && !config.needs_prompter());

        // Revocation lists in the CA files reach both checks.
        let f = load(&text);
        let bundle = format!("{}{}", ca_pem(), crl_pem());
        f.write("gw-ca.pem", bundle.as_bytes(), 0o644);
        let with_crl = ipsec(f.convert().expect("convert"));
        assert_eq!(with_crl.ca_pem, bundle);
        let server = &with_crl.eap_tls.as_ref().expect("EAP-TLS").server;
        assert!(server.ca.len() > tls.server.ca.len());
        assert!(server.ca.starts_with(&tls.server.ca));
        let bad = format!(
            "{}{}",
            ca_pem(),
            ca_pem().replace("CERTIFICATE", "X509 CRL")
        );
        f.write("gw-ca.pem", bad.as_bytes(), 0o644);
        let error = f.error();
        assert!(
            error.contains("eap_ca_file: certificate revocation list"),
            "{error}"
        );

        for (from, to, needle) in [
            ("key_file = \"client.key\"", "", "together"),
            (
                "cert_file = ",
                "password_file = \"alice.pass\"\ncert_file = ",
                "MSCHAPv2 only",
            ),
        ] {
            let error = load(&text.replace(from, to)).error();
            assert!(error.contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn a_pre_shared_key_profile_needs_its_opt_in_and_no_certificate_fields() {
        let text = "protocol = \"ipsec\"\n\n[ipsec]\ngateway = \"vpn.example.com:4500\"\n\
                    gateway_id = \"192.0.2.1\"\npsk_file = \"alice.pass\"\n";
        let allowed = format!("{text}allow_legacy = [\"ike-preshared-key\"]\n");
        let config = ipsec(fixture(&allowed).convert().expect("convert"));
        assert!(config.psk.is_some() && config.ca_pem.is_empty() && !config.needs_prompter());
        assert!(!format!("{:?}", ConnectConfig::Ipsec(config)).contains("SECRET"));
        let error = fixture(text).error();
        assert!(error.contains("ike-preshared-key"), "{error}");
        let error = fixture(&format!("{allowed}ca_file = \"gw-ca.pem\"\n")).error();
        assert!(error.contains("psk_file replaces"), "{error}");
        let error = fixture(&text.replace("psk_file = \"alice.pass\"", "")).error();
        assert!(error.contains("ca_file is required"), "{error}");
    }

    #[test]
    fn without_a_password_file_the_password_is_prompted() {
        let text = PROFILE
            .replace("password_file = \"alice.pass\"\n", "")
            .replace(
                "otp = \"append\"",
                "otp = \"none\"\nfortigate_compat = true\npush_wait_secs = 30",
            );
        let config = ipsec(fixture(&text).convert().expect("convert"));
        assert!(config.eap_password.is_none());
        assert!(config.needs_prompter());
        assert!(config.fortigate_compat);
        assert_eq!(config.push_wait, Some(std::time::Duration::from_secs(30)));
        assert!(format!("{:?}", ConnectConfig::Ipsec(config)).contains("<prompt>"));
    }

    #[test]
    fn fields_are_checked_by_name() {
        for (from, to, needle) in [
            ("otp = \"append\"", "otp = \"push\"", "otp must be"),
            (
                "vpn.example.com:4500",
                "vpn.example.com",
                "expected host:port",
            ),
            ("alice@example.com", "alice smith", "eap_identity"),
            (
                "dpd_interval_secs = 45",
                "dpd_interval_secs = 1",
                "dpd_interval",
            ),
            ("mtu = 1380", "mtu = 70000", "parse error"),
            ("mtu = 1380", "mtu = 1279\nipv6 = true", "ipv6 needs"),
        ] {
            let text = fixture(&PROFILE.replace(from, to)).error();
            assert!(text.contains(needle), "{needle}: {text}");
        }
        let with_ipv6 = PROFILE.replace("mtu = 1380", "mtu = 1380\nipv6 = true");
        assert!(ipsec(fixture(&with_ipv6).convert().expect("convert")).ipv6);
        let text = fixture(&format!("{PROFILE}eap_password = \"hunter2-SECRET\"\n")).error();
        assert!(text.contains("parse error at byte"), "{text}");
    }

    #[test]
    fn ipsec_passwords_are_bounded_at_255_bytes() {
        let f = fixture(PROFILE);
        f.write("alice.pass", "p".repeat(255).as_bytes(), 0o600);
        f.convert().expect("255-byte password refused");
        f.write(
            "alice.pass",
            format!("{}-SECRET", "p".repeat(255)).as_bytes(),
            0o600,
        );
        assert!(f.error().contains("holds more than 255 bytes"));
    }

    #[test]
    fn missing_files_are_named_by_field() {
        for (file, field) in [("gw-ca.pem", "ca_file"), ("alice.pass", "password_file")] {
            let f = fixture(PROFILE);
            fs::remove_file(f.path(file)).expect("remove");
            let text = f.error();
            assert!(text.contains(field), "{field}: {text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_password_file_must_be_owner_only_and_not_a_symlink() {
        let f = fixture(PROFILE);
        chmod(&f.path("alice.pass"), 0o604);
        assert!(f.error().contains("chmod 600"));
        let f = fixture(PROFILE);
        fs::rename(f.path("alice.pass"), f.path("real")).expect("rename");
        std::os::unix::fs::symlink(f.path("real"), f.path("alice.pass")).expect("symlink");
        assert!(f.error().contains("symlink"));
        let f = fixture(PROFILE);
        chmod(&f.path("gw-ca.pem"), 0o646);
        assert!(f.error().contains("chmod go-w"));
    }

    #[test]
    fn absolute_and_parent_relative_paths_resolve_like_key_paths() {
        let f = fixture(PROFILE);
        let sub = f.path("profiles");
        fs::create_dir(&sub).expect("mkdir");
        chmod(&sub, 0o755);
        let absolute = f.path("gw-ca.pem").display().to_string();
        let text = PROFILE
            .replace("\"gw-ca.pem\"", &format!("'{absolute}'"))
            .replace("\"alice.pass\"", "'../alice.pass'");
        fs::write(sub.join("company.toml"), text).expect("write profile");
        chmod(&sub.join("company.toml"), 0o644);
        // The password file alone needs the caller's consent.
        let load = || Profile::load(&sub, "company").expect("load");
        let refused = load()
            .into_connect_config()
            .expect_err("outside")
            .to_string();
        assert!(
            refused.contains("password_file must name a file inside"),
            "{refused}"
        );
        load()
            .allow_outside_secrets(true)
            .into_connect_config()
            .expect("parent-relative and absolute paths refused");
    }
}

/// The writer the importer uses.
#[cfg(feature = "openvpn")]
mod writer {
    use vpn_client::{NewFile, OpenVpnSection, ProfileSection, UserAuthSection, write_profile};

    use super::*;

    fn section() -> ProfileSection {
        ProfileSection::OpenVpn(OpenVpnSection {
            redirect_gateway: true,
            redirect_gateway_ipv6: true,
            allow_legacy: Vec::new(),
            remotes: vec!["vpn.example.com:1194".into()],
            ca_file: "imported-ca.pem".into(),
            cert_file: Some("imported.pem".into()),
            key_file: Some("imported.key".into()),
            verify_x509_name: Some("vpn.example.com".into()),
            insecure_any_server_name: false,
            tls_crypt_key_file: Some("imported-tc.key".into()),
            tls_auth_key_file: None,
            tls_auth_digest: None,
            reneg_sec: Some(0),
            mtu: None,
            user_auth: Some(UserAuthSection {
                username: "alice".into(),
                password_file: None,
            }),
        })
    }

    fn files() -> Vec<NewFile<'static>> {
        vec![
            NewFile {
                name: "imported-ca.pem",
                contents: ca_pem().as_bytes(),
            },
            NewFile {
                name: "imported.pem",
                contents: client_pem().as_bytes(),
            },
            NewFile {
                name: "imported.key",
                contents: client_key().as_bytes(),
            },
            NewFile {
                name: "imported-tc.key",
                contents: static_key().as_bytes(),
            },
        ]
    }

    fn profiles_dir() -> TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        chmod(dir.path(), 0o700);
        dir
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read dir")
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_written_profile_loads_back_to_the_same_configuration() {
        let dir = profiles_dir();
        let path =
            write_profile(dir.path(), "imported", &section(), &files(), false).expect("write");
        assert_eq!(path, dir.path().join("imported.toml"));
        assert_eq!(
            entries(dir.path()),
            [
                "imported-ca.pem",
                "imported-tc.key",
                "imported.key",
                "imported.pem",
                "imported.toml"
            ]
        );
        let profile = Profile::load(dir.path(), "imported").expect("load");
        assert_eq!(profile.section(), &section());
        let ConnectConfig::OpenVpn(config) = profile.into_connect_config().expect("convert") else {
            panic!("not OpenVPN");
        };
        assert_eq!(config.ca_pem, ca_pem());
        assert_eq!(config.reneg_sec, std::time::Duration::ZERO);
        assert!(config.redirect_gateway && config.redirect_gateway_ipv6);
        assert!(config.needs_prompter());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |f: &str| {
                fs::metadata(dir.path().join(f))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777
            };
            assert_eq!(mode("imported.toml"), 0o644);
            for f in [
                "imported-ca.pem",
                "imported.pem",
                "imported.key",
                "imported-tc.key",
            ] {
                assert_eq!(mode(f), 0o600, "{f}");
            }
        }
    }

    #[cfg(feature = "ipsec")]
    #[test]
    fn an_ipsec_profile_round_trips_with_its_password_file() {
        let dir = profiles_dir();
        let section = ProfileSection::Ipsec(vpn_client::IpsecSection {
            gateway: "vpn.example.com:4500".into(),
            gateway_id: "vpn.example.com".into(),
            ca_file: Some("gw-ca.pem".into()),
            eap_identity: "alice@example.com".into(),
            password_file: Some("alice.pass".into()),
            eap_server_name: None,
            eap_ca_file: None,
            cert_file: None,
            key_file: None,
            psk_file: None,
            otp: Some("append".into()),
            dpd_interval_secs: Some(30),
            mtu: Some(1400),
            ipv6: false,
            allow_legacy: vec!["ike-rsa-sha1-auth".into()],
            fortigate_compat: true,
            push_wait_secs: None,
        });
        let password = password_file();
        let files = [
            NewFile {
                name: "gw-ca.pem",
                contents: ca_pem().as_bytes(),
            },
            NewFile {
                name: "alice.pass",
                contents: &password,
            },
        ];
        write_profile(dir.path(), "gw", &section, &files, false).expect("write");
        let profile = Profile::load(dir.path(), "gw").expect("load");
        assert_eq!(profile.section(), &section);
        let ConnectConfig::Ipsec(config) = profile.into_connect_config().expect("convert") else {
            panic!("not IPsec");
        };
        assert!(config.eap_password.is_some() && config.fortigate_compat);
    }

    /// A directory the loader would refuse is refused before anything is staged, with
    /// the loader's message.
    #[cfg(unix)]
    #[test]
    fn a_directory_the_loader_refuses_is_refused_before_writing() {
        let dir = profiles_dir();
        chmod(dir.path(), 0o770);
        let err = write_profile(dir.path(), "imported", &section(), &files(), false)
            .expect_err("wrote into a group-writable directory");
        assert!(err.to_string().contains("chmod go-w"), "{err}");
        assert!(entries(dir.path()).is_empty());
        chmod(dir.path(), 0o700);
        write_profile(dir.path(), "imported", &section(), &files(), false).expect("write");
    }

    #[test]
    fn an_existing_profile_or_file_is_replaced_only_with_force() {
        let dir = profiles_dir();
        fs::write(dir.path().join("imported.key"), "old").expect("write");
        chmod(&dir.path().join("imported.key"), 0o600);
        let err = write_profile(dir.path(), "imported", &section(), &files(), false)
            .expect_err("overwrote without force");
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(entries(dir.path()), ["imported.key"]);
        assert_eq!(fs::read(dir.path().join("imported.key")).unwrap(), b"old");

        write_profile(dir.path(), "imported", &section(), &files(), true).expect("force");
        assert_eq!(
            fs::read(dir.path().join("imported.key")).unwrap(),
            client_key().as_bytes()
        );
        let err = write_profile(dir.path(), "imported", &section(), &files(), false)
            .expect_err("overwrote the profile without force");
        assert!(err.to_string().contains("already exists"), "{err}");
        Profile::load(dir.path(), "imported")
            .and_then(Profile::into_connect_config)
            .expect("forced profile loads");
    }

    #[test]
    fn a_failed_write_leaves_no_new_file_behind() {
        let dir = profiles_dir();
        // A non-empty directory where the third file goes: its rename fails after the
        // first two were placed.
        let blocker = dir.path().join("imported.key");
        fs::create_dir(&blocker).expect("mkdir");
        fs::write(blocker.join("keep"), "x").expect("write");
        let err = write_profile(dir.path(), "imported", &section(), &files(), true)
            .expect_err("wrote over a directory");
        assert!(!err.to_string().contains("BEGIN"), "{err}");
        assert_eq!(entries(dir.path()), ["imported.key"]);
    }

    #[test]
    fn file_names_must_stay_in_the_directory() {
        let dir = profiles_dir();
        for name in [
            "../escape.key",
            "sub/escape.key",
            "sub\\escape.key",
            "",
            ".hidden",
            "other.toml",
            "imported.toml",
            "C:escape.key",
        ] {
            let files = [NewFile {
                name,
                contents: b"x",
            }];
            write_profile(dir.path(), "imported", &section(), &files, false).expect_err(name);
        }
        let twice = [
            NewFile {
                name: "a.key",
                contents: b"x",
            },
            NewFile {
                name: "A.KEY",
                contents: b"y",
            },
        ];
        assert!(
            write_profile(dir.path(), "imported", &section(), &twice, false)
                .expect_err("duplicate name")
                .to_string()
                .contains("twice")
        );
        write_profile(dir.path(), "../imported", &section(), &[], false)
            .expect_err("profile name outside the directory");
        assert!(entries(dir.path()).is_empty());
    }

    #[test]
    fn new_file_debug_hides_the_contents() {
        let file = NewFile {
            name: "alice.pass",
            contents: b"hunter2-SECRET",
        };
        let shown = format!("{file:?}");
        assert!(
            shown.contains("alice.pass") && !shown.contains("SECRET"),
            "{shown}"
        );
    }
}

/// Windows ACL checks for the new file kinds. The tests change ACLs with `icacls` and
/// name principals by SID, so they do not depend on the system language.
#[cfg(all(windows, feature = "openvpn"))]
mod windows_acl {
    use std::process::Command;

    use super::*;

    const USERS: &str = "S-1-5-32-545";

    fn grant(path: &Path, rights: &str) {
        let output = Command::new("icacls")
            .arg(path)
            .args(["/grant", &format!("*{USERS}:{rights}")])
            .output()
            .expect("run icacls");
        assert!(output.status.success(), "icacls {}", path.display());
    }

    fn fixture() -> Fixture {
        let password = password_file();
        Fixture::new(
            r#"protocol = "openvpn"
[openvpn]
remotes = ["vpn.example.com:1194"]
ca_file = "ca.pem"
verify_x509_name = "vpn.example.com"
tls_crypt_key_file = "tc.key"
[openvpn.user_auth]
username = "alice"
password_file = "alice.pass"
"#,
            &[
                ("ca.pem", ca_pem().as_bytes(), 0),
                ("tc.key", static_key().as_bytes(), 0),
                ("alice.pass", &password, 0),
            ],
        )
    }

    #[test]
    fn windows_secret_files_readable_by_users_are_refused() {
        for file in ["tc.key", "alice.pass"] {
            let f = fixture();
            grant(&f.path(file), "R");
            let text = f.error();
            assert!(text.contains(USERS) && text.contains("icacls"), "{text}");
        }
        let f = fixture();
        grant(&f.path("alice.pass"), "R");
        assert!(f.error().contains("password file"));
    }

    #[test]
    fn windows_certificate_files_may_be_read_but_not_written_by_others() {
        let f = fixture();
        grant(&f.path("ca.pem"), "R");
        f.convert().expect("readable certificate refused");
        grant(&f.path("ca.pem"), "W");
        let text = f.error();
        assert!(
            text.contains("certificate file") && text.contains(USERS),
            "{text}"
        );
    }

    #[test]
    fn windows_network_and_device_secret_paths_are_refused() {
        for path in [r"\\server\share\alice.pass", r"\\.\pipe\alice"] {
            let f = fixture();
            let text = fs::read_to_string(f.path("company.toml")).unwrap().replace(
                "password_file = \"alice.pass\"",
                &format!("password_file = '{path}'"),
            );
            fs::write(f.path("company.toml"), text).unwrap();
            let err = f.error();
            assert!(err.contains("must be a local file path"), "{path}: {err}");
        }
    }

    #[test]
    fn windows_written_secret_files_pass_the_key_file_check() {
        use vpn_client::{NewFile, OpenVpnSection, ProfileSection, write_profile};

        let dir = tempfile::tempdir().expect("tempdir");
        let section = ProfileSection::OpenVpn(OpenVpnSection {
            redirect_gateway: true,
            redirect_gateway_ipv6: true,
            allow_legacy: Vec::new(),
            remotes: vec!["vpn.example.com:1194".into()],
            ca_file: "ca.pem".into(),
            cert_file: Some("client.pem".into()),
            key_file: Some("client.key".into()),
            verify_x509_name: None,
            insecure_any_server_name: false,
            tls_crypt_key_file: Some("tc.key".into()),
            tls_auth_key_file: None,
            tls_auth_digest: None,
            reneg_sec: None,
            mtu: None,
            user_auth: None,
        });
        let files = [
            NewFile {
                name: "ca.pem",
                contents: ca_pem().as_bytes(),
            },
            NewFile {
                name: "client.pem",
                contents: client_pem().as_bytes(),
            },
            NewFile {
                name: "client.key",
                contents: client_key().as_bytes(),
            },
            NewFile {
                name: "tc.key",
                contents: static_key().as_bytes(),
            },
        ];
        write_profile(dir.path(), "imported", &section, &files, false).expect("write");
        Profile::load(dir.path(), "imported")
            .and_then(Profile::into_connect_config)
            .expect("written profile refused");
    }
}

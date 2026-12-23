//! The SSTP profile boundary, with only throwaway certificates in a temporary directory.
use super::{
    PEER,
    peer::{Fixture, establish, fixture, frame},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{fs, net::SocketAddr, time::Duration};
use tempfile::TempDir;
use tokio::{net::TcpListener, time::timeout};
use vpn_client::{
    ConnectConfig, Error, NewFile, Profile, ProfileSection, SstpSection, VpnClient, write_profile,
};
use zeroize::Zeroizing;

fn pem(label: &str, bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2 + 128));
    out.push_str(&format!("-----BEGIN {label}-----\n"));
    STANDARD.encode_string(bytes, &mut out);
    out.push_str(&format!("\n-----END {label}-----\n"));
    out
}

fn files(endpoint: SocketAddr, fixture: &Fixture) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let section = ProfileSection::Sstp(SstpSection {
        endpoint,
        gateway_name: fixture.gateway.name.clone(),
        gateway_ca_file: "https.pem".into(),
        eap_server_name: Some(fixture.auth.server.name.clone()),
        eap_ca_file: Some("eap.pem".into()),
        eap_identity: Some(fixture.auth.identity.clone()),
        cert_file: Some("client.pem".into()),
        key_file: Some("client.key".into()),
        username: None,
        password_file: None,
        allow_legacy: Vec::new(),
        routes: vec!["10.0.1.0/24".parse().unwrap()],
    });
    let https = pem("CERTIFICATE", &fixture.gateway.ca);
    let eap = pem("CERTIFICATE", &fixture.auth.server.ca);
    let cert = pem("CERTIFICATE", &fixture.auth.chain[0]);
    let key = pem("PRIVATE KEY", fixture.auth.private_key.secret_der());
    let profile = write_profile(
        dir.path(),
        "test",
        &section,
        &[
            NewFile {
                name: "https.pem",
                contents: https.as_bytes(),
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
    assert!(!fs::read_to_string(profile).unwrap().contains("-----BEGIN"));
    let loaded = Profile::load(dir.path(), "test").unwrap();
    assert_eq!(loaded.section(), &section);
    assert_eq!(loaded.protocol, "sstp");
    assert!(!format!("{section:?}").contains("anonymous"));
    dir
}

fn convert(dir: &TempDir) -> Result<ConnectConfig, Error> {
    Profile::load(dir.path(), "test")?.into_connect_config()
}

fn refusal(dir: &TempDir) -> String {
    let err = convert(dir).expect_err("unexpected SSTP profile acceptance");
    for message in [err.to_string(), format!("{err:?}")] {
        assert!(!message.contains("DO_NOT_PRINT"));
        assert!(!message.contains("-----BEGIN"));
    }
    err.to_string()
}

#[tokio::test]
async fn checked_profile_authenticates_on_loopback_without_password_or_rebinding() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut fixture = fixture(true);
    assert_ne!(fixture.gateway.ca, fixture.auth.server.ca);
    let dir = files(endpoint, &fixture);
    let config = convert(&dir).unwrap();
    assert_eq!(format!("{config:?}"), "ConnectConfig::Sstp(<redacted>)");
    assert!(config.supports_rebinding());
    assert!(!config.needs_prompter());
    // No lazy access to these files once the per-attempt configuration exists.
    dir.close().unwrap();
    let server = async {
        let (socket, from) = listener.accept().await.unwrap();
        assert!(from.ip().is_loopback());
        socket.set_nodelay(true).unwrap();
        let mut io = fixture.tls.accept(socket).await.unwrap();
        establish(&mut io, &mut fixture.inner, fixture.digest, endpoint.port()).await;
        assert_eq!(&frame(&mut io).await[..6], &[16, 1, 0, 20, 0, 6]);
    };
    let user = async {
        let client = VpnClient::new();
        let session = client.connect(config, Default::default()).await.unwrap();
        assert_eq!(session.tunnel_config().dns, [PEER]);
        assert_eq!(session.tunnel_config().routes[0].to_string(), "10.0.1.0/24");
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(10), async {
        tokio::join!(server, user);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_revocation_list_in_the_ca_file_is_enforced() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = fixture(true);
    let dir = files(listener.local_addr().unwrap(), &fixture);
    let list = vpn_trust::testing::crl(&fixture.issuers[0], &[&fixture.servers[0]], 5);
    let https = dir.path().join("https.pem");
    let ca = fs::read_to_string(&https).unwrap();
    fs::write(&https, format!("{ca}{}", list.pem().unwrap())).unwrap();
    let config = convert(&dir).unwrap();
    let client = VpnClient::new();
    let (accepted, session) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            async {
                let (socket, _) = listener.accept().await.unwrap();
                fixture.tls.accept(socket).await.is_ok()
            },
            client.connect(config, Default::default())
        )
    })
    .await
    .unwrap();
    assert!(!accepted);
    let error = session.err().expect("a revoked gateway").to_string();
    assert!(error.contains("Revoked"), "{error}");
}

#[test]
fn strict_toml_rejects_inline_secrets_host_endpoints_and_default_routes() {
    let dir = files("127.0.0.1:443".parse().unwrap(), &fixture(true));
    let path = dir.path().join("test.toml");
    let valid = fs::read_to_string(&path).unwrap();
    for bad in [
        format!("{valid}\npassword = \"DO_NOT_PRINT\""),
        format!("{valid}\nprivate_key = \"DO_NOT_PRINT\""),
        format!("{valid}\ninsecure = true"),
        valid.replace("127.0.0.1:443", "vpn.test:443"),
        valid.replace("eap_ca_file", "missing_eap_ca"),
        valid.replace("10.0.1.0/24", "0.0.0.0/0"),
    ] {
        assert_ne!(bad, valid);
        fs::write(&path, bad).unwrap();
        refusal(&dir);
    }
}

#[test]
fn mschapv2_profile_needs_its_opt_in_and_excludes_eap_tls() {
    let dir = files("127.0.0.1:443".parse().unwrap(), &fixture(true));
    let path = dir.path().join("test.toml");
    let eap = fs::read_to_string(&path).unwrap();
    let secret = dir.path().join("ppp.password");
    fs::write(&secret, "DO_NOT_PRINT\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let fields = "username = \"user\"\npassword_file = \"ppp.password\"\n";
    let allow = "allow_legacy = [\"ppp-mschapv2\"]\n";
    let base = "protocol = \"sstp\"\n[sstp]\nendpoint = \"127.0.0.1:443\"\n\
                gateway_name = \"sstp.test\"\ngateway_ca_file = \"https.pem\"\n\
                routes = [\"10.0.1.0/24\"]\n";
    fs::write(&path, format!("{base}{fields}{allow}")).unwrap();
    assert!(matches!(convert(&dir), Ok(ConnectConfig::Sstp(_))));
    fs::write(&path, format!("{base}{fields}")).unwrap();
    assert!(refusal(&dir).contains("ppp-mschapv2"));
    fs::write(&path, format!("{base}{allow}")).unwrap();
    assert!(refusal(&dir).contains("needs either"));
    fs::write(&path, format!("{eap}{fields}{allow}")).unwrap();
    assert!(refusal(&dir).contains("needs either"));
    fs::write(&path, format!("{base}{fields}allow_legacy = [\"ikev1\"]\n")).unwrap();
    assert!(refusal(&dir).contains("does not apply"));
}

#[test]
fn checks_pem_types_counts_key_pair_and_size_before_connect() {
    let dir = files("127.0.0.1:443".parse().unwrap(), &fixture(true));
    let https = dir.path().join("https.pem");
    let ca = fs::read(&https).unwrap();
    fs::write(&https, ca.repeat(2)).unwrap();
    assert!(refusal(&dir).contains("gateway_ca_file"));
    let ca_text = String::from_utf8(ca.clone()).unwrap();
    for (extra, reason) in [
        (
            ca_text.replace("CERTIFICATE", "X509 CRL"),
            "revocation list",
        ),
        (ca_text.replace("CERTIFICATE", "PRIVATE KEY"), "unexpected"),
        (ca_text.replace("CERTIFICATE", "SOMETHING"), "unexpected"),
    ] {
        fs::write(&https, format!("{ca_text}{extra}")).unwrap();
        let refusal = refusal(&dir);
        assert!(refusal.contains("gateway_ca_file"), "{refusal}");
        assert!(refusal.contains(reason), "{refusal}");
    }
    // The reader skips a marker that does not start a line, as when a file without a final
    // newline comes first. The list must not go missing with it.
    let list = ca_text.replace("CERTIFICATE", "X509 CRL");
    for joined in [
        format!("{}{list}", ca_text.trim_end()),
        format!("{ca_text} {list}"),
        format!("{ca_text}\u{feff}{list}"),
        // Markers that an editor or mail program changed, and none at all.
        format!("{ca_text}{}", list.replace("-----BEGIN", "----- BEGIN")),
        format!("{ca_text}{}", list.replace("-----", "\u{2014}")),
        format!("{ca_text}{}", list.split_once('\n').unwrap().1),
    ] {
        fs::write(&https, joined).unwrap();
        let refusal = refusal(&dir);
        assert!(refusal.contains("gateway_ca_file"), "{refusal}");
        assert!(refusal.contains("unexpected"), "{refusal}");
    }
    fs::write(&https, &ca).unwrap();

    let key = dir.path().join("client.key");
    fs::write(&key, &ca).unwrap();
    assert!(refusal(&dir).contains("key_file"));
    fs::write(&key, b"DO_NOT_PRINT").unwrap();
    assert!(refusal(&dir).contains("key_file"));
    fs::write(&key, vec![0; 16 * 1024 + 1]).unwrap();
    assert!(refusal(&dir).contains("larger than"));
    let other = pem("PRIVATE KEY", fixture(true).auth.private_key.secret_der());
    let duplicate = Zeroizing::new(other.repeat(2));
    fs::write(&key, duplicate.as_bytes()).unwrap();
    assert!(refusal(&dir).contains("key_file"));
    fs::write(&key, other.as_bytes()).unwrap();
    assert!(refusal(&dir).contains("EAP-TLS"));
}

#[cfg(unix)]
#[test]
fn refuses_insecure_certificate_or_key_permissions_and_symlinked_key() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = files("127.0.0.1:443".parse().unwrap(), &fixture(true));
    let cert = dir.path().join("eap.pem");
    fs::set_permissions(&cert, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(refusal(&dir).contains("writable"));
    fs::set_permissions(&cert, fs::Permissions::from_mode(0o600)).unwrap();
    let key = dir.path().join("client.key");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(refusal(&dir).contains("group/others"));
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&key, dir.path().join("moved.key")).unwrap();
    symlink("moved.key", &key).unwrap();
    refusal(&dir);
}

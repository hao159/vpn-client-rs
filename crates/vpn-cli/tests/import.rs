//! `vpn-client profiles import`: `.ovpn` fixtures converted into profiles, refusals by
//! name with exit code 2, and the round trip through `Profile::load`.

#![cfg(feature = "openvpn")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;
use vpn_client::testing::pki::profile_pki;
use vpn_client::{ConnectConfig, OpenVpnConfig, Profile};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ovpn");
/// The password in every credentials file; nothing written may contain it.
const PASSWORD: &str = "hunter2-SECRET";

/// A directory holding one `.ovpn` and the files it names, and a profiles directory.
struct Setup {
    src: TempDir,
    profiles: TempDir,
}

impl Setup {
    /// Copies fixture `name` into a fresh directory, with the run's certificates and
    /// keys in place of `@CA@`, `@CERT@` and `@KEY@`.
    fn new(name: &str) -> Self {
        let pki = profile_pki();
        let text = fs::read_to_string(Path::new(FIXTURES).join(name)).expect("fixture");
        let text = text
            .replace("@CA@", pki.ca_pem.trim_end())
            .replace("@CERT@", pki.client_cert_pem.trim_end())
            .replace("@KEY@", pki.client_key_pem.trim_end());
        let setup = Setup {
            src: tempfile::tempdir().expect("tempdir"),
            profiles: private_dir(),
        };
        setup.write(name, text.as_bytes());
        setup
    }

    /// A setup whose `.ovpn` is the m2 client config followed by `extra`.
    /// Also returns the line number of the first line of `extra`.
    fn m2_with(extra: &str) -> (Self, usize) {
        let setup = Setup::new("m2-client.ovpn");
        let path = setup.src.path().join("m2-client.ovpn");
        let mut text = fs::read_to_string(&path).expect("read");
        let first = text.lines().count() + 1;
        text.push_str(extra);
        fs::write(path, text).expect("write");
        (setup, first)
    }

    fn write(&self, file: &str, contents: &[u8]) {
        let path = self.src.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
        fs::write(path, contents).expect("write");
    }

    /// Writes the files `provider-files.ovpn` names.
    fn provider_files(&self) {
        let pki = profile_pki();
        self.write("ca.crt", pki.ca_pem.as_bytes());
        self.write("client.crt", pki.client_cert_pem.as_bytes());
        self.write("client.key", pki.client_key_pem.as_bytes());
        self.write("ta.key", pki.static_key.as_bytes());
        self.write("creds.txt", format!("alice\n{PASSWORD}\n").as_bytes());
    }

    fn import(&self, fixture: &str, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vpn-client"))
            .arg("--profiles-dir")
            .arg(self.profiles.path())
            .args(["profiles", "import"])
            .arg(self.src.path().join(fixture))
            .args(["--name", "office"])
            .args(extra)
            .output()
            .expect("run vpn-client")
    }

    fn written(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.profiles.path())
            .expect("read dir")
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn load(&self) -> OpenVpnConfig {
        load(self.profiles.path(), "office")
    }
}

/// A directory that passes the profile-directory check whatever the umask.
fn private_dir() -> TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    dir
}

/// Writes a file with `mode` on unix, whatever the umask.
fn write_mode(path: &Path, contents: &[u8], mode: u32) {
    fs::write(path, contents).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }
    #[cfg(not(unix))]
    let _ = mode;
}

fn load(dir: &Path, name: &str) -> OpenVpnConfig {
    let profile = Profile::load(dir, name).expect("load profile");
    match profile.into_connect_config().expect("connect config") {
        ConnectConfig::OpenVpn(config) => config,
        other => panic!("not OpenVPN: {other:?}"),
    }
}

fn lf(text: &str) -> String {
    text.replace("\r\n", "\n")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The import succeeded and printed the profile path.
fn assert_imported(setup: &Setup, out: &Output) {
    assert!(out.status.success(), "{}", stderr(out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        setup
            .profiles
            .path()
            .join("office.toml")
            .display()
            .to_string()
    );
}

/// The import was refused with exit code 2, naming `line` and `what`, and wrote nothing.
fn assert_refused(setup: &Setup, out: &Output, line: usize, what: &str) {
    let err = stderr(out);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains(&format!("line {line}:")), "{err}");
    assert!(err.contains(what), "{err}");
    assert!(setup.written().is_empty(), "{:?}", setup.written());
}

#[test]
fn the_m2_client_config_imports_and_loads() {
    let setup = Setup::new("m2-client.ovpn");
    let out = setup.import("m2-client.ovpn", &[]);
    assert_imported(&setup, &out);
    assert_eq!(
        setup.written(),
        ["office.ca.crt", "office.crt", "office.key", "office.toml"]
    );
    let err = stderr(&out);
    for ignored in [
        "line 11: `keepalive`",
        "line 12: `explicit-exit-notify`",
        "line 13: `verb`",
    ] {
        assert!(err.contains(ignored), "{err}");
    }
    assert!(!err.contains("BEGIN"), "{err}");

    let config = setup.load();
    let pki = profile_pki();
    assert_eq!(config.remotes, ["127.0.0.1:1194"]);
    // Inline blocks are read line by line, so they come out with `\n` endings
    // whatever the generator used (`\r\n` on Windows).
    assert_eq!(lf(&config.ca_pem), lf(&pki.ca_pem));
    assert_eq!(
        lf(&config.client_cert.as_ref().unwrap().cert_chain_pem),
        lf(&pki.client_cert_pem)
    );
    assert!(config.user_auth.is_none());
    #[cfg(unix)]
    for (file, mode) in [
        ("office.key", 0o600),
        ("office.ca.crt", 0o600),
        ("office.toml", 0o644),
    ] {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(setup.profiles.path().join(file)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, mode, "{file}");
    }
}

#[test]
fn password_only_import_needs_no_client_key_and_keeps_the_server_pin() {
    let setup = Setup::new("password-only.ovpn");
    setup.write("auth.txt", format!("alice\n{PASSWORD}\n").as_bytes());
    let out = setup.import("password-only.ovpn", &[]);
    assert_imported(&setup, &out);
    assert_eq!(setup.written(), ["office.ca.crt", "office.toml"]);
    assert!(!stderr(&out).contains(PASSWORD));
    assert!(!String::from_utf8_lossy(&out.stdout).contains(PASSWORD));
    for name in setup.written() {
        let text = fs::read_to_string(setup.profiles.path().join(name)).unwrap();
        assert!(!text.contains(PASSWORD));
    }

    let config = setup.load();
    assert!(config.client_cert.is_none());
    assert_eq!(config.verify_x509_name.as_deref(), Some("vpnrs-m2-server"));
    assert!(!config.insecure_any_server_name);
    let auth = config.user_auth.unwrap();
    assert_eq!(auth.username, "alice");
    assert!(auth.password.is_none(), "the imported profile must prompt");
}

#[test]
fn provider_files_import_with_every_path_listed_and_no_password() {
    let setup = Setup::new("provider-files.ovpn");
    setup.provider_files();
    let out = setup.import("provider-files.ovpn", &[]);
    assert_imported(&setup, &out);
    let err = stderr(&out);
    for (line, file) in [
        (13, "ca.crt"),
        (14, "client.crt"),
        (15, "client.key"),
        (16, "ta.key"),
        (19, "creds.txt"),
    ] {
        let listed = err.lines().any(|l| {
            l.starts_with(&format!("line {line}: ")) && l.contains("reading") && l.ends_with(file)
        });
        assert!(listed, "{file}: {err}");
    }
    assert!(
        err.contains("prompts for it") && err.contains("password_file"),
        "{err}"
    );
    assert_eq!(
        setup.written(),
        [
            "office.ca.crt",
            "office.crt",
            "office.key",
            "office.ta.key",
            "office.toml"
        ]
    );
    for file in setup.written() {
        let contents = fs::read(setup.profiles.path().join(&file)).unwrap();
        assert!(
            !contents
                .windows(PASSWORD.len())
                .any(|w| w == PASSWORD.as_bytes()),
            "{file}"
        );
    }
    assert!(!err.contains(PASSWORD), "{err}");

    let config = setup.load();
    assert_eq!(
        config.remotes,
        [
            "vpn1.example.com:1194",
            "vpn2.example.com:1195",
            "[2001:db8::7]:1194"
        ]
    );
    assert_eq!(config.verify_x509_name.as_deref(), Some("vpn.example.com"));
    assert!(config.needs_prompter(), "the password is prompted");
}

/// The imported profile builds the same configuration as the profile written by hand
/// from the same files.
#[test]
fn an_imported_profile_matches_its_hand_written_equivalent() {
    let setup = Setup::new("provider-files.ovpn");
    setup.provider_files();
    assert_imported(&setup, &setup.import("provider-files.ovpn", &[]));

    let pki = profile_pki();
    let hand = private_dir();
    for (file, contents) in [
        ("ca.pem", &pki.ca_pem),
        ("client.pem", &pki.client_cert_pem),
        ("client.key", &pki.client_key_pem),
        ("ta.key", &pki.static_key),
    ] {
        write_mode(&hand.path().join(file), contents.as_bytes(), 0o600);
    }
    write_mode(
        &hand.path().join("office.toml"),
        br#"protocol = "openvpn"

[openvpn]
remotes = ["vpn1.example.com:1194", "vpn2.example.com:1195", "[2001:db8::7]:1194"]
ca_file = "ca.pem"
cert_file = "client.pem"
key_file = "client.key"
verify_x509_name = "vpn.example.com"
tls_auth_key_file = "ta.key"
tls_auth_digest = "SHA256"
reneg_sec = 0

[openvpn.user_auth]
username = "alice"
"#,
        0o644,
    );

    let imported = setup.load();
    let by_hand = load(hand.path(), "office");
    assert_eq!(format!("{imported:?}"), format!("{by_hand:?}"));
    // Debug redacts the keys; the files they come from are the same bytes.
    for (written, original) in [
        ("office.key", &pki.client_key_pem),
        ("office.ta.key", &pki.static_key),
    ] {
        assert_eq!(
            fs::read(setup.profiles.path().join(written)).unwrap(),
            original.as_bytes()
        );
    }
}

#[test]
fn paths_outside_the_ovpn_directory_are_refused() {
    for (fixture, what) in [
        (
            "absolute-path.ovpn",
            "absolute or network (UNC) path is refused",
        ),
        ("dotdot-path.ovpn", "`..` component is refused"),
        ("unc-path.ovpn", "absolute or network (UNC) path is refused"),
    ] {
        let setup = Setup::new(fixture);
        let out = setup.import(fixture, &[]);
        assert_refused(&setup, &out, 4, what);
        assert!(stderr(&out).contains("`ca`"), "{fixture}");
        assert!(!stderr(&out).contains("reading"), "{fixture}: read a file");
    }
}

#[cfg(unix)]
#[test]
fn a_symlink_on_the_path_is_refused() {
    let setup = Setup::new("symlink-path.ovpn");
    let elsewhere = tempfile::tempdir().expect("tempdir");
    fs::write(elsewhere.path().join("ca.crt"), &profile_pki().ca_pem).unwrap();
    std::os::unix::fs::symlink(
        elsewhere.path().join("ca.crt"),
        setup.src.path().join("ca.crt"),
    )
    .unwrap();
    let out = setup.import("symlink-path.ovpn", &[]);
    assert_refused(&setup, &out, 4, "is a symlink, which is refused");
}

/// A hostile `.ovpn` cannot pick up another identity's certificate and key from a
/// subdirectory, such as `certs/` under the home directory: every file it names must
/// sit directly beside it.
#[test]
fn a_certificate_or_key_in_a_subdirectory_is_never_read() {
    let pki = profile_pki();
    for (line, directive, file, contents) in [
        (14, "cert", "client.crt", &pki.client_cert_pem),
        (15, "key", "client.key", &pki.client_key_pem),
    ] {
        let setup = Setup::new("provider-files.ovpn");
        setup.provider_files();
        setup.write(&format!("certs/{file}"), contents.as_bytes());
        let ovpn = setup.src.path().join("provider-files.ovpn");
        let text = fs::read_to_string(&ovpn).expect("read");
        // Anchored at the line start; a Windows checkout may end lines in CRLF.
        let moved = format!("\n{directive} certs/{file}");
        let text = text.replace(&format!("\n{directive} {file}"), &moved);
        assert!(text.contains(&moved));
        fs::write(&ovpn, text).expect("write");
        let out = setup.import("provider-files.ovpn", &[]);
        assert_refused(
            &setup,
            &out,
            line,
            &format!("`{directive}`: a path into a subdirectory is refused"),
        );
        let err = stderr(&out);
        assert!(
            !err.contains("certs"),
            "the subdirectory file was read: {err}"
        );
    }
}

#[test]
fn verify_x509_name_subject_is_refused_even_under_setenv_opt() {
    for fixture in ["x509-subject.ovpn", "setenv-x509.ovpn"] {
        let setup = Setup::new(fixture);
        setup.write("ca.crt", profile_pki().ca_pem.as_bytes());
        let out = setup.import(fixture, &[]);
        assert_refused(
            &setup,
            &out,
            4,
            "`verify-x509-name` with the type `subject`",
        );
        assert!(!stderr(&out).contains("C=US"), "{}", stderr(&out));
    }
}

#[test]
fn a_password_without_a_pinned_name_needs_the_insecure_flag() {
    let setup = Setup::new("unpinned-password.ovpn");
    setup.write("ca.crt", profile_pki().ca_pem.as_bytes());
    let out = setup.import("unpinned-password.ovpn", &[]);
    assert_refused(&setup, &out, 4, "--insecure-any-server-name");

    let out = setup.import("unpinned-password.ovpn", &["--insecure-any-server-name"]);
    assert_imported(&setup, &out);
    let config = setup.load();
    assert!(config.insecure_any_server_name);
    assert_eq!(config.user_auth.as_ref().unwrap().username, "alice");

    let out = setup.import(
        "unpinned-password.ovpn",
        &["--insecure-any-server-name", "--username", "bob", "--force"],
    );
    assert_imported(&setup, &out);
    assert_eq!(setup.load().user_auth.as_ref().unwrap().username, "bob");
}

#[test]
fn an_existing_profile_is_replaced_only_with_force() {
    let setup = Setup::new("m2-client.ovpn");
    assert_imported(&setup, &setup.import("m2-client.ovpn", &[]));
    let before = fs::read(setup.profiles.path().join("office.key")).unwrap();

    let out = setup.import("m2-client.ovpn", &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    assert_eq!(
        fs::read(setup.profiles.path().join("office.key")).unwrap(),
        before
    );

    assert_imported(&setup, &setup.import("m2-client.ovpn", &["--force"]));
}

/// An import into a profiles directory that `connect` would refuse fails with the
/// loader's message instead of reporting success.
#[cfg(unix)]
#[test]
fn an_existing_profiles_directory_is_checked_like_the_loader_checks_it() {
    use std::os::unix::fs::PermissionsExt;

    let setup = Setup::new("m2-client.ovpn");
    fs::set_permissions(setup.profiles.path(), fs::Permissions::from_mode(0o777)).unwrap();
    let out = setup.import("m2-client.ovpn", &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("must not be writable by group/others (chmod go-w)"),
        "{}",
        stderr(&out)
    );
    assert!(setup.written().is_empty(), "{:?}", setup.written());
}

#[test]
fn a_missing_profiles_directory_is_created() {
    let setup = Setup::new("m2-client.ovpn");
    let nested: PathBuf = setup.profiles.path().join("a/b");
    let out = Command::new(env!("CARGO_BIN_EXE_vpn-client"))
        .arg("--profiles-dir")
        .arg(&nested)
        .args(["profiles", "import"])
        .arg(setup.src.path().join("m2-client.ovpn"))
        .args(["--name", "office"])
        .output()
        .expect("run vpn-client");
    assert!(out.status.success(), "{}", stderr(&out));
    load(&nested, "office");
}

#[test]
fn a_bad_name_or_missing_file_fails_before_writing() {
    let setup = Setup::new("m2-client.ovpn");
    let out = Command::new(env!("CARGO_BIN_EXE_vpn-client"))
        .arg("--profiles-dir")
        .arg(setup.profiles.path())
        .args(["profiles", "import"])
        .arg(setup.src.path().join("m2-client.ovpn"))
        .args(["--name", "../evil"])
        .output()
        .expect("run vpn-client");
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let out = setup.import("missing.ovpn", &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(setup.written().is_empty());
}

#[test]
fn hidden_files_and_auth_files_below_the_directory_are_never_read() {
    // A hostile .ovpn naming a credentials file must not turn its first line into the
    // username of the new profile.
    for (directive, line_text) in [
        ("auth-user-pass", "auth-user-pass .git-credentials"),
        ("auth-user-pass", "auth-user-pass keys/creds.txt"),
        ("tls-crypt", "tls-crypt .config/tc.key"),
    ] {
        let (setup, first) = Setup::m2_with(&format!("{line_text}\nverify-x509-name vpn name\n"));
        setup.write(
            ".git-credentials",
            b"https://SECRETUSER:token@example.com\n",
        );
        setup.write("keys/creds.txt", b"SECRETUSER\npw\n");
        setup.write(".config/tc.key", profile_pki().static_key.as_bytes());
        let out = setup.import("m2-client.ovpn", &[]);
        let err = stderr(&out);
        assert_refused(&setup, &out, first, &format!("`{directive}`: "));
        assert!(
            !err.contains("reading") && !err.contains("SECRETUSER"),
            "{err}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_fifo_is_refused_without_blocking() {
    let (setup, first) = Setup::m2_with("auth-user-pass creds\nverify-x509-name vpn name\n");
    let status = Command::new("mkfifo")
        .arg(setup.src.path().join("creds"))
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");
    let out = setup.import("m2-client.ovpn", &[]);
    assert_refused(&setup, &out, first, "is not a regular file");
}

#[test]
fn routing_and_dns_directives_are_refused_even_when_marked_optional() {
    for extra in [
        "setenv opt block-outside-dns\n",
        "ignore-unknown-option route\nroute 10.9.0.0 255.255.255.0\n",
        "dhcp-option DNS 10.8.0.1\n",
    ] {
        let (setup, first) = Setup::m2_with(extra);
        let out = setup.import("m2-client.ovpn", &[]);
        let line = first + extra.lines().count() - 1;
        assert_refused(
            &setup,
            &out,
            line,
            "routes and DNS servers come only from the server's push",
        );
        assert!(!stderr(&out).contains("10.8.0.1"), "{}", stderr(&out));
    }
}

#[test]
fn a_full_tunnel_file_imports() {
    let (setup, _) = Setup::m2_with("redirect-gateway def1\n");
    let out = setup.import("m2-client.ovpn", &[]);
    assert_imported(&setup, &out);
    assert!(setup.load().redirect_gateway);
}

#[test]
fn flags_without_effect_are_refused() {
    let setup = Setup::new("m2-client.ovpn");
    let out = setup.import("m2-client.ovpn", &["--username", "bob"]);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(
        err.contains("--username is set, but the .ovpn has no `auth-user-pass`"),
        "{err}"
    );
    let out = setup.import("m2-client.ovpn", &["--insecure-any-server-name"]);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(
        err.contains("--insecure-any-server-name is not needed"),
        "{err}"
    );
    assert!(setup.written().is_empty());
}

#[test]
fn many_warnings_are_summarised() {
    let (setup, _) = Setup::m2_with(&"verb 3\n".repeat(30));
    let out = setup.import("m2-client.ovpn", &[]);
    assert_imported(&setup, &out);
    let err = stderr(&out);
    let shown = err.lines().filter(|l| l.starts_with("warning: ")).count();
    // 20 one by one, then the count of the other 13 (3 from the fixture itself).
    assert_eq!(shown, 21, "{err}");
    assert!(
        err.contains("13 more ignored directives not shown"),
        "{err}"
    );
}

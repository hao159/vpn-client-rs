//! Profile loading, key file checks and redaction of key material.

use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use vpn_client::{ConnectConfig, Error, PrivateKey, Profile};

fn chmod(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

fn write(path: &Path, contents: &str, mode: u32) {
    fs::write(path, contents).expect("write file");
    chmod(path, mode);
}

/// A fresh random 32-byte value in standard base64; any 32 bytes form a valid key.
fn key_text() -> String {
    PrivateKey::generate().public_key().to_base64()
}

fn profile_toml(protocol: &str, extra_wireguard: &str) -> String {
    let peer = key_text();
    format!(
        r#"protocol = "{protocol}"

[wireguard]
private_key_file = "company.key"
addresses = ["10.99.0.2/32"]
dns = []
mtu = 1420
{extra_wireguard}

[wireguard.peer]
public_key = "{peer}"
preshared_key_file = "company.psk"
endpoint = "203.0.113.10:51820"
allowed_ips = ["10.99.0.0/24"]
persistent_keepalive = 25
"#
    )
}

/// Profile `company` in a 0755 directory with 0600 private key and PSK files.
struct Fixture {
    dir: TempDir,
    key: String,
    psk: String,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        chmod(dir.path(), 0o755);
        let fixture = Fixture {
            dir,
            key: key_text(),
            psk: key_text(),
        };
        write(
            &fixture.path("company.key"),
            &format!("{}\n", fixture.key),
            0o600,
        );
        write(
            &fixture.path("company.psk"),
            &format!("{}\n", fixture.psk),
            0o600,
        );
        fixture.write_profile(&profile_toml("wireguard", ""));
        fixture
    }

    fn path(&self, file: &str) -> PathBuf {
        self.dir.path().join(file)
    }

    fn write_profile(&self, text: &str) {
        write(&self.path("company.toml"), text, 0o644);
    }

    fn load(&self) -> Result<Profile, Error> {
        Profile::load(self.dir.path(), "company")
    }

    fn load_err(&self) -> Error {
        match self.load() {
            Ok(_) => panic!("profile loaded"),
            Err(e) => e,
        }
    }

    fn convert(&self) -> Result<ConnectConfig, Error> {
        self.load()?.into_connect_config()
    }

    /// Moves the private key to `real.key` and makes `company.key` a symlink to it.
    #[cfg(unix)]
    fn symlink_key(&self) {
        fs::rename(self.path("company.key"), self.path("real.key")).expect("rename key");
        std::os::unix::fs::symlink(self.path("real.key"), self.path("company.key"))
            .expect("symlink key");
    }
}

#[test]
fn profile_loads_and_converts() {
    let f = Fixture::new();
    let profile = f.load().expect("load");
    assert_eq!(profile.name, "company");
    assert_eq!(profile.protocol, "wireguard");
    profile.into_connect_config().expect("convert");
}

#[test]
fn profile_list_sorted_ignores_non_toml() {
    let dir = tempfile::tempdir().expect("tempdir");
    for name in ["b.toml", "a.toml", "notes.txt"] {
        write(&dir.path().join(name), "", 0o644);
    }
    assert_eq!(Profile::list(dir.path()).expect("list"), ["a", "b"]);
}

#[test]
fn profile_rejects_inline_key() {
    let f = Fixture::new();
    f.write_profile(&profile_toml(
        "wireguard",
        &format!("private_key = \"{}\"", key_text()),
    ));
    assert!(f.load().is_err());
}

#[cfg(unix)]
#[test]
fn profile_rejects_world_readable_key() {
    let f = Fixture::new();
    chmod(&f.path("company.key"), 0o644);
    let err = f.convert().expect_err("world-readable key accepted");
    assert!(err.to_string().contains("chmod 600"), "{err}");
}

#[cfg(unix)]
#[test]
fn profile_rejects_world_readable_psk() {
    let f = Fixture::new();
    chmod(&f.path("company.psk"), 0o644);
    let err = f.convert().expect_err("world-readable psk accepted");
    assert!(err.to_string().contains("chmod 600"), "{err}");
}

#[cfg(unix)]
#[test]
fn profile_rejects_symlinked_key() {
    let f = Fixture::new();
    f.symlink_key();
    let err = f.convert().expect_err("symlinked key accepted");
    assert!(err.to_string().contains("symlink"), "{err}");
}

#[cfg(unix)]
#[test]
fn profile_rejects_fifo_key() {
    let f = Fixture::new();
    fs::remove_file(f.path("company.key")).expect("remove key");
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(f.path("company.key"))
        .status()
        .expect("run mkfifo");
    assert!(status.success());
    let err = f.convert().expect_err("fifo key accepted");
    assert!(err.to_string().contains("regular file"), "{err}");
}

#[cfg(unix)]
#[test]
fn profile_rejects_fifo_profile_without_blocking() {
    let f = Fixture::new();
    fs::remove_file(f.path("company.toml")).expect("remove profile");
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "644"])
        .arg(f.path("company.toml"))
        .status()
        .expect("run mkfifo");
    assert!(status.success());
    let err = f.load_err();
    assert!(err.to_string().contains("regular file"), "{err}");
}

#[test]
fn profile_rejects_oversized_profile() {
    let f = Fixture::new();
    let padding = format!("# {}\n", "x".repeat(70 * 1024));
    f.write_profile(&format!("{padding}{}", profile_toml("wireguard", "")));
    let err = f.load_err();
    assert!(err.to_string().contains("larger than"), "{err}");
}

#[test]
fn profile_rejects_oversized_key_file() {
    let f = Fixture::new();
    write(
        &f.path("company.key"),
        &format!("{}\n{}\n", f.key, "A".repeat(200)),
        0o600,
    );
    let err = f.convert().expect_err("oversized key file accepted");
    let text = err.to_string();
    assert!(text.contains("larger than"), "{text}");
    assert!(!text.contains(&f.key), "{text}");
}

#[cfg(unix)]
#[test]
fn profile_rejects_group_writable_dir() {
    let f = Fixture::new();
    chmod(f.dir.path(), 0o775);
    let err = f.load_err();
    assert!(err.to_string().contains("chmod go-w"), "{err}");
}

#[test]
fn profile_rejects_bad_name() {
    let f = Fixture::new();
    assert!(Profile::load(f.dir.path(), "../etc").is_err());
}

#[test]
fn profile_load_refuses_a_name_that_escapes_the_directory() {
    // A loadable `company.toml` sits one level above the directory asked for.
    let f = Fixture::new();
    let inner = f.path("inner");
    fs::create_dir(&inner).expect("mkdir");
    chmod(&inner, 0o755);
    let err = match Profile::load(&inner, "../company") {
        Ok(_) => panic!("a profile outside the directory loaded"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("invalid profile name"), "{err}");
}

#[test]
fn profile_rejects_unsupported_protocol() {
    let f = Fixture::new();
    f.write_profile(&profile_toml("pptp", ""));
    let err = f.load_err();
    assert!(err.to_string().contains("unsupported protocol"), "{err}");
}

/// A protocol this build was compiled without is named as such, not as unknown.
#[cfg(not(all(feature = "openvpn", feature = "ipsec")))]
#[test]
fn profile_names_a_protocol_whose_feature_is_off() {
    let f = Fixture::new();
    let protocol = if cfg!(feature = "openvpn") {
        "ipsec"
    } else {
        "openvpn"
    };
    f.write_profile(&format!("protocol = \"{protocol}\"\n[{protocol}]\n"));
    let err = f.load_err();
    assert!(
        err.to_string().contains(&format!(
            "protocol `{protocol}` is not enabled in this build"
        )),
        "{err}"
    );
}

/// WireGuard's address comes from the profile, so an option about a server handing out
/// another one is refused rather than ignored.
#[test]
fn wireguard_has_no_new_address_to_accept() {
    let f = Fixture::new();
    let text = profile_toml("wireguard", "");
    f.write_profile(&format!("accept_new_address = true\n{text}"));
    let err = f.load_err().to_string();
    assert!(err.contains("parse error"), "{err}");
}

/// A table of another protocol is an unknown field, refused like any typo.
#[test]
fn profile_refuses_a_table_of_another_protocol() {
    let f = Fixture::new();
    f.write_profile(&format!(
        "{}\n[openvpn]\nremotes = []\n",
        profile_toml("wireguard", "")
    ));
    let err = f.load_err();
    assert!(err.to_string().contains("parse error at byte"), "{err}");
}

#[test]
fn profile_parse_error_does_not_echo_source() {
    let f = Fixture::new();
    f.write_profile(
        "protocol = \"wireguard\"\n\n[wireguard.peer]\npublic_key = \"SECRETMARKERxyz\"\nmtu = = 1\n",
    );
    let err = f.load_err();
    for text in [err.to_string(), format!("{err:?}")] {
        assert!(text.contains("parse error at byte"), "{text}");
        assert!(!text.contains("SECRETMARKERxyz"), "{text}");
    }
}

#[test]
fn connect_config_debug_redacts() {
    let f = Fixture::new();
    let config = f.convert().expect("convert");
    let debug = format!("{config:?}");
    assert!(debug.contains("<redacted>"), "{debug}");
    assert!(!debug.contains(&f.key), "{debug}");
    assert!(!debug.contains(&f.psk), "{debug}");
}

#[cfg(unix)]
#[test]
fn errors_never_contain_key_material() {
    let world_readable = Fixture::new();
    chmod(&world_readable.path("company.key"), 0o644);
    let world_readable_key = world_readable.key.clone();

    let symlinked = Fixture::new();
    symlinked.symlink_key();
    let symlinked_key = symlinked.key.clone();

    let psk_garbage = Fixture::new();
    let psk_text = format!("{}garbage", psk_garbage.psk);
    write(&psk_garbage.path("company.psk"), &psk_text, 0o600);

    let truncated = Fixture::new();
    let key_text = truncated.key[..truncated.key.len() - 4].to_owned();
    write(&truncated.path("company.key"), &key_text, 0o600);

    let cases = [
        (world_readable, world_readable_key),
        (symlinked, symlinked_key),
        (psk_garbage, psk_text),
        (truncated, key_text),
    ];
    for (fixture, on_disk) in &cases {
        let err = fixture.convert().expect_err("bad key file accepted");
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(!text.contains(on_disk.as_str()), "{text}");
            assert!(!text.contains(&on_disk[..20]), "{text}");
        }
    }
}

/// Windows ACL checks. The tests change ACLs with `icacls` and name principals by SID,
/// so they do not depend on the system language.
#[cfg(windows)]
mod windows_acl {
    use std::path::Path;
    use std::process::Command;

    use vpn_client::Profile;

    use super::{Fixture, fs, profile_toml};

    const EVERYONE: &str = "S-1-1-0";
    const USERS: &str = "S-1-5-32-545";
    const AUTHENTICATED_USERS: &str = "S-1-5-11";

    /// Runs `icacls <path> <args>` and requires it to succeed.
    fn icacls(path: &Path, args: &[&str]) {
        let output = Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .expect("run icacls");
        assert!(
            output.status.success(),
            "icacls {} {args:?}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stdout)
        );
    }

    /// Grants `rights` (icacls syntax, e.g. `R` or `(WDAC)`) to `sid`.
    fn grant(path: &Path, sid: &str, rights: &str) {
        icacls(path, &["/grant", &format!("*{sid}:{rights}")]);
    }

    /// Loading and converting fails, and the error names the offending SID and a fix.
    fn assert_refused(f: &Fixture, sid: &str) {
        let err = f.convert().expect_err("ACL accepted");
        let text = err.to_string();
        assert!(text.contains(sid), "{text}");
        assert!(text.contains("icacls"), "{text}");
    }

    #[test]
    fn windows_key_file_narrowed_to_the_current_user_is_accepted() {
        let f = Fixture::new();
        let user = std::env::var("USERNAME").expect("USERNAME");
        for file in ["company.key", "company.psk"] {
            icacls(
                &f.path(file),
                &["/inheritance:r", "/grant:r", &format!("{user}:F")],
            );
        }
        f.convert().expect("owner-only key refused");
    }

    #[test]
    fn windows_key_file_with_an_open_write_handle_is_refused() {
        let f = Fixture::new();
        let user = std::env::var("USERNAME").expect("USERNAME");
        for file in ["company.key", "company.psk"] {
            icacls(
                &f.path(file),
                &["/inheritance:r", "/grant:r", &format!("{user}:F")],
            );
        }
        // As a handle opened while the ACL was loose would: still able to write.
        let writer = fs::OpenOptions::new()
            .write(true)
            .open(f.path("company.key"))
            .expect("open for writing");
        f.convert()
            .expect_err("key read while another handle could write it");
        drop(writer);
        f.convert().expect("key refused once no writer remains");
    }

    #[test]
    fn windows_key_file_readable_by_everyone_is_refused() {
        let f = Fixture::new();
        grant(&f.path("company.key"), EVERYONE, "R");
        assert_refused(&f, EVERYONE);
    }

    #[test]
    fn windows_key_file_readable_by_users_is_refused() {
        let f = Fixture::new();
        grant(&f.path("company.key"), USERS, "R");
        assert_refused(&f, USERS);
    }

    #[test]
    fn windows_key_file_readable_by_authenticated_users_is_refused() {
        let f = Fixture::new();
        grant(&f.path("company.key"), AUTHENTICATED_USERS, "R");
        assert_refused(&f, AUTHENTICATED_USERS);
    }

    #[test]
    fn windows_psk_file_readable_by_users_is_refused() {
        let f = Fixture::new();
        grant(&f.path("company.psk"), USERS, "R");
        assert_refused(&f, USERS);
    }

    #[test]
    fn windows_key_file_with_foreign_write_dac_is_refused() {
        let f = Fixture::new();
        grant(&f.path("company.key"), USERS, "(WDAC)");
        assert_refused(&f, USERS);
    }

    #[test]
    fn windows_key_file_with_foreign_write_owner_is_refused() {
        let f = Fixture::new();
        grant(&f.path("company.key"), USERS, "(WO)");
        assert_refused(&f, USERS);
    }

    #[test]
    fn windows_key_file_with_foreign_delete_is_refused() {
        let f = Fixture::new();
        grant(&f.path("company.key"), USERS, "(D)");
        assert_refused(&f, USERS);
    }

    #[test]
    fn windows_profile_file_writable_by_users_is_refused() {
        let f = Fixture::new();
        grant(&f.path("company.toml"), USERS, "W");
        let text = f.load_err().to_string();
        assert!(
            text.contains("profile file") && text.contains(USERS),
            "{text}"
        );
    }

    #[test]
    fn windows_profile_dir_writable_by_users_is_refused() {
        let f = Fixture::new();
        grant(f.dir.path(), USERS, "W");
        let text = f.load_err().to_string();
        assert!(
            text.contains("profile directory") && text.contains(USERS),
            "{text}"
        );
    }

    #[test]
    fn windows_profile_readable_by_users_is_accepted() {
        let f = Fixture::new();
        grant(f.dir.path(), USERS, "RX");
        grant(&f.path("company.toml"), USERS, "R");
        f.convert().expect("readable profile refused");
    }

    #[test]
    fn windows_symlinked_key_is_refused() {
        let f = Fixture::new();
        fs::rename(f.path("company.key"), f.path("real.key")).expect("rename key");
        std::os::windows::fs::symlink_file(f.path("real.key"), f.path("company.key"))
            .expect("symlink key");
        let text = f.convert().expect_err("symlinked key accepted").to_string();
        assert!(text.contains("symlink"), "{text}");
    }

    /// A key path naming a network share, a device (a named pipe) or a verbatim path is
    /// refused before any file system call, so no credentials or impersonation leave.
    #[test]
    fn windows_network_and_device_key_paths_are_refused() {
        for path in [
            r"\\server\share\company.key",
            r"//server/share/company.key",
            r"\\.\pipe\company",
            r"//./pipe/company",
            r"\\?\C:\company.key",
            r"\\?\UNC\server\share\company.key",
            r"\??\UNC\server\share\company.key",
            r"\??\pipe\company",
            r"/??/pipe/company",
        ] {
            let f = Fixture::new();
            f.write_profile(&with_private_key_file(path));
            let text = f.convert().expect_err(path).to_string();
            assert!(text.contains("must be a local file path"), "{path}: {text}");
        }
    }

    #[test]
    fn windows_local_absolute_and_parent_key_paths_are_accepted() {
        let f = Fixture::new();
        let absolute = f.path("company.key");
        f.write_profile(&with_private_key_file(&absolute.display().to_string()));
        f.convert().expect("absolute local key path refused");

        let sub = f.path("profiles");
        fs::create_dir(&sub).expect("create profiles dir");
        let relative = with_private_key_file(r"..\company.key").replace(
            r#"preshared_key_file = "company.psk""#,
            r#"preshared_key_file = '..\company.psk'"#,
        );
        fs::write(sub.join("company.toml"), relative).expect("write profile");
        Profile::load(&sub, "company")
            .and_then(Profile::into_connect_config)
            .expect("parent-relative local key path refused");
    }

    /// The profile with its private key path replaced by `path` (TOML literal string).
    fn with_private_key_file(path: &str) -> String {
        profile_toml("wireguard", "").replace(
            r#"private_key_file = "company.key""#,
            &format!("private_key_file = '{path}'"),
        )
    }

    #[test]
    fn windows_junctioned_profile_dir_is_refused() {
        let f = Fixture::new();
        let parent = tempfile::tempdir().expect("tempdir");
        let junction = parent.path().join("profiles");
        let status = Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&junction)
            .arg(f.dir.path())
            .status()
            .expect("run mklink");
        assert!(status.success(), "mklink /J failed");
        let err = match vpn_client::Profile::load(&junction, "company") {
            Ok(_) => panic!("junctioned profile directory accepted"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("reparse point"), "{err}");
    }
}

/// `[reconnect]` belongs to the profile, whatever its protocol; without it the
/// application decides.
#[test]
fn the_reconnect_table_becomes_a_policy() {
    use std::time::Duration;
    use vpn_client::{ProfileReconnect, RecoveryPolicy};

    let f = Fixture::new();
    let text = profile_toml("wireguard", "");
    let with = |table: &str| f.write_profile(&format!("{text}\n[reconnect]\n{table}"));
    assert_eq!(f.load().unwrap().reconnect(), ProfileReconnect::Unset);

    with("");
    let defaults = ProfileReconnect::Policy(RecoveryPolicy::default());
    assert_eq!(f.load().unwrap().reconnect(), defaults);
    with("enabled = false\nmax_attempts = 5\n");
    assert_eq!(f.load().unwrap().reconnect(), ProfileReconnect::Off);

    with(
        "max_attempts = 5\ninitial_backoff_secs = 2\nmax_backoff_secs = 60\n\
         jitter_percent = 0\ntimeout_secs = 0\nafter_server_close = true\n",
    );
    let ProfileReconnect::Policy(p) = f.load().unwrap().reconnect() else {
        panic!("no policy");
    };
    assert_eq!((p.max_attempts, p.jitter_percent), (5, 0));
    assert_eq!(p.initial_backoff, Duration::from_secs(2));
    assert_eq!(p.max_backoff, Duration::from_secs(60));
    assert_eq!(p.timeout, None);
    assert!(p.after_server_close);

    for (bad, why) in [
        ("jitter_percent = 101\n", "jitter_percent"),
        ("initial_backoff_secs = 31\n", "initial_backoff"),
        ("retries = 3\n", "parse error"),
    ] {
        with(bad);
        let err = f.load_err().to_string();
        assert!(err.contains(why), "{bad}: {err}");
    }
}

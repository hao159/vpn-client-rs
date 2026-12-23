//! Writing a new profile and the files it names, for the importer.
//!
//! Every file is first written into a staging directory inside the profiles directory
//! that only the current user can open (mode 0700 on unix; on Windows a protected DACL
//! granting the current user alone, and each file then given its own such DACL with no
//! inherited entries). The files are then placed, the profile last, and the staging
//! directory is removed. Without `force` a file is placed with a hard link, which fails
//! rather than replace a file that appeared since the check; with `force` it is renamed
//! over the old one. A failure removes the staging directory and every file this call
//! placed that did not exist before, so nothing new is left behind. Staging directories
//! a crashed writer left behind are removed by the next write once they are a few
//! minutes old.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{ProfileSection, check_name, io_context};
use crate::Error;

/// Name prefix of staging directories.
const STAGING_PREFIX: &str = ".vpn-client-write-";
/// Age after which a staging directory is taken as left behind by a crashed writer.
const STALE_STAGING: Duration = Duration::from_secs(10 * 60);

/// A file written beside a new profile: a secret (key, static key, password) or a
/// certificate. Every such file is readable by its owner only.
#[doc(hidden)]
pub struct NewFile<'a> {
    /// File name inside the profiles directory: letters, digits, `_`, `-` and `.`, not
    /// starting with `.`, not ending in `.toml`, not a Windows device name.
    pub name: &'a str,
    /// The file's contents.
    pub contents: &'a [u8],
}

impl std::fmt::Debug for NewFile<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewFile")
            .field("name", &self.name)
            .field("contents", &"<redacted>")
            .finish()
    }
}

/// Writes profile `name` with `section` into `dir`, with the files in `secrets` beside
/// it, and returns the profile's path. The profile gets mode 0644 and every other file
/// 0600 on unix; on Windows every file gets a DACL granting the current user alone. An
/// existing profile or file is never replaced unless `force` is set, even one created
/// while this call runs; with `force` it is replaced, and a failure part-way may leave
/// files already replaced in their new version. `dir` must exist.
#[doc(hidden)]
pub fn write_profile(
    dir: &Path,
    name: &str,
    section: &ProfileSection,
    secrets: &[NewFile<'_>],
    force: bool,
) -> Result<PathBuf, Error> {
    check_name(name).map_err(Error::Profile)?;
    let profile_name = format!("{name}.toml");
    // File names compare without case: Windows and macOS file systems ignore it.
    let mut seen = vec![profile_name.to_ascii_lowercase()];
    for file in secrets {
        check_file_name(file.name)?;
        let folded = file.name.to_ascii_lowercase();
        if seen.contains(&folded) {
            return Err(Error::Profile(format!(
                "file name {:?} is used twice",
                file.name
            )));
        }
        seen.push(folded);
    }
    let text = profile_text(section)?;
    check_profiles_dir(dir)?;
    sweep_stale_staging(dir, STALE_STAGING);

    // Secrets first, the profile last: a profile never names a file not yet in place.
    let mut files: Vec<(&str, &[u8], bool)> =
        secrets.iter().map(|f| (f.name, f.contents, true)).collect();
    files.push((profile_name.as_str(), text.as_bytes(), false));
    if !force {
        // Fails early; placing the files checks again without a race.
        for (file, _, _) in &files {
            let target = dir.join(file);
            if std::fs::symlink_metadata(&target).is_ok() {
                return Err(already_exists(&target));
            }
        }
    }

    let staging = Staging::create(dir)?;
    for (file, contents, secret) in &files {
        staging.write(file, contents, *secret)?;
    }
    let mut placed: Vec<PathBuf> = Vec::with_capacity(files.len());
    for (file, _, _) in &files {
        let target = dir.join(file);
        match place(&staging.path.join(file), &target, force) {
            Ok(new) => {
                if new {
                    placed.push(target);
                }
            }
            Err(e) => {
                for path in &placed {
                    let _ = std::fs::remove_file(path);
                }
                return Err(e);
            }
        }
    }
    Ok(dir.join(profile_name))
}

/// Moves `staged` to `target`; returns whether `target` is a new file. Without
/// `replace`, an existing `target` is never touched: the hard link fails instead.
fn place(staged: &Path, target: &Path, replace: bool) -> Result<bool, Error> {
    if replace {
        let existed = std::fs::symlink_metadata(target).is_ok();
        std::fs::rename(staged, target).map_err(|e| io_context(e, &target.display()))?;
        return Ok(!existed);
    }
    match std::fs::hard_link(staged, target) {
        Ok(()) => {
            // The staging directory goes anyway; this only frees the name early.
            let _ = std::fs::remove_file(staged);
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(already_exists(target)),
        Err(e) => Err(io_context(e, &target.display())),
    }
}

/// Applies the rule [`Profile::load`](super::Profile::load) applies to the profiles
/// directory, with its message, before anything is staged: a write never succeeds into
/// a directory the loader refuses, where another user could also swap the staged files.
/// On unix the directory must be owned by the current user or root and not writable by
/// group or others; on Windows its owner and DACL are checked through a handle that
/// does not follow reparse points.
fn check_profiles_dir(dir: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        let meta = std::fs::metadata(dir).map_err(|e| io_context(e, &dir.display()))?;
        if !meta.is_dir() {
            return Err(Error::Profile(format!(
                "{} is not a directory",
                dir.display()
            )));
        }
        super::check_unix_owner_and_mode(&meta, dir)?;
    }
    #[cfg(windows)]
    {
        use super::acl::Object;
        super::windows_acl::open_checked(dir, Object::ProfileDir)
            .map_err(|e| super::windows_refusal(e, dir, Object::ProfileDir, &dir.display()))?;
    }
    #[cfg(not(any(unix, windows)))]
    let _ = dir;
    Ok(())
}

fn already_exists(target: &Path) -> Error {
    Error::Profile(format!("{} already exists", target.display()))
}

/// Removes staging directories in `dir` older than `age` that belong to the current
/// user, left by a writer that crashed. Anything it cannot read or remove stays.
fn sweep_stale_staging(dir: &Path, age: Duration) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(STAGING_PREFIX)
        {
            continue;
        }
        let path = entry.path();
        // Not followed: a symlink named like a staging directory is left alone.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let old = meta
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|elapsed| elapsed >= age);
        if meta.is_dir() && old && owned_by_current_user(&path, &meta) {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

#[cfg(unix)]
fn owned_by_current_user(_path: &Path, meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == rustix::process::geteuid().as_raw()
}

/// A staging directory passes the runtime-directory check only when it belongs to the
/// current user (or SYSTEM or Administrators) and grants no one else.
#[cfg(windows)]
fn owned_by_current_user(path: &Path, _meta: &std::fs::Metadata) -> bool {
    super::windows_acl::open_checked(path, super::acl::Object::RuntimeDir).is_ok()
}

#[cfg(not(any(unix, windows)))]
fn owned_by_current_user(_path: &Path, _meta: &std::fs::Metadata) -> bool {
    false
}

/// The TOML text of a profile holding `section`.
#[cfg_attr(
    not(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    )),
    allow(unreachable_code, unused_variables)
)]
fn profile_text(section: &ProfileSection) -> Result<String, Error> {
    let protocol = section.protocol().to_owned();
    let text: Result<String, toml::ser::Error> = match *section {
        #[cfg(feature = "wireguard")]
        ProfileSection::WireGuard(ref s) => toml::to_string(&super::WireGuardFile {
            protocol,
            reconnect: None,
            wireguard: Some(s.clone()),
        }),
        #[cfg(feature = "openvpn")]
        ProfileSection::OpenVpn(ref s) => toml::to_string(&super::OpenVpnFile {
            protocol,
            accept_new_address: None,
            reconnect: None,
            openvpn: Some(s.clone()),
        }),
        #[cfg(feature = "ipsec")]
        ProfileSection::Ipsec(ref s) => toml::to_string(&super::IpsecFile {
            protocol,
            accept_new_address: None,
            reconnect: None,
            ipsec: Some(s.clone()),
        }),
        #[cfg(feature = "sstp")]
        ProfileSection::Sstp(ref s) => toml::to_string(&super::SstpFile {
            protocol,
            accept_new_address: None,
            reconnect: None,
            sstp: Some(s.clone()),
        }),
        #[cfg(feature = "l2tp")]
        ProfileSection::L2tp(ref s) => toml::to_string(&super::L2tpFile {
            protocol,
            accept_new_address: None,
            reconnect: None,
            l2tp: Some(s.clone()),
        }),
    };
    text.map_err(|e| Error::Profile(format!("cannot write the profile: {e}")))
}

/// Windows device names, which name a device instead of a file in any directory and
/// with any extension.
pub(super) const DEVICE_NAMES: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// A file name that stays in the profiles directory, is not taken for a profile, and
/// names a plain file on every OS (so a profile can move between them).
fn check_file_name(name: &str) -> Result<(), Error> {
    let folded = name.to_ascii_lowercase();
    let stem = folded.split('.').next().unwrap_or_default();
    let plain = !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !folded.ends_with(".toml")
        && !DEVICE_NAMES.contains(&stem)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if plain {
        Ok(())
    } else {
        Err(Error::Profile(format!(
            "invalid file name {name:?} (allowed: A-Z a-z 0-9 _ - ., not starting or \
             ending with ., not ending in .toml, not a device name such as NUL or COM1)"
        )))
    }
}

/// A directory only the current user can open, removed with its contents on drop.
struct Staging {
    path: PathBuf,
}

impl Staging {
    fn create(dir: &Path) -> Result<Self, Error> {
        let suffix = getrandom::u64()
            .map_err(|e| Error::Io(std::io::Error::other(format!("random name: {e}"))))?;
        let path = dir.join(format!("{STAGING_PREFIX}{suffix:016x}"));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = std::fs::DirBuilder::new();
        builder
            .create(&path)
            .map_err(|e| io_context(e, &path.display()))?;
        let staging = Self { path };
        #[cfg(windows)]
        owner_only(&staging.path, true)?;
        Ok(staging)
    }

    /// Writes `contents` to a new file `name` in the staging directory: mode 0600 for a
    /// secret and 0644 otherwise on unix; on Windows a DACL of its own granting the
    /// current user alone, so a later change to the profiles directory's inheritable
    /// entries cannot widen it.
    fn write(&self, name: &str, contents: &[u8], secret: bool) -> Result<(), Error> {
        let path = self.path.join(name);
        let context = |e| io_context(e, &path.display());
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if secret { 0o600 } else { 0o644 });
        }
        #[cfg(not(unix))]
        let _ = secret;
        let mut file = options.open(&path).map_err(context)?;
        file.write_all(contents).map_err(context)?;
        file.sync_all().map_err(context)?;
        drop(file);
        #[cfg(windows)]
        owner_only(&path, false)?;
        Ok(())
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Gives `path` a protected DACL (no inherited entries) granting the current user full
/// control, inherited by the files created in it when `inheritable`, through `icacls`
/// from the system directory.
#[cfg(windows)]
fn owner_only(path: &Path, inheritable: bool) -> Result<(), Error> {
    let sid = super::windows_acl::current_user_sid_string()
        .map_err(|e| io_context(e, &"current user"))?;
    let root = std::env::var_os("SystemRoot")
        .filter(|r| !r.is_empty())
        .ok_or_else(|| Error::Profile("SystemRoot is not set".into()))?;
    let icacls = PathBuf::from(root).join("System32").join("icacls.exe");
    let inherit = if inheritable { "(OI)(CI)" } else { "" };
    let output = std::process::Command::new(&icacls)
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("*{sid}:{inherit}F"))
        .output()
        .map_err(|e| io_context(e, &icacls.display()))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(Error::Profile(format!(
            "icacls could not restrict {}: {} {}",
            path.display(),
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placing_without_replace_never_touches_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        let target = dir.path().join("target");
        std::fs::write(&staged, "new").unwrap();
        // As if another process created it after the existence check.
        std::fs::write(&target, "theirs").unwrap();
        let err = place(&staged, &target, false).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"theirs");

        assert!(!place(&staged, &target, true).unwrap(), "replaced, not new");
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        let fresh = dir.path().join("fresh");
        std::fs::write(&staged, "again").unwrap();
        assert!(place(&staged, &fresh, false).unwrap());
        assert_eq!(std::fs::read(&fresh).unwrap(), b"again");
        assert!(!staged.exists(), "the staged name is freed");
    }

    #[test]
    fn stale_staging_directories_of_the_user_are_swept() {
        let dir = tempfile::tempdir().unwrap();
        let stale = dir.path().join(format!("{STAGING_PREFIX}00000000000000aa"));
        std::fs::create_dir(&stale).unwrap();
        std::fs::write(stale.join("leftover.key"), "x").unwrap();
        let other = dir.path().join("keep-me");
        std::fs::create_dir(&other).unwrap();
        let file = dir.path().join(format!("{STAGING_PREFIX}file"));
        std::fs::write(&file, "x").unwrap();

        sweep_stale_staging(dir.path(), STALE_STAGING);
        assert!(stale.exists(), "a fresh staging directory may be in use");
        sweep_stale_staging(dir.path(), Duration::ZERO);
        assert!(!stale.exists());
        assert!(
            other.exists() && file.exists(),
            "only staging directories go"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_named_like_a_staging_directory_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::write(elsewhere.path().join("precious"), "x").unwrap();
        let link = dir.path().join(format!("{STAGING_PREFIX}link"));
        std::os::unix::fs::symlink(elsewhere.path(), &link).unwrap();
        sweep_stale_staging(dir.path(), Duration::ZERO);
        assert!(elsewhere.path().join("precious").exists());
    }

    #[test]
    fn file_names_are_compared_without_case_and_device_names_refused() {
        for bad in [
            "OTHER.TOML",
            "a.Toml",
            "nul",
            "NUL.key",
            "com1.pem",
            "Lpt9",
            "trailing.",
            "con.tar.gz",
        ] {
            assert!(check_file_name(bad).is_err(), "{bad}");
        }
        for ok in ["console.pem", "com10.key", "nullify.pass", "a.b.c"] {
            check_file_name(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
    }
}

//! Writing a new profile and the files it names, for the importer.
//!
//! Every file is first written into a staging directory inside the profiles directory
//! that only the current user can open (mode 0700 on unix; on Windows a protected DACL
//! granting the current user alone, inherited by the files created in it). The files are
//! then renamed into place, the profile last, and the staging directory is removed. A
//! failure removes the staging directory and every file already renamed that did not
//! exist before, so nothing new is left behind.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use super::{ProfileSection, check_name, io_context};
use crate::Error;

/// A file written beside a new profile: a secret (key, static key, password) or a
/// certificate. Every such file is readable by its owner only.
#[doc(hidden)]
pub struct NewFile<'a> {
    /// File name inside the profiles directory: no directory part, not ending in
    /// `.toml`.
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
/// existing profile or file is refused unless `force` is set; with `force` it is
/// replaced, and a failure part-way may leave files already replaced in their new
/// version. `dir` must exist.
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
    let mut seen = vec![profile_name.as_str()];
    for file in secrets {
        check_file_name(file.name)?;
        if seen.contains(&file.name) {
            return Err(Error::Profile(format!(
                "file name {:?} is used twice",
                file.name
            )));
        }
        seen.push(file.name);
    }
    let text = profile_text(section)?;

    // Secrets first, the profile last: a profile never names a file not yet in place.
    let mut files: Vec<(&str, &[u8], bool)> =
        secrets.iter().map(|f| (f.name, f.contents, true)).collect();
    files.push((profile_name.as_str(), text.as_bytes(), false));
    if !force {
        for (file, _, _) in &files {
            let target = dir.join(file);
            if std::fs::symlink_metadata(&target).is_ok() {
                return Err(Error::Profile(format!(
                    "{} already exists",
                    target.display()
                )));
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
        let existed = std::fs::symlink_metadata(&target).is_ok();
        if let Err(e) = std::fs::rename(staging.path.join(file), &target) {
            for path in &placed {
                let _ = std::fs::remove_file(path);
            }
            return Err(io_context(e, &target.display()));
        }
        if !existed {
            placed.push(target);
        }
    }
    Ok(dir.join(profile_name))
}

/// The TOML text of a profile holding `section`.
#[cfg_attr(
    not(any(feature = "wireguard", feature = "openvpn", feature = "ipsec")),
    allow(unreachable_code, unused_variables)
)]
fn profile_text(section: &ProfileSection) -> Result<String, Error> {
    let protocol = section.protocol().to_owned();
    let text: Result<String, toml::ser::Error> = match *section {
        #[cfg(feature = "wireguard")]
        ProfileSection::WireGuard(ref s) => toml::to_string(&super::WireGuardFile {
            protocol,
            wireguard: Some(s.clone()),
        }),
        #[cfg(feature = "openvpn")]
        ProfileSection::OpenVpn(ref s) => toml::to_string(&super::OpenVpnFile {
            protocol,
            openvpn: Some(s.clone()),
        }),
        #[cfg(feature = "ipsec")]
        ProfileSection::Ipsec(ref s) => toml::to_string(&super::IpsecFile {
            protocol,
            ipsec: Some(s.clone()),
        }),
    };
    text.map_err(|e| Error::Profile(format!("cannot write the profile: {e}")))
}

/// A file name that stays in the profiles directory and is not taken for a profile.
fn check_file_name(name: &str) -> Result<(), Error> {
    let plain = !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && !name.ends_with(".toml")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if plain {
        Ok(())
    } else {
        Err(Error::Profile(format!(
            "invalid file name {name:?} (allowed: A-Z a-z 0-9 _ - ., not starting with . \
             and not ending in .toml)"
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
        let path = dir.join(format!(".vpn-client-write-{suffix:016x}"));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&path)
            .map_err(|e| io_context(e, &path.display()))?;
        let staging = Self { path };
        #[cfg(windows)]
        owner_only(&staging.path)?;
        Ok(staging)
    }

    /// Writes `contents` to a new file `name` in the staging directory: mode 0600 for a
    /// secret and 0644 otherwise on unix, the directory's inherited DACL on Windows.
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
        file.sync_all().map_err(context)
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Gives `dir` a protected DACL granting the current user full control, inherited by
/// the files created in it, through `icacls` from the system directory.
#[cfg(windows)]
fn owner_only(dir: &Path) -> Result<(), Error> {
    let sid = super::windows_acl::current_user_sid_string()
        .map_err(|e| io_context(e, &"current user"))?;
    let root = std::env::var_os("SystemRoot")
        .filter(|r| !r.is_empty())
        .ok_or_else(|| Error::Profile("SystemRoot is not set".into()))?;
    let icacls = PathBuf::from(root).join("System32").join("icacls.exe");
    let output = std::process::Command::new(&icacls)
        .arg(dir)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("*{sid}:(OI)(CI)F"))
        .output()
        .map_err(|e| io_context(e, &icacls.display()))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(Error::Profile(format!(
            "icacls could not restrict {}: {}",
            dir.display(),
            String::from_utf8_lossy(&output.stdout).trim()
        )))
    }
}

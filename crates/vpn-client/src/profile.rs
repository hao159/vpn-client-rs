//! TOML connection profiles with credentials in separate key files.
//!
//! A profile is `<dir>/<name>.toml`. Keys never appear inline: the private key and the
//! optional preshared key live in their own files, referenced by path (relative paths
//! resolve against the profile directory). Key files must be regular files, not
//! symlinks. On unix, the profile file, the profile directory and the key files must be
//! owned by the current user or root; the profile file and directory must not be
//! writable by group or others, and key files must have no group or other permission
//! bits. On Windows, the same rules apply to the owner and the DACL (the `acl` module
//! lists the exact rights), and key paths must be local: a profile written by someone
//! else must not make the client open a network share or a named pipe.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::Error;
#[cfg(feature = "wireguard")]
use crate::client::ConnectConfig;

#[cfg(any(windows, test))]
pub(crate) mod acl;
#[cfg(windows)]
pub(crate) mod windows_acl;

/// Longest accepted profile name.
const MAX_NAME_LEN: usize = 64;
/// Largest accepted profile file; real profiles are well under 4 KiB.
const MAX_PROFILE_BYTES: u64 = 64 * 1024;
/// Largest accepted key file: one 44-byte base64 key line plus whitespace.
#[cfg(feature = "wireguard")]
const MAX_KEY_FILE_BYTES: usize = 127;

/// A loaded connection profile.
pub struct Profile {
    /// Profile name (file stem).
    pub name: String,
    /// Protocol named by the profile.
    pub protocol: String,
    #[cfg(feature = "wireguard")]
    dir: PathBuf,
    #[cfg(feature = "wireguard")]
    wireguard: WireGuardSection,
}

/// The `protocol` key, read first to pick the section; the other keys are checked by
/// the protocol's own file type.
#[derive(Deserialize)]
struct ProfileHead {
    protocol: String,
}

/// A WireGuard profile file.
#[cfg(feature = "wireguard")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireGuardFile {
    #[serde(rename = "protocol")]
    _protocol: serde::de::IgnoredAny,
    wireguard: Option<WireGuardSection>,
}

/// `[wireguard]` table.
#[cfg(feature = "wireguard")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireGuardSection {
    private_key_file: PathBuf,
    addresses: Vec<ipnet::IpNet>,
    #[serde(default)]
    dns: Vec<std::net::IpAddr>,
    mtu: Option<u16>,
    peer: PeerSection,
}

/// `[wireguard.peer]` table.
#[cfg(feature = "wireguard")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerSection {
    public_key: String,
    preshared_key_file: Option<PathBuf>,
    endpoint: String,
    allowed_ips: Vec<ipnet::IpNet>,
    persistent_keepalive: Option<u16>,
}

impl Profile {
    /// Default profiles directory: `$XDG_CONFIG_HOME` (when absolute) or `$HOME/.config`
    /// on unix, `%APPDATA%` on Windows, followed by `vpn-client/profiles`. `None` when
    /// the needed environment variable is missing.
    pub fn default_dir() -> Option<PathBuf> {
        Some(config_base()?.join("vpn-client").join("profiles"))
    }

    /// Names of the `*.toml` files in `dir`, sorted.
    pub fn list(dir: &Path) -> Result<Vec<String>, Error> {
        let mut names = Vec::new();
        let context = |e| io_context(e, &dir.display());
        for entry in std::fs::read_dir(dir).map_err(context)? {
            let path = entry.map_err(context)?.path();
            if path.extension().is_some_and(|ext| ext == "toml")
                && path.is_file()
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                names.push(stem.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// Loads `<dir>/<name>.toml`. `name` must match `[A-Za-z0-9_-]{1,64}`.
    pub fn load(dir: &Path, name: &str) -> Result<Profile, Error> {
        check_name(name).map_err(Error::Profile)?;
        let path = dir.join(format!("{name}.toml"));
        let text = read_profile_text(dir, &path)?;
        Profile::from_text(dir, name, &text)
    }

    /// Parses and checks the text of profile `name` from `dir`, without touching the
    /// filesystem; key files are resolved against `dir` later.
    pub(crate) fn from_text(dir: &Path, name: &str, text: &str) -> Result<Profile, Error> {
        // Files named by a section resolve against the directory.
        #[cfg(not(feature = "wireguard"))]
        let _ = dir;
        let head: ProfileHead = parse(name, text)?;
        match head.protocol.as_str() {
            #[cfg(feature = "wireguard")]
            "wireguard" => {
                let file: WireGuardFile = parse(name, text)?;
                let wireguard = file
                    .wireguard
                    .ok_or_else(|| missing_table(name, "wireguard"))?;
                Ok(Profile {
                    name: name.to_owned(),
                    protocol: head.protocol,
                    dir: dir.to_owned(),
                    wireguard,
                })
            }
            #[allow(unreachable_patterns)] // Every protocol may be compiled in.
            "wireguard" => Err(Error::Profile(format!(
                "protocol `{}` is not enabled in this build",
                head.protocol
            ))),
            _ => Err(Error::Profile(format!(
                "unsupported protocol {:?}",
                head.protocol
            ))),
        }
    }

    /// Reads the key files and builds the connect configuration.
    #[cfg(feature = "wireguard")]
    pub fn into_connect_config(self) -> Result<ConnectConfig, Error> {
        self.connect_config_with(read_key_file)
    }

    /// Builds the connect configuration, getting each key file's text from `read_key`
    /// (path resolved against the profile directory, field name).
    #[cfg(feature = "wireguard")]
    pub(crate) fn connect_config_with(
        self,
        mut read_key: impl FnMut(&Path, &str) -> Result<zeroize::Zeroizing<String>, Error>,
    ) -> Result<ConnectConfig, Error> {
        use vpn_wireguard::{PeerConfig, PresharedKey, PrivateKey, PublicKey, WireGuardConfig};

        let wg = self.wireguard;
        let private_path = key_path(&self.dir, &wg.private_key_file, "private_key_file")?;
        let private_key = PrivateKey::from_base64(&read_key(&private_path, "private_key_file")?)
            .map_err(|_| invalid_key(&private_path))?;
        let preshared_key = match &wg.peer.preshared_key_file {
            Some(file) => {
                let path = key_path(&self.dir, file, "preshared_key_file")?;
                Some(
                    PresharedKey::from_base64(&read_key(&path, "preshared_key_file")?)
                        .map_err(|_| invalid_key(&path))?,
                )
            }
            None => None,
        };
        let public_key = PublicKey::from_base64(&wg.peer.public_key).map_err(|_| {
            Error::Profile(format!(
                "invalid profile {}: peer.public_key is not a valid base64 32-byte key",
                self.name
            ))
        })?;
        let config = WireGuardConfig {
            private_key,
            addresses: wg.addresses,
            dns: wg.dns,
            mtu: wg.mtu.unwrap_or(WireGuardConfig::DEFAULT_MTU),
            peer: PeerConfig {
                public_key,
                preshared_key,
                endpoint: wg.peer.endpoint,
                allowed_ips: wg.peer.allowed_ips,
                persistent_keepalive: wg.peer.persistent_keepalive,
            },
        };
        config
            .validate()
            .map_err(|e| Error::Profile(format!("invalid profile {}: {e}", self.name)))?;
        Ok(ConnectConfig::WireGuard(config))
    }
}

/// Deserializes the profile text; a parse error gives its byte span, never the text.
fn parse<T: DeserializeOwned>(name: &str, text: &str) -> Result<T, Error> {
    toml::from_str(text).map_err(|e| {
        let span = e.span().unwrap_or(0..0);
        Error::Profile(format!(
            "invalid profile {name}: parse error at byte {}..{}",
            span.start, span.end
        ))
    })
}

/// The error for a profile without the table its protocol needs.
#[cfg_attr(not(feature = "wireguard"), allow(dead_code))]
fn missing_table(name: &str, table: &str) -> Error {
    Error::Profile(format!("invalid profile {name}: missing [{table}] table"))
}

/// Refuses a profile name outside `[A-Za-z0-9_-]{1,64}`, so a name never leaves the
/// profiles directory; the message is the one [`Profile::load`] returns.
pub(crate) fn check_name(name: &str) -> Result<(), String> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(format!(
            "invalid profile name {name:?} (allowed: 1-{MAX_NAME_LEN} of A-Z a-z 0-9 _ -)"
        ))
    }
}

fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(unix)]
fn config_base() -> Option<PathBuf> {
    match std::env::var_os("XDG_CONFIG_HOME") {
        Some(xdg) if !xdg.is_empty() && Path::new(&xdg).is_absolute() => Some(PathBuf::from(xdg)),
        _ => {
            let home = std::env::var_os("HOME").filter(|h| !h.is_empty())?;
            Some(PathBuf::from(home).join(".config"))
        }
    }
}

#[cfg(windows)]
fn config_base() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .filter(|a| !a.is_empty())
        .map(PathBuf::from)
}

#[cfg(not(any(unix, windows)))]
fn config_base() -> Option<PathBuf> {
    None
}

/// Resolves a key path from the profile against the profile directory. On Windows a
/// key path must be a drive path (`C:\...`) or relative, and is checked before any file
/// system call: a UNC path would send the user's credentials to that host, and a device
/// path such as a named pipe would let its server impersonate the client. The joined
/// path is made absolute without I/O and must not resolve to a device or verbatim path
/// either (an NT `\??\` path, a legacy device name such as `COM1`).
#[cfg_attr(not(feature = "wireguard"), allow(dead_code))]
fn key_path(dir: &Path, file: &Path, field: &str) -> Result<PathBuf, Error> {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};

        let refused = || {
            Error::Profile(format!(
                "{field} must be a local file path; network (\\\\server\\share), device, \\\\?\\ and \\??\\ paths are refused"
            ))
        };
        if let Some(Component::Prefix(prefix)) = file.components().next()
            && !matches!(prefix.kind(), Prefix::Disk(_))
        {
            return Err(refused());
        }
        let text = file.as_os_str().to_string_lossy().replace('/', "\\");
        if text.starts_with("\\??\\") {
            return Err(refused());
        }
        let joined = std::path::absolute(dir.join(file)).map_err(|e| io_context(e, &field))?;
        if let Some(Component::Prefix(prefix)) = joined.components().next()
            && matches!(
                prefix.kind(),
                Prefix::DeviceNS(_)
                    | Prefix::Verbatim(_)
                    | Prefix::VerbatimUNC(..)
                    | Prefix::VerbatimDisk(_)
            )
        {
            return Err(refused());
        }
        Ok(joined)
    }
    #[cfg(not(windows))]
    {
        let _ = field;
        Ok(dir.join(file))
    }
}

/// Checks the profile directory, then opens the profile file and checks that handle
/// before reading through it.
#[cfg(unix)]
fn read_profile_text(dir: &Path, path: &Path) -> Result<String, Error> {
    use std::os::unix::fs::OpenOptionsExt;

    let dir_meta = std::fs::metadata(dir).map_err(|e| io_context(e, &dir.display()))?;
    if !dir_meta.is_dir() {
        return Err(Error::Profile(format!(
            "{} is not a directory",
            dir.display()
        )));
    }
    check_unix_owner_and_mode(&dir_meta, dir)?;
    // Non-blocking, so a FIFO in place of the profile cannot stall the open.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| io_context(e, &path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| io_context(e, &path.display()))?;
    if !meta.is_file() {
        return Err(Error::Profile(format!(
            "profile {} must be a regular file",
            path.display()
        )));
    }
    check_unix_owner_and_mode(&meta, path)?;
    read_limited_profile(file, path)
}

/// Checks the profile directory and file, then reads the file through the checked handle.
#[cfg(windows)]
fn read_profile_text(dir: &Path, path: &Path) -> Result<String, Error> {
    use acl::Object;

    let checked = |path: &Path, object| {
        windows_acl::open_checked(path, object)
            .map_err(|e| windows_refusal(e, path, object, &path.display()))
    };
    checked(dir, Object::ProfileDir)?;
    read_limited_profile(checked(path, Object::ProfileFile)?, path)
}

#[cfg(not(any(unix, windows)))]
fn read_profile_text(_dir: &Path, path: &Path) -> Result<String, Error> {
    let file = std::fs::File::open(path).map_err(|e| io_context(e, &path.display()))?;
    read_limited_profile(file, path)
}

/// Reads an opened profile, refusing one over [`MAX_PROFILE_BYTES`].
fn read_limited_profile(file: std::fs::File, path: &Path) -> Result<String, Error> {
    use std::io::Read;

    let mut text = String::new();
    file.take(MAX_PROFILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| io_context(e, &path.display()))?;
    if text.len() as u64 > MAX_PROFILE_BYTES {
        return Err(Error::Profile(format!(
            "profile {} is larger than {MAX_PROFILE_BYTES} bytes",
            path.display()
        )));
    }
    Ok(text)
}

/// Turns a failed Windows check into an error that names the object, the reason and
/// the `icacls` fix. I/O errors name `io_what`, so a key file's path is not repeated in
/// them.
#[cfg(windows)]
pub(crate) fn windows_refusal(
    e: windows_acl::OpenError,
    path: &Path,
    object: acl::Object,
    io_what: &dyn std::fmt::Display,
) -> Error {
    use acl::{Object, Refusal};
    use windows_acl::OpenError;

    let what = match object {
        Object::KeyFile => "key file",
        Object::ProfileFile => "profile file",
        Object::ProfileDir => "profile directory",
        Object::RuntimeDir => "runtime directory",
    };
    let path = path.display();
    Error::Profile(match e {
        OpenError::Io(e) => return io_context(e, io_what),
        // OneDrive placeholders and compressed or deduplicated files are reparse points
        // too; telling them apart from links needs more FFI than it is worth.
        OpenError::ReparsePoint => format!(
            "{what} {path} must not be a symlink, junction or other reparse point \
             (cloud-synced, compressed and deduplicated files are reparse points too)"
        ),
        OpenError::WrongType if matches!(object, Object::ProfileDir | Object::RuntimeDir) => {
            format!("{what} {path} must be a directory")
        }
        OpenError::WrongType => format!("{what} {path} must be a regular file"),
        // The fixes are cmd.exe commands: `%USERNAME%` does not expand in PowerShell.
        OpenError::Refused(refusal @ Refusal::Owner(_)) => format!(
            "{what} {path} {refusal}; it must be owned by you, SYSTEM or Administrators \
             (cmd.exe: icacls \"{path}\" /setowner \"%USERNAME%\")"
        ),
        OpenError::Refused(refusal) if matches!(object, Object::KeyFile | Object::RuntimeDir) => {
            let remove = match &refusal {
                Refusal::Grant { sid, .. } => {
                    format!(", then icacls \"{path}\" /remove:g *{sid}")
                }
                _ => String::new(),
            };
            format!(
                "{what} {path} {refusal}; only you, SYSTEM and Administrators may access it \
                 (cmd.exe: icacls \"{path}\" /inheritance:r /grant:r \"%USERNAME%:F\"{remove})"
            )
        }
        OpenError::Refused(ref refusal @ Refusal::Grant { ref sid, .. }) => format!(
            "{what} {path} {refusal}; only you, SYSTEM and Administrators may modify it \
             (cmd.exe: icacls \"{path}\" /inheritance:d, then icacls \"{path}\" /remove:g *{sid})"
        ),
        OpenError::Refused(refusal) => {
            format!("{what} {path} {refusal}; only you, SYSTEM and Administrators may modify it")
        }
    })
}

/// The profile file or directory must belong to the current user or root, and must not
/// be writable by group or others.
#[cfg(unix)]
fn check_unix_owner_and_mode(meta: &std::fs::Metadata, path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;

    check_unix_owner(meta, path)?;
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(Error::Profile(format!(
            "{} must not be writable by group/others (chmod go-w)",
            path.display()
        )));
    }
    Ok(())
}

/// Refuses a file or directory owned by anyone but the current user or root: its owner
/// could replace it with one that passes every other check.
#[cfg(unix)]
pub(crate) fn check_unix_owner(meta: &std::fs::Metadata, path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;

    let owner = meta.uid();
    if !owner_allowed(owner, rustix::process::geteuid().as_raw()) {
        return Err(Error::Profile(format!(
            "{} must be owned by you or root (owner uid {owner}; chown it)",
            path.display()
        )));
    }
    Ok(())
}

/// Whether a file owned by `owner` may be trusted by a process running as `euid`.
#[cfg(any(unix, test))]
fn owner_allowed(owner: u32, euid: u32) -> bool {
    owner == euid || owner == 0
}

/// Prefixes an I/O error with `what` (a path or field name), keeping its kind.
pub(crate) fn io_context(e: std::io::Error, what: &dyn std::fmt::Display) -> Error {
    Error::Io(std::io::Error::new(e.kind(), format!("{what}: {e}")))
}

#[cfg(feature = "wireguard")]
fn invalid_key(path: &Path) -> Error {
    Error::Profile(format!(
        "key file {} is not a valid base64 32-byte key",
        path.display()
    ))
}

/// Reads one trimmed key line from a regular, non-symlink, owner-only file. I/O errors
/// name `field`, never the path.
#[cfg(feature = "wireguard")]
fn read_key_file(path: &Path, field: &str) -> Result<zeroize::Zeroizing<String>, Error> {
    use zeroize::Zeroizing;

    let raw = read_private_file(path, field, "key file", MAX_KEY_FILE_BYTES)?;
    if raw.len() > MAX_KEY_FILE_BYTES {
        return Err(Error::Profile(format!(
            "key file {} is larger than {MAX_KEY_FILE_BYTES} bytes; it must hold one base64 key",
            path.display()
        )));
    }
    let text = std::str::from_utf8(&raw).map_err(|_| invalid_key(path))?;
    Ok(Zeroizing::new(text.trim().to_owned()))
}

/// Reads a regular, non-symlink file that only its owner may access (the key-file rule
/// on each OS), returning at most `max + 1` bytes so the caller can refuse a larger
/// file. `what` names the kind of file in refusals; I/O errors name `field`, never the
/// path.
pub(crate) fn read_private_file(
    path: &Path,
    field: &str,
    what: &str,
    max: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    use std::io::Read;

    use zeroize::Zeroizing;

    let context = |e| io_context(e, &field);
    let not_regular =
        || Error::Profile(format!("{what} {} must be a regular file", path.display()));
    // Not on Windows, where every file system call on the path must go through the
    // checked open (which refuses reparse points by handle).
    #[cfg(not(windows))]
    let link = {
        let link = std::fs::symlink_metadata(path).map_err(context)?;
        if link.file_type().is_symlink() {
            return Err(Error::Profile(format!(
                "{what} {} must not be a symlink",
                path.display()
            )));
        }
        // Checked before opening: opening a FIFO blocks until a writer appears.
        if !link.is_file() {
            return Err(not_regular());
        }
        link
    };
    // On Windows the open itself refuses reparse points and checks the owner and DACL.
    #[cfg(windows)]
    let file = windows_acl::open_checked(path, acl::Object::KeyFile)
        .map_err(|e| windows_refusal(e, path, acl::Object::KeyFile, &field))?;
    // Non-blocking and not following links: a FIFO or symlink swapped in after the
    // check above cannot stall or redirect the open.
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
            .map_err(context)?
    };
    #[cfg(not(any(unix, windows)))]
    let file = std::fs::File::open(path).map_err(context)?;
    let meta = file.metadata().map_err(context)?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        // The opened file must be the one inspected above, not a swapped-in replacement.
        if (link.dev(), link.ino()) != (meta.dev(), meta.ino()) {
            return Err(not_regular());
        }

        if meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Profile(format!(
                "{what} {} must not be readable by group/others (chmod 600)",
                path.display()
            )));
        }
        check_unix_owner(&meta, path)?;
    }
    // Reading at most one byte past the limit into a buffer reserved for it never
    // reallocates, so no unwiped copy of the contents is left behind.
    let mut raw = Zeroizing::new(Vec::with_capacity(max + 1));
    file.take(max as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(context)?;
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::owner_allowed;

    /// The refusal needs no file system access, so it holds whatever the profile
    /// directory is: drive-prefixed, root-relative or relative. A prefix-less NT path
    /// once kept no prefix after joining a prefix-less directory.
    #[cfg(all(windows, feature = "wireguard"))]
    #[test]
    fn windows_key_paths_to_shares_and_devices_are_refused_from_any_directory() {
        use std::path::Path;

        for dir in [r"C:\profiles", r"\profiles", "profiles"] {
            for file in [
                r"\\server\share\k",
                r"//server/share/k",
                r"\\.\pipe\k",
                r"//./pipe/k",
                r"\\?\C:\k",
                r"\??\UNC\server\share\k",
                r"\??\pipe\k",
                r"/??/pipe/k",
            ] {
                let err = super::key_path(Path::new(dir), Path::new(file), "private_key_file")
                    .expect_err(file);
                assert!(
                    err.to_string().contains("must be a local file path"),
                    "{file} in {dir}: {err}"
                );
            }
            for file in [r"k.key", r"..\k.key", r"C:\keys\k.key", r"\keys\k.key"] {
                super::key_path(Path::new(dir), Path::new(file), "private_key_file")
                    .unwrap_or_else(|e| panic!("{file} in {dir}: {e}"));
            }
        }
    }

    #[test]
    fn only_the_current_user_and_root_are_trusted_owners() {
        assert!(owner_allowed(1000, 1000));
        assert!(owner_allowed(0, 1000));
        assert!(owner_allowed(0, 0));
        assert!(!owner_allowed(1001, 1000));
        assert!(!owner_allowed(1000, 0));
    }
}

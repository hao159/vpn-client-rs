//! TOML connection profiles with credentials in separate key files.
//!
//! A profile is `<dir>/<name>.toml`. Keys never appear inline: the private key and the
//! optional preshared key live in their own files, referenced by path (relative paths
//! resolve against the profile directory). Key files must be regular files, not
//! symlinks. On unix, the profile file and directory must not be writable by group or
//! others, and key files must have no group or other permission bits. On Windows, the
//! same rules apply to the owner and the DACL; the `acl` module lists the exact rights.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::Error;
#[cfg(feature = "wireguard")]
use crate::client::ConnectConfig;

#[cfg(any(windows, test))]
mod acl;
#[cfg(windows)]
mod windows_acl;

/// Longest accepted profile name.
const MAX_NAME_LEN: usize = 64;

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

/// Top level of a profile file.
#[derive(Deserialize)]
#[cfg_attr(feature = "wireguard", serde(deny_unknown_fields))]
struct ProfileFile {
    protocol: String,
    #[cfg(feature = "wireguard")]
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
        if !valid_name(name) {
            return Err(Error::Profile(format!(
                "invalid profile name {name:?} (allowed: 1-{MAX_NAME_LEN} of A-Z a-z 0-9 _ -)"
            )));
        }
        let path = dir.join(format!("{name}.toml"));
        let text = read_profile_text(dir, &path)?;
        let file: ProfileFile = toml::from_str(&text).map_err(|e| {
            let span = e.span().unwrap_or(0..0);
            Error::Profile(format!(
                "invalid profile {name}: parse error at byte {}..{}",
                span.start, span.end
            ))
        })?;
        #[cfg(feature = "wireguard")]
        if file.protocol == "wireguard" {
            let wireguard = file.wireguard.ok_or_else(|| {
                Error::Profile(format!("invalid profile {name}: missing [wireguard] table"))
            })?;
            return Ok(Profile {
                name: name.to_owned(),
                protocol: file.protocol,
                dir: dir.to_owned(),
                wireguard,
            });
        }
        Err(Error::Profile(format!(
            "unsupported protocol {:?}",
            file.protocol
        )))
    }

    /// Reads the key files and builds the connect configuration.
    #[cfg(feature = "wireguard")]
    pub fn into_connect_config(self) -> Result<ConnectConfig, Error> {
        use vpn_wireguard::{PeerConfig, PresharedKey, PrivateKey, PublicKey, WireGuardConfig};

        let wg = self.wireguard;
        let key_path = self.dir.join(&wg.private_key_file);
        let private_key = PrivateKey::from_base64(&read_key_file(&key_path, "private_key_file")?)
            .map_err(|_| invalid_key(&key_path))?;
        let preshared_key = match &wg.peer.preshared_key_file {
            Some(file) => {
                let path = self.dir.join(file);
                Some(
                    PresharedKey::from_base64(&read_key_file(&path, "preshared_key_file")?)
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

/// Checks the profile directory and file, then reads the file.
#[cfg(unix)]
fn read_profile_text(dir: &Path, path: &Path) -> Result<String, Error> {
    check_not_writable_by_others(dir)?;
    check_not_writable_by_others(path)?;
    std::fs::read_to_string(path).map_err(|e| io_context(e, &path.display()))
}

/// Checks the profile directory and file, then reads the file through the checked handle.
#[cfg(windows)]
fn read_profile_text(dir: &Path, path: &Path) -> Result<String, Error> {
    use std::io::Read;

    use acl::Object;

    let checked = |path: &Path, object| {
        windows_acl::open_checked(path, object)
            .map_err(|e| windows_refusal(e, path, object, &path.display()))
    };
    checked(dir, Object::ProfileDir)?;
    let mut text = String::new();
    checked(path, Object::ProfileFile)?
        .read_to_string(&mut text)
        .map_err(|e| io_context(e, &path.display()))?;
    Ok(text)
}

#[cfg(not(any(unix, windows)))]
fn read_profile_text(_dir: &Path, path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|e| io_context(e, &path.display()))
}

/// Turns a failed Windows check into an error that names the object, the reason and
/// the `icacls` fix. I/O errors name `io_what`, so a key file's path is not repeated in
/// them.
#[cfg(windows)]
fn windows_refusal(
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
        OpenError::WrongType if object == Object::ProfileDir => {
            format!("{what} {path} must be a directory")
        }
        OpenError::WrongType => format!("{what} {path} must be a regular file"),
        // The fixes are cmd.exe commands: `%USERNAME%` does not expand in PowerShell.
        OpenError::Refused(refusal @ Refusal::Owner(_)) => format!(
            "{what} {path} {refusal}; it must be owned by you, SYSTEM or Administrators \
             (cmd.exe: icacls \"{path}\" /setowner \"%USERNAME%\")"
        ),
        OpenError::Refused(refusal) if object == Object::KeyFile => {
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

#[cfg(unix)]
fn check_not_writable_by_others(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;

    let meta = std::fs::metadata(path).map_err(|e| io_context(e, &path.display()))?;
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(Error::Profile(format!(
            "{} must not be writable by group/others (chmod go-w)",
            path.display()
        )));
    }
    Ok(())
}

/// Prefixes an I/O error with `what` (a path or field name), keeping its kind.
fn io_context(e: std::io::Error, what: &dyn std::fmt::Display) -> Error {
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
    use std::io::Read;

    use zeroize::Zeroizing;

    let context = |e| io_context(e, &field);
    let not_regular = || {
        Error::Profile(format!(
            "key file {} must be a regular file",
            path.display()
        ))
    };
    let link = std::fs::symlink_metadata(path).map_err(context)?;
    if link.file_type().is_symlink() {
        return Err(Error::Profile(format!(
            "key file {} must not be a symlink",
            path.display()
        )));
    }
    // Checked before opening: opening a FIFO blocks until a writer appears.
    if !link.is_file() {
        return Err(not_regular());
    }
    // On Windows the open itself refuses reparse points and checks the owner and DACL.
    #[cfg(windows)]
    let mut file = windows_acl::open_checked(path, acl::Object::KeyFile)
        .map_err(|e| windows_refusal(e, path, acl::Object::KeyFile, &field))?;
    #[cfg(not(windows))]
    let mut file = std::fs::File::open(path).map_err(context)?;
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
                "key file {} must not be readable by group/others (chmod 600)",
                path.display()
            )));
        }
    }
    // One base64 key line is 44 bytes; reserving room avoids reallocations that would
    // leave unwiped copies behind.
    let mut raw = Zeroizing::new(String::with_capacity(128));
    file.read_to_string(&mut raw).map_err(context)?;
    Ok(Zeroizing::new(raw.trim().to_owned()))
}

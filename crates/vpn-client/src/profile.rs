//! TOML connection profiles with credentials in separate files.
//!
//! A profile is `<dir>/<name>.toml`. Secrets never appear inline: private keys,
//! preshared and static keys, and passwords live in their own files, referenced by path
//! (relative paths resolve against the profile directory). A password with no file is
//! prompted. Secret files must be regular files, not symlinks. On unix, the profile file,
//! the profile directory and every file it names must be owned by the current user or
//! root; the profile file, the directory and certificate files must not be writable by
//! group or others, and secret files must have no group or other permission bits. On
//! Windows, the same rules apply to the owner and the DACL (the `acl` module lists the
//! exact rights), and file paths must be local: a profile written by someone else must
//! not make the client open a network share or a named pipe.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::Error;
#[cfg(any(
    feature = "wireguard",
    feature = "openvpn",
    feature = "ipsec",
    feature = "sstp"
))]
use crate::client::{ConnectConfig, ConnectOptions};

#[cfg(any(windows, test))]
pub(crate) mod acl;
mod files;
#[cfg(feature = "ipsec")]
mod ipsec;
#[cfg(feature = "l2tp")]
mod l2tp;
#[cfg(feature = "openvpn")]
mod openvpn;
#[cfg(feature = "openvpn")]
pub mod ovpn;
#[cfg(any(feature = "sstp", feature = "l2tp"))]
mod ppp;
#[cfg(feature = "sstp")]
mod sstp;
#[cfg(windows)]
pub(crate) mod windows_acl;
mod write;

#[cfg(feature = "sstp")]
use files::gateway;
#[cfg(any(feature = "openvpn", feature = "ipsec", feature = "sstp"))]
pub(crate) use files::password_text;
#[cfg(any(
    feature = "wireguard",
    feature = "openvpn",
    feature = "ipsec",
    feature = "sstp"
))]
use files::read_named_file;
#[cfg(any(feature = "sstp", feature = "ipsec"))]
use files::{EapTlsFields, eap_tls};
pub(crate) use files::{FileKind, read_private_file};

#[cfg(feature = "ipsec")]
pub use ipsec::IpsecSection;
#[cfg(feature = "l2tp")]
pub use l2tp::L2tpSection;
#[cfg(feature = "openvpn")]
pub use openvpn::{OpenVpnSection, UserAuthSection};
#[cfg(feature = "sstp")]
pub use sstp::SstpSection;
pub use write::{NewFile, write_profile};

/// Longest accepted profile name.
const MAX_NAME_LEN: usize = 64;
/// Largest accepted profile file; real profiles are well under 4 KiB.
const MAX_PROFILE_BYTES: u64 = 64 * 1024;

#[cfg(feature = "anyconnect")]
mod anyconnect;

/// A loaded connection profile.
pub struct Profile {
    /// Profile name (file stem).
    pub name: String,
    /// Protocol named by the profile.
    pub protocol: String,
    #[cfg_attr(
        not(any(
            feature = "wireguard",
            feature = "openvpn",
            feature = "ipsec",
            feature = "sstp"
        )),
        allow(dead_code)
    )]
    dir: PathBuf,
    allow_outside_secrets: bool,
    #[cfg_attr(
        not(any(
            feature = "wireguard",
            feature = "openvpn",
            feature = "ipsec",
            feature = "sstp"
        )),
        allow(dead_code)
    )]
    accept_new_address: bool,
    reconnect: Option<ReconnectSection>,
    section: ProfileSection,
}

/// `[reconnect]` table: what the session does after it lost an established tunnel.
/// Absent keys take the defaults of [`RecoveryPolicy`](vpn_core::RecoveryPolicy).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ReconnectSection {
    /// `false`: a lost tunnel ends the session. The other keys then have no effect.
    #[serde(default = "enabled")]
    enabled: bool,
    max_attempts: Option<u32>,
    initial_backoff_secs: Option<u32>,
    max_backoff_secs: Option<u32>,
    jitter_percent: Option<u8>,
    /// 0 for no limit.
    timeout_secs: Option<u32>,
    #[serde(default)]
    after_server_close: bool,
}

fn enabled() -> bool {
    true
}

impl ReconnectSection {
    fn policy(&self) -> vpn_core::RecoveryPolicy {
        let secs = |s: u32| std::time::Duration::from_secs(s.into());
        let mut p = vpn_core::RecoveryPolicy::default();
        p.max_attempts = self.max_attempts.unwrap_or(p.max_attempts);
        p.initial_backoff = self.initial_backoff_secs.map_or(p.initial_backoff, secs);
        p.max_backoff = self.max_backoff_secs.map_or(p.max_backoff, secs);
        p.jitter_percent = self.jitter_percent.unwrap_or(p.jitter_percent);
        p.timeout = match self.timeout_secs {
            Some(0) => None,
            Some(s) => Some(secs(s)),
            None => p.timeout,
        };
        p.after_server_close = self.after_server_close;
        p
    }
}

/// What a profile says about reconnecting ([`Profile::reconnect`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileReconnect {
    /// The profile has no `[reconnect]` table: the application decides.
    Unset,
    /// `enabled = false`: a lost tunnel ends the session
    /// ([`VpnClient::connect`](crate::VpnClient::connect)).
    Off,
    /// The policy for
    /// [`VpnClient::connect_with_recovery`](crate::VpnClient::connect_with_recovery).
    Policy(vpn_core::RecoveryPolicy),
}

/// The protocol table of a profile, as read from or written to its file. Paths are as
/// written in the profile: relative ones resolve against the profile directory.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileSection {
    /// `protocol = "wireguard"` with a `[wireguard]` table.
    #[cfg(feature = "wireguard")]
    WireGuard(WireGuardSection),
    /// `protocol = "openvpn"` with an `[openvpn]` table.
    #[cfg(feature = "openvpn")]
    OpenVpn(OpenVpnSection),
    /// `protocol = "ipsec"` with an `[ipsec]` table.
    #[cfg(feature = "ipsec")]
    Ipsec(IpsecSection),
    /// `protocol = "sstp"` with a certificate-only `[sstp]` table.
    #[cfg(feature = "sstp")]
    Sstp(SstpSection),
    /// `protocol = "l2tp"` with an `[l2tp]` table (experimental).
    #[cfg(feature = "l2tp")]
    L2tp(L2tpSection),
}

impl ProfileSection {
    /// The `protocol` value of this section.
    pub fn protocol(&self) -> &'static str {
        match *self {
            #[cfg(feature = "wireguard")]
            ProfileSection::WireGuard(_) => "wireguard",
            #[cfg(feature = "openvpn")]
            ProfileSection::OpenVpn(_) => "openvpn",
            #[cfg(feature = "ipsec")]
            ProfileSection::Ipsec(_) => "ipsec",
            #[cfg(feature = "sstp")]
            ProfileSection::Sstp(_) => "sstp",
            #[cfg(feature = "l2tp")]
            ProfileSection::L2tp(_) => "l2tp",
        }
    }
}

/// The `protocol` key, read first to pick the section; the other keys are checked by
/// the protocol's own file type.
#[derive(Deserialize)]
struct ProfileHead {
    protocol: String,
    /// Checked by the protocol's file type, which refuses it where it has no meaning.
    #[serde(default)]
    accept_new_address: bool,
    reconnect: Option<ReconnectSection>,
}

/// A whole profile file for one protocol: `protocol`, the options named after the table
/// and that protocol's table, nothing else.
macro_rules! profile_file {
    ($file:ident, $table:ident, $section:ty, $feature:literal $(, $option:ident)*) => {
        #[cfg(feature = $feature)]
        #[derive(Deserialize, serde::Serialize)]
        #[serde(deny_unknown_fields)]
        struct $file {
            protocol: String,
            $(
                #[serde(default, skip_serializing_if = "Option::is_none")]
                $option: Option<bool>,
            )*
            #[serde(default, skip_serializing_if = "Option::is_none")]
            reconnect: Option<ReconnectSection>,
            #[serde(skip_serializing_if = "Option::is_none")]
            $table: Option<$section>,
        }
    };
}
profile_file!(WireGuardFile, wireguard, WireGuardSection, "wireguard");
profile_file!(
    OpenVpnFile,
    openvpn,
    OpenVpnSection,
    "openvpn",
    accept_new_address
);
profile_file!(IpsecFile, ipsec, IpsecSection, "ipsec", accept_new_address);
profile_file!(SstpFile, sstp, SstpSection, "sstp", accept_new_address);
profile_file!(L2tpFile, l2tp, L2tpSection, "l2tp", accept_new_address);

/// `[wireguard]` table.
#[doc(hidden)]
#[cfg(feature = "wireguard")]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardSection {
    /// File holding the base64 private key.
    pub private_key_file: PathBuf,
    /// Tunnel addresses.
    pub addresses: Vec<ipnet::IpNet>,
    /// DNS servers inside the tunnel.
    #[serde(default)]
    pub dns: Vec<std::net::IpAddr>,
    /// Tunnel MTU.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// The one peer.
    pub peer: PeerSection,
}

/// `[wireguard.peer]` table.
#[doc(hidden)]
#[cfg(feature = "wireguard")]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSection {
    /// The peer's base64 public key.
    pub public_key: String,
    /// File holding the base64 preshared key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key_file: Option<PathBuf>,
    /// The peer's `host:port`.
    pub endpoint: String,
    /// Networks routed to the peer.
    pub allowed_ips: Vec<ipnet::IpNet>,
    /// Seconds between keepalives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,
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
    /// filesystem; the files it names are resolved against `dir` later.
    pub(crate) fn from_text(dir: &Path, name: &str, text: &str) -> Result<Profile, Error> {
        let head: ProfileHead = parse(name, text)?;
        let section: Option<ProfileSection> = match head.protocol.as_str() {
            #[cfg(feature = "wireguard")]
            "wireguard" => Some(ProfileSection::WireGuard(
                parse::<WireGuardFile>(name, text)?
                    .wireguard
                    .ok_or_else(|| missing_table(name, "wireguard"))?,
            )),
            #[cfg(feature = "openvpn")]
            "openvpn" => Some(ProfileSection::OpenVpn(
                parse::<OpenVpnFile>(name, text)?
                    .openvpn
                    .ok_or_else(|| missing_table(name, "openvpn"))?,
            )),
            #[cfg(feature = "ipsec")]
            "ipsec" => Some(ProfileSection::Ipsec(
                parse::<IpsecFile>(name, text)?
                    .ipsec
                    .ok_or_else(|| missing_table(name, "ipsec"))?,
            )),
            #[cfg(feature = "sstp")]
            "sstp" => Some(ProfileSection::Sstp(
                parse::<SstpFile>(name, text)?
                    .sstp
                    .ok_or_else(|| missing_table(name, "sstp"))?,
            )),
            #[cfg(feature = "l2tp")]
            "l2tp" => Some(ProfileSection::L2tp(
                parse::<L2tpFile>(name, text)?
                    .l2tp
                    .ok_or_else(|| missing_table(name, "l2tp"))?,
            )),
            _ => None,
        };
        let Some(section) = section else {
            return Err(unknown_protocol(&head.protocol));
        };
        if let Some(reconnect) = &head.reconnect {
            reconnect
                .policy()
                .validate()
                .map_err(|e| Error::Profile(format!("profile {name}: {e}")))?;
        }
        Ok(Profile {
            name: name.to_owned(),
            protocol: head.protocol,
            dir: dir.to_owned(),
            allow_outside_secrets: false,
            accept_new_address: head.accept_new_address,
            reconnect: head.reconnect,
            section,
        })
    }

    /// The protocol table as read from the file.
    #[doc(hidden)]
    pub fn section(&self) -> &ProfileSection {
        &self.section
    }

    /// The profile's `[reconnect]` table.
    pub fn reconnect(&self) -> ProfileReconnect {
        match &self.reconnect {
            None => ProfileReconnect::Unset,
            Some(r) if !r.enabled => ProfileReconnect::Off,
            Some(r) => ProfileReconnect::Policy(r.policy()),
        }
    }

    /// Default options with the profile's own choice applied: `accept_new_address = true`
    /// sets [`SessionOptions::accept_new_tunnel_config`](vpn_core::SessionOptions::accept_new_tunnel_config).
    /// Pass them to [`VpnClient::connect_rebinding`](crate::VpnClient::connect_rebinding)
    /// with [`Self::into_connect_config`].
    #[cfg(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    ))]
    pub fn connect_options(&self) -> ConnectOptions {
        let mut options = ConnectOptions::default();
        options.session.accept_new_tunnel_config = self.accept_new_address;
        options
    }

    /// Whether a password or pre-shared key file may lie outside the profiles directory;
    /// by default it may not.
    ///
    /// Allow it only for a profile you trust: its server receives the content of the file,
    /// or an answer computed from it.
    #[must_use]
    pub fn allow_outside_secrets(mut self, allow: bool) -> Self {
        self.allow_outside_secrets = allow;
        self
    }

    /// Reads the files the profile names, checking each under the rule for its kind,
    /// and builds the connect configuration. The profile's session options are separate:
    /// see [`Self::connect_options`].
    #[cfg(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    ))]
    pub fn into_connect_config(self) -> Result<ConnectConfig, Error> {
        self.connect_config_with(&mut read_named_file)
    }

    /// Builds the connect configuration, getting the contents of each file the profile
    /// names from `read` (path resolved against the profile directory, field name,
    /// kind). `read` returns at most the kind's size limit.
    #[cfg(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    ))]
    pub(crate) fn connect_config_with(
        self,
        read: &mut FileReader<'_>,
    ) -> Result<ConnectConfig, Error> {
        let files = NamedFiles {
            name: &self.name,
            dir: &self.dir,
            allow_outside_secrets: self.allow_outside_secrets,
            read,
        };
        match self.section {
            #[cfg(feature = "wireguard")]
            ProfileSection::WireGuard(section) => wireguard_config(files, section),
            #[cfg(feature = "openvpn")]
            ProfileSection::OpenVpn(section) => openvpn::connect_config(files, section),
            #[cfg(feature = "ipsec")]
            ProfileSection::Ipsec(section) => ipsec::connect_config(files, section),
            #[cfg(feature = "sstp")]
            ProfileSection::Sstp(section) => sstp::connect_config(files, section),
            #[cfg(feature = "l2tp")]
            ProfileSection::L2tp(section) => l2tp::connect_config(files, section),
        }
    }
}

/// Reads the contents of one file a profile names: (resolved path, field, kind).
pub(crate) type FileReader<'a> =
    dyn FnMut(&Path, &str, FileKind) -> Result<Zeroizing<Vec<u8>>, Error> + 'a;

/// The files of one profile being converted.
#[cfg_attr(
    not(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    )),
    allow(dead_code)
)]
pub(crate) struct NamedFiles<'a, 'r> {
    /// Profile name, for error messages.
    pub(crate) name: &'a str,
    dir: &'a Path,
    allow_outside_secrets: bool,
    read: &'a mut FileReader<'r>,
}

#[cfg_attr(
    not(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    )),
    allow(dead_code)
)]
impl NamedFiles<'_, '_> {
    /// Resolves `file` (the value of `field`) and reads it as `kind`.
    pub(crate) fn read(
        &mut self,
        file: &Path,
        field: &str,
        kind: FileKind,
    ) -> Result<(PathBuf, Zeroizing<Vec<u8>>), Error> {
        // Passwords and pre-shared keys alone are used toward the server the profile names,
        // and any line of text passes for one. Keys have a form and are never sent.
        if matches!(kind, FileKind::Password { .. })
            && !self.allow_outside_secrets
            && !is_inside(self.dir, file, field)?
        {
            return Err(self.invalid(format!(
                "{field} must name a file inside the profiles directory, by a path without \
                 `..`: a profile from someone else could send any secret of yours to its \
                 server. If you trust this profile, allow files outside \
                 (--allow-outside-secrets)"
            )));
        }
        let path = key_path(self.dir, file, field)?;
        let raw = (self.read)(&path, field, kind)?;
        Ok((path, raw))
    }

    /// Reads a certificate file as text.
    #[cfg_attr(not(any(feature = "openvpn", feature = "ipsec")), allow(dead_code))]
    pub(crate) fn read_text(&mut self, file: &Path, field: &str) -> Result<String, Error> {
        let (path, raw) = self.read(file, field, FileKind::Certificate)?;
        String::from_utf8(raw.to_vec()).map_err(|_| {
            Error::Profile(format!(
                "certificate file {} is not UTF-8 text",
                path.display()
            ))
        })
    }

    /// The security policy an `allow_legacy` list spells out.
    #[cfg(any(feature = "openvpn", feature = "ipsec", feature = "sstp"))]
    pub(crate) fn security_policy(
        &self,
        names: &[String],
    ) -> Result<vpn_core::SecurityPolicy, Error> {
        names
            .iter()
            .map(|name| {
                vpn_core::LegacyMechanism::from_name(name).ok_or_else(|| {
                    let known = vpn_core::LegacyMechanism::ALL.map(|m| m.name()).join(", ");
                    self.invalid(format!(
                        "allow_legacy: unknown mechanism {name:?} (known: {known})"
                    ))
                })
            })
            .collect()
    }

    /// A profile error naming this profile.
    pub(crate) fn invalid(&self, why: impl std::fmt::Display) -> Error {
        Error::Profile(format!("invalid profile {}: {why}", self.name))
    }
}

/// Whether `file`, as a profile in `dir` names it, lies inside `dir`, also when either
/// path leads through links: a link in `dir` to another folder leads outside. Links in
/// place of the file itself are refused when it is opened.
#[cfg_attr(
    not(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    )),
    allow(dead_code)
)]
fn is_inside(dir: &Path, file: &Path, field: &str) -> Result<bool, Error> {
    use std::path::Component;

    if file.components().any(|c| c == Component::ParentDir) {
        return Ok(false);
    }
    // First, because resolving a network path would already contact its server.
    let path = key_path(dir, file, field)?;
    let folder = path.parent().unwrap_or(&path);
    Ok(match (dir.canonicalize(), folder.canonicalize()) {
        (Ok(dir), Ok(folder)) => folder.starts_with(dir),
        // Such a file cannot be read either; the text decides which error the user sees.
        _ if file.is_absolute() => file.starts_with(dir),
        _ => file
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir)),
    })
}

/// Builds a WireGuard configuration from its section.
#[cfg(feature = "wireguard")]
fn wireguard_config(
    mut files: NamedFiles<'_, '_>,
    wg: WireGuardSection,
) -> Result<ConnectConfig, Error> {
    use vpn_wireguard::{PeerConfig, PresharedKey, PrivateKey, PublicKey, WireGuardConfig};

    let (private_path, raw) = files.read(
        &wg.private_key_file,
        "private_key_file",
        FileKind::WireGuardKey,
    )?;
    let private_key = PrivateKey::from_base64(&key_text(&raw, &private_path)?)
        .map_err(|_| invalid_key(&private_path))?;
    let preshared_key = match &wg.peer.preshared_key_file {
        Some(file) => {
            let (path, raw) = files.read(file, "preshared_key_file", FileKind::WireGuardKey)?;
            Some(
                PresharedKey::from_base64(&key_text(&raw, &path)?)
                    .map_err(|_| invalid_key(&path))?,
            )
        }
        None => None,
    };
    let public_key = PublicKey::from_base64(&wg.peer.public_key)
        .map_err(|_| files.invalid("peer.public_key is not a valid base64 32-byte key"))?;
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
    config.validate().map_err(|e| files.invalid(e))?;
    Ok(ConnectConfig::WireGuard(config))
}

/// The trimmed text of a WireGuard key file.
#[cfg(feature = "wireguard")]
fn key_text(raw: &[u8], path: &Path) -> Result<Zeroizing<String>, Error> {
    let text = std::str::from_utf8(raw).map_err(|_| invalid_key(path))?;
    Ok(Zeroizing::new(text.trim().to_owned()))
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
#[cfg_attr(
    not(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    )),
    allow(dead_code)
)]
fn missing_table(name: &str, table: &str) -> Error {
    Error::Profile(format!("invalid profile {name}: missing [{table}] table"))
}

/// The error for a protocol this build cannot load.
fn unknown_protocol(protocol: &str) -> Error {
    Error::Profile(match protocol {
        "wireguard" | "openvpn" | "ipsec" | "sstp" | "l2tp" => {
            format!("protocol `{protocol}` is not enabled in this build")
        }
        _ => format!("unsupported protocol {protocol:?}"),
    })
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
#[cfg_attr(
    not(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    )),
    allow(dead_code)
)]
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
    use acl::Object;

    let what = match object {
        Object::KeyFile => "key file",
        Object::ProfileFile => "profile file",
        Object::ProfileDir => "profile directory",
        Object::RuntimeDir => "runtime directory",
    };
    windows_refusal_as(e, path, object, what, io_what)
}

/// [`windows_refusal`] with the object called `what` (a password file is checked as a
/// key file, a certificate file as a profile file).
#[cfg(windows)]
pub(crate) fn windows_refusal_as(
    e: windows_acl::OpenError,
    path: &Path,
    object: acl::Object,
    what: &str,
    io_what: &dyn std::fmt::Display,
) -> Error {
    use acl::{Object, Refusal};
    use windows_acl::OpenError;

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
pub(crate) fn check_unix_owner_and_mode(
    meta: &std::fs::Metadata,
    path: &Path,
) -> Result<(), Error> {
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
    fn known_protocols_compiled_out_are_named_and_others_are_unsupported() {
        for protocol in ["wireguard", "openvpn", "ipsec", "sstp", "l2tp"] {
            let text = super::unknown_protocol(protocol).to_string();
            assert!(
                text.contains(&format!(
                    "protocol `{protocol}` is not enabled in this build"
                )),
                "{text}"
            );
        }
        let text = super::unknown_protocol("pptp").to_string();
        assert!(text.contains("unsupported protocol \"pptp\""), "{text}");
    }

    #[cfg(not(feature = "sstp"))]
    #[test]
    fn sstp_profiles_are_not_enabled_by_default() {
        let error =
            super::Profile::from_text(std::path::Path::new("."), "test", r#"protocol = "sstp""#)
                .err()
                .expect("SSTP must be opt-in");
        assert!(error.to_string().contains("protocol `sstp` is not enabled"));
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

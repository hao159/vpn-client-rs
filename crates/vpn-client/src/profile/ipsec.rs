//! The `[ipsec]` profile table and its conversion into an [`IpsecConfig`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vpn_core::OtpMode;
use vpn_ipsec::{DEFAULT_DPD_INTERVAL, DEFAULT_MTU, EapPassword, IpsecConfig};

use super::{FileKind, NamedFiles, password_text};
use crate::Error;
use crate::client::ConnectConfig;

/// Longest accepted password in a password file, in bytes.
const MAX_PASSWORD_LEN: usize = 255;

/// `[ipsec]` table.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IpsecSection {
    /// Gateway UDP endpoint as `host:port`.
    pub gateway: String,
    /// The gateway's identity: a DNS name or an IP address.
    pub gateway_id: String,
    /// File holding the PEM CA certificate(s) of the gateway.
    pub ca_file: PathBuf,
    /// EAP identity, `user@domain`.
    pub eap_identity: String,
    /// File holding the EAP password; without one, the password is prompted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
    /// `"none"` (default) or `"append"`: prompt for a one-time code and append it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
    /// Seconds without traffic before the client checks the gateway is alive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpd_interval_secs: Option<u64>,
    /// Tunnel MTU.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// Legacy mechanisms this connection may use, by name; none when absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_legacy: Vec<String>,
    /// Shorthand for `allow_legacy = ["ike-rsa-sha1-auth"]`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub fortigate_compat: bool,
    /// Seconds to wait for an out-of-band push approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_wait_secs: Option<u64>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Reads the EAP password from `password_file`; `None` without one, so it is prompted.
pub(super) fn eap_password(
    files: &mut NamedFiles<'_, '_>,
    password_file: Option<&Path>,
) -> Result<Option<EapPassword>, Error> {
    let Some(file) = password_file else {
        return Ok(None);
    };
    let kind = FileKind::Password {
        max: MAX_PASSWORD_LEN,
    };
    let (path, raw) = files.read(file, "password_file", kind)?;
    Ok(Some(EapPassword::new(password_text(
        &raw,
        &path,
        MAX_PASSWORD_LEN,
    )?)))
}

/// The dead-peer-detection interval of `dpd_interval_secs`, or the default.
pub(super) fn dpd_interval(secs: Option<u64>) -> Duration {
    secs.map_or(DEFAULT_DPD_INTERVAL, Duration::from_secs)
}

/// Reads the files `section` names and builds the configuration; every field is checked
/// by [`IpsecConfig::validate`], and errors name the field.
pub(super) fn connect_config(
    mut files: NamedFiles<'_, '_>,
    section: IpsecSection,
) -> Result<ConnectConfig, Error> {
    let otp = match section.otp.as_deref() {
        None | Some("none") => OtpMode::None,
        Some("append") => OtpMode::Append,
        Some(_) => return Err(files.invalid("otp must be \"none\" or \"append\"")),
    };
    let ca_pem = files.read_text(&section.ca_file, "ca_file")?;
    let eap_password = eap_password(&mut files, section.password_file.as_deref())?;
    let config = IpsecConfig {
        gateway: section.gateway,
        ca_pem,
        gateway_id: section.gateway_id,
        eap_identity: section.eap_identity,
        eap_password,
        mtu: section.mtu.unwrap_or(DEFAULT_MTU),
        dpd_interval: dpd_interval(section.dpd_interval_secs),
        security: files.security_policy(&section.allow_legacy)?,
        fortigate_compat: section.fortigate_compat,
        otp,
        push_wait: section.push_wait_secs.map(Duration::from_secs),
    };
    config.validate().map_err(|e| files.invalid(e))?;
    Ok(ConnectConfig::Ipsec(config))
}

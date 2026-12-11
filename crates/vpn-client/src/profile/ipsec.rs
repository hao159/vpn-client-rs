//! The `[ipsec]` profile table and its conversion into an [`IpsecConfig`].

use std::path::PathBuf;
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
    /// Also offer AES-CBC and accept the legacy RSA AUTH of FortiGate gateways.
    #[serde(default, skip_serializing_if = "is_false")]
    pub fortigate_compat: bool,
    /// Seconds to wait for an out-of-band push approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_wait_secs: Option<u64>,
}

fn is_false(b: &bool) -> bool {
    !*b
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
    let eap_password = match &section.password_file {
        Some(file) => {
            let kind = FileKind::Password {
                max: MAX_PASSWORD_LEN,
            };
            let (path, raw) = files.read(file, "password_file", kind)?;
            Some(EapPassword::new(password_text(
                &raw,
                &path,
                MAX_PASSWORD_LEN,
            )?))
        }
        None => None,
    };
    let config = IpsecConfig {
        gateway: section.gateway,
        ca_pem,
        gateway_id: section.gateway_id,
        eap_identity: section.eap_identity,
        eap_password,
        mtu: section.mtu.unwrap_or(DEFAULT_MTU),
        dpd_interval: section
            .dpd_interval_secs
            .map_or(DEFAULT_DPD_INTERVAL, Duration::from_secs),
        fortigate_compat: section.fortigate_compat,
        otp,
        push_wait: section.push_wait_secs.map(Duration::from_secs),
    };
    config.validate().map_err(|e| files.invalid(e))?;
    Ok(ConnectConfig::Ipsec(config))
}

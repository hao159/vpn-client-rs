//! The `[ipsec]` profile table and its conversion into an [`IpsecConfig`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vpn_core::OtpMode;
use vpn_ipsec::{DEFAULT_DPD_INTERVAL, DEFAULT_MTU, EapPassword, IkePresharedKey, IpsecConfig};

use super::{EapTlsFields, FileKind, NamedFiles, eap_tls, password_text};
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
    /// File holding the PEM CA certificate(s) of the gateway; required without `psk_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// EAP identity, `user@domain` or a user name; with `psk_file`, our IKE identity, or
    /// absent for our address.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub eap_identity: String,
    /// File holding the EAP password; without one, the password is prompted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
    /// EAP-TLS: the name on the authentication server's certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap_server_name: Option<String>,
    /// EAP-TLS: exactly one PEM trust anchor of the authentication server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap_ca_file: Option<PathBuf>,
    /// EAP-TLS: our PEM certificate chain, leaf first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    /// EAP-TLS: our single PEM key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// File holding a pre-shared key, instead of EAP and the gateway certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk_file: Option<PathBuf>,
    /// `"none"` (default) or `"append"`: prompt for a one-time code and append it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
    /// Seconds without traffic before the client checks the gateway is alive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpd_interval_secs: Option<u64>,
    /// Tunnel MTU.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// Ask the gateway for IPv6 beside IPv4.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ipv6: bool,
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

/// The IKE authentication files of `[ipsec]` and `[l2tp]`.
pub(super) struct IkeAuth {
    pub(super) ca_pem: String,
    pub(super) password: Option<EapPassword>,
    pub(super) psk: Option<IkePresharedKey>,
}

/// Reads the CA and the password, or the pre-shared key that replaces both.
pub(super) fn ike_auth(
    files: &mut NamedFiles<'_, '_>,
    ca_file: Option<&Path>,
    password_file: Option<&Path>,
    psk_file: Option<&Path>,
) -> Result<IkeAuth, Error> {
    if let Some(file) = psk_file {
        if ca_file.is_some() || password_file.is_some() {
            return Err(files.invalid(
                "psk_file replaces ca_file and password_file; no certificate is checked with it",
            ));
        }
        let kind = FileKind::Password {
            max: MAX_PASSWORD_LEN,
        };
        let (path, raw) = files.read(file, "psk_file", kind)?;
        let key = password_text(&raw, &path, MAX_PASSWORD_LEN)?;
        return Ok(IkeAuth {
            ca_pem: String::new(),
            password: None,
            psk: Some(IkePresharedKey::new(key)),
        });
    }
    let ca_file = ca_file.ok_or_else(|| files.invalid("ca_file is required"))?;
    Ok(IkeAuth {
        ca_pem: files.read_text(ca_file, "ca_file")?,
        password: eap_password(files, password_file)?,
        psk: None,
    })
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
    let auth = ike_auth(
        &mut files,
        section.ca_file.as_deref(),
        section.password_file.as_deref(),
        section.psk_file.as_deref(),
    )?;
    let eap_tls = match (
        section.eap_server_name,
        section.eap_ca_file,
        section.cert_file,
        section.key_file,
    ) {
        (None, None, None, None) => None,
        (Some(server_name), Some(ca), Some(cert), Some(key)) => Some(eap_tls(
            &mut files,
            EapTlsFields {
                identity: section.eap_identity.clone(),
                server_name,
                ca,
                cert,
                key,
            },
        )?),
        _ => {
            return Err(files.invalid(
                "EAP-TLS needs eap_server_name, eap_ca_file, cert_file and key_file together",
            ));
        }
    };
    let mut config = IpsecConfig::default();
    config.gateway = section.gateway;
    config.ca_pem = auth.ca_pem;
    config.gateway_id = section.gateway_id;
    config.eap_identity = section.eap_identity;
    config.eap_password = auth.password;
    config.eap_tls = eap_tls;
    config.psk = auth.psk;
    config.mtu = section.mtu.unwrap_or(DEFAULT_MTU);
    config.ipv6 = section.ipv6;
    config.dpd_interval = dpd_interval(section.dpd_interval_secs);
    config.security = files.security_policy(&section.allow_legacy)?;
    config.fortigate_compat = section.fortigate_compat;
    config.otp = otp;
    config.push_wait = section.push_wait_secs.map(Duration::from_secs);
    config.validate().map_err(|e| files.invalid(e))?;
    Ok(ConnectConfig::Ipsec(config))
}

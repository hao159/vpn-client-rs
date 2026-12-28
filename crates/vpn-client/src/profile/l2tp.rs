//! The `[l2tp]` profile table: the IKE gateway and its EAP credentials as in `[ipsec]`,
//! and the PPP authentication as in `[sstp]`. Only paths, never inline key material.

use std::{fmt, path::PathBuf};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use vpn_core::VpnError;
use vpn_ipsec::{IkeVersion, IpsecConfig, L2tpConfig};

use super::NamedFiles;
use super::ipsec::{dpd_interval, ike_auth};
use super::ppp::{PppFields, ppp_auth};
use crate::{ConnectConfig, Error};

/// `[l2tp]` table.
#[doc(hidden)]
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct L2tpSection {
    /// IKE gateway UDP endpoint as `host:port`.
    pub gateway: String,
    /// The IKE gateway's identity: a DNS name or an IP address.
    pub gateway_id: String,
    /// 2 when absent; 1 for IKEv1 with `psk_file`, a legacy mechanism.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ike_version: Option<u8>,
    /// File holding the PEM CA certificate(s) of the IKE gateway; required without
    /// `psk_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// IKE EAP identity, `user@domain` or a user name; with `psk_file`, our IKE identity,
    /// or absent for our address.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub eap_identity: String,
    /// File holding an IKE pre-shared key, instead of EAP and the gateway certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk_file: Option<PathBuf>,
    /// File holding the IKE EAP password; without one, the password is prompted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
    /// Seconds without traffic before the client checks the gateway is alive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpd_interval_secs: Option<u64>,
    /// PPP EAP-TLS outer identity, e.g. a pseudonym.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppp_identity: Option<String>,
    /// Name on the PPP EAP server certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap_server_name: Option<String>,
    /// Exactly one PEM trust anchor for PPP EAP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap_ca_file: Option<PathBuf>,
    /// Client PEM certificate chain, leaf first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    /// Single PEM client key, read only under the private-file rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// User name for PPP MS-CHAPv2, instead of the PPP EAP-TLS fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppp_username: Option<String>,
    /// File holding the PPP MS-CHAPv2 password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppp_password_file: Option<PathBuf>,
    /// Legacy mechanisms this connection may use, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_legacy: Vec<String>,
    /// Explicit IPv4 split routes, including any intended IPCP DNS servers.
    pub routes: Vec<Ipv4Net>,
    /// Our UDP port for L2TP; 1701 when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
}

impl fmt::Debug for L2tpSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("L2tpSection(<redacted>)")
    }
}

/// Reads the files `section` names and builds the configuration; every field is checked
/// by [`L2tpConfig::validate`], and errors name the field.
pub(super) fn connect_config(
    mut files: NamedFiles<'_, '_>,
    section: L2tpSection,
) -> Result<ConnectConfig, Error> {
    let auth = ike_auth(
        &mut files,
        section.ca_file.as_deref(),
        section.password_file.as_deref(),
        section.psk_file.as_deref(),
    )?;
    let ipsec = IpsecConfig {
        gateway: section.gateway,
        ca_pem: auth.ca_pem,
        gateway_id: section.gateway_id,
        eap_identity: section.eap_identity,
        eap_password: auth.password,
        psk: auth.psk,
        dpd_interval: dpd_interval(section.dpd_interval_secs),
        security: files.security_policy(&section.allow_legacy)?,
        ..IpsecConfig::default()
    };
    let ppp = ppp_auth(
        &mut files,
        PppFields {
            names: ["ppp_identity", "ppp_username", "ppp_password_file"],
            identity: section.ppp_identity,
            server_name: section.eap_server_name,
            ca_file: section.eap_ca_file,
            cert_file: section.cert_file,
            key_file: section.key_file,
            username: section.ppp_username,
            password_file: section.ppp_password_file,
        },
    )?;
    let mut config = L2tpConfig::new(ipsec, ppp, section.routes);
    if let Some(port) = section.local_port {
        config.local_port = port;
    }
    config.ike_version = match section.ike_version {
        None | Some(2) => IkeVersion::V2,
        Some(1) => IkeVersion::V1,
        Some(_) => {
            return Err(files.invalid(VpnError::Config("ike_version must be 1 or 2".into())));
        }
    };
    config.validate().map_err(|e| files.invalid(e))?;
    Ok(ConnectConfig::L2tp(config))
}

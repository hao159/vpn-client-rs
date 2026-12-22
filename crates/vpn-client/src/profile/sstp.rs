//! SSTP profiles: EAP-TLS, or MS-CHAPv2 when `allow_legacy` names it. Trust decisions stay separate for HTTPS and EAP.
use std::{fmt, net::SocketAddr, path::PathBuf};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use vpn_sstp::{Gateway, SstpConfig};

use super::ppp::{PppFields, ppp_auth};
use super::{FileKind, NamedFiles, one};
use crate::{ConnectConfig, Error};

/// `[sstp]` table. Only paths, never inline key material.
#[doc(hidden)]
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SstpSection {
    /// Numeric TCP endpoint including the port.
    pub endpoint: SocketAddr,
    /// HTTPS certificate name.
    pub gateway_name: String,
    /// Exactly one PEM trust anchor for HTTPS.
    pub gateway_ca_file: PathBuf,
    /// EAP outer identity, e.g. a pseudonym.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap_identity: Option<String>,
    /// Name on the EAP server certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap_server_name: Option<String>,
    /// Exactly one PEM trust anchor for EAP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap_ca_file: Option<PathBuf>,
    /// Client PEM certificate chain, leaf first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    /// Single PEM client key, read only under the private-file rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// User name for PPP MS-CHAPv2, instead of the EAP-TLS fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// File holding the MS-CHAPv2 password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
    /// Legacy mechanisms this connection may use, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_legacy: Vec<String>,
    /// Explicit IPv4 split routes, including any intended IPCP DNS servers.
    pub routes: Vec<Ipv4Net>,
}

impl fmt::Debug for SstpSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SstpSection(<redacted>)")
    }
}

pub(super) fn connect_config(
    mut files: NamedFiles<'_, '_>,
    section: SstpSection,
) -> Result<ConnectConfig, Error> {
    let gateway = Gateway {
        name: section.gateway_name,
        ca: one(
            &mut files,
            &section.gateway_ca_file,
            "gateway_ca_file",
            FileKind::Certificate,
        )?,
    };
    let auth = ppp_auth(
        &mut files,
        PppFields {
            names: ["eap_identity", "username", "password_file"],
            identity: section.eap_identity,
            server_name: section.eap_server_name,
            ca_file: section.eap_ca_file,
            cert_file: section.cert_file,
            key_file: section.key_file,
            username: section.username,
            password_file: section.password_file,
        },
    )?;
    let policy = files.security_policy(&section.allow_legacy)?;
    SstpConfig::with_policy(section.endpoint, gateway, auth, section.routes, policy)
        .map(ConnectConfig::Sstp)
        .map_err(|e| files.invalid(e))
}

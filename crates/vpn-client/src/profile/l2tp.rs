//! The `[l2tp]` profile table: the IKEv2 gateway and its EAP credentials as in `[ipsec]`,
//! and the PPP EAP-TLS identities as in `[sstp]`. Only paths, never inline key material.

use std::{fmt, path::PathBuf};

use ipnet::Ipv4Net;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use vpn_ipsec::{IpsecConfig, L2tpConfig, L2tpEapTls, L2tpGateway};

use super::ipsec::{dpd_interval, eap_password};
use super::{FileKind, NamedFiles, one, pem};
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
    /// File holding the PEM CA certificate(s) of the IKE gateway.
    pub ca_file: PathBuf,
    /// IKE EAP identity, `user@domain`.
    pub eap_identity: String,
    /// File holding the IKE EAP password; without one, the password is prompted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
    /// Seconds without traffic before the client checks the gateway is alive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpd_interval_secs: Option<u64>,
    /// PPP EAP-TLS outer identity, e.g. a pseudonym.
    pub ppp_identity: String,
    /// Name on the PPP EAP server certificate.
    pub eap_server_name: String,
    /// Exactly one PEM trust anchor for PPP EAP.
    pub eap_ca_file: PathBuf,
    /// Client PEM certificate chain, leaf first.
    pub cert_file: PathBuf,
    /// Single PEM client key, read only under the private-file rules.
    pub key_file: PathBuf,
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
    let ipsec = IpsecConfig {
        gateway: section.gateway,
        ca_pem: files.read_text(&section.ca_file, "ca_file")?,
        gateway_id: section.gateway_id,
        eap_identity: section.eap_identity,
        eap_password: eap_password(&mut files, section.password_file.as_deref())?,
        dpd_interval: dpd_interval(section.dpd_interval_secs),
        ..IpsecConfig::default()
    };
    let ppp = L2tpEapTls {
        identity: section.ppp_identity,
        server: L2tpGateway {
            name: section.eap_server_name,
            ca: one(
                &mut files,
                &section.eap_ca_file,
                "eap_ca_file",
                FileKind::Certificate,
            )?,
        },
        chain: pem::<CertificateDer<'static>>(
            &mut files,
            &section.cert_file,
            "cert_file",
            FileKind::Certificate,
        )?,
        private_key: one::<PrivateKeyDer<'static>>(
            &mut files,
            &section.key_file,
            "key_file",
            FileKind::PrivateKey,
        )?,
    };
    let mut config = L2tpConfig::new(ipsec, ppp, section.routes);
    if let Some(port) = section.local_port {
        config.local_port = port;
    }
    config.validate().map_err(|e| files.invalid(e))?;
    Ok(ConnectConfig::L2tp(config))
}

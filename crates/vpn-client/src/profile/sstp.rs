//! Certificate-only SSTP profiles. Trust decisions stay separate for HTTPS and EAP.
use std::{
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use ipnet::Ipv4Net;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use vpn_sstp::{EapTls, Gateway, SstpConfig};

use super::{FileKind, NamedFiles};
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
    pub eap_identity: String,
    /// Name on the EAP server certificate.
    pub eap_server_name: String,
    /// Exactly one PEM trust anchor for EAP.
    pub eap_ca_file: PathBuf,
    /// Client PEM certificate chain, leaf first.
    pub cert_file: PathBuf,
    /// Single PEM client key, read only under the private-file rules.
    pub key_file: PathBuf,
    /// Explicit IPv4 split routes, including any intended IPCP DNS servers.
    pub routes: Vec<Ipv4Net>,
}

impl fmt::Debug for SstpSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SstpSection(<redacted>)")
    }
}

// Typed PEM iterators skip other sections. Account for every BEGIN line so
// mixed files are not silently accepted. Reject duplicate keys before decoding.
fn pem<T: PemObject>(
    files: &mut NamedFiles<'_, '_>,
    path: &Path,
    field: &str,
    kind: FileKind,
) -> Result<Vec<T>, Error> {
    let (_, bytes) = files.read(path, field, kind)?;
    let invalid = || files.invalid(format_args!("{field}: invalid or unexpected PEM material"));
    let blocks = bytes
        .split(|&b| b == b'\n')
        .filter(|line| line.starts_with(b"-----BEGIN "))
        .count();
    if blocks == 0 || (kind == FileKind::PrivateKey && blocks != 1) {
        return Err(invalid());
    }
    let values = T::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    if values.len() != blocks {
        return Err(invalid());
    }
    Ok(values)
}

fn one<T: PemObject>(
    files: &mut NamedFiles<'_, '_>,
    path: &Path,
    field: &str,
    kind: FileKind,
) -> Result<T, Error> {
    let [value] = pem(files, path, field, kind)?
        .try_into()
        .map_err(|_| files.invalid(format_args!("{field}: expected exactly one PEM object")))?;
    Ok(value)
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
    let auth = EapTls {
        identity: section.eap_identity,
        server: Gateway {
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
    SstpConfig::new(section.endpoint, gateway, auth, section.routes)
        .map(ConnectConfig::Sstp)
        .map_err(|e| files.invalid(e))
}

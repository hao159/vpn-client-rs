//! The `[openvpn]` profile table and its conversion into an [`OpenVpnConfig`].

use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vpn_openvpn::{
    ClientCert, ClientKey, ControlAuthConfig, DEFAULT_MTU, DEFAULT_RENEG_SEC, MAX_CREDENTIAL_LEN,
    OpenVpnConfig, StaticKey, TlsAuthDigest, UserAuth,
};

use super::{FileKind, NamedFiles, password_text};
use crate::Error;
use crate::client::ConnectConfig;

/// `[openvpn]` table.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVpnSection {
    /// Server endpoints, tried in order: `host:port` for UDP, `tcp://host:port` for TCP.
    pub remotes: Vec<String>,
    /// File holding the PEM CA certificate(s).
    pub ca_file: PathBuf,
    /// File holding the PEM client certificate chain; set with `key_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    /// File holding the PEM client private key; set with `cert_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// Common name the server certificate must carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_x509_name: Option<String>,
    /// Allows `user_auth` without `verify_x509_name`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub insecure_any_server_name: bool,
    /// File holding the tls-crypt static key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_crypt_key_file: Option<PathBuf>,
    /// File holding the tls-auth static key (the client uses key direction 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_auth_key_file: Option<PathBuf>,
    /// The server's `auth` digest for tls-auth: `SHA1` (default), `SHA256` or `SHA512`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_auth_digest: Option<String>,
    /// Client renegotiation interval in seconds; 0 disables the client timer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reneg_sec: Option<u32>,
    /// Tunnel MTU when the server pushes none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// Sends every IPv4 destination of the session through the tunnel.
    #[serde(default, skip_serializing_if = "is_false")]
    pub redirect_gateway: bool,
    /// Sends every IPv6 destination of the session through the tunnel.
    #[serde(default, skip_serializing_if = "is_false")]
    pub redirect_gateway_ipv6: bool,
    /// Legacy mechanisms this connection may use, by name; none when absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_legacy: Vec<String>,
    /// Username and password authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_auth: Option<UserAuthSection>,
}

/// `[openvpn.user_auth]` table.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UserAuthSection {
    /// The username.
    pub username: String,
    /// File holding the password; without one, the password is prompted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Reads the files `section` names and builds the configuration; every field is checked
/// by [`OpenVpnConfig::validate`], and errors name the field.
pub(super) fn connect_config(
    mut files: NamedFiles<'_, '_>,
    section: OpenVpnSection,
) -> Result<ConnectConfig, Error> {
    if section.cert_file.is_some() != section.key_file.is_some() {
        return Err(files.invalid("cert_file and key_file must be set together"));
    }
    if section.tls_crypt_key_file.is_some() && section.tls_auth_key_file.is_some() {
        return Err(files.invalid("set tls_crypt_key_file or tls_auth_key_file, not both"));
    }
    let digest = match (&section.tls_auth_digest, &section.tls_auth_key_file) {
        (None, _) => TlsAuthDigest::default(),
        (Some(_), None) => return Err(files.invalid("tls_auth_digest needs tls_auth_key_file")),
        (Some(name), Some(_)) => parse_digest(name)
            .ok_or_else(|| files.invalid("tls_auth_digest must be SHA1, SHA256 or SHA512"))?,
    };

    let ca_pem = files.read_text(&section.ca_file, "ca_file")?;
    let client_cert = match (&section.cert_file, &section.key_file) {
        (Some(cert), Some(key)) => {
            let cert_chain_pem = files.read_text(cert, "cert_file")?;
            let (_, raw) = files.read(key, "key_file", FileKind::PrivateKey)?;
            Some(ClientCert {
                cert_chain_pem,
                key: ClientKey::from_pem(raw.to_vec()),
            })
        }
        _ => None,
    };
    let control_auth = match (&section.tls_crypt_key_file, &section.tls_auth_key_file) {
        (Some(file), _) => {
            ControlAuthConfig::TlsCrypt(static_key(&mut files, file, "tls_crypt_key_file")?)
        }
        (None, Some(file)) => ControlAuthConfig::TlsAuth {
            key: static_key(&mut files, file, "tls_auth_key_file")?,
            digest,
        },
        (None, None) => ControlAuthConfig::None,
    };
    let user_auth = match section.user_auth {
        Some(auth) => {
            let password = match &auth.password_file {
                Some(file) => {
                    let kind = FileKind::Password {
                        max: MAX_CREDENTIAL_LEN,
                    };
                    let (path, raw) = files.read(file, "user_auth.password_file", kind)?;
                    Some(password_text(&raw, &path, MAX_CREDENTIAL_LEN)?.into())
                }
                None => None,
            };
            Some(UserAuth {
                username: auth.username,
                password,
            })
        }
        None => None,
    };
    let mut config = OpenVpnConfig::new(section.remotes, ca_pem);
    config.security = files.security_policy(&section.allow_legacy)?;
    config.client_cert = client_cert;
    config.user_auth = user_auth;
    config.verify_x509_name = section.verify_x509_name;
    config.insecure_any_server_name = section.insecure_any_server_name;
    config.mtu = section.mtu.unwrap_or(DEFAULT_MTU);
    config.reneg_sec = section
        .reneg_sec
        .map_or(DEFAULT_RENEG_SEC, |s| Duration::from_secs(s.into()));
    config.control_auth = control_auth;
    config.redirect_gateway = section.redirect_gateway;
    config.redirect_gateway_ipv6 = section.redirect_gateway_ipv6;
    config
        .validate()
        .map_err(|e| files.invalid(profile_field_names(e)))?;
    Ok(ConnectConfig::OpenVpn(config))
}

/// The engine names the certificate and key it checks by what they are; a profile user
/// knows them by the fields that name their files.
fn profile_field_names(e: vpn_core::VpnError) -> String {
    let vpn_core::VpnError::Config(message) = e else {
        return e.to_string();
    };
    let renamed = [
        ("ca:", "ca_file:"),
        ("client certificate:", "cert_file:"),
        ("client key:", "key_file:"),
    ]
    .iter()
    .find_map(|(engine, field)| {
        message
            .strip_prefix(engine)
            .map(|rest| format!("{field}{rest}"))
    });
    vpn_core::VpnError::Config(renamed.unwrap_or(message)).to_string()
}

/// Reads and parses a static key file; the parser's errors never quote the file.
fn static_key(
    files: &mut NamedFiles<'_, '_>,
    file: &std::path::Path,
    field: &str,
) -> Result<StaticKey, Error> {
    let (path, raw) = files.read(file, field, FileKind::StaticKey)?;
    StaticKey::from_pem(&raw)
        .map_err(|e| Error::Profile(format!("key file {}: {e}", path.display())))
}

/// openvpn's `auth` names for the tls-auth digests, in any case.
pub(super) fn parse_digest(name: &str) -> Option<TlsAuthDigest> {
    match name.to_ascii_uppercase().as_str() {
        "SHA1" => Some(TlsAuthDigest::Sha1),
        "SHA256" => Some(TlsAuthDigest::Sha256),
        "SHA512" => Some(TlsAuthDigest::Sha512),
        _ => None,
    }
}

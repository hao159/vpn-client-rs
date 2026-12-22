//! The PPP authentication fields shared by the `[sstp]` and `[l2tp]` tables: EAP-TLS
//! identities, or a user name and password file for the MS-CHAPv2 opt-in.

use std::path::PathBuf;

use vpn_ppp_eap::{ChapCredentials, PppAuth};

use super::{EapTlsFields, FileKind, NamedFiles, eap_tls, password_text};
use crate::Error;

/// Longest PPP password, in bytes.
const MAX_PASSWORD_LEN: usize = 256;

/// The PPP fields of a table. `names` are the keys of `identity`, `username` and
/// `password_file` in it.
pub(super) struct PppFields {
    pub(super) names: [&'static str; 3],
    pub(super) identity: Option<String>,
    pub(super) server_name: Option<String>,
    pub(super) ca_file: Option<PathBuf>,
    pub(super) cert_file: Option<PathBuf>,
    pub(super) key_file: Option<PathBuf>,
    pub(super) username: Option<String>,
    pub(super) password_file: Option<PathBuf>,
}

/// Reads the files `fields` names. A table holds either every EAP-TLS field or both
/// MS-CHAPv2 fields; a mix is refused, so no profile leaves the choice to the gateway.
pub(super) fn ppp_auth(
    files: &mut NamedFiles<'_, '_>,
    fields: PppFields,
) -> Result<PppAuth, Error> {
    let [identity_key, username_key, password_key] = fields.names;
    match fields {
        PppFields {
            identity: Some(identity),
            server_name: Some(name),
            ca_file: Some(ca),
            cert_file: Some(cert),
            key_file: Some(key),
            username: None,
            password_file: None,
            ..
        } => eap_tls(
            files,
            EapTlsFields {
                identity,
                server_name: name,
                ca,
                cert,
                key,
            },
        )
        .map(Into::into),
        PppFields {
            identity: None,
            server_name: None,
            ca_file: None,
            cert_file: None,
            key_file: None,
            username: Some(username),
            password_file: Some(password),
            ..
        } => {
            let kind = FileKind::Password {
                max: MAX_PASSWORD_LEN,
            };
            let (path, raw) = files.read(&password, password_key, kind)?;
            let password = password_text(&raw, &path, MAX_PASSWORD_LEN)?;
            ChapCredentials::new(username, &password.into())
                .map(Into::into)
                .map_err(|e| files.invalid(e))
        }
        _ => Err(files.invalid(format!(
            "PPP authentication needs either {identity_key}, eap_server_name, eap_ca_file, \
             cert_file and key_file, or {username_key} and {password_key}"
        ))),
    }
}

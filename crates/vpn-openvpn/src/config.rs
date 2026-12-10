//! Connection settings for one OpenVPN server.

use std::fmt;
use std::net::SocketAddr;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use secrecy::{ExposeSecret, SecretBox};
use vpn_core::VpnError;

/// Tunnel MTU used when the server pushes no `tun-mtu`.
pub const DEFAULT_MTU: u16 = 1400;

/// PEM-encoded client private key. Held in a [`secrecy::SecretBox`] that is zeroized
/// on drop and never printed. Zeroization is partial: rustls and ring keep their own
/// copies of the parsed key for the lifetime of a connection.
pub struct ClientKey(SecretBox<Vec<u8>>);

impl ClientKey {
    /// Wraps PEM text (`PRIVATE KEY`, `EC PRIVATE KEY` or `RSA PRIVATE KEY`).
    pub fn from_pem(pem: Vec<u8>) -> Self {
        Self(SecretBox::new(Box::new(pem)))
    }

    /// Parses the key into rustls' DER form.
    pub(crate) fn to_der(&self) -> Result<PrivateKeyDer<'static>, VpnError> {
        PrivateKeyDer::from_pem_slice(self.0.expose_secret())
            .map_err(|_| VpnError::Config("client key: no valid PEM private key".into()))
    }
}

impl fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientKey(<redacted>)")
    }
}

/// Settings for one OpenVPN server reached over UDP with certificate authentication.
///
/// Experimental: TLS-EKM data keys and AES-256-GCM only; no tls-auth, tls-crypt,
/// compression, renegotiation or username/password authentication.
#[derive(Debug)]
pub struct OpenVpnConfig {
    /// Server UDP endpoint.
    pub remote: SocketAddr,
    /// PEM certificate(s) of the CA that signed the server certificate. Only this CA
    /// is trusted; the system trust store is never used.
    pub ca_pem: String,
    /// PEM client certificate, followed by any intermediates.
    pub cert_chain_pem: String,
    /// Client private key matching the first certificate of `cert_chain_pem`.
    pub client_key: ClientKey,
    /// When set, the server certificate's subject common name must equal this value
    /// (openvpn `verify-x509-name <name> name`). Unset, as in openvpn, any server
    /// certificate the configured CA issued is accepted, so every server that CA ever
    /// certified can impersonate this one; set it unless the CA certifies only this
    /// server. [`OpenVpnEngine::new`](crate::OpenVpnEngine::new) logs a warning when it
    /// is unset.
    pub verify_x509_name: Option<String>,
    /// Tunnel MTU when the server pushes no `tun-mtu`; default [`DEFAULT_MTU`].
    pub mtu: u16,
}

impl OpenVpnConfig {
    /// Parses the certificates and key; fails on anything unusable.
    pub fn validate(&self) -> Result<(), VpnError> {
        parse_certs(&self.ca_pem, "ca")?;
        parse_certs(&self.cert_chain_pem, "client certificate")?;
        self.client_key.to_der()?;
        if !(576..=9000).contains(&self.mtu) {
            return Err(VpnError::Config(format!(
                "mtu {} outside 576..=9000",
                self.mtu
            )));
        }
        Ok(())
    }
}

/// Parses every certificate in `pem`; at least one is required.
pub(crate) fn parse_certs(pem: &str, what: &str) -> Result<Vec<CertificateDer<'static>>, VpnError> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| VpnError::Config(format!("{what}: invalid PEM certificate")))?;
    if certs.is_empty() {
        return Err(VpnError::Config(format!("{what}: no certificate")));
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_debug_is_redacted() {
        let k = ClientKey::from_pem(b"-----BEGIN PRIVATE KEY-----".to_vec());
        assert_eq!(format!("{k:?}"), "ClientKey(<redacted>)");
    }

    #[test]
    fn garbage_is_rejected() {
        let cfg = OpenVpnConfig {
            remote: "127.0.0.1:1194".parse().unwrap(),
            ca_pem: "not pem".into(),
            cert_chain_pem: String::new(),
            client_key: ClientKey::from_pem(Vec::new()),
            verify_x509_name: None,
            mtu: DEFAULT_MTU,
        };
        assert!(matches!(cfg.validate(), Err(VpnError::Config(_))));
    }
}

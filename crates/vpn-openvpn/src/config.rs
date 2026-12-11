//! Connection settings for one OpenVPN server.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use secrecy::{ExposeSecret, SecretBox};
use vpn_core::VpnError;

use crate::static_key::StaticKey;

/// Tunnel MTU used when the server pushes no `tun-mtu`.
pub const DEFAULT_MTU: u16 = 1400;
/// Default client renegotiation interval: openvpn's `reneg-sec` default.
pub const DEFAULT_RENEG_SEC: Duration = Duration::from_secs(3600);
/// Largest accepted `reneg_sec`, as in openvpn's 32-bit option.
const MAX_RENEG_SEC: Duration = Duration::from_secs(u32::MAX as u64);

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

/// Digest of tls-auth control packet HMACs: openvpn's `auth` option.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TlsAuthDigest {
    /// HMAC-SHA1, openvpn's default when `auth` is not set.
    #[default]
    Sha1,
    /// HMAC-SHA256 (`auth SHA256`).
    Sha256,
    /// HMAC-SHA512 (`auth SHA512`).
    Sha512,
}

/// Protection of the control channel with a pre-shared static key. With either mode,
/// a control packet that fails authentication or the replay check is dropped before
/// the reliability layer and TLS see it.
#[derive(Debug, Default)]
pub enum ControlAuthConfig {
    /// No static key: control packets are neither authenticated nor encrypted.
    #[default]
    None,
    /// openvpn `tls-auth <file> 1` (or `key-direction 1`): every control packet carries
    /// an HMAC with `digest`, a packet id and a time. The client sends with the second
    /// key set of the file and receives with the first, so the server must use key
    /// direction 0; a server without a key direction does not interoperate.
    TlsAuth {
        /// The static key file shared with the server.
        key: StaticKey,
        /// The server's `auth` digest.
        digest: TlsAuthDigest,
    },
    /// openvpn `tls-crypt <file>` (version 1): every control packet is authenticated
    /// with HMAC-SHA256 and encrypted with AES-256-CTR. The key direction is fixed by
    /// the role, so the same file serves the server and every client.
    TlsCrypt(StaticKey),
}

/// Settings for one OpenVPN server reached over UDP with certificate authentication.
///
/// Experimental: TLS-EKM data keys and AES-256-GCM only; no compression or
/// username/password authentication. Control packets can be protected with tls-auth or
/// tls-crypt (version 1). Renegotiations started by either side keep the tunnel up
/// past the server's `reneg-sec`.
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
    /// Client renegotiation interval (openvpn `reneg-sec`), counted from the
    /// establishment of each data channel key: when it passes, the client starts a
    /// renegotiation unless the server already did. Default [`DEFAULT_RENEG_SEC`];
    /// [`Duration::ZERO`] disables the client timer and leaves renegotiation to the
    /// server and the packet-id limit. Whole seconds as in openvpn, at most
    /// `u32::MAX`: a value with a sub-second fraction, or a larger one, is refused.
    pub reneg_sec: Duration,
    /// tls-auth or tls-crypt static key; default [`ControlAuthConfig::None`]. It must
    /// match the server's: with another key or mode every server packet is dropped and
    /// the connect fails with a handshake timeout.
    pub control_auth: ControlAuthConfig,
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
        if self.reneg_sec.subsec_nanos() != 0 || self.reneg_sec > MAX_RENEG_SEC {
            return Err(VpnError::Config(format!(
                "reneg_sec {:?} must be whole seconds, at most {} s; zero disables",
                self.reneg_sec,
                MAX_RENEG_SEC.as_secs()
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
            reneg_sec: DEFAULT_RENEG_SEC,
            control_auth: ControlAuthConfig::None,
        };
        assert!(matches!(cfg.validate(), Err(VpnError::Config(_))));
    }

    #[test]
    fn reneg_sec_must_be_whole_seconds_within_u32() {
        let pki = crate::testing::Pki::new();
        let mut cfg = OpenVpnConfig {
            remote: "127.0.0.1:1194".parse().unwrap(),
            ca_pem: pki.ca.pem.clone(),
            cert_chain_pem: pki.client.pem.clone(),
            client_key: ClientKey::from_pem(pki.client.key.serialize_pem().into_bytes()),
            verify_x509_name: None,
            mtu: DEFAULT_MTU,
            reneg_sec: Duration::from_millis(500),
            control_auth: ControlAuthConfig::None,
        };
        for bad in [
            Duration::from_millis(500),
            Duration::from_millis(1500),
            MAX_RENEG_SEC + Duration::from_secs(1),
            Duration::MAX,
        ] {
            cfg.reneg_sec = bad;
            assert!(
                matches!(cfg.validate(), Err(VpnError::Config(m)) if m.contains("reneg_sec")),
                "{bad:?}"
            );
        }
        for ok in [
            Duration::ZERO,
            Duration::from_secs(1),
            DEFAULT_RENEG_SEC,
            MAX_RENEG_SEC,
        ] {
            cfg.reneg_sec = ok;
            cfg.validate().unwrap();
        }
    }
}

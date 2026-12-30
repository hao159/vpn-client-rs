//! Connection settings for one FortiGate SSL VPN portal.

use std::fmt;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use secrecy::{ExposeSecret, SecretString};
use vpn_core::{OtpMode, VpnError};
use vpn_trust::TrustStore;

/// PPP MRU requested by default. The value FortiGate expects is not confirmed by a
/// capture; this matches the size the reference clients use.
pub const DEFAULT_MRU: u16 = 1354;
/// Default time without traffic from the gateway after which an LCP echo is sent.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(30);
/// Default extra time a FortiToken push may take to be approved.
pub const DEFAULT_PUSH_WAIT: Duration = Duration::from_secs(60);
/// Accepted `push_wait` range.
const PUSH_WAIT_RANGE: std::ops::RangeInclusive<Duration> =
    Duration::from_secs(5)..=Duration::from_secs(120);
/// Conventional `saml-redirect-port` of a FortiGate.
pub const DEFAULT_SAML_PORT: u16 = 8020;
/// Shortest allowed liveness interval.
const MIN_IDLE: Duration = Duration::from_secs(5);
/// Longest allowed liveness interval.
const MAX_IDLE: Duration = Duration::from_secs(3600);
/// Accepted MRU range.
const MRU_RANGE: std::ops::RangeInclusive<u16> = 576..=9000;
/// Longest accepted username, realm or host.
const MAX_FIELD_LEN: usize = 1024;

/// Where the gateway's HTTPS portal listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gateway {
    /// Host name or IP address to connect to.
    pub host: String,
    /// TCP port of the portal, normally 443.
    pub port: u16,
}

impl Default for Gateway {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 443,
        }
    }
}

/// How the user logs in.
pub enum Auth {
    /// Username and password, answered token challenges included.
    Password {
        /// Login name.
        username: String,
        /// Password; never printed.
        password: SecretString,
        /// [`OtpMode::Append`] prompts for a one-time code before logging in and sends
        /// it appended to the password. Token challenges from the gateway are prompted
        /// for in either mode.
        otp: OtpMode,
    },
    /// SAML through the system browser.
    Saml {
        /// Local port the gateway redirects the browser to (`saml-redirect-port`).
        callback_port: u16,
        /// Prompt for the session id instead of listening on `callback_port`.
        paste: bool,
    },
    /// An `SVPNCOOKIE` obtained elsewhere. The caller owns it: this crate never logs it
    /// out.
    Cookie(SecretString),
}

impl Default for Auth {
    fn default() -> Self {
        Auth::Password {
            username: String::new(),
            password: SecretString::from(String::new()),
            otp: OtpMode::None,
        }
    }
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Auth::Password { username, otp, .. } => f
                .debug_struct("Password")
                .field("username", username)
                .field("password", &"<redacted>")
                .field("otp", otp)
                .finish(),
            Auth::Saml {
                callback_port,
                paste,
            } => f
                .debug_struct("Saml")
                .field("callback_port", callback_port)
                .field("paste", paste)
                .finish(),
            Auth::Cookie(_) => f.write_str("Cookie(<redacted>)"),
        }
    }
}

/// An optional TLS client certificate.
pub struct ClientCertificate {
    /// PEM client certificate, followed by any intermediates.
    pub cert_chain_pem: String,
    /// PEM private key (`PRIVATE KEY`, `EC PRIVATE KEY` or `RSA PRIVATE KEY`) of the
    /// first certificate; zeroized on drop and never printed.
    pub key_pem: SecretString,
}

impl fmt::Debug for ClientCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCertificate")
            .field("cert_chain_pem", &self.cert_chain_pem)
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

impl ClientCertificate {
    /// Parses the chain and key into rustls' DER form.
    pub(crate) fn to_der(
        &self,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), VpnError> {
        let chain = parse_certs(&self.cert_chain_pem, "client certificate")?;
        let key = PrivateKeyDer::from_pem_slice(self.key_pem.expose_secret().as_bytes())
            .map_err(|_| VpnError::Config("client key: no valid PEM private key".into()))?;
        Ok((chain, key))
    }
}

/// Settings for one FortiGate SSL VPN portal in tunnel mode (PPP over TLS).
///
/// Experimental: IPv4 only, TLS only (no DTLS), and tested only against an in-repo
/// fixture; see ADR 0008.
///
/// Start from [`FortiSslConfig::default`] and set fields; later versions may add some.
#[derive(Debug)]
#[non_exhaustive]
pub struct FortiSslConfig {
    /// Portal address.
    pub gateway: Gateway,
    /// PEM certificate(s) of the CA that signed the gateway certificate. Only this CA
    /// is trusted; the system trust store is never used. With `X509 CRL` blocks beside it,
    /// every certificate of the gateway's chain needs a current revocation list of its
    /// issuer that does not name it.
    pub ca_pem: String,
    /// Name the gateway certificate must be valid for; also the HTTP `Host`.
    pub server_name: String,
    /// Login realm, if the portal uses one.
    pub realm: Option<String>,
    /// How the user logs in.
    pub auth: Auth,
    /// TLS client certificate, if the portal asks for one.
    pub client_certificate: Option<ClientCertificate>,
    /// PPP MRU to request, also the tunnel MTU; default [`DEFAULT_MRU`].
    pub mru: u16,
    /// After this long without traffic from the gateway, the client sends an LCP echo;
    /// three unanswered echoes end the tunnel. Default [`DEFAULT_IDLE`], 5 s to 3600 s.
    pub idle: Duration,
    /// When the gateway answers the login with a FortiToken push, the connect deadline
    /// is extended by this much while the user approves it. Default
    /// [`DEFAULT_PUSH_WAIT`], 5 s to 120 s. Only a push the gateway announced extends
    /// the deadline, and the extension lasts for the rest of that attempt: the steps
    /// after the login (tunnel configuration, PPP) keep any time the approval left.
    pub push_wait: Duration,
}

impl Default for FortiSslConfig {
    fn default() -> Self {
        Self {
            gateway: Gateway::default(),
            ca_pem: String::new(),
            server_name: String::new(),
            realm: None,
            auth: Auth::default(),
            client_certificate: None,
            mru: DEFAULT_MRU,
            idle: DEFAULT_IDLE,
            push_wait: DEFAULT_PUSH_WAIT,
        }
    }
}

impl FortiSslConfig {
    /// Checks every field; fails on anything unusable.
    pub fn validate(&self) -> Result<(), VpnError> {
        parse_ca(&self.ca_pem)?;
        check_text("gateway host", &self.gateway.host)?;
        if self.gateway.port == 0 {
            return Err(VpnError::Config("gateway port is 0".into()));
        }
        check_text("server_name", &self.server_name)?;
        ServerName::try_from(self.server_name.as_str())
            .map_err(|_| VpnError::Config("server_name is not a DNS name or IP address".into()))?;
        if let Some(realm) = &self.realm {
            check_text("realm", realm)?;
        }
        match &self.auth {
            Auth::Password {
                username, password, ..
            } => {
                check_text("username", username)?;
                check_text("password", password.expose_secret())?;
            }
            Auth::Saml { callback_port, .. } => {
                if *callback_port == 0 {
                    return Err(VpnError::Config("saml callback_port is 0".into()));
                }
            }
            Auth::Cookie(cookie) => {
                if !is_cookie_value(cookie.expose_secret().as_bytes()) {
                    return Err(VpnError::Config(
                        "cookie must be a non-empty RFC 6265 cookie value".into(),
                    ));
                }
            }
        }
        if let Some(cert) = &self.client_certificate {
            cert.to_der()?;
        }
        if !MRU_RANGE.contains(&self.mru) {
            return Err(VpnError::Config(format!(
                "mru {} outside {}..={}",
                self.mru,
                MRU_RANGE.start(),
                MRU_RANGE.end()
            )));
        }
        if !(MIN_IDLE..=MAX_IDLE).contains(&self.idle) {
            return Err(VpnError::Config(format!(
                "idle {:?} outside {MIN_IDLE:?}..={MAX_IDLE:?}",
                self.idle
            )));
        }
        if !PUSH_WAIT_RANGE.contains(&self.push_wait) {
            return Err(VpnError::Config(format!(
                "push_wait {:?} outside {:?}..={:?}",
                self.push_wait,
                PUSH_WAIT_RANGE.start(),
                PUSH_WAIT_RANGE.end()
            )));
        }
        Ok(())
    }

    /// True when connecting prompts the user, so the session needs a prompter: a
    /// password with an appended one-time code, or SAML with a pasted id.
    pub fn needs_prompter(&self) -> bool {
        match self.auth {
            Auth::Password { otp, .. } => otp == OtpMode::Append,
            Auth::Saml { paste, .. } => paste,
            Auth::Cookie(_) => false,
        }
    }
}

/// Non-empty, bounded, and free of CR, LF and NUL, which could split
/// an HTTP request or truncate a value. The error never contains the value.
fn check_text(what: &str, value: &str) -> Result<(), VpnError> {
    if value.is_empty() {
        return Err(VpnError::Config(format!("{what} is empty")));
    }
    if value.len() > MAX_FIELD_LEN {
        return Err(VpnError::Config(format!("{what} is too long")));
    }
    if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(VpnError::Config(format!(
            "{what} contains a line break or NUL"
        )));
    }
    Ok(())
}

/// RFC 6265 `cookie-octet`s only, at least one.
pub(crate) fn is_cookie_value(v: &[u8]) -> bool {
    !v.is_empty()
        && v.len() <= MAX_FIELD_LEN * 4
        && v.iter()
            .all(|&b| matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
}

/// The CA certificates and revocation lists in `pem`; at least one certificate is required.
pub(crate) fn parse_ca(pem: &str) -> Result<TrustStore, VpnError> {
    TrustStore::from_pem(pem).map_err(|e| VpnError::Config(format!("ca: {e}")))
}

/// Parses every certificate in `pem`; at least one is required.
pub(crate) fn parse_certs(pem: &str, what: &str) -> Result<Vec<CertificateDer<'static>>, VpnError> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| VpnError::Config(format!("{what}: invalid PEM certificate")))?;
    if certs.is_empty() {
        return Err(VpnError::Config(format!("{what}: no certificate")));
    }
    // Here a list would have no effect, which its owner must learn.
    if vpn_trust::supplied_lists(pem) != Some(0) {
        return Err(VpnError::Config(format!(
            "{what}: more than certificates and keys; revocation lists belong beside the CA"
        )));
    }
    Ok(certs)
}

#[cfg(test)]
pub(crate) mod tests;

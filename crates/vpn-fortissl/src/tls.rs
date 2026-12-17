//! TLS to the gateway portal.
//!
//! This crate builds its own `rustls::ClientConfig`: the ring provider, the profile CA
//! as the only root, webpki's standard chain and hostname verification, TLS 1.2 and
//! 1.3. Credentials are written only after the handshake verified the gateway, which
//! rustls guarantees because application data cannot be sent before then.

use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use vpn_core::VpnError;

use crate::config::FortiSslConfig;

/// A verified TLS connection to the gateway.
pub(crate) type Tls = TlsStream<TcpStream>;

/// The ring provider used for every TLS operation of this crate. rustls deprecates it
/// because ring has no post-quantum key exchange; it is kept because the default
/// aws-lc-rs provider needs a C/CMake toolchain and a license exception (ADR 0006).
#[allow(deprecated)]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds the client configuration: `ca` as the only roots, standard hostname
/// verification, TLS 1.3 and 1.2, and the optional client certificate.
pub(crate) fn client_config(
    ca: &[CertificateDer<'static>],
    client: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<Arc<ClientConfig>, VpnError> {
    let provider = provider();
    let mut roots = RootCertStore::empty();
    for cert in ca {
        roots
            .add(cert.clone())
            .map_err(|e| VpnError::Config(format!("ca certificate unusable: {e}")))?;
    }
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| VpnError::Config(format!("tls verifier: {e}")))?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| VpnError::Config(format!("tls: {e}")))?
        .with_webpki_verifier(verifier);
    let cfg = match client {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|e| VpnError::Config(format!("client certificate or key: {e}")))?,
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(cfg))
}

/// Where and how to open TLS connections to one gateway. Cheap to clone.
#[derive(Clone)]
pub(crate) struct Endpoint {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) server_name: ServerName<'static>,
    /// `Host` header value: the server name, with the port unless it is 443.
    pub(crate) authority: String,
    pub(crate) tls: Arc<ClientConfig>,
    strict: bool,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    /// Validates `config` and prepares the TLS configuration.
    pub(crate) fn new(config: &FortiSslConfig) -> Result<Self, VpnError> {
        config.validate()?;
        let ca = crate::config::parse_certs(&config.ca_pem, "ca")?;
        let client = config
            .client_certificate
            .as_ref()
            .map(|c| c.to_der())
            .transpose()?;
        let server_name = ServerName::try_from(config.server_name.clone())
            .map_err(|_| VpnError::Config("server_name is not a DNS name or IP address".into()))?;
        // An IPv6 literal is bracketed in `Host` and URLs, with or without a port.
        let authority = match (&server_name, config.gateway.port) {
            (ServerName::IpAddress(rustls::pki_types::IpAddr::V6(_)), 443) => {
                format!("[{}]", config.server_name)
            }
            (ServerName::IpAddress(rustls::pki_types::IpAddr::V6(_)), port) => {
                format!("[{}]:{port}", config.server_name)
            }
            (_, 443) => config.server_name.clone(),
            (_, port) => format!("{}:{port}", config.server_name),
        };
        Ok(Self {
            host: config.gateway.host.clone(),
            port: config.gateway.port,
            server_name,
            authority,
            tls: client_config(&ca, client)?,
            strict: false,
        })
    }

    pub(crate) fn require_fresh_tls(&mut self) {
        Arc::make_mut(&mut self.tls).resumption = rustls::client::Resumption::disabled();
        self.strict = true;
    }

    /// Opens a TCP connection and completes a verified TLS handshake. A refused
    /// certificate is [`VpnError::Rejected`]; any other failure is retryable.
    pub(crate) async fn connect(&self) -> Result<Tls, VpnError> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
        let _ = tcp.set_nodelay(true);
        TlsConnector::from(self.tls.clone())
            .connect(self.server_name.clone(), tcp)
            .await
            .map_err(|e| {
                if self.strict && !is_transport_loss(&e) {
                    VpnError::Rejected(format!("gateway TLS refused: {e}"))
                } else {
                    classify_tls_error(e)
                }
            })
    }
}

/// A restricted set of transport errors is eligible for managed recovery during the
/// handshake. TLS alerts, unexpected protocol data and policy failures are not
/// transport loss. Once the tunnel is up, [`is_unauthenticated_record`] also counts.
pub(crate) fn is_transport_loss(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe | TimedOut | NotConnected
    )
}

/// Whether rustls refused a record on an established connection: a bad MAC, or a
/// malformed or out-of-place record. Records are not authenticated until decrypted,
/// so an on-path attacker can cause this by injecting one, and it is lost transport,
/// not a gateway decision. An alert the gateway sent is protected after the
/// handshake and is not included, nor is a certificate failure.
pub(crate) fn is_unauthenticated_record(e: &std::io::Error) -> bool {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|r| {
            !matches!(
                r,
                rustls::Error::AlertReceived(_)
                    | rustls::Error::InvalidCertificate(_)
                    | rustls::Error::NoCertificatesPresented
            )
        })
}

/// A certificate failure is a policy refusal that a retry cannot fix; everything else
/// (resets, protocol errors) may be transient.
fn classify_tls_error(e: std::io::Error) -> VpnError {
    let certificate = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|r| {
            matches!(
                r,
                rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented
            )
        });
    if certificate {
        VpnError::Rejected(format!("gateway certificate refused: {e}"))
    } else {
        VpnError::Handshake(format!("tls: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    use rustls::{AlertDescription, CertificateError, InvalidMessage};

    use super::*;

    fn tls(error: rustls::Error) -> Error {
        Error::new(ErrorKind::InvalidData, error)
    }

    #[test]
    fn only_records_rustls_refused_count_as_unauthenticated() {
        assert!(is_unauthenticated_record(&tls(rustls::Error::DecryptError)));
        assert!(is_unauthenticated_record(&tls(
            rustls::Error::InvalidMessage(InvalidMessage::InvalidContentType)
        )));
        for error in [
            tls(rustls::Error::AlertReceived(AlertDescription::DecodeError)),
            tls(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            )),
            tls(rustls::Error::NoCertificatesPresented),
            Error::from(ErrorKind::InvalidData),
            Error::from(ErrorKind::ConnectionReset),
        ] {
            assert!(!is_unauthenticated_record(&error));
        }
    }
}

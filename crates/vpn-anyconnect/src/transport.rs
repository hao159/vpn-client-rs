//! One HTTP/1.1 CONNECT on a fresh authenticated TLS channel. No redirects,
//! retries, ambient roots, environment proxies, early data or cookie jar.

use std::{ops::Range, sync::Arc, time::Duration};

use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use vpn_trust::{TrustStore, server_verifier};
use zeroize::{Zeroize, Zeroizing};

use crate::{Cstp, Error, Event, Outbound, Parameters};

const MAX_COOKIE: usize = 4096;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST: &[u8] = b"CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: ";
const FIELDS: &[u8] = b"\r\nUser-Agent: vpn-client-rs\r\n\
    X-CSTP-Version: 1\r\nX-CSTP-Address-Type: ";
const V4: &[u8] = b"IPv4\r\n";
const DUAL: &[u8] = b"IPv6,IPv4\r\nX-CSTP-Full-IPv6-Capability: true\r\n";
// Supply both the link budget and the legacy data ceiling. A peer that
// infers a link from the legacy hint alone can otherwise offer a payload
// larger than we accept. This is a conservative estimate, not path probing.
const SUFFIX: &[u8] = b"X-CSTP-Base-MTU: 1406\r\nX-CSTP-MTU: 1406\r\nCookie: webvpn=";

/// Bounded, sanitized errors. No underlying TLS/IO error, request or response
/// bytes are retained.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum TransportError {
    /// Invalid gateway name, port, cookie value or trust root.
    #[error("invalid CSTP connection settings")]
    Configuration,
    /// Could not complete the authenticated TLS handshake, or the peer sent a
    /// TLS alert.
    #[error("CSTP TLS handshake failed")]
    Tls,
    /// The transport failed, closed without a CSTP close record, or delivered a
    /// TLS record that could not be authenticated.
    #[error("CSTP transport interrupted")]
    Interrupted,
    /// The operation exceeded its timeout. The connection cannot be reused.
    #[error("CSTP operation timed out")]
    Timeout,
    /// Protocol-level refusal, close or framing error.
    #[error(transparent)]
    Protocol(#[from] Error),
}

// Errors on a connection whose TLS handshake has completed. A TLS alert from
// the peer (protected after the handshake) or a certificate failure is a
// refusal. A record rustls refuses (bad MAC, malformed or out-of-place) is not
// authenticated, so an on-path attacker can inject one: like a reset, it
// interrupts the transport and leaves managed recovery available.
fn io_error(err: std::io::Error) -> TransportError {
    let tls = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match tls {
        Some(
            rustls::Error::AlertReceived(_)
            | rustls::Error::InvalidCertificate(_)
            | rustls::Error::NoCertificatesPresented,
        ) => TransportError::Tls,
        Some(_) => TransportError::Interrupted,
        None if err.kind() == std::io::ErrorKind::InvalidData => TransportError::Tls,
        None => TransportError::Interrupted,
    }
}

// Consistent with the repo's other engines: ring lacks post-quantum groups;
// avoid changing cryptography providers globally in a library.
#[expect(deprecated, reason = "workspace uses the ring provider; see ADR 0006")]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Single-use credentials for an already authorized peer. Not Clone or Debug.
/// This type does not perform interactive authentication.
pub struct Connect {
    server: ServerName<'static>,
    authority: String,
    dual_stack: bool,
    cookie: Zeroizing<Vec<u8>>,
}

impl Connect {
    /// Bind a raw, unquoted cookie **value** to its origin. The provided name
    /// is used both for certificate verification and the CONNECT Host header.
    /// Takes ownership of the value; it is never persisted or returned.
    pub fn new(name: &str, port: u16, value: Vec<u8>) -> Result<Self, TransportError> {
        let cookie = Zeroizing::new(value);
        // RFC 6265 §4.1.1 cookie-octet. No other cookie or HTTP header fields.
        if port == 0
            || name.len() > 253
            || !(1..=MAX_COOKIE).contains(&cookie.len())
            || !cookie.iter().all(|b| {
                matches!(*b,
                    0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e
                )
            })
        {
            return Err(TransportError::Configuration);
        }
        let server =
            ServerName::try_from(name.to_owned()).map_err(|_| TransportError::Configuration)?;
        let mut authority = match server {
            ServerName::IpAddress(rustls::pki_types::IpAddr::V6(_)) => format!("[{name}]"),
            _ => name.to_owned(),
        };
        if port != 443 {
            authority.push_str(&format!(":{port}"));
        }
        Ok(Self {
            server,
            authority,
            dual_stack: false,
            cookie,
        })
    }

    /// Request and require both IPv4 and IPv6. This low-level transport
    /// does not authorize any routes. Use AnyConnectConfig for policy checks.
    #[must_use]
    pub fn with_ipv6(mut self) -> Self {
        self.dual_stack = true;
        self
    }

    /// Authenticate the peer with the supplied DER CA certificate as the
    /// sole trust root. The caller supplies the connected byte transport;
    /// the client never sends the cookie on plaintext or follows redirects.
    /// DER certificate revocation lists may follow the certificate in `ca_der`;
    /// every certificate of the peer's chain then needs a current one of its issuer
    /// that does not name it. A 20-second budget covers TLS, CONNECT and the full response head.
    pub async fn establish<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        transport: S,
        ca_der: &[u8],
    ) -> Result<(Parameters, Channel<S>), TransportError> {
        timeout(CONNECT_TIMEOUT, self.handshake(transport, ca_der))
            .await
            .map_err(|_| TransportError::Timeout)?
    }

    async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        transport: S,
        ca_der: &[u8],
    ) -> Result<(Parameters, Channel<S>), TransportError> {
        let trust = TrustStore::from_der(ca_der).map_err(|_| TransportError::Configuration)?;
        let provider = provider();
        let verifier = server_verifier(Arc::new(trust), provider.clone());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| TransportError::Configuration)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        // Every connection verifies the gateway's certificate.
        config.resumption = rustls::client::Resumption::disabled();
        let connector = TlsConnector::from(Arc::new(config));
        let mut tls = connector
            .connect(self.server, transport)
            .await
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::NetworkDown => TransportError::Interrupted,
                _ => TransportError::Tls,
            })?;
        {
            // Allocate once. Drop both our copies before reading the reply.
            let families = if self.dual_stack { DUAL } else { V4 };
            let mut request = Zeroizing::new(Vec::with_capacity(
                REQUEST.len()
                    + self.authority.len()
                    + FIELDS.len()
                    + families.len()
                    + SUFFIX.len()
                    + self.cookie.len()
                    + 4,
            ));
            request.extend_from_slice(REQUEST);
            request.extend_from_slice(self.authority.as_bytes());
            request.extend_from_slice(FIELDS);
            request.extend_from_slice(families);
            request.extend_from_slice(SUFFIX);
            request.extend_from_slice(&self.cookie);
            request.extend_from_slice(b"\r\n\r\n");
            drop(self.cookie);
            tls.write_all(&request).await.map_err(io_error)?;
            tls.flush().await.map_err(io_error)?;
        }

        let mut channel = Channel {
            tls: Some(tls),
            codec: if self.dual_stack {
                Cstp::dual_stack()
            } else {
                Cstp::default()
            },
            input: Zeroizing::new([0; 4096]),
            unread: 0..0,
        };
        let Event::Configured(parameters) = channel.next_event().await? else {
            return Err(Error::Metadata.into());
        };
        if parameters.mtu > 1406 {
            return Err(Error::Limit.into());
        }
        Ok((parameters, channel))
    }
}

/// A verified transport with per-connection buffering. Exposes CSTP events,
/// never raw TLS or the underlying stream. No spawned tasks or global state.
pub struct Channel<S> {
    tls: Option<TlsStream<S>>,
    codec: Cstp,
    input: Zeroizing<[u8; 4096]>,
    unread: Range<usize>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    /// Receive one event under a caller-provided deadline. The caller handles
    /// peer detection, including sending a reply when it receives a probe.
    /// Cancellation by dropping this future preserves partial inbound reads.
    /// Errors, timeouts and remote termination close the channel.
    pub async fn receive(&mut self, budget: Duration) -> Result<Event, TransportError> {
        let result = timeout(budget, self.next_event())
            .await
            .unwrap_or(Err(TransportError::Timeout));
        if matches!(result, Err(_) | Ok(Event::Disconnect | Event::Terminated)) {
            self.tls = None;
            self.input.zeroize();
        }
        result
    }

    pub(crate) async fn next_event(&mut self) -> Result<Event, TransportError> {
        let tls = self.tls.as_mut().ok_or(Error::Closed)?;
        loop {
            if self.unread.is_empty() {
                let n = tls.read(&mut self.input[..]).await.map_err(io_error)?;
                if n == 0 {
                    return Err(TransportError::Interrupted);
                }
                self.unread = 0..n;
            }
            let mut bytes = &self.input[self.unread.clone()];
            let event = self.codec.receive(&mut bytes)?;
            let consumed = self.unread.end - bytes.len();
            self.input[self.unread.start..consumed].zeroize();
            self.unread.start = consumed;
            if let Some(event) = event {
                return Ok(event);
            }
        }
    }

    /// Write and flush one bounded record. A cancelled, failed or timed-out
    /// write closes the connection so a partial record can never be retried.
    /// Disconnect also sends TLS close_notify. No automatic reconnect.
    pub async fn send(&mut self, record: Outbound<'_>) -> Result<(), TransportError> {
        if self.tls.is_none() {
            return Err(Error::Closed.into());
        }
        let closing = matches!(record, Outbound::Disconnect);
        let bytes = Zeroizing::new(self.codec.encode(record)?);
        let mut tls = self.tls.take().ok_or(Error::Closed)?;
        timeout(WRITE_TIMEOUT, async {
            tls.write_all(&bytes).await?;
            tls.flush().await?;
            if closing {
                tls.shutdown().await?;
            }
            std::io::Result::Ok(())
        })
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(io_error)?;
        if !closing {
            self.tls = Some(tls);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error as IoError, ErrorKind};

    use rustls::{AlertDescription, CertificateError, InvalidMessage};

    use super::*;

    fn tls(error: rustls::Error) -> IoError {
        IoError::new(ErrorKind::InvalidData, error)
    }

    #[test]
    fn an_unauthenticated_record_interrupts_but_alerts_and_certificates_refuse() {
        for error in [
            rustls::Error::DecryptError,
            rustls::Error::InvalidMessage(InvalidMessage::InvalidContentType),
        ] {
            assert_eq!(io_error(tls(error)), TransportError::Interrupted);
        }
        for error in [
            rustls::Error::AlertReceived(AlertDescription::HandshakeFailure),
            rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer),
            rustls::Error::NoCertificatesPresented,
        ] {
            assert_eq!(io_error(tls(error)), TransportError::Tls);
        }
        assert_eq!(
            io_error(IoError::from(ErrorKind::InvalidData)),
            TransportError::Tls
        );
        assert_eq!(
            io_error(IoError::from(ErrorKind::ConnectionReset)),
            TransportError::Interrupted
        );
    }
}

//! [`vpn_core::VpnEngine`] implementation for Fortinet SSL VPN tunnel mode.
//!
//! `connect` = portal login → XML configuration → `GET /remote/sslvpn-tunnel` on a
//! fresh TLS connection → LCP and IPCP → the driver. The session cookie is held by a
//! [`SessionGuard`] from the login on, so every attempt that logged in also logs out,
//! whether it fails, is dropped, or disconnects later.
//!
//! Errors follow the login's classification: a refused upgrade is a retryable
//! [`VpnError::Handshake`] unless a one-time step was used or the HTTP status shows the
//! cookie expired, and then it is [`VpnError::Rejected`].

use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use vpn_core::{
    Capabilities, ConnectDeadline, EngineContext, EstablishedTunnel, OperatingMode, ProtocolKind,
    SessionEvent, VpnEngine, VpnError, packet_channel,
};

use crate::config::{Auth, FortiSslConfig};
use crate::driver::{self, DriverParams, write_frame};
use crate::frame::{Decoder, PPP_OVERHEAD, READ_CHUNK};
use crate::http::{read_response, request};
use crate::login::{Login, Portal, after_one_time, bounded};
use crate::logout::SessionGuard;
use crate::ppp::Link;
use crate::recovery::Cookies;
use crate::tls::{Endpoint, Tls};

/// The engine gives up this long before the session's connect deadline, so its own
/// typed error wins over the outer timeout that drops the future.
pub(crate) const CONNECT_MARGIN: Duration = Duration::from_secs(1);
/// The default of `SessionOptions::shutdown_timeout`.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Path of the tunnel upgrade.
const TUNNEL_PATH: &str = "/remote/sslvpn-tunnel";

/// Userspace Fortinet SSL VPN client engine for one portal (experimental).
pub struct FortiSslEngine {
    config: FortiSslConfig,
    endpoint: Endpoint,
    shutdown_timeout: Duration,
    recovery: Option<Cookies>,
}

impl std::fmt::Debug for FortiSslEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FortiSslEngine")
            .field("gateway", &self.config.gateway)
            .field("server_name", &self.config.server_name)
            .finish_non_exhaustive()
    }
}

impl FortiSslEngine {
    /// Validates `config` and prepares the TLS configuration.
    pub fn new(config: FortiSslConfig) -> Result<Self, VpnError> {
        let endpoint = Endpoint::new(&config)?;
        Ok(Self {
            config,
            endpoint,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            recovery: None,
        })
    }

    /// Builds the managed engine with one initial caller-owned cookie and a provider
    /// for later attempts. Password, OTP, push and SAML configurations are refused.
    ///
    /// The same server name, trusted CA, TLS versions and client identity apply to
    /// every attempt. TLS resumption is disabled; each connection verifies anew.
    /// The provider supplies a new cookie or returns `None` to end recovery.
    pub fn new_rebinding<F, Fut>(config: FortiSslConfig, fresh_cookie: F) -> Result<Self, VpnError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Option<secrecy::SecretString>> + Send + 'static,
    {
        if !matches!(&config.auth, Auth::Cookie(_)) {
            return Err(VpnError::Config(
                "managed FortiSSL requires a caller-owned initial cookie".into(),
            ));
        }
        let mut engine = Self::new(config)?;
        let Auth::Cookie(initial) = std::mem::take(&mut engine.config.auth) else {
            unreachable!("validated initial cookie");
        };
        engine.endpoint.require_fresh_tls();
        engine.recovery = Some(Cookies::new(initial, fresh_cookie)?);
        Ok(engine)
    }

    /// Fits the disconnect (LCP Terminate, close_notify, logout) into `timeout`. Pass
    /// the session's `SessionOptions::shutdown_timeout`; the default is
    /// [`DEFAULT_SHUTDOWN_TIMEOUT`].
    pub fn with_shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_timeout = timeout;
        self
    }

    /// Capabilities of every SSL VPN engine; needs no instance.
    pub fn static_capabilities() -> Capabilities {
        Capabilities {
            protocol: ProtocolKind::FortiSsl,
            modes: vec![OperatingMode::Userspace],
            ipv4: true,
            ipv6: false,
            interactive_auth: true,
        }
    }

    async fn establish(&self, ctx: &EngineContext) -> vpn_core::Result<EstablishedTunnel> {
        let deadline = ctx.deadline.with_margin(CONNECT_MARGIN);
        let portal = Portal {
            endpoint: &self.endpoint,
            config: &self.config,
            ctx,
            deadline: deadline.clone(),
        };
        let managed = self.recovery.is_some();
        let login = match &self.recovery {
            Some(cookies) => Login {
                cookie: cookies.next(&deadline).await?,
                injected: true,
                one_time_used: false,
            },
            None => portal.login().await?,
        };
        let login_at = Instant::now();
        // From here on, every exit logs the session out.
        let guard = SessionGuard::new(&self.endpoint, &login);
        let xml = portal.tunnel_xml(&login, managed).await?;
        let classify = |e: VpnError| {
            if login.one_time_used {
                after_one_time(e)
            } else {
                e
            }
        };
        if let Some(warning) = xml.excludes_warning() {
            let _ = ctx.events.try_send(SessionEvent::Warning(warning));
        }
        let mut link = Link::new(self.config.mru, xml.address);
        let (mut tls, mut decoder) =
            bounded(&deadline, "tunnel upgrade", self.upgrade(&login, &mut link))
                .await
                .map_err(classify)?;
        bounded(
            &deadline,
            "ppp negotiation",
            negotiate(&mut tls, &mut decoder, &mut link, &deadline),
        )
        .await
        .map_err(|e| match e {
            VpnError::Handshake(_) | VpnError::Config(_) if managed => {
                VpnError::Rejected(format!("managed FortiSSL PPP negotiation refused: {e}"))
            }
            other => classify(other),
        })?;
        if link.ipcp.options.address() != xml.address {
            return Err(VpnError::Rejected(format!(
                "IPCP assigned {}, but the tunnel configuration assigned {}",
                link.ipcp.options.address(),
                xml.address
            )));
        }
        decoder.set_max_ppp(usize::from(link.receive_mru()) + PPP_OVERHEAD);
        let mtu = link.receive_mru().min(link.send_mtu());
        let config = xml.tunnel_config(mtu, &link.ipcp.options.dns());
        config.validate()?;
        let _ = ctx.events.try_send(SessionEvent::HandshakeCompleted);
        let (packets, engine_packets) = packet_channel(ctx.packet_capacity);
        let driver = tokio::spawn(driver::run(DriverParams {
            tls,
            decoder,
            link,
            packets: engine_packets,
            routes: config.routes.clone(),
            local: IpAddr::V4(xml.address),
            mtu: usize::from(config.mtu),
            idle: self.config.idle,
            idle_timeout: xml.idle_timeout,
            auth_expires: xml.auth_timeout.map(|t| login_at + t),
            managed,
            shutdown_timeout: self.shutdown_timeout,
            guard,
            events: ctx.events.clone(),
            cancel: ctx.cancel.clone(),
        }));
        Ok(EstablishedTunnel {
            config,
            packets,
            driver,
        })
    }

    /// Opens the tunnel connection. The first LCP Configure-Request follows the request
    /// at once, so a gateway that speaks first and one that waits for the client both
    /// work. A failed upgrade answers with HTTP; a successful one with PPP frames.
    async fn upgrade(&self, login: &Login, link: &mut Link) -> Result<(Tls, Decoder), VpnError> {
        let mut tls = self.endpoint.connect().await?;
        let mut out = request(
            "GET",
            TUNNEL_PATH,
            &self.endpoint.authority,
            Some(&login.cookie),
            None,
            false,
        );
        crate::frame::encode(&link.start(Instant::now()), &mut out);
        tls.write_all(&out).await?;
        tls.flush().await?;
        drop(out);
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while buf.len() < 5 {
            let n = tls.read(&mut chunk).await?;
            if n == 0 {
                return Err(VpnError::Handshake(
                    "the gateway closed the connection after the tunnel request".into(),
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        if buf.starts_with(b"HTTP/") {
            let response = read_response(&mut tls, &mut buf).await?;
            return Err(if self.recovery.is_some() {
                VpnError::Rejected(format!(
                    "the gateway refused the managed tunnel: HTTP {}",
                    response.status
                ))
            } else {
                refused_upgrade(response.status)
            });
        }
        if buf[2..4] != [0x50, 0x50] {
            return Err(VpnError::Handshake(
                "the gateway answered the tunnel request with neither HTTP nor PPP".into(),
            ));
        }
        let mut decoder = Decoder::new(usize::from(self.config.mru) + PPP_OVERHEAD);
        decoder.push(&buf);
        Ok((tls, decoder))
    }
}

/// The error for an HTTP answer to the tunnel request: a status that shows the cookie
/// is no longer valid is a refusal; anything else may be transient.
fn refused_upgrade(status: u16) -> VpnError {
    match status {
        301..=303 | 307 | 308 | 401 | 403 => VpnError::Rejected(format!(
            "the gateway refused the session cookie for the tunnel (HTTP {status}; expired?)"
        )),
        _ => VpnError::Handshake(format!("the gateway refused the tunnel: HTTP {status}")),
    }
}

/// Runs LCP then IPCP until both are open. Restart timers and the deadline are read on
/// every wait. Frames after the link opened stay in `decoder` for the driver.
async fn negotiate<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &mut S,
    decoder: &mut Decoder,
    link: &mut Link,
    deadline: &ConnectDeadline,
) -> Result<(), VpnError> {
    let mut chunk = vec![0u8; READ_CHUNK];
    loop {
        while !link.is_open() {
            let Some(ppp) = decoder
                .next_packet()
                .map_err(|e| VpnError::Handshake(format!("tunnel framing: {e}")))?
            else {
                break;
            };
            let out = link.on_packet(ppp, Instant::now());
            for reply in &out.replies {
                if let Err(e) = write_frame(tls, reply).await {
                    return Err(out.end.unwrap_or_else(|| e.into()));
                }
            }
            if let Some(e) = out.end {
                return Err(e);
            }
        }
        if link.is_open() {
            return Ok(());
        }
        let until = deadline.instant();
        let wake = link.next_timer().map_or(until, |t| t.min(until));
        tokio::select! {
            r = tls.read(&mut chunk) => {
                let n = r?;
                if n == 0 {
                    return Err(VpnError::Handshake(
                        "the gateway closed the tunnel during PPP negotiation".into(),
                    ));
                }
                decoder.push(&chunk[..n]);
            }
            _ = tokio::time::sleep_until(wake) => {
                if deadline.has_passed() {
                    return Err(VpnError::Timeout {
                        operation: "ppp negotiation",
                        after: deadline.timeout(),
                    });
                }
                for packet in link.on_timer(Instant::now())? {
                    write_frame(tls, &packet).await?;
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl VpnEngine for FortiSslEngine {
    fn capabilities(&self) -> Capabilities {
        Self::static_capabilities()
    }

    /// Logs in, fetches the configuration, opens the tunnel and negotiates PPP, then
    /// starts the driver. Fails with its own error `CONNECT_MARGIN` before
    /// `ctx.deadline`.
    async fn connect(&self, ctx: EngineContext) -> vpn_core::Result<EstablishedTunnel> {
        tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => Err(VpnError::Cancelled),
            r = self.establish(&ctx) => r,
        }
    }
}

#[cfg(test)]
mod tests;

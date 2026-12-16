//! Mode A engine: one caller-authorized login per attempt, with no cookie replay.

use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use ipnet::{Ipv4Net, Ipv6Net};
use rustls::{RootCertStore, pki_types::CertificateDer};
use tokio::{
    net::TcpStream,
    sync::mpsc::error::TrySendError,
    time::{Instant, sleep_until, timeout},
};
use vpn_core::{
    Capabilities, Direction, EngineContext, EnginePackets, EstablishedTunnel, OperatingMode,
    ProtocolKind, SessionEvent, TunnelConfig, VpnEngine, VpnError, inbound_allowed, ipv4_source,
    outbound_allowed, packet_channel,
};

use crate::{Channel, Connect, Event, Outbound, TransportError, policy};

type Refresh = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>> + Send + Sync>;

/// An explicit destination, verified identity and single-use, application-provided
/// session cookie. No host name resolution, automatic login, or system routing.
pub struct AnyConnectConfig {
    endpoint: SocketAddr,
    server_name: String,
    request: Mutex<Option<Connect>>,
    refresh: Option<Refresh>,
    ca_der: Vec<u8>,
    allow: Vec<Ipv4Net>,
    allow6: Vec<Ipv6Net>,
}

impl AnyConnectConfig {
    /// Bind a fresh authorized cookie to a numeric endpoint and TLS server name.
    /// Supply a single DER CA certificate and 1–64 canonical, non-default IPv4
    /// networks. Only their intersection with server split includes, less all
    /// exclusions, is routed. A gateway without explicit includes is refused.
    pub fn new(
        endpoint: SocketAddr,
        server_name: &str,
        ca_der: Vec<u8>,
        cookie: Vec<u8>,
        allowed_routes: Vec<Ipv4Net>,
    ) -> Result<Self, VpnError> {
        let request = Connect::new(server_name, endpoint.port(), cookie)
            .map_err(|e| VpnError::Config(e.to_string()))?;
        if endpoint.ip().is_unspecified() || endpoint.ip().is_multicast() {
            return Err(VpnError::Config("invalid CSTP TCP endpoint".into()));
        }
        RootCertStore::empty()
            .add(CertificateDer::from(ca_der.as_slice()))
            .map_err(|_| VpnError::Config("invalid CSTP CA certificate".into()))?;
        policy::validate(&allowed_routes)?;
        Ok(Self {
            endpoint,
            server_name: server_name.to_owned(),
            request: Mutex::new(Some(request)),
            refresh: None,
            ca_der,
            allow: allowed_routes,
            allow6: Vec::new(),
        })
    }

    /// Opt into a dual-stack tunnel. Require an IPv6 assignment, an MTU
    /// of at least 1280 and a usable split policy for each address family.
    /// No fallback to IPv4-only if the peer omits IPv6.
    pub fn with_ipv6_routes(mut self, allowed_routes: Vec<Ipv6Net>) -> Result<Self, VpnError> {
        policy::validate(&allowed_routes)?;
        self.allow6 = allowed_routes;
        let req = self
            .request
            .get_mut()
            .map_err(|_| VpnError::Config("invalid CSTP request".into()))?;
        *req = req.take().map(Connect::with_ipv6);
        Ok(self)
    }

    /// Opt into managed recovery with a caller-supplied, asynchronous source of
    /// **fresh** authorized cookies for this exact endpoint and TLS identity.
    ///
    /// The first attempt still consumes the cookie passed to [`Self::new`].
    /// Every subsequent attempt asks for a new cookie. Never return a previous
    /// cookie. Returning `None` stops recovery. The callback must not block, must
    /// be cancellation-safe, and shares the connection attempt's timeout.
    /// `VpnClient::connect` is still single-use and never calls this provider.
    #[must_use]
    pub fn with_cookie_refresh<F, Fut>(mut self, provider: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        self.refresh = Some(Arc::new(move || Box::pin(provider())));
        self
    }

    /// Whether caller-authorized, fresh credentials are available for rebinding.
    pub fn supports_rebinding(&self) -> bool {
        self.refresh.is_some()
    }

    async fn take_request(&self) -> Result<Connect, VpnError> {
        let first = self
            .request
            .lock()
            .map_err(|_| VpnError::Rejected("CSTP unavailable".into()))?
            .take();
        if let Some(request) = first {
            return Ok(request);
        }
        let provider = self
            .refresh
            .as_ref()
            .ok_or_else(|| VpnError::Rejected("CSTP requires a fresh login".into()))?;
        let cookie = provider()
            .await
            .ok_or_else(|| VpnError::Rejected("CSTP fresh login declined".into()))?;
        let request = Connect::new(&self.server_name, self.endpoint.port(), cookie)
            .map_err(|_| VpnError::Rejected("invalid refreshed CSTP credential".into()))?;
        Ok(if self.allow6.is_empty() {
            request
        } else {
            request.with_ipv6()
        })
    }
}

/// CSTP engine. Each connection uses a separate credential and TLS session.
pub struct AnyConnectEngine {
    config: AnyConnectConfig,
}

impl AnyConnectEngine {
    /// Consume the configuration. The engine can make only one connection attempt.
    pub fn new(mut config: AnyConnectConfig) -> Self {
        config.refresh = None;
        Self { config }
    }

    /// Retain only the authorized origin, policy and fresh-cookie provider
    /// after the initial single-use credential has been consumed.
    pub fn new_rebinding(config: AnyConnectConfig) -> Result<Self, VpnError> {
        if !config.supports_rebinding() {
            return Err(VpnError::Unsupported(
                "CSTP recovery requires a fresh-cookie provider",
            ));
        }
        Ok(Self { config })
    }

    /// Library-only IPv4 or dual-stack, opaque-cookie authentication and TLS data transport.
    pub fn static_capabilities() -> Capabilities {
        Capabilities {
            protocol: ProtocolKind::AnyConnect,
            modes: vec![OperatingMode::Userspace],
            ipv4: true,
            ipv6: true,
            interactive_auth: false,
        }
    }
}

#[async_trait::async_trait]
impl VpnEngine for AnyConnectEngine {
    fn capabilities(&self) -> Capabilities {
        Self::static_capabilities()
    }

    async fn connect(&self, ctx: EngineContext) -> Result<EstablishedTunnel, VpnError> {
        if ctx.packet_capacity == 0 {
            return Err(VpnError::Config("empty CSTP packet queue".into()));
        }
        let attempt = &self.config;
        let _ = ctx.events.try_send(SessionEvent::RemoteSelected {
            remote: attempt.endpoint,
        });
        let (params, mut channel) = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            _ = ctx.deadline.sleep_until() => return Err(VpnError::Timeout {
                operation: "CSTP connect", after: ctx.deadline.timeout(),
            }),
            result = async {
                let request = attempt.take_request().await?;
                let tcp = TcpStream::connect(attempt.endpoint).await
                    .map_err(|_| VpnError::Handshake("CSTP endpoint unavailable".into()))?;
                request.establish(tcp, &attempt.ca_der).await
                    .map_err(lost)
            } => result?,
        };
        let config = match policy::tunnel(&params, &attempt.allow, &attempt.allow6) {
            Ok(config) => config,
            Err(error) => {
                let _ = timeout(
                    Duration::from_millis(250),
                    channel.send(Outbound::Disconnect),
                )
                .await;
                return Err(error);
            }
        };
        let (packets, engine) = packet_channel(ctx.packet_capacity);
        let _ = ctx.events.try_send(SessionEvent::HandshakeCompleted);
        let policy = config.clone();
        let driver = tokio::spawn(async move {
            let result = tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => Ok(()),
                r = pump(&mut channel, engine, &ctx, &policy, params.dpd, params.keepalive) => r,
            };
            if result.is_ok() {
                // An interrupted write already dropped the TLS stream. Otherwise
                // send a best-effort protocol close and TLS close_notify.
                let _ = timeout(
                    Duration::from_millis(500),
                    channel.send(Outbound::Disconnect),
                )
                .await;
            }
            result
        });
        Ok(EstablishedTunnel {
            config,
            packets,
            driver,
        })
    }
}

fn lost(error: TransportError) -> VpnError {
    match error {
        TransportError::Interrupted | TransportError::Timeout => {
            VpnError::TunnelLost(error.to_string())
        }
        _ => VpnError::Rejected(error.to_string()),
    }
}

async fn wait(deadline: Option<Instant>) {
    match deadline {
        Some(time) => sleep_until(time).await,
        None => std::future::pending().await,
    }
}

async fn pump(
    channel: &mut Channel<TcpStream>,
    mut packets: EnginePackets,
    ctx: &EngineContext,
    config: &TunnelConfig,
    dpd: Option<Duration>,
    keepalive: Option<Duration>,
) -> Result<(), VpnError> {
    let local = config.addresses[0].addr();
    let mtu = usize::from(config.mtu);
    let mut next_probe = dpd.map(|d| Instant::now() + d);
    let mut next_keep = keepalive.map(|d| Instant::now() + d);
    let mut waiting = false;
    let dropped = |direction| {
        let _ = ctx.events.try_send(SessionEvent::PacketsDropped {
            direction,
            count: 1,
        });
    };
    loop {
        tokio::select! {
            _ = wait(next_probe) => {
                if waiting {
                    let _ = ctx.events.try_send(SessionEvent::ConnectionExpired);
                    return Err(VpnError::TunnelLost("CSTP peer did not respond".into()));
                }
                channel.send(Outbound::Probe(&[])).await.map_err(lost)?;
                waiting = true;
                next_probe = dpd.map(|d| Instant::now() + d);
            }
            _ = wait(next_keep) => {
                channel.send(Outbound::Keepalive).await.map_err(lost)?;
            }
            event = channel.next_event() => {
                let event = event.map_err(lost)?;
                next_probe = dpd.map(|d| Instant::now() + d);
                waiting = false;
                match event {
                    Event::Probe(token) => channel.send(Outbound::Reply(&token)).await.map_err(lost)?,
                    Event::Ipv4(ip) | Event::Ipv6(ip) => {
                        let allowed = if ip[0] >> 4 == 6 {
                            policy::allowed6(&ip, config, Direction::Inbound)
                        } else {
                            inbound_allowed(&ip, mtu, &config.routes, local)
                        };
                        if !allowed {
                            dropped(Direction::Inbound);
                            continue;
                        }
                        match packets.to_netstack.try_send(ip.into()) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => dropped(Direction::Inbound),
                            Err(TrySendError::Closed(_)) => return Ok(()),
                        }
                        continue;
                    }
                    Event::Reply(_) | Event::Keepalive => continue,
                    Event::Terminated | Event::Disconnect => return Err(VpnError::Rejected("CSTP peer closed".into())),
                    Event::Configured(_) => return Err(VpnError::Engine("unexpected CSTP configuration".into())),
                }
            }
            packet = packets.from_netstack.recv() => {
                let Some(packet) = packet else { return Ok(()) };
                let record = if ipv4_source(&packet) == Some(local) && outbound_allowed(&packet, mtu, &config.routes) {
                    Outbound::Ipv4(&packet)
                } else if policy::allowed6(&packet, config, Direction::Outbound) {
                    Outbound::Ipv6(&packet)
                } else {
                    dropped(Direction::Outbound);
                    continue;
                };
                channel.send(record).await.map_err(lost)?;
            }
        }
        // Only a successful write moves the outbound keepalive deadline.
        next_keep = keepalive.map(|d| Instant::now() + d);
    }
}

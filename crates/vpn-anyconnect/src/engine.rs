//! Mode A engine: one caller-authorized login per engine, with no credential replay.

use std::{net::SocketAddr, sync::Mutex, time::Duration};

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

/// An explicit destination, verified identity and single-use, application-provided
/// session cookie. No host name resolution, automatic login, or system routing.
pub struct AnyConnectConfig {
    endpoint: SocketAddr,
    request: Connect,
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
            request,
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
        self.request = self.request.with_ipv6();
        Ok(self)
    }
}

/// Single-attempt CSTP engine. A new session requires a fresh caller configuration.
pub struct AnyConnectEngine {
    pending: Mutex<Option<AnyConnectConfig>>,
}

impl AnyConnectEngine {
    /// Consume the configuration. The engine can make only one connection attempt.
    pub fn new(config: AnyConnectConfig) -> Self {
        Self {
            pending: Mutex::new(Some(config)),
        }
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
        let attempt = self
            .pending
            .lock()
            .map_err(|_| VpnError::Rejected("CSTP unavailable".into()))?
            .take()
            .ok_or_else(|| VpnError::Rejected("CSTP requires a fresh login".into()))?;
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
                let tcp = TcpStream::connect(attempt.endpoint).await
                    .map_err(|_| VpnError::Rejected("CSTP endpoint unavailable".into()))?;
                attempt.request.establish(tcp, &attempt.ca_der).await
                    .map_err(|e| VpnError::Rejected(e.to_string()))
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
    VpnError::TunnelLost(error.to_string())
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
                    Event::Terminated | Event::Disconnect => return Err(VpnError::TunnelLost("CSTP peer closed".into())),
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

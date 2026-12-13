//! Mode A adapter. Each engine consumes one fresh TLS client state.
use super::{
    Channel, EapTls, Gateway, IP, Inbound, Peer, check_ip, encapsulate, inbound, negotiate,
    read_frame,
};
use ipnet::Ipv4Net;
use rustls::{RootCertStore, pki_types::ServerName};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::Duration,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt, split},
    net::TcpStream,
    sync::mpsc::error::TrySendError,
    time::{Instant, sleep_until, timeout},
};
use vpn_core::{
    Capabilities, Direction, EngineContext, EnginePackets, EstablishedTunnel, OperatingMode,
    ProtocolKind, SessionEvent, TunnelConfig, VpnEngine, VpnError, inbound_allowed,
    outbound_allowed, packet_channel,
};

/// One connection attempt, with explicit trust anchors and private routes.
/// No host resolver, machine trust store, profile or password fallback.
pub struct SstpConfig {
    endpoint: SocketAddr,
    gateway: Gateway,
    peer: Box<Peer>,
    routes: Vec<Ipv4Net>,
}

impl SstpConfig {
    /// Prepare a fresh EAP-TLS peer. The endpoint is numeric; certificate names
    /// are verified independently for HTTPS and EAP. IPCP assigns an IP and
    /// optionally DNS, not routes: supply 1–64 canonical IPv4 split networks.
    pub fn new(
        endpoint: SocketAddr,
        gateway: Gateway,
        auth: EapTls,
        routes: Vec<Ipv4Net>,
    ) -> Result<Self, VpnError> {
        if endpoint.port() == 0 || endpoint.ip().is_unspecified() || endpoint.ip().is_multicast() {
            return Err(VpnError::Config("invalid SSTP TCP endpoint".into()));
        }
        if !(1..=64).contains(&routes.len())
            || routes
                .iter()
                .any(|r| *r != r.trunc() || r.prefix_len() == 0)
            || Ipv4Net::aggregate(&routes)
                .iter()
                .any(|r| r.prefix_len() == 0)
        {
            return Err(VpnError::Config(
                "SSTP requires 1–64 explicit IPv4 split networks".into(),
            ));
        }
        ServerName::try_from(gateway.name.as_str())
            .map_err(|_| VpnError::Config("invalid SSTP gateway name".into()))?;
        RootCertStore::empty()
            .add(gateway.ca.clone())
            .map_err(|_| VpnError::Config("invalid SSTP gateway CA".into()))?;
        let peer = Box::new(
            Peer::new(auth)
                .map_err(|_| VpnError::Config("invalid SSTP EAP-TLS configuration".into()))?,
        );
        Ok(Self {
            endpoint,
            gateway,
            peer,
            routes,
        })
    }
}

/// Experimental SSTP v1 engine for an in-process IPv4 network stack.
pub struct SstpEngine(Mutex<Option<SstpConfig>>);

impl SstpEngine {
    /// A configuration is single-use even if opening the transport fails.
    pub fn new(config: SstpConfig) -> Self {
        Self(Mutex::new(Some(config)))
    }

    /// Fixed capabilities of the EAP-TLS 1.3 + IPCP profile.
    pub fn static_capabilities() -> Capabilities {
        Capabilities {
            protocol: ProtocolKind::Sstp,
            modes: vec![OperatingMode::Userspace],
            ipv4: true,
            ipv6: false,
            interactive_auth: false,
        }
    }
}

#[async_trait::async_trait]
impl VpnEngine for SstpEngine {
    fn capabilities(&self) -> Capabilities {
        Self::static_capabilities()
    }

    async fn connect(&self, ctx: EngineContext) -> Result<EstablishedTunnel, VpnError> {
        if ctx.packet_capacity == 0 {
            return Err(VpnError::Config("empty SSTP packet queue".into()));
        }
        let SstpConfig {
            endpoint,
            gateway,
            peer,
            routes,
        } = self
            .0
            .lock()
            .map_err(|_| VpnError::Rejected("SSTP unavailable".into()))?
            .take()
            .ok_or_else(|| VpnError::Rejected("SSTP requires a fresh configuration".into()))?;
        let _ = ctx
            .events
            .try_send(SessionEvent::RemoteSelected { remote: endpoint });
        let mut session = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            _ = ctx.deadline.sleep_until() => return Err(VpnError::Timeout {
                operation: "SSTP connect", after: ctx.deadline.timeout(),
            }),
            outcome = async {
                let stream = TcpStream::connect(endpoint).await
                    .map_err(|_| VpnError::Rejected("SSTP endpoint unavailable".into()))?;
                negotiate(stream, gateway, endpoint.port(), *peer).await
                    .map_err(|_| VpnError::Rejected("SSTP TLS, binding or PPP negotiation failed".into()))
            } => outcome?,
        };
        let address = session.address();
        let dns = session
            .dns()
            .iter()
            .copied()
            .filter(|ip| *ip != address && routes.iter().any(|net| net.contains(ip)))
            .map(IpAddr::V4)
            .collect();
        let config = TunnelConfig {
            addresses: vec![Ipv4Net::from(address).into()],
            mtu: session.mtu() as u16,
            dns,
            routes: routes.into_iter().map(Into::into).collect(),
        };
        config.validate()?;
        let channel = session.take().map_err(|_| lost())?;
        let (packets, engine) = packet_channel(ctx.packet_capacity);
        let _ = ctx.events.try_send(SessionEvent::HandshakeCompleted);
        let driver = tokio::spawn(run(channel, engine, ctx, config.clone()));
        Ok(EstablishedTunnel {
            config,
            packets,
            driver,
        })
    }
}

fn lost() -> VpnError {
    VpnError::TunnelLost("SSTP transport closed or invalid".into())
}

async fn write(
    writer: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
    ctx: &EngineContext,
) -> Result<(), VpnError> {
    // Never resume after abandoning a partially written frame.
    tokio::select! {
        biased;
        _ = ctx.cancel.cancelled() => Err(VpnError::Cancelled),
        status = timeout(Duration::from_secs(10), async {
            writer.write_all(bytes).await?;
            writer.flush().await
        }) => status.map_err(|_| lost())?.map_err(|_| lost()),
    }
}

async fn run(
    channel: Channel<TcpStream>,
    mut packets: EnginePackets,
    ctx: EngineContext,
    config: TunnelConfig,
) -> Result<(), VpnError> {
    let IpAddr::V4(local) = config.addresses[0].addr() else {
        return Err(lost());
    };
    let mtu = usize::from(config.mtu);
    let Channel {
        io,
        mut call,
        mut rejects,
    } = channel;
    let (mut reader, mut writer) = split(io);
    let dropped = |direction| {
        let _ = ctx.events.try_send(SessionEvent::PacketsDropped {
            direction,
            count: 1,
        });
    };
    'active: loop {
        // read_exact is not cancel safe. Keep this future pinned and alive
        // across outbound traffic and probes, including a split SSTP header.
        let frame = read_frame(&mut reader);
        tokio::pin!(frame);
        let mut next = Instant::now() + Duration::from_secs(60);
        let mut waiting = false;
        let frame = loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => break 'active,
                result = &mut frame => break result.map_err(|_| lost())?,
                _ = sleep_until(next) => {
                    if waiting {
                        let _ = ctx.events.try_send(SessionEvent::ConnectionExpired);
                        return Err(lost());
                    }
                    write(&mut writer, &call.echo().map_err(|_| lost())?, &ctx).await?;
                    next = Instant::now() + Duration::from_secs(60);
                    waiting = true;
                }
                packet = packets.from_netstack.recv() => {
                    let Some(packet) = packet else { break 'active };
                    if check_ip(&packet, mtu, local, 12).is_err() || !outbound_allowed(&packet, mtu, &config.routes) {
                        dropped(Direction::Outbound);
                        continue;
                    }
                    let wire = encapsulate(&call, IP, &packet).map_err(|_| lost())?;
                    write(&mut writer, &wire, &ctx).await?;
                }
            }
        };
        match inbound(&mut call, &mut rejects, &frame).map_err(|_| lost())? {
            Inbound::Echoed => {}
            Inbound::Reply(wire, closing) => {
                write(&mut writer, &wire, &ctx).await?;
                if closing {
                    return Err(lost());
                }
            }
            Inbound::Data(IP, ip) => {
                if check_ip(ip, mtu, local, 16).is_err()
                    || !inbound_allowed(ip, mtu, &config.routes, local.into())
                {
                    dropped(Direction::Inbound);
                    continue;
                }
                match packets.to_netstack.try_send(ip.to_vec().into()) {
                    Ok(()) => (),
                    Err(TrySendError::Full(_)) => dropped(Direction::Inbound),
                    Err(TrySendError::Closed(_)) => break,
                }
            }
            Inbound::Data(_, _) => return Err(lost()),
        }
    }
    // Best effort on local cancellation. Don't reuse a partial inbound read.
    if let Ok(close) = call.disconnect() {
        let _ = timeout(Duration::from_millis(500), async {
            writer.write_all(&close).await?;
            writer.flush().await?;
            writer.shutdown().await
        })
        .await;
    }
    Ok(())
}

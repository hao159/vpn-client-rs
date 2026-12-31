//! Mode A adapter. Each attempt consumes one fresh TLS client state.
use super::{
    Auth, Channel, ChapCredentials, Gateway, IP, IPCP, Inbound, LCP, PppAuth, check_ip, control,
    encapsulate, inbound, negotiate, parse, read_frame,
};
use ipnet::Ipv4Net;
use rustls::pki_types::ServerName;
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
    Capabilities, Direction, DropReport, EngineContext, EnginePackets, EstablishedTunnel,
    LegacyMechanism, LegacyReporter, OperatingMode, ProtocolKind, SecurityPolicy, SessionEvent,
    TunnelConfig, VpnEngine, VpnError, inbound_allowed, outbound_allowed, packet_channel,
};
use vpn_ppp_eap::{ChapPeer, PeerFactory};
use vpn_trust::TrustStore;

/// Validated credentials, reusable for any number of links.
enum Credentials {
    EapTls(Box<PeerFactory>),
    Mschapv2(ChapCredentials),
}

impl Credentials {
    /// Fresh authentication state for one link.
    fn start(&self, legacy: &LegacyReporter) -> std::io::Result<Auth> {
        match self {
            Self::EapTls(factory) => Ok(Auth::Eap(Box::new(factory.start()?))),
            Self::Mschapv2(credentials) => Ok(Auth::Chap(
                ChapPeer::new(credentials.clone()),
                legacy.clone(),
            )),
        }
    }
}

/// Credentials for a full handshake, with explicit trust anchors and private routes.
/// No host resolver, machine trust store, profile or fallback between authentication
/// methods.
pub struct SstpConfig {
    endpoint: SocketAddr,
    gateway: Gateway,
    credentials: Credentials,
    routes: Vec<Ipv4Net>,
}

impl SstpConfig {
    /// Prepare a fresh EAP-TLS peer. The endpoint is numeric; certificate names
    /// are verified independently for HTTPS and EAP. IPCP assigns an IP and
    /// optionally DNS, not routes: supply 1–64 canonical IPv4 split networks.
    pub fn new(
        endpoint: SocketAddr,
        gateway: Gateway,
        auth: impl Into<PppAuth>,
        routes: Vec<Ipv4Net>,
    ) -> Result<Self, VpnError> {
        Self::with_policy(endpoint, gateway, auth, routes, SecurityPolicy::STRICT)
    }

    /// [`Self::new`] under `policy`. MS-CHAPv2 credentials need
    /// [`LegacyMechanism::PppMschapv2`]; they are only ever used inside the TLS channel,
    /// once the gateway certificate has been verified.
    pub fn with_policy(
        endpoint: SocketAddr,
        gateway: Gateway,
        auth: impl Into<PppAuth>,
        routes: Vec<Ipv4Net>,
        policy: SecurityPolicy,
    ) -> Result<Self, VpnError> {
        policy.only(&[LegacyMechanism::PppMschapv2], "an SSTP tunnel")?;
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
        TrustStore::from_der(&gateway.ca)
            .map_err(|e| VpnError::Config(format!("invalid SSTP gateway CA: {e}")))?;
        let credentials = match auth.into() {
            PppAuth::EapTls(auth) => {
                Credentials::EapTls(Box::new(PeerFactory::new(auth).map_err(|e| {
                    VpnError::Config(format!("invalid SSTP EAP-TLS configuration: {e}"))
                })?))
            }
            PppAuth::Mschapv2(credentials) => {
                policy.require(LegacyMechanism::PppMschapv2, "PPP MS-CHAPv2")?;
                Credentials::Mschapv2(credentials)
            }
        };
        Ok(Self {
            endpoint,
            gateway,
            credentials,
            routes,
        })
    }

    /// The server's TCP endpoint.
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
}

/// Experimental SSTP v1 engine for an in-process IPv4 network stack.
pub struct SstpEngine {
    // Non-managed callers retain their one-shot contract. Managed attempts
    // borrow only the validated credentials and derive all session state anew.
    pending: Mutex<Option<SstpConfig>>,
    reusable: Option<Box<SstpConfig>>,
}

impl SstpEngine {
    /// A configuration is single-use even if opening the transport fails.
    pub fn new(config: SstpConfig) -> Self {
        Self {
            pending: Mutex::new(Some(config)),
            reusable: None,
        }
    }

    /// Opt into fresh authentication for each managed attempt.
    /// No PPP state, TLS resumption, crypto binding or host lookup is reused.
    pub fn new_rebinding(config: SstpConfig) -> Self {
        Self {
            pending: Mutex::new(None),
            reusable: Some(Box::new(config)),
        }
    }

    /// Fixed capabilities of the IPCP profile.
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
        let once = self
            .pending
            .lock()
            .map_err(|_| VpnError::Rejected("SSTP unavailable".into()))?
            .take();
        let config = self
            .reusable
            .as_deref()
            .or(once.as_ref())
            .ok_or_else(|| VpnError::Rejected("SSTP requires a fresh configuration".into()))?;
        let endpoint = config.endpoint;
        let gateway = Gateway {
            name: config.gateway.name.clone(),
            ca: config.gateway.ca.clone(),
        };
        let routes = config.routes.clone();
        let auth = config
            .credentials
            .start(&ctx.legacy)
            .map_err(|_| VpnError::Rejected("SSTP could not initialize EAP-TLS".into()))?;
        let unsupported = match auth {
            Auth::Eap(_) => {
                "SSTP gateway offers no EAP authentication; this connection requires EAP-TLS"
            }
            Auth::Chap(..) => {
                "SSTP gateway does not offer MS-CHAPv2, the only method of this connection"
            }
        };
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
                    .map_err(|_| VpnError::Handshake("SSTP endpoint unavailable".into()))?;
                negotiate(stream, gateway, endpoint.port(), auth).await
                    .map_err(|err| match err.kind() {
                        kind if interrupted(kind) => VpnError::Handshake("SSTP negotiation interrupted".into()),
                        std::io::ErrorKind::Unsupported => VpnError::Rejected(unsupported.into()),
                        std::io::ErrorKind::PermissionDenied => VpnError::Rejected(format!("SSTP: {err}")),
                        _ => VpnError::Rejected(match crate::https::tls_refusal(&err) {
                            Some(why) => format!("SSTP TLS: {why}"),
                            None => "SSTP binding or PPP negotiation failed".into(),
                        }),
                    })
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
        let channel = session.take().map_err(|_| invalid())?;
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

/// Whether an error during the setup came from the network and not from the gateway, so that
/// another attempt can succeed.
fn interrupted(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        kind,
        UnexpectedEof
            | ConnectionReset
            | ConnectionAborted
            | BrokenPipe
            | TimedOut
            | HostUnreachable
            | NetworkUnreachable
            | NetworkDown
    )
}

fn lost() -> VpnError {
    VpnError::TunnelLost("SSTP transport interrupted".into())
}

fn invalid() -> VpnError {
    VpnError::Rejected("invalid SSTP channel or protocol state".into())
}

/// Classifies an I/O error on the established channel. TLS records are not
/// authenticated until decrypted, so rustls refusing one (bad MAC, malformed or
/// out-of-place record) is what an on-path attacker injecting garbage causes:
/// the tunnel is lost, and a managed session reconnects. An alert the gateway
/// sent is protected after the handshake and stays a refusal, as does invalid
/// SSTP framing inside the authenticated stream.
fn transport(error: std::io::Error) -> VpnError {
    if crate::https::is_unauthenticated_record(&error) {
        lost()
    } else if error.kind() == std::io::ErrorKind::InvalidData {
        invalid()
    } else {
        lost()
    }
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
        }) => status.map_err(|_| lost())?.map_err(transport),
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
    let mut drops = DropReport::default();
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
                result = &mut frame => break result.map_err(transport)?,
                () = drops.due() => drops.send(&ctx.events),
                _ = sleep_until(next) => {
                    if waiting {
                        let _ = ctx.events.try_send(SessionEvent::ConnectionExpired);
                        return Err(lost());
                    }
                    write(&mut writer, &call.echo().map_err(|_| invalid())?, &ctx).await?;
                    next = Instant::now() + Duration::from_secs(60);
                    waiting = true;
                }
                packet = packets.from_netstack.recv() => {
                    let Some(packet) = packet else { break 'active };
                    if check_ip(&packet, mtu, local, 12).is_err() || !outbound_allowed(&packet, mtu, &config.routes, &[local.into()]) {
                        drops.add(Direction::Outbound);
                        continue;
                    }
                    let wire = encapsulate(&call, IP, &packet).map_err(|_| invalid())?;
                    write(&mut writer, &wire, &ctx).await?;
                }
            }
        };
        match inbound(&mut call, &mut rejects, &frame).map_err(|_| invalid())? {
            Inbound::Echoed => {}
            Inbound::Reply(wire, closing) => {
                if closing {
                    // A gateway disconnect is authoritative even if its ack fails.
                    let _ = write(&mut writer, &wire, &ctx).await;
                    return Err(VpnError::ServerClosed("SSTP peer disconnected".into()));
                }
                write(&mut writer, &wire, &ctx).await?;
            }
            Inbound::Data(IP, ip) => {
                if check_ip(ip, mtu, local, 16).is_err()
                    || !inbound_allowed(ip, mtu, &config.routes, &[local.into()])
                {
                    drops.add(Direction::Inbound);
                    continue;
                }
                match packets.to_netstack.try_send(ip.to_vec().into()) {
                    Ok(()) => (),
                    Err(TrySendError::Full(_)) => drops.add(Direction::Inbound),
                    Err(TrySendError::Closed(_)) => break,
                }
            }
            // Windows closes PPP first and the SSTP call after it (RFC 1661 §5.5).
            Inbound::Data(proto @ (LCP | IPCP), packet) => {
                let Ok((5, id, _)) = parse(packet) else {
                    return Err(invalid());
                };
                if let Ok(wire) = encapsulate(&call, proto, &control(6, id, &[])) {
                    let _ = write(&mut writer, &wire, &ctx).await;
                }
                return Err(VpnError::ServerClosed(
                    "PPP peer terminated the link".into(),
                ));
            }
            Inbound::Data(_, _) => return Err(invalid()),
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

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    use rustls::{AlertDescription, CertificateError, InvalidMessage};

    use super::*;

    fn tls(error: rustls::Error) -> Error {
        Error::new(ErrorKind::InvalidData, error)
    }

    #[test]
    fn a_missing_network_is_no_refusal() {
        use std::io::ErrorKind::*;
        for kind in [HostUnreachable, NetworkUnreachable, NetworkDown, TimedOut] {
            assert!(interrupted(kind), "{kind:?}");
        }
        for kind in [InvalidData, PermissionDenied, Unsupported] {
            assert!(!interrupted(kind), "{kind:?}");
        }
    }

    #[test]
    fn an_unauthenticated_record_loses_the_tunnel_but_alerts_and_framing_refuse() {
        for error in [
            tls(rustls::Error::DecryptError),
            tls(rustls::Error::InvalidMessage(
                InvalidMessage::InvalidContentType,
            )),
            Error::from(ErrorKind::UnexpectedEof),
        ] {
            assert!(matches!(transport(error), VpnError::TunnelLost(_)));
        }
        for error in [
            tls(rustls::Error::AlertReceived(AlertDescription::DecodeError)),
            tls(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            )),
            // Invalid SSTP framing inside the authenticated stream.
            Error::from(ErrorKind::InvalidData),
        ] {
            assert!(matches!(transport(error), VpnError::Rejected(_)));
        }
    }
}

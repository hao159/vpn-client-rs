//! [`vpn_core::VpnEngine`] implementation for IKEv2/IPsec with UDP-encapsulated ESP.
//!
//! An established tunnel's driver ends with [`VpnError::TunnelLost`] when the gateway
//! stops answering a request, deletes the IKE SA or the child SA in use, when an SA
//! expires or exhausts its sequence numbers without a successful rekey, or when the
//! gateway's authentication lifetime is nearly over. A session from `TunnelSession::connect_managed` (the client's
//! `connect_rebinding`) reconnects through the same engine after any of these, with a
//! new IKE SA; every other driver error ends the session. The engine keeps no state
//! between attempts, so one constructor serves both kinds of session.
//!
//! The rekey lifetimes can be shortened only with the `testing` feature. Without it,
//! `with_test_lifetimes` does not exist (this example must not compile); with it, the
//! same code builds.
#![cfg_attr(
    not(feature = "testing"),
    doc = "```compile_fail\n\
           let engine = vpn_ipsec::IpsecEngine::new(vpn_ipsec::IpsecConfig::default()).unwrap();\n\
           let second = std::time::Duration::from_secs(1);\n\
           let _ = engine.with_test_lifetimes(second, second);\n\
           ```"
)]
#![cfg_attr(
    feature = "testing",
    doc = "```no_run\n\
           let engine = vpn_ipsec::IpsecEngine::new(vpn_ipsec::IpsecConfig::default()).unwrap();\n\
           let second = std::time::Duration::from_secs(1);\n\
           let _ = engine.with_test_lifetimes(second, second);\n\
           ```"
)]

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ipnet::{IpNet, Ipv4Subnets, Ipv6Subnets};
use secrecy::ExposeSecret;
use tokio::time::Instant;
use vpn_core::{
    Capabilities, ConnectDeadline, EngineContext, EstablishedTunnel, OperatingMode, OtpMode,
    PromptRequest, ProtocolKind, SessionEvent, TunnelConfig, VpnEngine, VpnError,
    is_tunnel_unicast_v6, packet_channel,
};

use crate::config::{IpsecConfig, SHORT_PSK_WARNING};
use crate::driver::{self, BUF_SIZE, DriverParams, Lifetimes};
use crate::esp::{ESP_OVERHEAD, EspSa};
use crate::exchange::Exchanger;
use crate::handshake::{IkeSa, Interactive, TunnelParams, establish_with};
use crate::wire::TrafficSelector;

/// The engine gives up this long before the session's connect timeout, so its own typed
/// error wins over the outer timeout that drops the future.
pub(crate) const CONNECT_MARGIN: Duration = Duration::from_secs(1);

/// Userspace IKEv2/IPsec client engine for one gateway (experimental).
///
/// The client rekeys its CHILD SA after 72 min ± 3 min or 2^31 outbound packets, and its
/// IKE SA after 4.5 h ± 10 min. These lifetimes are fixed.
pub struct IpsecEngine {
    config: IpsecConfig,
    lifetimes: Lifetimes,
}

impl std::fmt::Debug for IpsecEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpsecEngine")
            .field("gateway", &self.config.gateway)
            .finish_non_exhaustive()
    }
}

impl IpsecEngine {
    /// Validates `config`.
    pub fn new(config: IpsecConfig) -> Result<Self, VpnError> {
        config.validate()?;
        Ok(Self {
            config,
            lifetimes: Lifetimes::default(),
        })
    }

    /// Rekeys the CHILD SA after `child` and the IKE SA after `ike`, without jitter, for
    /// tests against a lab gateway. Not a stable API; production lifetimes are fixed.
    ///
    /// Each lifetime must be at least one second; a shorter one is a
    /// [`VpnError::Config`]. A lifetime too long for the clock never comes due.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn with_test_lifetimes(self, child: Duration, ike: Duration) -> Result<Self, VpnError> {
        const MIN: Duration = Duration::from_secs(1);
        if child < MIN || ike < MIN {
            return Err(VpnError::Config(
                "test lifetimes must be at least one second".into(),
            ));
        }
        Ok(Self {
            lifetimes: Lifetimes::fixed(child, ike),
            ..self
        })
    }

    /// Capabilities of every IPsec engine; needs no instance.
    pub fn static_capabilities() -> Capabilities {
        Capabilities {
            protocol: ProtocolKind::Ipsec,
            modes: vec![OperatingMode::Userspace],
            ipv4: true,
            ipv6: true,
            interactive_auth: true,
        }
    }
}

/// Resolves the configured `host:port` gateway by `until` to its first IPv4 address, or
/// its first address when it has none: gateways are reached over IPv4 far more often than
/// over IPv6.
pub(crate) async fn resolve(gateway: &str, until: Instant) -> Result<SocketAddr, VpnError> {
    let addrs: Vec<SocketAddr> = tokio::select! {
        biased;
        _ = tokio::time::sleep_until(until) => return Err(VpnError::Handshake(format!(
            "gateway {gateway}: name resolution timed out"
        ))),
        r = tokio::net::lookup_host(gateway) => r
            .map_err(|e| VpnError::Handshake(format!("gateway {gateway}: {e}")))?
            .collect(),
    };
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| VpnError::Handshake(format!("gateway {gateway}: no address")))
}

/// The networks a traffic selector range covers, as few CIDRs as possible.
fn selector_networks(ts: &TrafficSelector) -> Vec<IpNet> {
    match (ts.start, ts.end) {
        (IpAddr::V4(start), IpAddr::V4(end)) if start <= end => {
            Ipv4Subnets::new(start, end, 0).map(IpNet::V4).collect()
        }
        (IpAddr::V6(start), IpAddr::V6(end)) if start <= end => {
            Ipv6Subnets::new(start, end, 0).map(IpNet::V6).collect()
        }
        _ => Vec::new(),
    }
}

/// The networks both `a` and `b` contain: the smaller one when one holds the other.
fn intersect(a: IpNet, b: IpNet) -> Option<IpNet> {
    if a.contains(&b) {
        Some(b)
    } else if b.contains(&a) {
        Some(a)
    } else {
        None
    }
}

/// `selected` narrowed to `subnets`, or all of it when the gateway named none.
fn narrowed(selected: &[IpNet], subnets: &[IpNet]) -> Vec<IpNet> {
    if subnets.is_empty() {
        return selected.to_vec();
    }
    let mut routes = Vec::new();
    for subnet in subnets {
        for net in selected.iter().filter_map(|s| intersect(*s, *subnet)) {
            if !routes.contains(&net) {
                routes.push(net);
            }
        }
    }
    routes
}

/// Interface configuration from the gateway's assignment, and warnings for the user.
///
/// Routes are the traffic selectors, narrowed to the configuration reply's subnets of the
/// same family when it names any: a subnet outside every selector is dropped, since ESP
/// could not carry it. A DNS server outside the routes but inside a selector gets a host
/// route; one outside every selector is dropped with a warning. IPv4 networks are
/// required; without an IPv6 address and network the tunnel carries only IPv4, with a
/// warning when `asked_ipv6`.
pub(crate) fn tunnel_config(
    tunnel: &TunnelParams,
    mtu: u16,
    asked_ipv6: bool,
) -> Result<(TunnelConfig, Vec<String>), VpnError> {
    let (mut selected, selected6): (Vec<IpNet>, Vec<IpNet>) = tunnel
        .routes
        .iter()
        .flat_map(selector_networks)
        .partition(|net| net.addr().is_ipv4());
    let subnets: Vec<IpNet> = tunnel.subnets.iter().copied().map(IpNet::V4).collect();
    // One IPv6 range can split into hundreds of networks: without duplicates and overlaps
    // a gateway cannot multiply the work by repeating itself.
    let selected6 = IpNet::aggregate(&selected6);
    let subnets6: Vec<IpNet> = tunnel.subnets6.iter().copied().map(IpNet::V6).collect();
    let subnets6 = IpNet::aggregate(&subnets6);
    let mut routes = narrowed(&selected, &subnets);
    if routes.is_empty() {
        return Err(VpnError::Rejected(if subnets.is_empty() {
            "gateway traffic selectors contain no IPv4 network".into()
        } else {
            "gateway subnets lie outside its traffic selectors".into()
        }));
    }
    let mut addresses = vec![IpNet::from(IpAddr::V4(tunnel.address))];
    let mut warnings = Vec::new();
    let routes6 = narrowed(&selected6, &subnets6);
    let address6 = tunnel.address6.filter(|_| !routes6.is_empty());
    if let Some(address) = address6 {
        addresses.push(IpNet::from(IpAddr::V6(address)));
        selected.extend(selected6);
        routes.extend(routes6);
    } else if asked_ipv6 {
        warnings.push(
            "the gateway gave no IPv6 address or no IPv6 network; the tunnel carries only IPv4"
                .into(),
        );
    }
    let mut dns = Vec::new();
    for server in &tunnel.dns {
        if server.is_ipv6() && address6.is_none() {
            continue;
        }
        if matches!(server, IpAddr::V6(ip) if !is_tunnel_unicast_v6(*ip)) {
            warnings.push(format!(
                "DNS server {server} is no address inside a tunnel and is not used"
            ));
            continue;
        }
        if routes.iter().any(|r| r.contains(server)) {
            dns.push(*server);
        } else if selected.iter().any(|s| s.contains(server)) {
            routes.push(IpNet::from(*server));
            dns.push(*server);
        } else {
            warnings.push(format!(
                "DNS server {server} lies outside the tunnel's traffic selectors and is not used"
            ));
        }
    }
    let config = TunnelConfig {
        addresses,
        dns,
        mtu,
        routes,
    };
    config.validate()?;
    Ok((config, warnings))
}

/// The prompted credentials of one connect attempt, asked for before the IKE SA exists,
/// so the wait opens nothing on the gateway: the password first, then the one-time code.
pub(crate) async fn interactive(
    config: &IpsecConfig,
    ctx: &EngineContext,
) -> Result<Interactive, VpnError> {
    let password = match config.eap_password {
        Some(_) => None,
        None if !config.uses_password() => None,
        None => {
            let label = format!("IPsec password for {}", config.eap_identity);
            let answer = ctx.prompt(PromptRequest::Secret { label }).await?;
            if answer.expose_secret().is_empty() {
                // Terminal: the same answer would fail every retry.
                return Err(VpnError::Rejected("entered password is empty".into()));
            }
            Some(answer)
        }
    };
    let otp = match config.otp {
        OtpMode::Append => Some(
            ctx.prompt(PromptRequest::Otp {
                message: "One-time code for the VPN".into(),
            })
            .await?,
        ),
        OtpMode::None => None,
    };
    Ok(Interactive {
        password,
        otp,
        events: Some(ctx.events.clone()),
        legacy: Some(ctx.legacy.clone()),
    })
}

/// Resolves the gateway and opens the IKE socket to it by `deadline`, naming the address
/// in use once per attempt, before the first datagram.
pub(crate) async fn reach(
    config: &IpsecConfig,
    ctx: &EngineContext,
    deadline: ConnectDeadline,
) -> Result<(SocketAddr, Exchanger), VpnError> {
    let gateway = tokio::select! {
        biased;
        _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
        r = resolve(&config.gateway, deadline.instant()) => r?,
    };
    let _ = ctx
        .events
        .try_send(SessionEvent::RemoteSelected { remote: gateway });
    if config.psk.as_ref().is_some_and(|k| k.is_short()) {
        let _ = ctx
            .events
            .try_send(SessionEvent::Warning(SHORT_PSK_WARNING.into()));
    }
    let ex = tokio::select! {
        biased;
        _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
        r = Exchanger::connect(gateway, deadline) => r?,
    };
    Ok((gateway, ex))
}

#[async_trait::async_trait]
impl VpnEngine for IpsecEngine {
    fn capabilities(&self) -> Capabilities {
        Self::static_capabilities()
    }

    /// Runs `IKE_SA_INIT` and `IKE_AUTH` (EAP-MSCHAPv2) over UDP port 4500, then starts the
    /// tunnel driver. Fails with its own error `CONNECT_MARGIN` before `ctx.deadline`;
    /// gateway and policy refusals are [`VpnError::Rejected`].
    async fn connect(&self, ctx: EngineContext) -> vpn_core::Result<EstablishedTunnel> {
        let started = Instant::now();
        let interactive = interactive(&self.config, &ctx).await?;
        let deadline = ctx.deadline.with_margin(CONNECT_MARGIN);
        let (gateway, ex) = reach(&self.config, &ctx, deadline).await?;
        let ike: IkeSa = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            r = establish_with(
                &self.config,
                &ex,
                gateway,
                rustls_pki_types::UnixTime::now,
                interactive,
            ) => r?,
        };
        let mut ike = ike;
        let ready =
            tunnel_config(&ike.tunnel, self.config.mtu, self.config.ipv6).and_then(|config| {
                let esp = EspSa::new(&ike.child)
                    .map_err(|e| VpnError::Engine(format!("esp keys: {e}")))?;
                Ok((config, esp))
            });
        let ((config, warnings), esp) = match ready {
            Ok(r) => r,
            Err(e) => {
                // The gateway holds an established IKE SA and lease for us.
                driver::send_delete(
                    &ex,
                    ike.spi_i,
                    ike.spi_r,
                    &mut ike.crypto,
                    &mut ike.next_request_id,
                );
                return Err(e);
            }
        };
        tracing::debug!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            attempts = ike.stats.attempts,
            cookies = ike.stats.cookies,
            ke_retry_group = ?ike.stats.ke_retry_group,
            "ikev2 handshake completed"
        );
        let _ = ctx.events.try_send(SessionEvent::HandshakeCompleted);
        for warning in warnings {
            let _ = ctx.events.try_send(SessionEvent::Warning(warning));
        }
        let (packets, engine_packets) = packet_channel(ctx.packet_capacity);
        debug_assert!(usize::from(config.mtu) + ESP_OVERHEAD < BUF_SIZE);
        let local = config.addresses.iter().map(IpNet::addr).collect();
        let driver = tokio::spawn(driver::run(DriverParams {
            exchanger: ex,
            ike,
            esp,
            packets: engine_packets,
            routes: config.routes.clone(),
            local,
            mtu: usize::from(config.mtu),
            dpd_interval: self.config.dpd_interval,
            lifetimes: self.lifetimes,
            events: ctx.events.clone(),
            cancel: ctx.cancel.clone(),
        }));
        Ok(EstablishedTunnel {
            config,
            packets,
            driver,
        })
    }
}

#[cfg(test)]
mod tests;

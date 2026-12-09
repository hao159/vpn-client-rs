//! [`vpn_core::VpnEngine`] implementation for IKEv2/IPsec with UDP-encapsulated ESP.

use std::net::IpAddr;
use std::time::Duration;

use ipnet::{IpNet, Ipv4Net, Ipv4Subnets};
use tokio::time::Instant;
use vpn_core::{
    Capabilities, EngineContext, EstablishedTunnel, OperatingMode, ProtocolKind, SessionEvent,
    TunnelConfig, VpnEngine, VpnError, packet_channel,
};

use crate::config::IpsecConfig;
use crate::driver::{self, BUF_SIZE, DriverParams};
use crate::esp::{ESP_OVERHEAD, EspSa};
use crate::exchange::Exchanger;
use crate::handshake::{IkeSa, TunnelParams, establish};
use crate::wire::TrafficSelector;

/// The engine gives up this long before the session's connect timeout, so its own typed
/// error wins over the outer timeout that drops the future.
pub(crate) const CONNECT_MARGIN: Duration = Duration::from_secs(1);

/// Userspace IKEv2/IPsec client engine for one gateway (experimental).
pub struct IpsecEngine {
    config: IpsecConfig,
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
        Ok(Self { config })
    }

    /// Capabilities of every IPsec engine; needs no instance.
    pub fn static_capabilities() -> Capabilities {
        Capabilities {
            protocol: ProtocolKind::Ipsec,
            modes: vec![OperatingMode::Userspace],
            ipv4: true,
            ipv6: false,
            interactive_auth: false,
        }
    }
}

/// The IPv4 networks a traffic selector range covers, as few CIDRs as possible.
fn selector_networks(ts: &TrafficSelector) -> Vec<IpNet> {
    match (ts.start, ts.end) {
        (IpAddr::V4(start), IpAddr::V4(end)) if start <= end => {
            Ipv4Subnets::new(start, end, 0).map(IpNet::V4).collect()
        }
        _ => Vec::new(),
    }
}

/// Interface configuration from the gateway's assignment.
pub(crate) fn tunnel_config(tunnel: &TunnelParams, mtu: u16) -> Result<TunnelConfig, VpnError> {
    let routes: Vec<IpNet> = tunnel.routes.iter().flat_map(selector_networks).collect();
    if routes.is_empty() {
        return Err(VpnError::Rejected(
            "gateway traffic selectors contain no IPv4 network".into(),
        ));
    }
    let config = TunnelConfig {
        addresses: vec![IpNet::V4(
            Ipv4Net::new(tunnel.address, 32).expect("prefix 32 is valid"),
        )],
        dns: tunnel.dns.clone(),
        mtu,
        routes,
    };
    config.validate()?;
    Ok(config)
}

#[async_trait::async_trait]
impl VpnEngine for IpsecEngine {
    fn capabilities(&self) -> Capabilities {
        Self::static_capabilities()
    }

    /// Runs `IKE_SA_INIT` and `IKE_AUTH` (EAP-MSCHAPv2) over UDP port 4500, then starts the
    /// tunnel driver. Fails with its own error [`CONNECT_MARGIN`] before
    /// `ctx.connect_timeout`; gateway and policy refusals are [`VpnError::Rejected`].
    async fn connect(&self, ctx: EngineContext) -> vpn_core::Result<EstablishedTunnel> {
        let started = Instant::now();
        let deadline = started + ctx.connect_timeout.saturating_sub(CONNECT_MARGIN);
        let ex = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            r = Exchanger::connect(self.config.gateway, deadline) => r?,
        };
        let ike: IkeSa = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            r = establish(&self.config, &ex, rustls_pki_types::UnixTime::now) => r?,
        };
        let mut ike = ike;
        let ready = tunnel_config(&ike.tunnel, self.config.mtu).and_then(|config| {
            let esp =
                EspSa::new(&ike.child).map_err(|e| VpnError::Engine(format!("esp keys: {e}")))?;
            Ok((config, esp))
        });
        let (config, esp) = match ready {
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
        let (packets, engine_packets) = packet_channel(ctx.packet_capacity);
        debug_assert!(usize::from(config.mtu) + ESP_OVERHEAD < BUF_SIZE);
        let local = IpAddr::V4(ike.tunnel.address);
        let driver = tokio::spawn(driver::run(DriverParams {
            exchanger: ex,
            ike,
            esp,
            packets: engine_packets,
            routes: config.routes.clone(),
            local,
            mtu: usize::from(config.mtu),
            dpd_interval: self.config.dpd_interval,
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

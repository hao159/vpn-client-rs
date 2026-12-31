//! [`vpn_core::VpnEngine`] for L2TP/IPsec (experimental): a transport-mode SA pair, agreed
//! with IKEv2 or, as a legacy opt-in, IKEv1, for UDP between our local port and the gateway's port 1701 (RFC 3193), and over it one
//! L2TP tunnel and call carrying PPP with EAP-TLS and IPCP.
//!
//! Each connect attempt runs IKE_SA_INIT and IKE_AUTH with the IPsec section's gateway
//! certificate and EAP credentials, starts the driver on the transport child, and then
//! the L2TP/PPP session over the driver's packet channel. The PPP layer authenticates
//! separately, with its own EAP-TLS identities, or with MS-CHAPv2 when the connection's
//! policy allows that legacy mechanism; neither layer stands in for the other.
//! The tunnel is published once IPCP completes.
//!
//! Errors of a connect attempt: PPP authentication and other refusals are
//! [`VpnError::Rejected`] and are never retried; a peer that stops answering during L2TP
//! setup is a [`VpnError::Handshake`], and a PPP negotiation that does not converge a
//! [`VpnError::Timeout`], both retried under the session's policy. Once established, a
//! lost transport, a lost L2TP peer or a PPP link the peer terminates ends the tunnel
//! with [`VpnError::TunnelLost`], which a managed session rebinds.

use std::fmt;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::num::NonZeroU16;
use std::sync::Mutex;
use std::time::Duration;

use ipnet::{IpNet, Ipv4Net};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use vpn_core::{
    Capabilities, EngineContext, EnginePackets, EstablishedTunnel, LegacyMechanism, LegacyReporter,
    OperatingMode, ProtocolKind, SessionEvent, VpnEngine, VpnError, packet_channel,
};
use vpn_l2tp::{Ids, PeerFactory, PppAuth};

use crate::config::IpsecConfig;
use crate::driver::{self, BUF_SIZE, ChildKind, DriverParams, Lifetimes};
use crate::engine::{CONNECT_MARGIN, interactive, reach};
use crate::esp::{ESP_OVERHEAD, EspSa};
use crate::exchange::Exchanger;
use crate::handshake::{ChildRequest, IkeSa, Interactive, establish_child};
use crate::ikev1;
use crate::l2tp_session::{self, DRIVER_MTU, L2TP_EAP_POLICY, SessionConfig, SessionContext};
use crate::wire::TrafficSelector;

/// The L2TP port of the gateway, and our default local one (RFC 2661 §8.1).
const L2TP_PORT: u16 = 1701;
/// How long the driver may take to delete the IKE SA once the session has returned.
const DRIVER_STOP: Duration = Duration::from_secs(5);

/// The IKE version that protects L2TP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IkeVersion {
    /// IKEv2 (RFC 7296).
    #[default]
    V2,
    /// IKEv1 main mode with a pre-shared key, for gateways without an IKEv2 L2TP server.
    /// Needs [`LegacyMechanism::IkeV1`] and [`LegacyMechanism::IkePresharedKey`] in the
    /// connection's policy. The client never falls back to it from IKEv2.
    V1,
}

/// Settings of one L2TP/IPsec connection.
///
/// Start from [`L2tpConfig::new`] and set the other fields; later versions may add some.
#[non_exhaustive]
pub struct L2tpConfig {
    /// The IKEv2 gateway and its EAP-MSCHAPv2 credentials, as for [`crate::IpsecEngine`].
    /// Its `mtu` is not used: the transport child is sized for the L2TP tunnel. Its
    /// `security` policy covers the whole connection, PPP included.
    pub ipsec: IpsecConfig,
    /// The IKE version; IKEv2 by default. With [`IkeVersion::V1`], `ipsec.psk` is required
    /// and `ipsec.gateway` must accept main mode on UDP port 4500 from the first message.
    pub ike_version: IkeVersion,
    /// The PPP EAP-TLS identities (the authentication server's name and CA, our
    /// certificate chain and key), or MS-CHAPv2 credentials, which need
    /// [`LegacyMechanism::PppMschapv2`] in `ipsec.security`.
    pub ppp: PppAuth,
    /// IPv4 networks routed through the tunnel: 1 to 64 canonical networks, none of them
    /// a default route. IPCP assigns an address and DNS, never routes.
    pub routes: Vec<Ipv4Net>,
    /// Our UDP port for L2TP, by default 1701; never 0.
    pub local_port: u16,
}

impl L2tpConfig {
    /// A configuration for IKEv2 with the default local port.
    pub fn new(ipsec: IpsecConfig, ppp: impl Into<PppAuth>, routes: Vec<Ipv4Net>) -> Self {
        Self {
            ipsec,
            ike_version: IkeVersion::V2,
            ppp: ppp.into(),
            routes,
            local_port: L2TP_PORT,
        }
    }

    /// Checks every field; fails on anything unusable.
    pub fn validate(&self) -> Result<(), VpnError> {
        self.ipsec.validate_for(
            &[
                LegacyMechanism::IkeRsaSha1Auth,
                LegacyMechanism::IkePresharedKey,
                LegacyMechanism::IkeV1,
                LegacyMechanism::PppMschapv2,
            ],
            "an L2TP/IPsec tunnel",
        )?;
        if self.ipsec.ipv6 {
            return Err(VpnError::Config(
                "ipv6 applies to an IKEv2 tunnel only: L2TP carries IPv4".into(),
            ));
        }
        if self.ike_version == IkeVersion::V1 {
            self.ipsec
                .security
                .require(LegacyMechanism::IkeV1, "IKEv1")?;
            if self.ipsec.psk.is_none() {
                return Err(VpnError::Config(
                    "IKEv1 authenticates with a pre-shared key only: set psk".into(),
                ));
            }
        }
        if !(1..=64).contains(&self.routes.len())
            || self
                .routes
                .iter()
                .any(|r| *r != r.trunc() || r.prefix_len() == 0)
            || Ipv4Net::aggregate(&self.routes)
                .iter()
                .any(|r| r.prefix_len() == 0)
        {
            return Err(VpnError::Config(
                "L2TP requires 1–64 explicit IPv4 split networks".into(),
            ));
        }
        if self.local_port == 0 {
            return Err(VpnError::Config("L2TP local_port must not be 0".into()));
        }
        match self.ppp.clone() {
            PppAuth::EapTls(auth) => PeerFactory::with_policy(auth, L2TP_EAP_POLICY)
                .map(drop)
                .map_err(|e| {
                    VpnError::Config(format!("invalid L2TP PPP EAP-TLS configuration: {e}"))
                }),
            PppAuth::Mschapv2(_) => self
                .ipsec
                .security
                .require(LegacyMechanism::PppMschapv2, "PPP MS-CHAPv2"),
        }
    }
}

impl fmt::Debug for L2tpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("L2tpConfig");
        out.field("ipsec", &self.ipsec)
            .field("ike_version", &self.ike_version);
        match &self.ppp {
            PppAuth::EapTls(auth) => out
                .field("ppp_identity", &auth.identity)
                .field("ppp_server_name", &auth.server.name)
                .field("ppp_certificates", &auth.chain.len())
                .field("ppp_private_key", &"<redacted>"),
            PppAuth::Mschapv2(credentials) => out.field("ppp_mschapv2", credentials),
        };
        out.field("routes", &self.routes)
            .field("local_port", &self.local_port)
            .finish()
    }
}

/// Userspace L2TP/IPsec client engine for one gateway (experimental).
///
/// [`Self::new`] is single-use, like the other certificate-based engines: a second
/// attempt fails with [`VpnError::Rejected`]. [`Self::new_rebinding`] authenticates
/// afresh on every attempt of a managed session.
pub struct L2tpEngine {
    pending: Mutex<Option<L2tpConfig>>,
    reusable: Option<Box<L2tpConfig>>,
    lifetimes: Lifetimes,
}

impl fmt::Debug for L2tpEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("L2tpEngine")
            .field("rebinding", &self.reusable.is_some())
            .finish_non_exhaustive()
    }
}

impl L2tpEngine {
    /// Validates `config` for one connect attempt.
    pub fn new(config: L2tpConfig) -> Result<Self, VpnError> {
        Self::checked(&config)?;
        Ok(Self {
            pending: Mutex::new(Some(config)),
            reusable: None,
            lifetimes: Lifetimes::default(),
        })
    }

    /// Validates `config` for every attempt of a managed session. No IKE, L2TP, PPP or
    /// TLS state is reused between attempts.
    pub fn new_rebinding(config: L2tpConfig) -> Result<Self, VpnError> {
        Self::checked(&config)?;
        Ok(Self {
            pending: Mutex::new(None),
            reusable: Some(Box::new(config)),
            lifetimes: Lifetimes::default(),
        })
    }

    /// Replaces the SAs after these times instead of the fixed production ones, so a live
    /// test sees several rekeys. The IKEv1 driver never goes below a minute.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_lifetimes(mut self, child: Duration, ike: Duration) -> Self {
        self.lifetimes = Lifetimes::fixed(child, ike);
        self
    }

    fn checked(config: &L2tpConfig) -> Result<(), VpnError> {
        // The driver's buffers must hold the largest payload the session sends, sealed.
        const { assert!(DRIVER_MTU + ESP_OVERHEAD < BUF_SIZE) };
        config.validate()
    }

    /// Capabilities of every L2TP engine; needs no instance.
    pub fn static_capabilities() -> Capabilities {
        Capabilities {
            protocol: ProtocolKind::L2tp,
            modes: vec![OperatingMode::Userspace],
            ipv4: true,
            ipv6: false,
            interactive_auth: true,
        }
    }

    /// The configuration of this attempt: the shared one of a rebinding engine, or the
    /// single-use one, taken here.
    fn config<'a>(&'a self, once: &'a mut Option<L2tpConfig>) -> Result<&'a L2tpConfig, VpnError> {
        if self.reusable.is_none() {
            *once = self
                .pending
                .lock()
                .map_err(|_| VpnError::Rejected("L2TP unavailable".into()))?
                .take();
        }
        self.reusable
            .as_deref()
            .or(once.as_ref())
            .ok_or_else(|| VpnError::Rejected("L2TP requires a fresh configuration".into()))
    }
}

/// The single UDP endpoint of a transport-mode selector.
fn endpoint(ts: &TrafficSelector) -> Option<SocketAddrV4> {
    match (ts.start, ts.end) {
        (IpAddr::V4(start), IpAddr::V4(end))
            if start == end && ts.start_port == ts.end_port && ts.ip_protocol == 17 =>
        {
            Some(SocketAddrV4::new(start, ts.start_port))
        }
        _ => None,
    }
}

/// Our endpoint and the gateway's in the negotiated transport selectors.
fn endpoints(ike: &IkeSa) -> Result<(SocketAddrV4, SocketAddrV4), VpnError> {
    match (
        ike.tunnel.local_selectors.as_slice(),
        ike.tunnel.routes.as_slice(),
    ) {
        ([local], [remote]) => endpoint(local).zip(endpoint(remote)),
        _ => None,
    }
    .ok_or_else(|| VpnError::Engine("L2TP transport selectors are not one UDP flow".into()))
}

/// Random nonzero L2TP tunnel and session ids for one attempt.
fn fresh_ids() -> Result<Ids, VpnError> {
    let id = || loop {
        let mut bytes = [0; 2];
        getrandom::fill(&mut bytes)
            .map_err(|_| VpnError::Engine("system random generator".into()))?;
        if let Some(id) = NonZeroU16::new(u16::from_be_bytes(bytes)) {
            return Ok::<_, VpnError>(id);
        }
    };
    Ok(Ids {
        tunnel: id()?,
        session: id()?,
    })
}

/// A setup failure of the session, as a connect error: a tunnel that was never up is not
/// lost, so a peer that stopped answering is a handshake failure.
fn setup_failure(e: VpnError) -> VpnError {
    match e {
        VpnError::TunnelLost(why) => VpnError::Handshake(format!("L2TP setup: {why}")),
        other => other,
    }
}

fn joined(result: Result<vpn_core::Result<()>, tokio::task::JoinError>) -> vpn_core::Result<()> {
    result.unwrap_or_else(|_| Err(VpnError::Engine("L2TP task panicked".into())))
}

/// Runs the session to its end, then lets the driver delete the IKE SA. The session
/// returning drops its side of the driver channel, which is what stops the driver.
/// The driver's own error wins when it stopped first: the session then only saw the
/// transport go away.
async fn supervise(
    session: impl Future<Output = vpn_core::Result<()>>,
    mut driver: JoinHandle<vpn_core::Result<()>>,
    driver_cancel: CancellationToken,
) -> vpn_core::Result<()> {
    // Aborting this task must not leave the driver running.
    let _stop = driver_cancel.clone().drop_guard();
    tokio::pin!(session);
    let (result, driver_result) = tokio::select! {
        r = &mut session => (r, None),
        d = &mut driver => (session.await, Some(joined(d))),
    };
    let driver_result = match driver_result {
        Some(d) => d,
        None => match tokio::time::timeout(DRIVER_STOP, &mut driver).await {
            Ok(d) => joined(d),
            Err(_) => {
                tracing::debug!("L2TP driver did not stop in time; cancelling it");
                driver_cancel.cancel();
                joined(driver.await)
            }
        },
    };
    match (result, driver_result) {
        (Err(VpnError::TunnelLost(_)), Err(driver)) => Err(driver),
        (result, _) => result,
    }
}

/// The socket and channels the IPsec driver of either IKE version takes over.
struct Transport {
    ex: Exchanger,
    packets: EnginePackets,
    events: mpsc::Sender<SessionEvent>,
    cancel: CancellationToken,
}

/// The running IPsec driver.
type Secured = JoinHandle<vpn_core::Result<()>>;

/// IKEv1 main mode and quick mode, then their driver.
async fn secure_v1(
    ipsec: &IpsecConfig,
    transport: Transport,
    local_port: NonZeroU16,
    lifetimes: ikev1::Lifetimes,
    legacy: &LegacyReporter,
) -> Result<Secured, VpnError> {
    let established =
        ikev1::establish(ipsec, &transport.ex, local_port.get(), lifetimes, legacy).await?;
    tracing::debug!("ikev1 handshake for the L2TP transport SA completed");
    let driver = tokio::spawn(ikev1::driver::run(
        established,
        ikev1::driver::Params {
            exchanger: transport.ex,
            packets: transport.packets,
            mtu: DRIVER_MTU,
            dpd_interval: ipsec.dpd_interval,
            events: transport.events,
            cancel: transport.cancel,
        },
    ));
    Ok(driver)
}

impl L2tpEngine {
    /// IKE_SA_INIT and IKE_AUTH for the transport-mode child, then its driver.
    async fn secure_v2(
        &self,
        ipsec: &IpsecConfig,
        transport: Transport,
        gateway: SocketAddr,
        interactive: Interactive,
        local_port: NonZeroU16,
    ) -> Result<Secured, VpnError> {
        let mut ike: IkeSa = establish_child(
            ipsec,
            &transport.ex,
            gateway,
            rustls_pki_types::UnixTime::now,
            interactive,
            ChildRequest::Transport { local_port },
        )
        .await?;
        let ready = endpoints(&ike).and_then(|flow| {
            let esp =
                EspSa::new(&ike.child).map_err(|e| VpnError::Engine(format!("esp keys: {e}")))?;
            Ok((flow, esp))
        });
        let ((local, remote), esp) = match ready {
            Ok(r) => r,
            Err(e) => {
                // The gateway holds an established IKE SA for us.
                driver::send_delete(
                    &transport.ex,
                    ike.spi_i,
                    ike.spi_r,
                    &mut ike.crypto,
                    &mut ike.next_request_id,
                );
                return Err(e);
            }
        };
        tracing::debug!(
            attempts = ike.stats.attempts,
            "ikev2 handshake for the L2TP transport child completed"
        );
        let nat = ike.nat;
        let driver = tokio::spawn(driver::run_with_kind(
            DriverParams {
                exchanger: transport.ex,
                ike,
                esp,
                packets: transport.packets,
                routes: vec![IpNet::from(IpAddr::V4(*remote.ip()))],
                local: vec![IpAddr::V4(*local.ip())],
                mtu: DRIVER_MTU,
                dpd_interval: ipsec.dpd_interval,
                lifetimes: self.lifetimes,
                events: transport.events,
                cancel: transport.cancel,
            },
            ChildKind::Transport { local, remote, nat },
        ));
        Ok(driver)
    }
}

#[async_trait::async_trait]
impl VpnEngine for L2tpEngine {
    fn capabilities(&self) -> Capabilities {
        Self::static_capabilities()
    }

    /// The IKE handshake for a transport-mode SA pair, then the L2TP tunnel and call, LCP, EAP-TLS and IPCP. Fails with its own error `CONNECT_MARGIN` before
    /// `ctx.deadline`.
    async fn connect(&self, ctx: EngineContext) -> vpn_core::Result<EstablishedTunnel> {
        if ctx.packet_capacity == 0 {
            return Err(VpnError::Config("empty L2TP packet queue".into()));
        }
        let mut once = None;
        let config = self.config(&mut once)?;
        let local_port = NonZeroU16::new(config.local_port)
            .ok_or_else(|| VpnError::Config("L2TP local_port must not be 0".into()))?;
        let ipsec = &config.ipsec;
        let interactive = interactive(ipsec, &ctx).await?;
        let deadline = ctx.deadline.with_margin(CONNECT_MARGIN);
        let (gateway, ex) = reach(ipsec, &ctx, deadline.clone()).await?;
        let ids = fresh_ids()?;
        let (session_side, driver_side) = packet_channel(ctx.packet_capacity);
        let driver_cancel = CancellationToken::new();
        let transport = Transport {
            ex,
            packets: driver_side,
            events: ctx.events.clone(),
            // Its own token: on cancellation the session still needs the driver to carry
            // CDN and StopCCN, and stops it by returning.
            cancel: driver_cancel.clone(),
        };
        let secured = async {
            match config.ike_version {
                IkeVersion::V2 => {
                    self.secure_v2(ipsec, transport, gateway, interactive, local_port)
                        .await
                }
                IkeVersion::V1 => {
                    let longest = ikev1::Lifetimes::default();
                    let lifetimes = ikev1::Lifetimes {
                        isakmp: self.lifetimes.ike.min(longest.isakmp),
                        esp: self.lifetimes.child.min(longest.esp),
                    };
                    secure_v1(ipsec, transport, local_port, lifetimes, &ctx.legacy).await
                }
            }
        };
        let driver = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            r = secured => r?,
        };
        let (packets, netstack) = packet_channel(ctx.packet_capacity);
        let session_cancel = ctx.cancel.child_token();
        let (established, published) = oneshot::channel();
        let session = l2tp_session::run(
            session_side,
            netstack,
            SessionConfig {
                ids,
                // Each attempt starts its own peer; no TLS state is shared between attempts.
                auth: config.ppp.clone(),
                routes: config.routes.iter().copied().map(IpNet::V4).collect(),
            },
            SessionContext {
                cancel: session_cancel.clone(),
                established,
                legacy: ctx.legacy.clone(),
            },
        );
        let mut task = tokio::spawn(supervise(session, driver, driver_cancel));
        // Dropping this future before the tunnel is up tears the attempt down.
        let abandon = session_cancel.clone().drop_guard();
        let tunnel = tokio::select! {
            biased;
            published = published => match published {
                Ok(tunnel) => tunnel,
                // The session ended before IPCP completed: its error is the reason.
                Err(_) => {
                    let result = joined((&mut task).await);
                    return Err(setup_failure(result.err().unwrap_or_else(|| {
                        VpnError::Engine("L2TP session ended before IPCP completed".into())
                    })));
                }
            },
            _ = tokio::time::sleep_until(deadline.instant()) => {
                session_cancel.cancel();
                let _ = (&mut task).await;
                return Err(VpnError::Timeout {
                    operation: "L2TP connect",
                    after: deadline.timeout(),
                });
            }
        };
        abandon.disarm();
        let _ = ctx.events.try_send(SessionEvent::HandshakeCompleted);
        Ok(EstablishedTunnel {
            config: tunnel,
            packets,
            driver: task,
        })
    }
}

#[cfg(test)]
mod tests;

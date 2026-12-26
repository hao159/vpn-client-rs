//! Session factory and the protocol-specific connect configuration.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::mpsc;
use vpn_core::{SessionEvent, SessionId, SessionOptions, TunnelSession, VpnEngine};
use vpn_netstack::{NetStack, NetStackConfig};

use crate::Error;
use crate::session::{Session, SessionSlot};

/// A bounded, single-use session in the offline L2TP interoperability guest.
/// Explicit shutdown checks both protected StopCCN and IKE DELETE acknowledgements.
#[cfg(feature = "l2tp-lab")]
pub struct L2tpLabSession {
    session: Session,
    control: vpn_ipsec::L2tpLabControl,
}

#[cfg(feature = "l2tp-lab")]
impl L2tpLabSession {
    /// The same userspace networking API used by ordinary VPN sessions.
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// Rotate the guest transport CHILD_SA once, retaining the same IPCP
    /// endpoints. Requires PFS and acknowledged deletion of the old child.
    pub async fn rekey_child(&self) -> Result<(), Error> {
        Ok(self.control.rekey_child().await?)
    }

    /// Retire userspace sockets and require both remote shutdown acknowledgements.
    pub async fn disconnect(self) -> Result<(), Error> {
        self.session.disconnect().await?;
        self.control.shutdown_acknowledged().await?;
        Ok(())
    }
}

#[cfg(feature = "l2tp-lab")]
impl VpnClient {
    /// Open a protected L2TP session **only** in the project's isolated Linux
    /// guest, with its disposable identities and pinned peer. Not a general
    /// L2TP profile: IPv4 host pair only, 30 seconds, no resume or fallback.
    #[doc(hidden)]
    pub async fn connect_l2tp_lab(
        &self,
        config: crate::IpsecConfig,
        ppp: crate::L2tpLabAuth,
        mut options: ConnectOptions,
    ) -> Result<L2tpLabSession, Error> {
        let (engine, control) = vpn_ipsec::L2tpLabEngine::new(config, ppp);
        options.session.reconnect.max_attempts = 1;
        let session = self
            .connect_engine_inner(Arc::new(engine), options, None)
            .await?;
        Ok(L2tpLabSession { session, control })
    }
}

/// Live sessions of one [`VpnClient`], shared with each [`Session`] so it can remove itself.
pub(crate) type Registry = Arc<Mutex<BTreeMap<SessionId, SessionSummary>>>;

/// Registry entry of a live session.
pub(crate) struct SessionSummary {
    id: SessionId,
}

/// Locks the registry; a poisoned lock still holds a consistent map.
pub(crate) fn lock(registry: &Registry) -> MutexGuard<'_, BTreeMap<SessionId, SessionSummary>> {
    registry.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Protocol and credentials of one connection. `Debug` never prints key material.
#[non_exhaustive]
pub enum ConnectConfig {
    /// A userspace WireGuard tunnel.
    #[cfg(feature = "wireguard")]
    WireGuard(vpn_wireguard::WireGuardConfig),
    /// An experimental userspace OpenVPN tunnel (UDP, certificate authentication).
    #[cfg(feature = "openvpn")]
    OpenVpn(vpn_openvpn::OpenVpnConfig),
    /// An experimental userspace IKEv2/IPsec tunnel (EAP-MSCHAPv2, UDP-encapsulated ESP).
    #[cfg(feature = "ipsec")]
    Ipsec(vpn_ipsec::IpsecConfig),
    /// An experimental userspace Fortinet SSL VPN tunnel (tunnel mode, PPP over TLS).
    #[cfg(feature = "fortissl")]
    FortiSsl(vpn_fortissl::FortiSslConfig),
    /// Experimental IPv4 or dual-stack CSTP over TLS, with a single-use cookie.
    #[cfg(feature = "anyconnect")]
    AnyConnect(vpn_anyconnect::AnyConnectConfig),
    /// Experimental SSTP with EAP-TLS and IPv4 split routes.
    #[cfg(feature = "sstp")]
    Sstp(vpn_sstp::SstpConfig),
    /// Experimental L2TP/IPsec: IKEv2 transport mode, PPP with EAP-TLS and IPv4 split
    /// routes.
    #[cfg(feature = "l2tp")]
    L2tp(vpn_ipsec::L2tpConfig),
    /// An in-process mock tunnel for tests.
    #[cfg(feature = "mock")]
    Mock(vpn_core::mock::MockEngine),
}

impl fmt::Debug for ConnectConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "wireguard")]
            ConnectConfig::WireGuard(c) => f
                .debug_struct("ConnectConfig::WireGuard")
                .field("addresses", &c.addresses)
                .field("endpoint", &c.peer.endpoint)
                .field("mtu", &c.mtu)
                .field("private_key", &"<redacted>")
                .field("preshared_key", &"<redacted>")
                .finish(),
            #[cfg(feature = "openvpn")]
            ConnectConfig::OpenVpn(c) => f
                .debug_struct("ConnectConfig::OpenVpn")
                .field("remotes", &c.remotes)
                .field("verify_x509_name", &c.verify_x509_name)
                .field("mtu", &c.mtu)
                .field("client_cert", &c.client_cert.as_ref().map(|_| "<redacted>"))
                .field(
                    "username",
                    &c.user_auth.as_ref().map(|a| a.username.as_str()),
                )
                .field(
                    "password",
                    &c.user_auth.as_ref().map(|a| {
                        if a.password.is_some() {
                            "<redacted>"
                        } else {
                            "<prompt>"
                        }
                    }),
                )
                .finish(),
            #[cfg(feature = "ipsec")]
            ConnectConfig::Ipsec(c) => f
                .debug_struct("ConnectConfig::Ipsec")
                .field("gateway", &c.gateway)
                .field("gateway_id", &c.gateway_id)
                .field("eap_identity", &c.eap_identity)
                .field("mtu", &c.mtu)
                .field("dpd_interval", &c.dpd_interval)
                .field(
                    "eap_password",
                    &if c.eap_password.is_some() {
                        "<redacted>"
                    } else if c.eap_tls.is_some() || c.psk.is_some() {
                        "<unused>"
                    } else {
                        "<prompt>"
                    },
                )
                // Their own Debug redacts the key.
                .field("eap_tls", &c.eap_tls)
                .field("psk", &c.psk)
                .finish(),
            #[cfg(feature = "fortissl")]
            ConnectConfig::FortiSsl(c) => f
                .debug_struct("ConnectConfig::FortiSsl")
                .field("gateway", &c.gateway)
                .field("server_name", &c.server_name)
                .field("realm", &c.realm)
                // `Auth`'s own Debug redacts every secret.
                .field("auth", &c.auth)
                .field("client_certificate", &c.client_certificate.is_some())
                .field("mru", &c.mru)
                .finish(),
            #[cfg(feature = "anyconnect")]
            ConnectConfig::AnyConnect(_) => f.write_str("ConnectConfig::AnyConnect(<redacted>)"),
            #[cfg(feature = "sstp")]
            ConnectConfig::Sstp(_) => f.write_str("ConnectConfig::Sstp(<redacted>)"),
            #[cfg(feature = "l2tp")]
            ConnectConfig::L2tp(_) => f.write_str("ConnectConfig::L2tp(<redacted>)"),
            #[cfg(feature = "mock")]
            ConnectConfig::Mock(_) => f.write_str("ConnectConfig::Mock"),
        }
    }
}

impl ConnectConfig {
    /// True when connecting may prompt the user, so
    /// [`SessionOptions::prompter`](vpn_core::SessionOptions::prompter) must be set.
    pub fn needs_prompter(&self) -> bool {
        match *self {
            #[cfg(feature = "wireguard")]
            ConnectConfig::WireGuard(_) => false,
            #[cfg(feature = "openvpn")]
            ConnectConfig::OpenVpn(ref c) => c.needs_prompter(),
            #[cfg(feature = "ipsec")]
            ConnectConfig::Ipsec(ref c) => c.needs_prompter(),
            #[cfg(feature = "fortissl")]
            ConnectConfig::FortiSsl(ref c) => c.needs_prompter(),
            #[cfg(feature = "anyconnect")]
            ConnectConfig::AnyConnect(_) => false,
            #[cfg(feature = "sstp")]
            ConnectConfig::Sstp(_) => false,
            #[cfg(feature = "l2tp")]
            ConnectConfig::L2tp(ref c) => c.ipsec.needs_prompter(),
            #[cfg(feature = "mock")]
            ConnectConfig::Mock(ref engine) => engine.needs_prompter(),
        }
    }

    /// True when [`VpnClient::connect_rebinding`] accepts this configuration.
    /// CSTP requires a fresh-cookie provider; a single cookie is never replayed.
    pub fn supports_rebinding(&self) -> bool {
        match *self {
            #[cfg(feature = "wireguard")]
            ConnectConfig::WireGuard(_) => true,
            #[cfg(feature = "openvpn")]
            ConnectConfig::OpenVpn(_) => true,
            #[cfg(feature = "ipsec")]
            ConnectConfig::Ipsec(_) => true,
            #[cfg(feature = "fortissl")]
            ConnectConfig::FortiSsl(_) => false,
            #[cfg(feature = "anyconnect")]
            ConnectConfig::AnyConnect(ref c) => c.supports_rebinding(),
            #[cfg(feature = "sstp")]
            ConnectConfig::Sstp(_) => true,
            #[cfg(feature = "l2tp")]
            ConnectConfig::L2tp(_) => true,
            #[cfg(feature = "mock")]
            ConnectConfig::Mock(ref engine) => engine.rebinds(),
        }
    }
}

/// The engine [`VpnClient::connect_rebinding`] runs for `config`.
fn rebinding_engine(config: ConnectConfig) -> Result<Arc<dyn VpnEngine>, Error> {
    match config {
        #[cfg(feature = "wireguard")]
        ConnectConfig::WireGuard(c) => {
            Ok(Arc::new(vpn_wireguard::WireGuardEngine::new_rebinding(c)?))
        }
        // Both drivers already end a lost tunnel with `TunnelLost`; the engines need no
        // rebinding mode.
        #[cfg(feature = "openvpn")]
        ConnectConfig::OpenVpn(c) => Ok(Arc::new(vpn_openvpn::OpenVpnEngine::new(c)?)),
        #[cfg(feature = "ipsec")]
        ConnectConfig::Ipsec(c) => Ok(Arc::new(vpn_ipsec::IpsecEngine::new(c)?)),
        #[cfg(feature = "fortissl")]
        ConnectConfig::FortiSsl(_) => Err(rebinding_unsupported()),
        #[cfg(feature = "anyconnect")]
        ConnectConfig::AnyConnect(c) => Ok(Arc::new(
            vpn_anyconnect::AnyConnectEngine::new_rebinding(c)?,
        )),
        #[cfg(feature = "sstp")]
        ConnectConfig::Sstp(c) => Ok(Arc::new(vpn_sstp::SstpEngine::new_rebinding(c))),
        #[cfg(feature = "l2tp")]
        ConnectConfig::L2tp(c) => Ok(Arc::new(vpn_ipsec::L2tpEngine::new_rebinding(c)?)),
        #[cfg(feature = "mock")]
        ConnectConfig::Mock(engine) if engine.rebinds() => Ok(Arc::new(engine)),
        #[cfg(feature = "mock")]
        ConnectConfig::Mock(_) => Err(rebinding_unsupported()),
    }
}

#[cfg(any(feature = "fortissl", feature = "mock"))]
fn rebinding_unsupported() -> Error {
    Error::Vpn(vpn_core::VpnError::Unsupported(
        "this configuration does not support managed rebinding",
    ))
}

/// Refuses a configuration that needs a prompter when none is set, before any attempt.
fn check_prompter(config: &ConnectConfig, options: &ConnectOptions) -> Result<(), Error> {
    if config.needs_prompter() && options.session.prompter.is_none() {
        return Err(Error::Vpn(vpn_core::VpnError::Config(
            "this profile needs interactive authentication: set SessionOptions::prompter".into(),
        )));
    }
    Ok(())
}

/// Options for [`VpnClient::connect`] and [`VpnClient::connect_rebinding`].
#[derive(Debug, Clone, Default)]
pub struct ConnectOptions {
    /// Timeouts, retry policy, channel capacities and parent cancellation of the tunnel.
    pub session: SessionOptions,
}

/// Creates isolated sessions; each session has its own tunnel and network stack.
pub struct VpnClient {
    registry: Registry,
}

impl VpnClient {
    /// Creates a client with no sessions.
    pub fn new() -> Self {
        Self {
            registry: Registry::default(),
        }
    }

    /// Establishes a tunnel and starts a network stack on its addresses.
    ///
    /// Preserves default expiry behavior: WireGuard handles idle expiry and re-handshake
    /// inside the original driver without replacing the session stack.
    /// To act on login events before this call returns, use [`Self::connect_with_events`].
    pub async fn connect(
        &self,
        config: ConnectConfig,
        options: ConnectOptions,
    ) -> Result<Session, Error> {
        self.connect_inner(config, options, None).await
    }

    /// Like [`Self::connect`], but delivers events to the caller from the first
    /// connection attempt. Use this for [`SessionEvent::OpenBrowser`] or
    /// [`SessionEvent::PushPending`] while authentication is still in progress.
    ///
    /// Give each connection its own bounded channel and read it concurrently with
    /// this future. Its capacity replaces `options.session.event_capacity`. Events
    /// are best effort: a full or closed channel can lose notifications. Dropping
    /// the receiver does not cancel a login; cancel `options.session.cancel` to
    /// stop waiting. No browser is opened automatically.
    ///
    /// The same channel continues through disconnect; [`Session::take_events`]
    /// returns `None`. Pass the last sender here if the receiver should observe
    /// closure when the session and its driver exit or connection fails.
    pub async fn connect_with_events(
        &self,
        config: ConnectConfig,
        options: ConnectOptions,
        events: mpsc::Sender<SessionEvent>,
    ) -> Result<Session, Error> {
        self.connect_inner(config, options, Some(events)).await
    }

    async fn connect_inner(
        &self,
        config: ConnectConfig,
        options: ConnectOptions,
        events: Option<mpsc::Sender<SessionEvent>>,
    ) -> Result<Session, Error> {
        check_prompter(&config, &options)?;
        // Retain one-shot SSTP/CSTP/L2TP semantics outside connect_rebinding,
        // even if the caller provided credentials for managed recovery.
        #[cfg(any(feature = "anyconnect", feature = "sstp", feature = "l2tp"))]
        let options = {
            let mut options = options;
            #[cfg(feature = "sstp")]
            if matches!(&config, ConnectConfig::Sstp(_)) {
                options.session.reconnect.max_attempts = 1;
            }
            #[cfg(feature = "l2tp")]
            if matches!(&config, ConnectConfig::L2tp(_)) {
                options.session.reconnect.max_attempts = 1;
            }
            #[cfg(feature = "anyconnect")]
            if matches!(&config, ConnectConfig::AnyConnect(_)) {
                options.session.reconnect.max_attempts = 1;
            }
            options
        };
        let engine: Arc<dyn VpnEngine> = match config {
            #[cfg(feature = "wireguard")]
            ConnectConfig::WireGuard(c) => Arc::new(vpn_wireguard::WireGuardEngine::new(c)?),
            #[cfg(feature = "openvpn")]
            ConnectConfig::OpenVpn(c) => Arc::new(vpn_openvpn::OpenVpnEngine::new(c)?),
            #[cfg(feature = "ipsec")]
            ConnectConfig::Ipsec(c) => Arc::new(vpn_ipsec::IpsecEngine::new(c)?),
            // The engine cannot see the session's options, so it is told the shutdown
            // budget its disconnect (LCP Terminate, then logout) must fit in.
            #[cfg(feature = "fortissl")]
            ConnectConfig::FortiSsl(c) => Arc::new(
                vpn_fortissl::FortiSslEngine::new(c)?
                    .with_shutdown_timeout(options.session.shutdown_timeout),
            ),
            #[cfg(feature = "anyconnect")]
            ConnectConfig::AnyConnect(c) => Arc::new(vpn_anyconnect::AnyConnectEngine::new(c)),
            #[cfg(feature = "sstp")]
            ConnectConfig::Sstp(c) => Arc::new(vpn_sstp::SstpEngine::new(c)),
            #[cfg(feature = "l2tp")]
            ConnectConfig::L2tp(c) => Arc::new(vpn_ipsec::L2tpEngine::new(c)?),
            #[cfg(feature = "mock")]
            ConnectConfig::Mock(engine) => Arc::new(engine),
        };
        self.connect_engine_inner(engine, options, events).await
    }

    async fn connect_engine_inner(
        &self,
        engine: Arc<dyn VpnEngine>,
        options: ConnectOptions,
        events: Option<mpsc::Sender<SessionEvent>>,
    ) -> Result<Session, Error> {
        let parent_cancel = options.session.cancel.clone();
        let mut tunnel =
            TunnelSession::connect_with_events(engine, options.session, events).await?;
        let packets = tunnel.take_packets().expect("fresh session has packets");
        let netstack = match NetStack::spawn_with_admission_cancel(
            NetStackConfig::from_tunnel(tunnel.tunnel_config()),
            packets,
            parent_cancel.clone(),
        ) {
            Ok(netstack) => netstack,
            Err(e) => {
                if let Err(disconnect) = tunnel.disconnect().await {
                    tracing::debug!(error = %disconnect, "tunnel disconnect after netstack failure");
                }
                return Err(e.into());
            }
        };
        let id = tunnel.id();
        lock(&self.registry).insert(id, SessionSummary { id });
        let slot = SessionSlot::with_initial(netstack, tunnel.tunnel_config(), parent_cancel);
        Ok(Session::new(id, tunnel, slot, Arc::clone(&self.registry)))
    }

    /// Establishes a tunnel with automatic bounded session rebinding on the same
    /// [`Session`]. Accepts WireGuard, OpenVPN, IPsec, certificate-based SSTP,
    /// L2TP/IPsec, and CSTP with an asynchronous fresh-cookie provider
    /// ([`ConnectConfig::supports_rebinding`]); others fail with
    /// [`VpnError::Unsupported`](vpn_core::VpnError::Unsupported).
    ///
    /// When the established tunnel is lost (WireGuard connection expiry; OpenVPN
    /// `ping-restart` or a server exit notification; IPsec liveness failure or a gateway
    /// that deletes the IKE or child SA; SSTP/CSTP transport loss, including a TLS
    /// record the established connection cannot authenticate, or dead-peer timeout),
    /// old sockets and in-flight DNS lookups fail
    /// closed, the old stack is retired, and the session reconnects through
    /// [`SessionState::Reconnecting`](vpn_core::SessionState::Reconnecting) under the
    /// same retry policy as the first connect. The new tunnel and stack are published
    /// only if the negotiated [`TunnelConfig`](vpn_core::TunnelConfig) (addresses,
    /// routes, DNS, MTU) matches the first one; otherwise the session ends
    /// [`SessionState::Failed`](vpn_core::SessionState::Failed) with a
    /// [`SessionEvent::Warning`](vpn_core::SessionEvent::Warning) saying the
    /// configuration changed. With
    /// [`SessionOptions::accept_new_tunnel_config`](vpn_core::SessionOptions::accept_new_tunnel_config)
    /// the session takes the new configuration as a whole instead, announces it with
    /// [`SessionEvent::TunnelConfigChanged`](vpn_core::SessionEvent::TunnelConfigChanged)
    /// and returns it from [`Session::current_tunnel_config`]. A reconnect that prompts the user, and whose prompt is
    /// dismissed, also ends `Failed` with a warning.
    pub async fn connect_rebinding(
        &self,
        config: ConnectConfig,
        options: ConnectOptions,
    ) -> Result<Session, Error> {
        check_prompter(&config, &options)?;
        let engine = rebinding_engine(config)?;
        self.connect_managed_engine(engine, options).await
    }

    /// As [`Self::connect_rebinding`], with `recovery` in place of `options.session.reconnect`
    /// for everything after the first connect: the number of attempts, the delays and their
    /// random part, a time limit, and whether to return after the server closed the tunnel
    /// in order.
    ///
    /// The session reports a recovery with [`SessionEvent::TunnelLost`],
    /// [`SessionEvent::ReconnectAttemptFailed`], [`SessionEvent::Reconnected`] and
    /// [`SessionEvent::ReconnectStopped`], whose cause tells a refusal from a server that
    /// cannot be reached. Between two tunnels every socket and lookup of the session fails:
    /// nothing leaves outside the tunnel.
    pub async fn connect_with_recovery(
        &self,
        config: ConnectConfig,
        options: ConnectOptions,
        recovery: vpn_core::RecoveryPolicy,
    ) -> Result<Session, Error> {
        check_prompter(&config, &options)?;
        let engine = rebinding_engine(config)?;
        self.connect_supervised_engine(engine, options, Some(recovery))
            .await
    }

    /// Opt in to Fortinet SSL recovery after unambiguous transport loss.
    ///
    /// `config` must use an initial caller-owned [`vpn_fortissl::Auth::Cookie`].
    /// Each later attempt asks `fresh_cookie` for an independently authorized cookie
    /// for this same gateway. Return `None` to decline. If an earlier cookie is
    /// returned, no credential is sent and the session fails. This path does not
    /// prompt, log in on behalf of the caller, or replay an OTP, SAML ID or token.
    ///
    /// A TLS record the established tunnel cannot authenticate, which an on-path
    /// attacker can inject, counts as transport loss. Explicit shutdowns/refusals,
    /// TLS alerts and certificate failures, and configured gateway idle or
    /// authentication expiry do not reconnect. The same TLS trust and IPv4
    /// tunnel configuration stay required; open new sockets once the session
    /// returns to [`SessionState::Connected`](vpn_core::SessionState::Connected).
    #[cfg(feature = "fortissl")]
    pub async fn connect_fortissl_rebinding<F, Fut>(
        &self,
        config: vpn_fortissl::FortiSslConfig,
        options: ConnectOptions,
        fresh_cookie: F,
    ) -> Result<Session, Error>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Option<vpn_fortissl::FortiSslCookie>> + Send + 'static,
    {
        let engine = vpn_fortissl::FortiSslEngine::new_rebinding(config, fresh_cookie)?
            .with_shutdown_timeout(options.session.shutdown_timeout);
        self.connect_managed_engine(Arc::new(engine), options).await
    }

    async fn connect_managed_engine(
        &self,
        engine: Arc<dyn VpnEngine>,
        options: ConnectOptions,
    ) -> Result<Session, Error> {
        self.connect_supervised_engine(engine, options, None).await
    }

    async fn connect_supervised_engine(
        &self,
        engine: Arc<dyn VpnEngine>,
        options: ConnectOptions,
        recovery: Option<vpn_core::RecoveryPolicy>,
    ) -> Result<Session, Error> {
        let slot = SessionSlot::new_empty(options.session.cancel.clone());
        let handler = slot.handler();
        let options = options.session;
        let tunnel = match recovery {
            Some(p) => TunnelSession::connect_managed_with(engine, options, handler, p).await?,
            None => TunnelSession::connect_managed(engine, options, handler).await?,
        };
        let id = tunnel.id();
        lock(&self.registry).insert(id, SessionSummary { id });
        Ok(Session::new(id, tunnel, slot, Arc::clone(&self.registry)))
    }

    /// Identifiers of the live sessions, ascending.
    pub fn sessions(&self) -> Vec<SessionId> {
        lock(&self.registry).values().map(|s| s.id).collect()
    }
}

impl Default for VpnClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{oneshot, watch};
    use tokio::time::timeout;
    use tokio_util::bytes::Bytes;
    use tokio_util::sync::CancellationToken;
    use vpn_core::{
        Capabilities, EngineContext, EstablishedTunnel, OperatingMode, ProtocolKind,
        ReconnectPolicy, SessionEvent, SessionOptions, SessionState, TunnelConfig, VpnEngine,
        VpnError, packet_channel,
    };
    use vpn_netstack::{NetStack, NetStackConfig, NetStackError};

    use super::*;

    const LIMIT: Duration = Duration::from_secs(15);
    const PEER_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

    fn base_tunnel() -> TunnelConfig {
        TunnelConfig {
            addresses: vec!["10.0.0.2/24".parse().unwrap()],
            dns: vec![IpAddr::V4(PEER_V4)],
            mtu: 1420,
            routes: vec!["10.0.0.0/24".parse().unwrap()],
        }
    }

    fn fast_options(max_attempts: u32) -> ConnectOptions {
        ConnectOptions {
            session: SessionOptions {
                connect_timeout: Duration::from_secs(2),
                shutdown_timeout: Duration::from_millis(200),
                reconnect: ReconnectPolicy {
                    max_attempts,
                    initial_backoff: Duration::from_millis(10),
                    max_backoff: Duration::from_millis(30),
                },
                ..SessionOptions::default()
            },
        }
    }

    struct GenerationControl {
        /// Send an exit result to make this generation's driver terminate.
        exit_tx: oneshot::Sender<vpn_core::Result<()>>,
        /// Becomes `true` once this generation's driver has stopped (watch avoids lost wakeups).
        stopped_rx: watch::Receiver<bool>,
        /// Peer side of the packet channel (for spawning a real peer NetStack or injecting packets).
        peer_packets: vpn_core::NetstackPackets,
    }

    enum ScriptStep {
        /// Succeed immediately (or after an optional delay) and return a fresh generation.
        Succeed {
            config: TunnelConfig,
            ignore_cancel: bool,
            panic_on_exit: bool,
            delay: Duration,
            /// Channel to hand the `GenerationControl` back to the test.
            control_tx: oneshot::Sender<GenerationControl>,
        },
        /// Fail this connect attempt with a retryable error.
        Fail(String),
        /// Signal entry, then block until `ctx.cancel` is cancelled or the future is dropped.
        HangUntilCancel {
            entered_tx: oneshot::Sender<()>,
            stopped_tx: watch::Sender<bool>,
        },
    }

    struct ScriptedEngine {
        steps: Mutex<VecDeque<ScriptStep>>,
        attempts: AtomicUsize,
    }

    impl ScriptedEngine {
        fn new(steps: Vec<ScriptStep>) -> Arc<Self> {
            Arc::new(Self {
                steps: Mutex::new(steps.into()),
                attempts: AtomicUsize::new(0),
            })
        }

        fn attempts(&self) -> usize {
            self.attempts.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl VpnEngine for ScriptedEngine {
        fn capabilities(&self) -> Capabilities {
            Capabilities {
                protocol: ProtocolKind::WireGuard,
                modes: vec![OperatingMode::Userspace],
                ipv4: true,
                ipv6: true,
                interactive_auth: false,
            }
        }

        async fn connect(&self, ctx: EngineContext) -> vpn_core::Result<EstablishedTunnel> {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            let step = self
                .steps
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| ScriptStep::Fail("no scripted step remaining".into()));

            match step {
                ScriptStep::Fail(msg) => Err(VpnError::Handshake(msg)),
                ScriptStep::HangUntilCancel {
                    entered_tx,
                    stopped_tx,
                } => {
                    let _drop_guard = OnDropFlag(stopped_tx);
                    let _ = entered_tx.send(());
                    ctx.cancel.cancelled().await;
                    Err(VpnError::Cancelled)
                }
                ScriptStep::Succeed {
                    config,
                    ignore_cancel,
                    panic_on_exit,
                    delay,
                    control_tx,
                } => {
                    if !delay.is_zero() {
                        tokio::select! {
                            biased;
                            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
                            _ = tokio::time::sleep(delay) => {}
                        }
                    }
                    let (netstack_pkts, engine_pkts) = packet_channel(ctx.packet_capacity);
                    // Cross engine_pkts into a NetstackPackets for an optional peer NetStack.
                    let peer_packets = vpn_core::NetstackPackets {
                        tx: engine_pkts.to_netstack,
                        rx: engine_pkts.from_netstack,
                    };
                    let (exit_tx, exit_rx) = oneshot::channel();
                    let (stopped_tx, stopped_rx) = watch::channel(false);

                    let driver = tokio::spawn(async move {
                        let _guard = OnDropFlag(stopped_tx);
                        if ignore_cancel {
                            std::future::pending::<()>().await;
                            return Ok(());
                        }
                        let res = tokio::select! {
                            biased;
                            _ = ctx.cancel.cancelled() => Ok(()),
                            r = exit_rx => match r {
                                Ok(res) => {
                                    if panic_on_exit {
                                        panic!("scripted driver panic");
                                    }
                                    res
                                }
                                Err(_) => {
                                    ctx.cancel.cancelled().await;
                                    Ok(())
                                }
                            },
                        };
                        res
                    });

                    let _ = control_tx.send(GenerationControl {
                        exit_tx,
                        stopped_rx,
                        peer_packets,
                    });

                    Ok(EstablishedTunnel {
                        config,
                        packets: netstack_pkts,
                        driver,
                    })
                }
            }
        }
    }

    struct OnDropFlag(watch::Sender<bool>);
    impl Drop for OnDropFlag {
        fn drop(&mut self) {
            let _ = self.0.send(true);
        }
    }

    /// Runs TCP echo (port 7 with `gen_tag` prefix), UDP echo (port 7007 with `gen_tag`),
    /// and DNS A server (port 53 returning `dns_ip`, or dropping `slow.test.`).
    fn spawn_gen_peer(
        packets: vpn_core::NetstackPackets,
        gen_tag: u8,
        dns_ip: Ipv4Addr,
        drop_dns_for_slow: bool,
    ) -> NetStack {
        let peer_cfg = TunnelConfig {
            addresses: vec!["10.0.0.1/24".parse().unwrap()],
            dns: Vec::new(),
            mtu: 1420,
            routes: Vec::new(),
        };
        let stack =
            NetStack::spawn(NetStackConfig::from_tunnel(&peer_cfg), packets).expect("peer stack");

        // TCP echo on port 7: writes `gen_tag` byte then echoes.
        let mut tcp_listener = futures_lite_block_on_or_spawn(&stack);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    if s.write_all(&[gen_tag]).await.is_err() {
                        return;
                    }
                    let mut buf = [0u8; 256];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // UDP echo on port 7007: prepends `gen_tag`.
        let udp = stack
            .udp_bind(SocketAddr::from((PEER_V4, 7007)))
            .expect("peer udp 7007");
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, src)) = udp.recv_from(&mut buf).await {
                let mut out = Vec::with_capacity(n + 1);
                out.push(gen_tag);
                out.extend_from_slice(&buf[..n]);
                let _ = udp.send_to(&out, src).await;
            }
        });

        // DNS UDP on port 53.
        let dns = stack
            .udp_bind(SocketAddr::from((PEER_V4, 53)))
            .expect("peer dns 53");
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, src)) = dns.recv_from(&mut buf).await {
                let mut dec = BinDecoder::new(&buf[..n]);
                let Ok(req) = Message::read(&mut dec) else {
                    continue;
                };
                let q = &req.queries[0];
                if drop_dns_for_slow && q.name().to_ascii() == "slow.test." {
                    continue;
                }
                let mut rep = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                rep.metadata.recursion_desired = true;
                rep.metadata.recursion_available = true;
                rep.metadata.response_code = ResponseCode::NoError;
                rep.add_query(q.clone());
                if q.query_type() == RecordType::A {
                    rep.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(A(dns_ip)),
                    ));
                }
                let mut wire = Vec::with_capacity(128);
                let mut enc = BinEncoder::new(&mut wire);
                if rep.emit(&mut enc).is_ok() {
                    let _ = dns.send_to(&wire, src).await;
                }
            }
        });

        stack
    }

    fn futures_lite_block_on_or_spawn(stack: &NetStack) -> vpn_netstack::TcpListener {
        // `tcp_listen` never awaits after acquiring the mutex; poll it synchronously once.
        let fut = stack.tcp_listen(7);
        let mut fut = std::pin::pin!(fut);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(res) => res.expect("tcp_listen 7"),
            std::task::Poll::Pending => panic!("tcp_listen unexpectedly pended"),
        }
    }

    fn step_ok(config: TunnelConfig) -> (ScriptStep, oneshot::Receiver<GenerationControl>) {
        let (tx, rx) = oneshot::channel();
        (
            ScriptStep::Succeed {
                config,
                ignore_cancel: false,
                panic_on_exit: false,
                delay: Duration::ZERO,
                control_tx: tx,
            },
            rx,
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn managed_rebind_repeated_recoveries_stale_cleanup_and_b_isolation() {
        timeout(LIMIT, async {
            let (s1, rx1) = step_ok(base_tunnel());
            let (s2, rx2) = step_ok(base_tunnel());
            let (s3, rx3) = step_ok(base_tunnel());
            // Fail once before gen 2 to exercise retry backoff and state transitions.
            let engine_a = ScriptedEngine::new(vec![
                s1,
                ScriptStep::Fail("transient outage".into()),
                s2,
                s3,
            ]);
            let (sb, rxb) = step_ok(base_tunnel());
            let engine_b = ScriptedEngine::new(vec![sb]);

            let client = VpnClient::new();
            let mut session_a = client
                .connect_managed_engine(
                    Arc::clone(&engine_a) as Arc<dyn VpnEngine>,
                    fast_options(3),
                )
                .await
                .expect("connect A");
            let session_b = client
                .connect_managed_engine(engine_b as Arc<dyn VpnEngine>, fast_options(2))
                .await
                .expect("connect B");

            let id_a = session_a.id();
            let id_b = session_b.id();
            let mut watch_a = session_a.watch_state();
            let mut events_a = session_a.take_events().expect("events A");

            let ctl1 = rx1.await.unwrap();
            let ctl_b = rxb.await.unwrap();
            // Inject one malformed inbound packet on Gen 1 to verify cumulative drop counters survive rebind.
            ctl1.peer_packets
                .tx
                .send(Bytes::from_static(b"bad"))
                .await
                .unwrap();
            let _peer1 =
                spawn_gen_peer(ctl1.peer_packets, b'1', Ipv4Addr::new(10, 99, 0, 11), true);
            let _peer_b = spawn_gen_peer(
                ctl_b.peer_packets,
                b'B',
                Ipv4Addr::new(10, 99, 0, 99),
                false,
            );

            // Verify B works before A loses tunnel.
            let mut b_stream = session_b
                .tcp_connect(SocketAddr::from((PEER_V4, 7)))
                .await
                .expect("B tcp");
            let mut tag_b = [0u8; 1];
            b_stream.read_exact(&mut tag_b).await.unwrap();
            assert_eq!(tag_b[0], b'B');

            // Verify A Gen 1 TCP, UDP, DNS.
            let mut old_tcp = session_a
                .tcp_connect(SocketAddr::from((PEER_V4, 7)))
                .await
                .expect("gen1 tcp");
            let mut tag = [0u8; 1];
            old_tcp.read_exact(&mut tag).await.unwrap();
            assert_eq!(tag[0], b'1');

            let old_udp = session_a
                .udp_bind("0.0.0.0:0".parse().unwrap())
                .expect("gen1 udp");
            old_udp
                .send_to(b"hi", SocketAddr::from((PEER_V4, 7007)))
                .await
                .unwrap();
            let mut ubuf = [0u8; 16];
            let (n, _) = old_udp.recv_from(&mut ubuf).await.unwrap();
            assert_eq!(&ubuf[..n], b"1hi");

            assert_eq!(
                session_a.resolve("svc.test").await.unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 11))]
            );
            // Wait until malformed drop is accounted on Gen 1.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            while session_a.netstack_drops().0 < 1 {
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let drops_before = session_a.netstack_drops();
            assert!(drops_before.0 >= 1);

            // Pin a pending DNS lookup onto Gen 1 (`slow.test.` is dropped by Gen 1).
            let session_a = Arc::new(session_a);
            let pending_dns = {
                let s = Arc::clone(&session_a);
                tokio::spawn(async move { s.resolve("slow.test").await })
            };
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(!pending_dns.is_finished());

            // Trigger Gen 1 recoverable loss!
            // Record every observed watch state while recovery runs so fast transitions
            // cannot be missed by watch coalescing after `rx2.await`.
            let states_seen: Arc<Mutex<Vec<SessionState>>> = Arc::default();
            let states_bg = Arc::clone(&states_seen);
            let mut watch_observer = session_a.watch_state();
            let observer_task = tokio::spawn(async move {
                while watch_observer.changed().await.is_ok() {
                    let st = *watch_observer.borrow_and_update();
                    states_bg.lock().unwrap().push(st);
                }
            });

            ctl1.exit_tx
                .send(Err(VpnError::TunnelLost("expired-1".into())))
                .unwrap();

            // Wait for Gen 2 to be handed out and spawn Gen 2 peer.
            let ctl2 = rx2.await.unwrap();
            let _peer2 =
                spawn_gen_peer(ctl2.peer_packets, b'2', Ipv4Addr::new(10, 99, 0, 22), false);

            // Wait until watch_a observes Connected (Gen 2 installed).
            watch_a
                .wait_for(|s| *s == SessionState::Connected)
                .await
                .unwrap();
            // Ensure Gen 2 is actually installed (since `Connected` can coalesce if fast).
            let mut g2_tcp = loop {
                match session_a.tcp_connect(SocketAddr::from((PEER_V4, 7))).await {
                    Ok(s) => break s,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            };
            let mut tag = [0u8; 1];
            g2_tcp.read_exact(&mut tag).await.unwrap();
            assert_eq!(tag[0], b'2');

            // Old Gen 1 handles MUST fail closed and NEVER use Gen 2.
            let dns_res = pending_dns.await.unwrap();
            assert!(
                dns_res.is_err(),
                "pinned Gen 1 DNS must fail closed, got {dns_res:?}"
            );
            assert!(old_tcp.write_all(b"stale").await.is_err());
            assert!(
                old_udp
                    .send_to(b"stale", SocketAddr::from((PEER_V4, 7007)))
                    .await
                    .is_err()
            );
            drop(old_tcp);
            drop(old_udp);

            // Stable ID, registry entry, and cumulative drop counters.
            assert_eq!(session_a.id(), id_a);
            assert_eq!(client.sessions(), vec![id_a, id_b]);
            assert!(session_a.netstack_drops().0 >= drops_before.0);

            // Fresh UDP and DNS on Gen 2 succeed and reach Gen 2's peer!
            let g2_udp = session_a.udp_bind("0.0.0.0:0".parse().unwrap()).unwrap();
            g2_udp
                .send_to(b"ok", SocketAddr::from((PEER_V4, 7007)))
                .await
                .unwrap();
            let (n, _) = g2_udp.recv_from(&mut ubuf).await.unwrap();
            assert_eq!(&ubuf[..n], b"2ok");
            assert_eq!(
                session_a.resolve("svc.test").await.unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 22))]
            );

            // Trigger a SECOND recoverable loss (fresh retry budget) -> Gen 3!
            ctl2.exit_tx
                .send(Err(VpnError::TunnelLost("expired-2".into())))
                .unwrap();
            let ctl3 = rx3.await.unwrap();
            let _peer3 =
                spawn_gen_peer(ctl3.peer_packets, b'3', Ipv4Addr::new(10, 99, 0, 33), false);
            // Poll until Gen 3 is installed and serving DNS.
            loop {
                match session_a.resolve("svc.test").await {
                    Ok(addrs) if addrs == vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 33))] => break,
                    _ => tokio::time::sleep(Duration::from_millis(15)).await,
                }
            }
            // Gen 2 handles now fail closed; Gen 3 works.
            assert!(g2_tcp.write_all(b"stale2").await.is_err());
            assert!(
                g2_udp
                    .send_to(b"stale2", SocketAddr::from((PEER_V4, 7007)))
                    .await
                    .is_err()
            );
            drop(g2_tcp);
            drop(g2_udp);

            // Verify Session B remained completely isolated and uninterrupted.
            b_stream.write_all(b"still-b").await.unwrap();
            let mut b_reply = [0u8; 7];
            b_stream.read_exact(&mut b_reply).await.unwrap();
            assert_eq!(&b_reply, b"still-b");

            // Check events stream recorded recovery states.
            let mut seen_events = Vec::new();
            while let Ok(ev) = events_a.try_recv() {
                seen_events.push(ev);
            }
            assert!(
                seen_events.iter().any(|e| matches!(
                    e,
                    SessionEvent::StateChanged(SessionState::Reconnecting { .. })
                )),
                "{seen_events:?}"
            );
            observer_task.abort();
            assert!(
                !states_seen.lock().unwrap().is_empty(),
                "expected watch state transitions during rebind"
            );

            let session_a = Arc::try_unwrap(session_a).ok().expect("sole owner");
            session_a.disconnect().await.unwrap();
            assert_eq!(client.sessions(), vec![id_b]);
            drop(b_stream);
            session_b.disconnect().await.unwrap();
            assert!(client.sessions().is_empty());
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn managed_rebind_succeeds_when_event_queue_is_full() {
        timeout(LIMIT, async {
            let (s1, rx1) = step_ok(base_tunnel());
            let (s2, rx2) = step_ok(base_tunnel());
            let engine = ScriptedEngine::new(vec![s1, s2]);
            let mut opts = fast_options(2);
            opts.session.event_capacity = 1;

            let client = VpnClient::new();
            let session = client
                .connect_managed_engine(engine, opts)
                .await
                .expect("connect");
            // Never drain events (queue capacity 1 is already full).
            let ctl1 = rx1.await.unwrap();
            ctl1.exit_tx
                .send(Err(VpnError::TunnelLost("lost".into())))
                .unwrap();
            let ctl2 = rx2.await.unwrap();
            let _peer2 =
                spawn_gen_peer(ctl2.peer_packets, b'2', Ipv4Addr::new(10, 99, 0, 22), false);

            loop {
                match session.resolve("ok.test").await {
                    Ok(addrs) if addrs == vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 22))] => break,
                    _ => tokio::time::sleep(Duration::from_millis(15)).await,
                }
            }
            assert_eq!(session.state(), SessionState::Connected);
            session.disconnect().await.unwrap();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn managed_rebind_retry_exhaustion_marks_failed() {
        timeout(LIMIT, async {
            let (s1, rx1) = step_ok(base_tunnel());
            let engine = ScriptedEngine::new(vec![
                s1,
                ScriptStep::Fail("down-1".into()),
                ScriptStep::Fail("down-2".into()),
            ]);
            let client = VpnClient::new();
            let session = client
                .connect_managed_engine(Arc::clone(&engine) as Arc<dyn VpnEngine>, fast_options(2))
                .await
                .expect("connect");
            let mut watch = session.watch_state();
            let ctl1 = rx1.await.unwrap();
            ctl1.exit_tx
                .send(Err(VpnError::TunnelLost("lost".into())))
                .unwrap();

            watch
                .wait_for(|s| *s == SessionState::Failed)
                .await
                .expect("should reach Failed");
            assert_eq!(engine.attempts(), 3);
            assert!(session.udp_bind("0.0.0.0:0".parse().unwrap()).is_err());
            session.disconnect().await.unwrap();
            assert_eq!(*watch.borrow(), SessionState::Disconnected);
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn managed_rebind_rejects_mismatched_config_and_releases_candidate() {
        timeout(LIMIT, async {
            let client = VpnClient::new();
            let mut changed = base_tunnel();
            changed.addresses = vec!["10.0.0.99/24".parse().unwrap()];
            let mut invalid = base_tunnel();
            invalid.addresses.clear();

            for mismatch in [changed, invalid] {
                let (s1, rx1) = step_ok(base_tunnel());
                let (s2, rx2) = step_ok(mismatch);
                let (s3, _rx3) = step_ok(base_tunnel());
                let engine = ScriptedEngine::new(vec![s1, s2, s3]);

                let session = client
                    .connect_managed_engine(
                        Arc::clone(&engine) as Arc<dyn VpnEngine>,
                        fast_options(3),
                    )
                    .await
                    .expect("connect");
                let mut watch = session.watch_state();
                let ctl1 = rx1.await.unwrap();
                ctl1.exit_tx
                    .send(Err(VpnError::TunnelLost("lost".into())))
                    .unwrap();
                let ctl2 = rx2.await.unwrap();

                watch
                    .wait_for(|s| matches!(s, SessionState::Failed | SessionState::Connected))
                    .await
                    .unwrap();
                assert_eq!(*watch.borrow(), SessionState::Failed);
                assert!(
                    *ctl2.stopped_rx.borrow(),
                    "rejected candidate driver still running"
                );
                assert_eq!(engine.attempts(), 2, "mismatch must not retry");
                session.disconnect().await.unwrap();
            }
        })
        .await
        .expect("test timed out");
    }

    /// Options that let the session take another tunnel configuration.
    fn accepting_options(max_attempts: u32) -> ConnectOptions {
        let mut options = fast_options(max_attempts);
        options.session.accept_new_tunnel_config = true;
        options
    }

    fn drain(events: &mut mpsc::Receiver<SessionEvent>) -> Vec<SessionEvent> {
        std::iter::from_fn(|| events.try_recv().ok()).collect()
    }

    fn changes(events: &[SessionEvent]) -> Vec<(TunnelConfig, TunnelConfig)> {
        events
            .iter()
            .filter_map(|event| match event {
                SessionEvent::TunnelConfigChanged { previous, current } => {
                    Some(((**previous).clone(), (**current).clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// The whole configuration moves to the new tunnel at once: its address, MTU and DNS
    /// server are in use, nothing of the old tunnel is, and the application is told
    /// before the session counts as connected. Keeping the address afterwards is silent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_accepted_new_address_replaces_the_whole_configuration() {
        timeout(LIMIT, async {
            // Nothing answers at the first tunnel's DNS server.
            let first = TunnelConfig {
                dns: vec!["10.0.0.200".parse().unwrap()],
                ..base_tunnel()
            };
            let second = TunnelConfig {
                addresses: vec!["10.0.0.77/24".parse().unwrap()],
                dns: vec![IpAddr::V4(PEER_V4)],
                mtu: 1300,
                routes: vec![
                    "10.0.0.0/24".parse().unwrap(),
                    "10.9.0.0/16".parse().unwrap(),
                ],
            };
            let (s1, rx1) = step_ok(first.clone());
            let (s2, rx2) = step_ok(second.clone());
            let (s3, rx3) = step_ok(second.clone());
            let engine = ScriptedEngine::new(vec![s1, s2, s3]);
            let mut session = VpnClient::new()
                .connect_managed_engine(engine as Arc<dyn VpnEngine>, accepting_options(1))
                .await
                .expect("connect");
            let mut events = session.take_events().unwrap();
            let mut watch = session.watch_state();
            assert_eq!(*session.current_tunnel_config(), first);
            let old_ip = first.addresses[0].addr();
            let new_ip = second.addresses[0].addr();
            let old_udp = session.udp_bind(SocketAddr::new(old_ip, 0)).unwrap();
            assert!(session.udp_bind(SocketAddr::new(new_ip, 0)).is_err());
            drain(&mut events);

            let ctl1 = rx1.await.unwrap();
            ctl1.exit_tx
                .send(Err(VpnError::TunnelLost("lost".into())))
                .unwrap();
            let ctl2 = rx2.await.unwrap();
            let _peer =
                spawn_gen_peer(ctl2.peer_packets, b'2', Ipv4Addr::new(10, 99, 0, 22), false);
            watch
                .wait_for(|s| *s == SessionState::Connected)
                .await
                .unwrap();

            // Seen with the state, not some time later.
            assert_eq!(*session.current_tunnel_config(), second);
            assert_eq!(
                *session.tunnel_config(),
                first,
                "the first configuration is kept"
            );
            let seen = drain(&mut events);
            assert_eq!(
                changes(&seen),
                [(first.clone(), second.clone())],
                "{seen:?}"
            );
            let changed = seen
                .iter()
                .position(|e| matches!(e, SessionEvent::TunnelConfigChanged { .. }));
            let connected = seen
                .iter()
                .position(|e| *e == SessionEvent::StateChanged(SessionState::Connected));
            assert!(changed < connected, "{seen:?}");

            // The old address is gone with the old sockets; the new one works.
            assert!(session.udp_bind(SocketAddr::new(old_ip, 0)).is_err());
            let peer = SocketAddr::from((PEER_V4, 7007));
            assert!(old_udp.send_to(b"stale", peer).await.is_err());
            let udp = session.udp_bind("0.0.0.0:0".parse().unwrap()).unwrap();
            assert_eq!(udp.local_addr().ip(), new_ip);
            udp.send_to(b"ok", peer).await.unwrap();
            let mut buf = [0u8; 16];
            let (n, _) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"2ok");
            assert_eq!(
                session.resolve("svc.test").await.unwrap(),
                [IpAddr::V4(Ipv4Addr::new(10, 99, 0, 22))],
                "lookups still ask the first tunnel's DNS server"
            );

            ctl2.exit_tx
                .send(Err(VpnError::TunnelLost("lost again".into())))
                .unwrap();
            let _ctl3 = rx3.await.unwrap();
            watch
                .wait_for(|s| *s == SessionState::Connected)
                .await
                .unwrap();
            let seen = drain(&mut events);
            assert!(changes(&seen).is_empty(), "same address: {seen:?}");
            assert_eq!(*session.current_tunnel_config(), second);
            session.disconnect().await.unwrap();
        })
        .await
        .expect("test timed out");
    }

    /// A replacement that cannot be used is stopped and leaves nothing behind: the attempt
    /// counts as failed when the configuration is invalid, and the session ends when the
    /// network stack refuses it. The last good configuration stays the current one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unusable_new_configuration_is_cleaned_up_and_never_published() {
        timeout(LIMIT, async {
            let without_address = TunnelConfig {
                addresses: Vec::new(),
                ..base_tunnel()
            };
            // Valid for the session, but a stack holds one IPv4 address.
            let two_addresses = TunnelConfig {
                addresses: vec![
                    "10.0.0.8/24".parse().unwrap(),
                    "10.0.0.9/24".parse().unwrap(),
                ],
                ..base_tunnel()
            };
            for (unusable, attempts) in [(without_address, 3), (two_addresses, 2)] {
                let (s1, rx1) = step_ok(base_tunnel());
                let (s2, rx2) = step_ok(unusable);
                let engine = ScriptedEngine::new(vec![s1, s2]);
                let mut session = VpnClient::new()
                    .connect_managed_engine(
                        Arc::clone(&engine) as Arc<dyn VpnEngine>,
                        accepting_options(2),
                    )
                    .await
                    .expect("connect");
                let mut events = session.take_events().unwrap();
                let mut watch = session.watch_state();
                let ctl1 = rx1.await.unwrap();
                ctl1.exit_tx
                    .send(Err(VpnError::TunnelLost("lost".into())))
                    .unwrap();
                let ctl2 = rx2.await.unwrap();
                watch
                    .wait_for(|s| *s == SessionState::Failed)
                    .await
                    .unwrap();
                assert!(*ctl2.stopped_rx.borrow(), "the refused tunnel still runs");
                assert_eq!(engine.attempts(), attempts);
                let seen = drain(&mut events);
                assert!(changes(&seen).is_empty(), "{seen:?}");
                assert_eq!(*session.current_tunnel_config(), base_tunnel());
                assert!(session.udp_bind("0.0.0.0:0".parse().unwrap()).is_err());
                assert!(session.resolve("svc.test").await.is_err());
                session.disconnect().await.unwrap();
            }
        })
        .await
        .expect("test timed out");
    }

    /// An attempt that fails between the two tunnels changes nothing until one succeeds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_attempt_before_the_new_address_is_retried() {
        timeout(LIMIT, async {
            let mut moved = base_tunnel();
            moved.addresses = vec!["10.0.0.99/24".parse().unwrap()];
            let mut invalid = moved.clone();
            invalid.mtu = 100;
            let (s1, rx1) = step_ok(base_tunnel());
            let (s2, rx2) = step_ok(invalid);
            let (s3, _rx3) = step_ok(moved.clone());
            let engine =
                ScriptedEngine::new(vec![s1, ScriptStep::Fail("no answer".into()), s2, s3]);
            let mut session = VpnClient::new()
                .connect_managed_engine(engine as Arc<dyn VpnEngine>, accepting_options(3))
                .await
                .expect("connect");
            let mut events = session.take_events().unwrap();
            let mut watch = session.watch_state();
            let ctl1 = rx1.await.unwrap();
            ctl1.exit_tx
                .send(Err(VpnError::TunnelLost("lost".into())))
                .unwrap();
            let ctl2 = rx2.await.unwrap();
            watch
                .wait_for(|s| *s == SessionState::Connected)
                .await
                .unwrap();
            assert!(*ctl2.stopped_rx.borrow(), "the refused tunnel still runs");
            assert_eq!(
                changes(&drain(&mut events)),
                [(base_tunnel(), moved.clone())]
            );
            assert_eq!(*session.current_tunnel_config(), moved);
            session.disconnect().await.unwrap();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn managed_disconnect_cancelled_early_still_fences_and_cleans_up() {
        timeout(LIMIT, async {
            let (s1, rx1) = step_ok(base_tunnel());
            let engine = ScriptedEngine::new(vec![s1]);
            let client = VpnClient::new();
            let session = client
                .connect_managed_engine(engine, fast_options(2))
                .await
                .expect("connect");
            let mut watch = session.watch_state();
            let cloned_stack = session.active_stack_for_test().unwrap();
            let mut ctl1 = rx1.await.unwrap();

            // Poll disconnect() once and immediately drop the future (caller stops waiting).
            {
                let mut fut = std::pin::pin!(session.disconnect());
                let waker = std::task::Waker::noop();
                let mut cx = std::task::Context::from_waker(waker);
                let _ = fut.as_mut().poll(&mut cx);
                // Admissions MUST already be fenced before the first .await completes!
                assert!(matches!(
                    cloned_stack.udp_bind("0.0.0.0:0".parse().unwrap()),
                    Err(NetStackError::Closed)
                ));
            }

            // Supervisor must still finish cleanup and stop driver even though caller dropped disconnect().
            watch
                .wait_for(|s| *s == SessionState::Disconnected)
                .await
                .expect("supervisor must complete teardown");
            ctl1.stopped_rx.wait_for(|&done| done).await.unwrap();
            assert!(client.sessions().is_empty());
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn managed_parent_cancel_and_drop_have_priority_over_retry() {
        timeout(LIMIT, async {
            // Case 1: Parent cancel during in-flight reconnect attempt.
            let (s1, rx1) = step_ok(base_tunnel());
            let (entered1_tx, entered1_rx) = oneshot::channel();
            let (stopped1_tx, mut stopped1_rx) = watch::channel(false);
            let engine = ScriptedEngine::new(vec![
                s1,
                ScriptStep::HangUntilCancel {
                    entered_tx: entered1_tx,
                    stopped_tx: stopped1_tx,
                },
            ]);
            let parent = CancellationToken::new();
            let mut opts = fast_options(3);
            opts.session.cancel = parent.clone();

            let client = VpnClient::new();
            let session = client
                .connect_managed_engine(engine, opts)
                .await
                .expect("connect");
            let mut watch = session.watch_state();
            let ctl1 = rx1.await.unwrap();
            ctl1.exit_tx
                .send(Err(VpnError::TunnelLost("lost".into())))
                .unwrap();
            // Wait until the scripted connect attempt is actually in-flight before cancelling.
            entered1_rx.await.unwrap();
            parent.cancel();
            stopped1_rx.wait_for(|&done| done).await.unwrap();
            watch
                .wait_for(|s| *s == SessionState::Disconnected)
                .await
                .unwrap();
            drop(session);

            // Case 2: Dropping Session during reconnect cancels retry and marks Disconnected.
            let (s2, rx2) = step_ok(base_tunnel());
            let (entered2_tx, entered2_rx) = oneshot::channel();
            let (stopped2_tx, mut stopped2_rx) = watch::channel(false);
            let engine2 = ScriptedEngine::new(vec![
                s2,
                ScriptStep::HangUntilCancel {
                    entered_tx: entered2_tx,
                    stopped_tx: stopped2_tx,
                },
            ]);
            let session2 = client
                .connect_managed_engine(engine2, fast_options(3))
                .await
                .expect("connect 2");
            let mut watch2 = session2.watch_state();
            let ctl2 = rx2.await.unwrap();
            ctl2.exit_tx
                .send(Err(VpnError::TunnelLost("lost".into())))
                .unwrap();
            entered2_rx.await.unwrap();
            drop(session2);
            stopped2_rx.wait_for(|&done| done).await.unwrap();
            watch2
                .wait_for(|s| *s == SessionState::Disconnected)
                .await
                .unwrap();
            assert!(client.sessions().is_empty());
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn managed_timeout_aborts_current_generation_and_observes_termination() {
        timeout(LIMIT, async {
            let (s1, rx1) = step_ok(base_tunnel());
            let (tx2, rx2) = oneshot::channel();
            let s2 = ScriptStep::Succeed {
                config: base_tunnel(),
                ignore_cancel: true,
                panic_on_exit: false,
                delay: Duration::ZERO,
                control_tx: tx2,
            };
            let engine = ScriptedEngine::new(vec![s1, s2]);
            let client = VpnClient::new();
            let session = client
                .connect_managed_engine(engine, fast_options(2))
                .await
                .expect("connect");
            let mut watch = session.watch_state();
            let ctl1 = rx1.await.unwrap();
            ctl1.exit_tx
                .send(Err(VpnError::TunnelLost("lost".into())))
                .unwrap();
            let ctl2 = rx2.await.unwrap();
            // Wait until Gen 2 is installed and active (state Connected + fresh stack usable).
            watch
                .wait_for(|s| *s == SessionState::Connected)
                .await
                .unwrap();
            while session.udp_bind("0.0.0.0:0".parse().unwrap()).is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Gen 2 driver ignores cancel; disconnect() must abort it and observe termination before returning.
            session.disconnect().await.unwrap();
            assert!(
                *ctl2.stopped_rx.borrow(),
                "current generation driver must have terminated before disconnect returned"
            );
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn managed_admission_paused_after_handle_clone_is_fenced() {
        timeout(LIMIT, async {
            let (s1, rx1) = step_ok(base_tunnel());
            let (s2, rx2) = step_ok(base_tunnel());
            let engine = ScriptedEngine::new(vec![s1, s2]);
            let client = VpnClient::new();
            let session = client
                .connect_managed_engine(engine, fast_options(2))
                .await
                .expect("connect");
            let mut watch = session.watch_state();
            let ctl1 = rx1.await.unwrap();

            // Simulate a caller cloning Gen 1's Arc<NetStack> and pausing before admitting sockets.
            let paused_gen1 = session.active_stack_for_test().unwrap();

            ctl1.exit_tx
                .send(Err(VpnError::TunnelLost("lost".into())))
                .unwrap();
            let _ctl2 = rx2.await.unwrap();
            // Wait until Gen 2 is installed and active (avoiding watch coalescing).
            watch
                .wait_for(|s| *s == SessionState::Connected)
                .await
                .unwrap();
            while session.udp_bind("0.0.0.0:0".parse().unwrap()).is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            // Resuming admission on the cloned Gen 1 handle MUST fail closed.
            assert!(matches!(
                paused_gen1.udp_bind("0.0.0.0:0".parse().unwrap()),
                Err(NetStackError::Closed)
            ));
            assert!(matches!(
                paused_gen1
                    .tcp_connect(SocketAddr::from((PEER_V4, 7)))
                    .await,
                Err(NetStackError::Closed)
            ));
            session.disconnect().await.unwrap();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn managed_parent_cancel_fences_cloned_stack_before_supervisor_runs() {
        timeout(LIMIT, async {
            let (step, control) = step_ok(base_tunnel());
            let parent = CancellationToken::new();
            let mut options = fast_options(2);
            options.session.cancel = parent.clone();
            let session = VpnClient::new()
                .connect_managed_engine(ScriptedEngine::new(vec![step]), options)
                .await
                .unwrap();
            let mut state = session.watch_state();
            let cloned = session.active_stack_for_test().unwrap();
            let _control = control.await.unwrap();

            // No yield after cancellation: the current-thread supervisor cannot fence the stack.
            parent.cancel();
            assert_eq!(*state.borrow(), SessionState::Connected);
            assert!(matches!(
                cloned.udp_bind("0.0.0.0:0".parse().unwrap()),
                Err(NetStackError::Closed)
            ));
            let mut tcp = std::pin::pin!(cloned.tcp_connect(SocketAddr::from((PEER_V4, 7))));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(matches!(
                tcp.as_mut().poll(&mut cx),
                std::task::Poll::Ready(Err(NetStackError::Closed))
            ));

            state
                .wait_for(|s| *s == SessionState::Disconnected)
                .await
                .unwrap();
            session.disconnect().await.unwrap();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn managed_dns_cannot_return_a_ready_reply_after_parent_cancel() {
        use std::task::{Context, Poll, Wake, Waker};

        use tokio::sync::Notify;

        struct LookupWake(Notify);
        impl Wake for LookupWake {
            fn wake(self: Arc<Self>) {
                self.0.notify_one();
            }
        }

        timeout(LIMIT, async {
            let (step, control) = step_ok(base_tunnel());
            let parent = CancellationToken::new();
            let mut options = fast_options(2);
            options.session.cancel = parent.clone();
            let session = VpnClient::new()
                .connect_managed_engine(ScriptedEngine::new(vec![step]), options)
                .await
                .unwrap();
            let control = control.await.unwrap();
            let _exit = control.exit_tx;
            let peer_config = NetStackConfig::from_tunnel(&TunnelConfig {
                addresses: vec!["10.0.0.1/24".parse().unwrap()],
                ..base_tunnel()
            });
            let peer = NetStack::spawn(peer_config, control.peer_packets).unwrap();
            let dns = peer.udp_bind(SocketAddr::from((PEER_V4, 53))).unwrap();

            {
                let mut lookup = std::pin::pin!(session.resolve("pinned.test"));
                let notify = Arc::new(LookupWake(Notify::new()));
                let waker = Waker::from(Arc::clone(&notify));
                let mut cx = Context::from_waker(&waker);
                assert!(lookup.as_mut().poll(&mut cx).is_pending());

                let next_query = async || {
                    let mut buf = [0; 512];
                    let (n, source) = dns.recv_from(&mut buf).await.unwrap();
                    (
                        Message::read(&mut BinDecoder::new(&buf[..n])).unwrap(),
                        source,
                    )
                };
                let first = next_query().await;
                let second = next_query().await;
                let queries = if first.0.queries[0].query_type() == RecordType::A {
                    [first, second]
                } else {
                    [second, first]
                };
                for (request, source) in queries {
                    let mut reply =
                        Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                    let q = &request.queries[0];
                    reply.add_query(q.clone());
                    if q.query_type() == RecordType::A {
                        reply.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(10, 99, 0, 1))),
                        ));
                    }
                    let mut wire = Vec::new();
                    reply.emit(&mut BinEncoder::new(&mut wire)).unwrap();
                    dns.send_to(&wire, source).await.unwrap();
                    notify.0.notified().await;

                    if q.query_type() == RecordType::A {
                        assert!(lookup.as_mut().poll(&mut cx).is_pending());
                    } else {
                        // AAAA is now readable. Cancel without yielding to the supervisor,
                        // so neither DNS socket will observe a stopped stack.
                        parent.cancel();
                        assert!(matches!(
                            lookup.as_mut().poll(&mut cx),
                            Poll::Ready(Err(Error::Dns(crate::DnsError::Net(
                                NetStackError::Closed
                            ))))
                        ));
                    }
                }
            }
            session.disconnect().await.unwrap();
            peer.shutdown().await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn managed_clean_unclassified_and_panicked_exits_do_not_retry() {
        timeout(LIMIT, async {
            let client = VpnClient::new();
            // 1. Clean Ok(()) exit
            let (s1, rx1) = step_ok(base_tunnel());
            let e1 = ScriptedEngine::new(vec![s1]);
            let sess1 = client
                .connect_managed_engine(Arc::clone(&e1) as Arc<dyn VpnEngine>, fast_options(3))
                .await
                .unwrap();
            let mut w1 = sess1.watch_state();
            rx1.await.unwrap().exit_tx.send(Ok(())).unwrap();
            w1.wait_for(|s| *s == SessionState::Failed).await.unwrap();
            assert_eq!(e1.attempts(), 1);
            sess1.disconnect().await.unwrap();

            // 2. Unclassified VpnError::Engine exit
            let (s2, rx2) = step_ok(base_tunnel());
            let e2 = ScriptedEngine::new(vec![s2]);
            let sess2 = client
                .connect_managed_engine(Arc::clone(&e2) as Arc<dyn VpnEngine>, fast_options(3))
                .await
                .unwrap();
            let mut w2 = sess2.watch_state();
            rx2.await
                .unwrap()
                .exit_tx
                .send(Err(VpnError::Engine("unclassified".into())))
                .unwrap();
            w2.wait_for(|s| *s == SessionState::Failed).await.unwrap();
            assert_eq!(e2.attempts(), 1);
            sess2.disconnect().await.unwrap();

            // 3. Driver panic
            let (tx3, rx3) = oneshot::channel();
            let e3 = ScriptedEngine::new(vec![ScriptStep::Succeed {
                config: base_tunnel(),
                ignore_cancel: false,
                panic_on_exit: true,
                delay: Duration::ZERO,
                control_tx: tx3,
            }]);
            let sess3 = client
                .connect_managed_engine(Arc::clone(&e3) as Arc<dyn VpnEngine>, fast_options(3))
                .await
                .unwrap();
            let mut w3 = sess3.watch_state();
            rx3.await.unwrap().exit_tx.send(Ok(())).unwrap();
            w3.wait_for(|s| *s == SessionState::Failed).await.unwrap();
            assert_eq!(e3.attempts(), 1);
            sess3.disconnect().await.unwrap();
        })
        .await
        .expect("test timed out");
    }

    #[cfg(feature = "mock")]
    #[tokio::test]
    async fn a_profile_that_prompts_needs_a_prompter_before_any_attempt() {
        for rebinding in [false, true] {
            let (mock_engine, _peers) = vpn_core::MockEngine::new(vpn_core::MockBehavior {
                fail_first: 0,
                connect_delay: Duration::ZERO,
                tunnel: base_tunnel(),
                prompts: vec![vpn_core::PromptRequest::Otp {
                    message: "code".into(),
                }],
            });
            let config = ConnectConfig::Mock(mock_engine);
            assert!(config.needs_prompter());
            let client = VpnClient::new();
            let res = if rebinding {
                client
                    .connect_rebinding(config, ConnectOptions::default())
                    .await
            } else {
                client.connect(config, ConnectOptions::default()).await
            };
            // Inside the engine, a missing prompter is `Rejected`; `Config` shows the
            // check ran before any attempt.
            assert!(
                matches!(&res, Err(Error::Vpn(VpnError::Config(m))) if m.contains("prompter")),
                "rebinding {rebinding}: {:?}",
                res.err()
            );
            assert!(client.sessions().is_empty());
        }
    }

    #[cfg(feature = "mock")]
    #[tokio::test]
    async fn connect_rebinding_rejects_mock_config() {
        let (mock_engine, _peers) = vpn_core::MockEngine::new(vpn_core::MockBehavior {
            fail_first: 0,
            connect_delay: Duration::ZERO,
            tunnel: base_tunnel(),
            prompts: vec![],
        });
        let config = ConnectConfig::Mock(mock_engine);
        assert!(!config.supports_rebinding());
        let client = VpnClient::new();
        let res = client
            .connect_rebinding(config, ConnectOptions::default())
            .await;
        assert!(matches!(
            res,
            Err(Error::Vpn(vpn_core::VpnError::Unsupported(_)))
        ));
    }
}

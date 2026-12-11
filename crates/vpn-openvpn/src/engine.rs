//! [`vpn_core::VpnEngine`] implementation for OpenVPN over UDP.
//!
//! An established tunnel's driver ends with [`VpnError::TunnelLost`] when the server
//! sends no authenticated traffic for its pushed `ping-restart` time, sends an exit
//! notification, or no renegotiation replaces the data channel key before it expires
//! (`tran-window` after the first attempt to replace it). A session from
//! `TunnelSession::connect_managed` (the client's `connect_rebinding`) reconnects
//! through the same engine after any of these; every other driver error ends the
//! session. The engine keeps no state between attempts, so one
//! constructor serves both kinds of session.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use tokio::net::UdpSocket;
use tokio::time::Instant;
use vpn_core::{
    Capabilities, EngineContext, EstablishedTunnel, OperatingMode, ProtocolKind, SessionEvent,
    TunnelConfig, VpnEngine, VpnError, packet_channel,
};

use crate::config::{OpenVpnConfig, parse_certs};
use crate::control::{ControlChannel, RekeyTimers};
use crate::control_auth::ControlAuth;
use crate::data::{DataKeys, OVERHEAD};
use crate::driver::{self, BUF_SIZE, DriverParams, check_io, flush_control};
use crate::push::PushOptions;
use crate::tls;

/// The engine gives up this long before the session's connect timeout, so its own
/// typed error wins over the outer timeout that drops the future.
const CONNECT_MARGIN: Duration = Duration::from_millis(500);
/// Requested kernel receive buffer of the tunnel socket (see the WireGuard engine).
const UDP_RECV_BUFFER: usize = 4 * 1024 * 1024;

/// Userspace OpenVPN client engine for one server (experimental).
pub struct OpenVpnEngine {
    config: OpenVpnConfig,
    tls: Arc<rustls::ClientConfig>,
    rekey: RekeyTimers,
}

impl OpenVpnEngine {
    /// Validates `config` and prepares the TLS configuration.
    pub fn new(config: OpenVpnConfig) -> Result<Self, VpnError> {
        config.validate()?;
        if config.verify_x509_name.is_none() {
            tracing::warn!(
                "verify_x509_name is not set: any server certificate issued by the \
                 configured CA is accepted as this server"
            );
        }
        let tls = tls::client_config(
            &parse_certs(&config.ca_pem, "ca")?,
            parse_certs(&config.cert_chain_pem, "client certificate")?,
            config.client_key.to_der()?,
            config.verify_x509_name.clone(),
        )?;
        let rekey = RekeyTimers::new(config.reneg_sec);
        Ok(Self { config, tls, rekey })
    }

    /// Capabilities of every OpenVPN engine; needs no instance.
    pub fn static_capabilities() -> Capabilities {
        Capabilities {
            protocol: ProtocolKind::OpenVpn,
            modes: vec![OperatingMode::Userspace],
            ipv4: true,
            ipv6: false,
            interactive_auth: false,
        }
    }

    /// Replaces the renegotiation timers, so tests run `hand-window` and `tran-window`
    /// in seconds.
    #[cfg(test)]
    pub(crate) fn with_rekey_timers(mut self, rekey: RekeyTimers) -> Self {
        self.rekey = rekey;
        self
    }
}

/// Seconds since the Unix epoch, truncated to 32 bits as openvpn puts it in packet ids;
/// a clock before 1970 sends 0.
fn unix_time() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32)
}

async fn connect_socket(remote: SocketAddr) -> Result<UdpSocket, VpnError> {
    let local: SocketAddr = if remote.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local).await?;
    if let Err(e) = socket2::SockRef::from(&socket).set_recv_buffer_size(UDP_RECV_BUFFER) {
        tracing::debug!(?e, "could not enlarge the udp receive buffer");
    }
    socket.connect(remote).await?;
    Ok(socket)
}

/// Interface configuration from a validated push.
pub(crate) fn tunnel_config(
    push: &PushOptions,
    default_mtu: u16,
) -> Result<TunnelConfig, VpnError> {
    let subnet = IpNet::V4(push.address.trunc());
    let mut routes: Vec<IpNet> = vec![subnet];
    routes.extend(
        push.routes
            .iter()
            .copied()
            .map(IpNet::V4)
            .filter(|r| *r != subnet),
    );
    let config = TunnelConfig {
        addresses: vec![IpNet::V4(push.address)],
        dns: push.dns.clone(),
        mtu: push.tun_mtu.unwrap_or(default_mtu),
        routes,
    };
    config.validate()?;
    Ok(config)
}

#[async_trait::async_trait]
impl VpnEngine for OpenVpnEngine {
    fn capabilities(&self) -> Capabilities {
        Self::static_capabilities()
    }

    /// Completes reset, TLS, key method 2 and the push over UDP, then starts the
    /// tunnel driver. Fails with its own error `CONNECT_MARGIN` before `ctx.deadline`;
    /// server and policy refusals are [`VpnError::Rejected`].
    async fn connect(&self, ctx: EngineContext) -> vpn_core::Result<EstablishedTunnel> {
        let started = Instant::now();
        let budget = ctx.deadline.timeout().saturating_sub(CONNECT_MARGIN);
        let deadline = ctx.deadline.with_margin(CONNECT_MARGIN);
        let socket = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            r = connect_socket(self.config.remote) => r?,
        };
        let auth = ControlAuth::new(&self.config.control_auth, unix_time());
        let mut control = ControlChannel::new(self.tls.clone(), self.config.remote.ip(), auth)?;
        control.set_rekey_timers(self.rekey);
        let mut inb = vec![0u8; BUF_SIZE];
        let mut transient = 0u64;
        while !control.is_established() {
            flush_control(&mut control, &socket, Instant::now(), &mut transient).await?;
            let until = deadline.instant();
            let wake = control
                .next_timeout()
                .map_or(until, |t| Instant::from_std(t).min(until));
            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
                _ = tokio::time::sleep_until(wake) => {
                    if deadline.has_passed() {
                        return Err(VpnError::Timeout { operation: "openvpn handshake", after: budget });
                    }
                }
                r = socket.recv(&mut inb) => {
                    if let Some(n) = check_io(r, &mut transient)?
                        && crate::wire::opcode(&inb[..n]).is_some_and(|op| !crate::wire::is_data(op))
                    {
                        control.handle_datagram(&inb[..n], Instant::now().into_std())?;
                    }
                }
            }
        }
        flush_control(&mut control, &socket, Instant::now(), &mut transient).await?;
        let est = control.take_established().expect("established once");
        let config = tunnel_config(&est.push, self.config.mtu)?;
        let data = DataKeys::new(&est.keys, est.push.peer_id, true);
        drop(est.keys);
        tracing::debug!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            retransmits = control.retransmits(),
            tls = ?est.tls_version,
            peer_id = est.push.peer_id,
            "openvpn handshake completed"
        );
        let _ = ctx.events.try_send(SessionEvent::HandshakeCompleted);
        let (packets, engine_packets) = packet_channel(ctx.packet_capacity);
        let driver = tokio::spawn(driver::run(DriverParams {
            control,
            data,
            socket,
            packets: engine_packets,
            routes: config.routes.clone(),
            local: est.push.address.addr().into(),
            mtu: usize::from(config.mtu),
            ping: est.push.ping.map(|s| Duration::from_secs(u64::from(s))),
            ping_restart: est
                .push
                .ping_restart
                .map(|s| Duration::from_secs(u64::from(s))),
            events: ctx.events.clone(),
            cancel: ctx.cancel.clone(),
        }));
        debug_assert!(usize::from(config.mtu) + OVERHEAD < BUF_SIZE);
        Ok(EstablishedTunnel {
            config,
            packets,
            driver,
        })
    }
}

#[cfg(test)]
mod tests;

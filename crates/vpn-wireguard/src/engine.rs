//! [`vpn_core::VpnEngine`] implementation over boringtun.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::time::Duration;

use boringtun::noise::{Packet, Tunn, TunnResult};
use tokio::net::UdpSocket;
use vpn_core::{
    Capabilities, EngineContext, EstablishedTunnel, OperatingMode, ProtocolKind, SessionEvent,
    TunnelConfig, VpnEngine, VpnError, packet_channel,
};

use crate::config::WireGuardConfig;
use crate::driver::{self, BUF_SIZE, DriverParams, check_io, send};

/// Interval between handshake initiation retransmissions during connect.
const HANDSHAKE_RESEND: Duration = Duration::from_secs(5);
/// Requested kernel receive buffer of the tunnel socket; the kernel caps the request at
/// its configured maximum. The Linux default (208 KiB) queues about 93 full-size
/// datagrams, a quarter of the netstack's default 512 KiB TCP window, so a burst that
/// arrives while the driver task is not running is dropped before the driver sees it.
const UDP_RECV_BUFFER: usize = 4 * 1024 * 1024;

/// Userspace WireGuard engine for a single peer.
pub struct WireGuardEngine {
    config: WireGuardConfig,
    rebinding: bool,
}

impl WireGuardEngine {
    /// Validates `config` and creates the engine with default expiry behavior (driver stays
    /// alive after `ConnectionExpired` and re-handshakes on the next outbound packet).
    pub fn new(config: WireGuardConfig) -> Result<Self, VpnError> {
        config.validate()?;
        Ok(Self {
            config,
            rebinding: false,
        })
    }

    /// Validates `config` and creates an engine for opt-in managed session rebinding.
    ///
    /// Connection attempts require a fresh, verified response to their own initiation.
    /// On WireGuard `ConnectionExpired`, the driver exits with [`VpnError::TunnelLost`]
    /// so the session supervisor retires the old generation and establishes a fresh one.
    pub fn new_rebinding(config: WireGuardConfig) -> Result<Self, VpnError> {
        config.validate()?;
        Ok(Self {
            config,
            rebinding: true,
        })
    }

    /// Capabilities of every WireGuard engine; needs no instance.
    pub fn static_capabilities() -> Capabilities {
        Capabilities {
            protocol: ProtocolKind::WireGuard,
            modes: vec![OperatingMode::Userspace],
            ipv4: true,
            ipv6: true,
            interactive_auth: false,
        }
    }
}

fn random_u32() -> Result<u32, VpnError> {
    getrandom::u32().map_err(|e| VpnError::Engine(format!("rng: {e}")))
}

/// Resolves the peer endpoint and returns a UDP socket connected to it.
async fn connect_socket(endpoint: &str) -> Result<(UdpSocket, SocketAddr), VpnError> {
    let endpoint = tokio::net::lookup_host(endpoint)
        .await?
        .next()
        .ok_or_else(|| VpnError::Config("peer.endpoint resolved to no address".into()))?;
    let local: SocketAddr = if endpoint.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local).await?;
    if let Err(e) = socket2::SockRef::from(&socket).set_recv_buffer_size(UDP_RECV_BUFFER) {
        tracing::debug!(?e, "could not enlarge the udp receive buffer");
    }
    socket.connect(endpoint).await?;
    Ok((socket, endpoint))
}

#[async_trait::async_trait]
impl VpnEngine for WireGuardEngine {
    fn capabilities(&self) -> Capabilities {
        Self::static_capabilities()
    }

    /// Resolves the peer endpoint, completes a WireGuard handshake and starts the
    /// tunnel driver.
    ///
    /// The endpoint host name is resolved with the operating system resolver; this is
    /// the only lookup outside the tunnel. Only the first resolved address is used.
    async fn connect(&self, ctx: EngineContext) -> vpn_core::Result<EstablishedTunnel> {
        let cfg = &self.config;
        let peer = &cfg.peer;
        let (socket, endpoint) = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            r = connect_socket(&peer.endpoint) => r?,
        };
        let peer_ip = Some(endpoint.ip());

        let mut tunn = Tunn::new(
            cfg.private_key.to_static_secret(),
            boringtun::x25519::PublicKey::from(peer.public_key.as_bytes()),
            peer.preshared_key.as_ref().map(|k| k.psk_bytes()),
            peer.persistent_keepalive,
            random_u32()? & 0x00FF_FFFF,
            None,
        );
        let mut out = vec![0u8; BUF_SIZE];
        let mut inb = vec![0u8; BUF_SIZE];
        let mut transient_io = 0u64;

        if let TunnResult::WriteToNetwork(b) = tunn.format_handshake_initiation(&mut out, false) {
            send(&socket, b, &mut transient_io).await?;
        }
        let mut resend = pin!(tokio::time::sleep(HANDSHAKE_RESEND));
        let rebinding = self.rebinding;
        // Default connects accept either side of an authenticated handshake. Rebinding
        // requires a response verified against this attempt's own initiation.
        let mut confirmed_response = false;
        while !confirmed_response && (rebinding || tunn.time_since_last_handshake().is_none()) {
            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
                r = socket.recv(&mut inb) => {
                    let Some(n) = check_io(r, &mut transient_io)? else { continue };
                    let is_handshake_response = rebinding && matches!(
                        Tunn::parse_incoming_packet(&inb[..n]),
                        Ok(Packet::HandshakeResponse(_))
                    );
                    // Advance boringtun's clock first: the session-established time it
                    // records (and so the 120 s rekey) is relative to its last timer update.
                    if let TunnResult::WriteToNetwork(b) = tunn.update_timers(&mut out) {
                        send(&socket, b, &mut transient_io).await?;
                    }
                    match tunn.decapsulate(peer_ip, &inb[..n], &mut out) {
                        TunnResult::WriteToNetwork(b) => {
                            let emitted_data = is_handshake_response && matches!(
                                Tunn::parse_incoming_packet(b),
                                Ok(Packet::PacketData(_))
                            );
                            send(&socket, b, &mut transient_io).await?;
                            while let TunnResult::WriteToNetwork(b) =
                                tunn.decapsulate(peer_ip, &[], &mut out)
                            {
                                send(&socket, b, &mut transient_io).await?;
                            }
                            // A verified response emits an encrypted keepalive;
                            // a responder slot or inbound transport does not qualify.
                            if emitted_data && tunn.time_since_last_handshake().is_some() {
                                confirmed_response = true;
                            }
                        }
                        TunnResult::Err(e) => tracing::debug!(?e, "handshake datagram rejected"),
                        _ => {}
                    }
                }
                _ = &mut resend => {
                    if let TunnResult::WriteToNetwork(b) =
                        tunn.format_handshake_initiation(&mut out, true)
                    {
                        send(&socket, b, &mut transient_io).await?;
                    }
                    resend.as_mut().reset(tokio::time::Instant::now() + HANDSHAKE_RESEND);
                }
            }
        }
        tracing::debug!(transient_io, "wireguard handshake completed");

        let _ = ctx.events.try_send(SessionEvent::HandshakeCompleted);
        let initial = tunn.time_since_last_handshake();
        let (packets, engine_packets) = packet_channel(ctx.packet_capacity);
        let driver = tokio::spawn(driver::run(DriverParams {
            tunn,
            socket,
            endpoint,
            packets: engine_packets,
            allowed_ips: peer.allowed_ips.clone(),
            mtu: usize::from(cfg.mtu),
            initial,
            events: ctx.events.clone(),
            cancel: ctx.cancel.clone(),
            exit_on_expiry: rebinding,
        }));
        Ok(EstablishedTunnel {
            config: TunnelConfig {
                addresses: cfg.addresses.clone(),
                dns: cfg.dns.clone(),
                mtu: cfg.mtu,
                routes: peer.allowed_ips.clone(),
            },
            packets,
            driver,
        })
    }
}

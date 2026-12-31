//! [`vpn_core::VpnEngine`] implementation for OpenVPN over UDP and TCP.
//!
//! Each connect attempt tries the configured remotes in turn, as openvpn walks its
//! connection list. A remote is resolved afresh and has a slice of what is left of the
//! attempt's deadline: `max(3 s, remaining / remotes left)`. Each address it resolves to
//! gets its own connection and control channel, within that slice. A remote that cannot be
//! resolved, does not answer in its slice, reports two ICMP errors before its server
//! reset, or refuses or closes the TCP connection, on every address, gives way to the next; a refusal
//! ([`VpnError::Rejected`]) ends the attempt at once, as another remote of the same
//! service would refuse it too.
//!
//! The engine remembers where to start: the next attempt, retry or rebind begins at the
//! remote that last connected, or past the remotes the previous attempt tried in vain.
//! So when silent remotes use up one attempt's deadline, the following attempts still
//! reach the remotes after them.
//!
//! An established tunnel's driver ends with [`VpnError::TunnelLost`] when the server
//! sends no authenticated traffic for its pushed `ping-restart` time, sends an exit
//! notification, closes the TCP connection, refuses the credentials on a renegotiation, or no renegotiation
//! replaces the data channel key before it expires (`tran-window` after the first
//! attempt to replace it). A session from `TunnelSession::connect_managed` (the client's
//! `connect_rebinding`) reconnects through the same engine after any of these; every
//! other driver error ends the session. Apart from where to start in the remote list,
//! the engine keeps no state between attempts: a pushed `auth-token` dies with its
//! attempt, and the next attempt starts over with the configured password or a new
//! prompt. One constructor serves both kinds of session.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use secrecy::ExposeSecret;
use tokio::net::UdpSocket;
use tokio::time::Instant;
use vpn_core::{
    Capabilities, ConnectDeadline, EngineContext, EstablishedTunnel, MIN_IPV6_MTU, OperatingMode,
    PromptRequest, ProtocolKind, SessionEvent, TunnelConfig, VpnEngine, VpnError,
    is_tunnel_unicast_v6, packet_channel,
};
use zeroize::Zeroizing;

use crate::config::{
    OpenVpnConfig, Transport, parse_ca, parse_certs, split_transport, validate_password,
};
use crate::control::{ControlChannel, Credentials, RekeyTimers};
use crate::control_auth::ControlAuth;
use crate::data::{DataKeys, OVERHEAD};
use crate::driver::{self, BUF_SIZE, DriverParams, flush_control};
use crate::link::{Link, LinkEvent};
use crate::push::PushOptions;
use crate::tls;

/// The engine gives up this long before the session's connect timeout, so its own
/// typed error wins over the outer timeout that drops the future.
const CONNECT_MARGIN: Duration = Duration::from_millis(500);
/// Requested kernel receive buffer of the tunnel socket (see the WireGuard engine).
const UDP_RECV_BUFFER: usize = 4 * 1024 * 1024;
/// Shortest share of the attempt's deadline one remote gets, while time is left.
const MIN_REMOTE_SLICE: Duration = Duration::from_secs(3);
/// ICMP errors (port or host unreachable) before the server's reset that move on to
/// the next remote. The server is unauthenticated then, so one spoofed error is not
/// enough to switch.
const UNREACHABLE_ERRORS: u64 = 2;

/// Userspace OpenVPN client engine for one service (experimental).
pub struct OpenVpnEngine {
    config: OpenVpnConfig,
    tls: Arc<rustls::ClientConfig>,
    rekey: RekeyTimers,
    /// Index of the remote the next connect attempt starts with.
    next_remote: AtomicUsize,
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
        let client_cert = match &config.client_cert {
            Some(c) => Some((
                parse_certs(&c.cert_chain_pem, "client certificate")?,
                c.key.to_der()?,
            )),
            None => None,
        };
        let tls = tls::client_config_trusting(
            parse_ca(&config.ca_pem)?,
            client_cert,
            config.verify_x509_name.clone(),
            config.security,
        )?;
        let rekey = RekeyTimers::new(config.reneg_sec);
        Ok(Self {
            config,
            tls,
            rekey,
            next_remote: AtomicUsize::new(0),
        })
    }

    /// Capabilities of every OpenVPN engine; needs no instance.
    pub fn static_capabilities() -> Capabilities {
        Capabilities {
            protocol: ProtocolKind::OpenVpn,
            modes: vec![OperatingMode::Userspace],
            ipv4: true,
            ipv6: true,
            interactive_auth: true,
        }
    }

    /// True when a connect attempt asks the user for the password.
    pub fn needs_prompter(&self) -> bool {
        self.config.needs_prompter()
    }

    /// Replaces the renegotiation timers, so tests run `hand-window` and `tran-window`
    /// in seconds.
    #[cfg(test)]
    pub(crate) fn with_rekey_timers(mut self, rekey: RekeyTimers) -> Self {
        self.rekey = rekey;
        self
    }

    /// The password for this attempt: the configured one, or one prompt before any
    /// packet is sent, with the deadline paused. A dismissed prompt cancels the attempt.
    async fn password(&self, ctx: &EngineContext) -> Result<Option<Zeroizing<String>>, VpnError> {
        let Some(auth) = &self.config.user_auth else {
            return Ok(None);
        };
        let password = match &auth.password {
            Some(p) => Zeroizing::new(p.expose_secret().to_owned()),
            None => {
                let label = format!("OpenVPN password for {}", auth.username);
                let answer = ctx.prompt(PromptRequest::Secret { label }).await?;
                let password = Zeroizing::new(answer.expose_secret().to_owned());
                // Terminal: the same answer would fail every retry.
                validate_password(&password).map_err(|e| match e {
                    VpnError::Config(m) => VpnError::Rejected(format!("entered {m}")),
                    other => other,
                })?;
                password
            }
        };
        Ok(Some(password))
    }

    /// Resolves `remote` within `until` to its addresses, in resolver order.
    async fn resolve(
        remote: &str,
        until: Instant,
        ctx: &EngineContext,
    ) -> Result<Vec<SocketAddr>, VpnError> {
        let addrs: Vec<SocketAddr> = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            _ = tokio::time::sleep_until(until) => return Err(VpnError::Handshake(format!(
                "remote {remote}: name resolution timed out"
            ))),
            r = tokio::net::lookup_host(remote) => r
                .map_err(|e| VpnError::Handshake(format!("remote {remote}: {e}")))?
                .collect(),
        };
        if addrs.is_empty() {
            return Err(VpnError::Handshake(format!("remote {remote}: no address")));
        }
        Ok(addrs)
    }

    /// Tries each of `addrs` in order until `until`: an address that fails (a socket
    /// error, the ICMP cutoff, or silence) gives way to the next while time is left.
    async fn connect_addresses(
        &self,
        transport: Transport,
        addrs: &[SocketAddr],
        until: Instant,
        password: Option<&Zeroizing<String>>,
        ctx: &EngineContext,
    ) -> Result<(ControlChannel, Link, SocketAddr), VpnError> {
        let mut last = None;
        for &addr in addrs {
            if last.is_some() && Instant::now() >= until {
                break;
            }
            let _ = ctx
                .events
                .try_send(SessionEvent::RemoteSelected { remote: addr });
            tracing::debug!(%addr, "trying openvpn server address");
            // Each address starts from the configured password: a token is bound to
            // the server that issued it.
            let credentials = self
                .config
                .user_auth
                .as_ref()
                .zip(password)
                .map(|(a, p)| Credentials::new(a.username.clone(), p.clone()));
            match self
                .handshake(transport, addr, until, credentials, ctx)
                .await
            {
                Ok((control, link)) => return Ok((control, link, addr)),
                Err(e @ (VpnError::Rejected(_) | VpnError::Cancelled)) => return Err(e),
                Err(e) => {
                    tracing::debug!(%addr, error = %e, "openvpn server address failed");
                    last = Some(telling(last, e));
                }
            }
        }
        Err(last.unwrap_or_else(|| VpnError::Handshake("no address to try".into())))
    }

    /// Runs reset, TLS, key method 2 and the push against one server until `until`.
    async fn handshake(
        &self,
        transport: Transport,
        remote: SocketAddr,
        until: Instant,
        credentials: Option<Credentials>,
        ctx: &EngineContext,
    ) -> Result<(ControlChannel, Link), VpnError> {
        let started = Instant::now();
        let timed_out = || VpnError::Timeout {
            operation: "openvpn handshake",
            after: started.elapsed(),
        };
        let mut link = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            r = connect_link(transport, remote) => r?,
            _ = tokio::time::sleep_until(until) => return Err(timed_out()),
        };
        let auth = ControlAuth::new(&self.config.control_auth, unix_time());
        let mut control = ControlChannel::new(self.tls.clone(), remote.ip(), auth)?;
        control.set_stream(link.is_stream());
        control.set_rekey_timers(self.rekey);
        control.set_security_policy(self.config.security, ctx.legacy.clone());
        if let Some(c) = credentials {
            control.set_credentials(c);
        }
        let mut inb = vec![0u8; BUF_SIZE];
        let mut transient = 0u64;
        while !control.is_established() {
            // The select below may always find a packet first.
            if Instant::now() >= until {
                return Err(timed_out());
            }
            flush_control(&mut control, &mut link, Instant::now(), &mut transient)
                .await
                .map_err(before_established)?;
            if control.awaiting_server() && transient >= UNREACHABLE_ERRORS {
                return Err(VpnError::Handshake(format!(
                    "remote {remote}: unreachable ({transient} ICMP errors)"
                )));
            }
            let wake = control
                .next_timeout()
                .map_or(until, |t| Instant::from_std(t).min(until));
            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
                _ = tokio::time::sleep_until(wake) => {
                    if Instant::now() >= until {
                        return Err(timed_out());
                    }
                }
                r = link.recv(&mut inb, &mut transient) => {
                    if let Some(LinkEvent::Packet(n)) = r.map_err(before_established)?
                        && crate::wire::opcode(&inb[..n]).is_some_and(|op| !crate::wire::is_data(op))
                    {
                        control.handle_datagram(&inb[..n], Instant::now().into_std())?;
                    }
                }
            }
        }
        flush_control(&mut control, &mut link, Instant::now(), &mut transient)
            .await
            .map_err(before_established)?;
        Ok((control, link))
    }

    /// Tries each remote in order within `deadline`; see the module documentation.
    async fn connect_any(
        &self,
        deadline: &ConnectDeadline,
        ctx: &EngineContext,
    ) -> Result<(ControlChannel, Link, SocketAddr), VpnError> {
        let password = self.password(ctx).await?;
        let remotes = &self.config.remotes;
        let n = remotes.len();
        let start = self.next_remote.load(Ordering::Relaxed) % n;
        let mut last = None;
        for step in 0..n {
            let i = (start + step) % n;
            let remote = &remotes[i];
            let now = Instant::now();
            let end = deadline.instant();
            if now >= end {
                // Not tried: the next attempt starts here.
                self.next_remote.store(i, Ordering::Relaxed);
                break;
            }
            let left = u32::try_from(n - step).unwrap_or(u32::MAX);
            let slice = MIN_REMOTE_SLICE.max((end - now) / left);
            let until = (now + slice).min(end);
            tracing::debug!(remote = %remote, index = i, "trying openvpn remote");
            let attempt = async {
                let (transport, address) = split_transport(remote);
                let addrs = Self::resolve(address, until, ctx).await?;
                self.connect_addresses(transport, &addrs, until, password.as_ref(), ctx)
                    .await
            };
            match attempt.await {
                Ok(done) => {
                    // Rebinds and retries start with the remote in use.
                    self.next_remote.store(i, Ordering::Relaxed);
                    return Ok(done);
                }
                Err(e @ (VpnError::Rejected(_) | VpnError::Cancelled)) => {
                    self.next_remote.store(i, Ordering::Relaxed);
                    return Err(e);
                }
                Err(e) => {
                    tracing::debug!(remote = %remote, error = %e, "openvpn remote failed");
                    self.next_remote.store((i + 1) % n, Ordering::Relaxed);
                    last = Some(telling(last, e));
                }
            }
        }
        Err(match last {
            Some(e @ VpnError::AuthenticationFailed(_)) => e,
            // Every remote failed before the deadline: report the last failure.
            Some(e) if !deadline.has_passed() => e,
            _ => VpnError::Timeout {
                operation: "openvpn handshake",
                after: deadline.timeout().saturating_sub(CONNECT_MARGIN),
            },
        })
    }
}

/// Seconds since the Unix epoch, truncated to 32 bits as openvpn puts it in packet ids;
/// a clock before 1970 sends 0.
fn unix_time() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32)
}

/// A connection lost during the handshake is a failed attempt, not a lost tunnel.
fn before_established(e: VpnError) -> VpnError {
    match e {
        VpnError::TunnelLost(m) => VpnError::Handshake(m),
        other => other,
    }
}

async fn connect_link(transport: Transport, remote: SocketAddr) -> Result<Link, VpnError> {
    match transport {
        Transport::Udp => connect_udp(remote).await.map(Link::Udp),
        Transport::Tcp => Link::connect_tcp(remote)
            .await
            .map_err(|e| VpnError::Handshake(format!("remote {remote}: TCP: {e}"))),
    }
}

async fn connect_udp(remote: SocketAddr) -> Result<UdpSocket, VpnError> {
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

/// Interface configuration from a validated push, and warnings for the user. The
/// `redirect_gateway` settings of `client` add the default routes that the server did not
/// push. IPv6 is left out when the server assigns no address or the MTU is too small for
/// it; IPv4 goes on then.
pub(crate) fn tunnel_config(
    push: &PushOptions,
    client: &OpenVpnConfig,
) -> Result<(TunnelConfig, Vec<String>), VpnError> {
    let mtu = push.tun_mtu.unwrap_or(client.mtu);
    let mut addresses = vec![IpNet::V4(push.address)];
    let mut routes = vec![IpNet::V4(push.address.trunc())];
    let mut add = |route: IpNet| {
        if !routes.contains(&route) {
            routes.push(route);
        }
    };
    push.routes.iter().for_each(|r| add(IpNet::V4(*r)));
    if client.redirect_gateway {
        add(IpNet::V4(Ipv4Net::default()));
    }
    let mut warnings = Vec::new();
    let has_ipv6 = match push.address6 {
        Some(_) if mtu < MIN_IPV6_MTU => {
            warnings.push(format!(
                "the tunnel MTU {mtu} is below {MIN_IPV6_MTU}, which IPv6 needs; \
                 the tunnel carries only IPv4"
            ));
            false
        }
        Some(address) => {
            addresses.push(IpNet::V6(address));
            add(IpNet::V6(address.trunc()));
            push.routes6.iter().for_each(|r| add(IpNet::V6(*r)));
            if client.redirect_gateway_ipv6 {
                add(IpNet::V6(Ipv6Net::default()));
            }
            true
        }
        None => {
            if client.redirect_gateway_ipv6 {
                warnings.push(
                    "redirect_gateway_ipv6 has no effect: the server assigned no IPv6 address"
                        .into(),
                );
            }
            if !push.routes6.is_empty() || push.dns.iter().any(IpAddr::is_ipv6) {
                warnings.push(
                    "the server pushed IPv6 routes or DNS servers but no IPv6 address; \
                     they are not used"
                        .into(),
                );
            }
            false
        }
    };
    let mut dns = Vec::new();
    for server in &push.dns {
        match server {
            IpAddr::V6(_) if !has_ipv6 => {}
            IpAddr::V6(ip) if !is_tunnel_unicast_v6(*ip) => warnings.push(format!(
                "DNS server {server} is no address inside a tunnel and is not used"
            )),
            _ => dns.push(*server),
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

#[async_trait::async_trait]
impl VpnEngine for OpenVpnEngine {
    fn capabilities(&self) -> Capabilities {
        Self::static_capabilities()
    }

    /// Asks for the password when the configuration has none, then completes reset,
    /// TLS, key method 2 and the push with the first remote that answers, and
    /// starts the tunnel driver. Fails with its own error `CONNECT_MARGIN` before
    /// `ctx.deadline`; server and policy refusals are [`VpnError::Rejected`].
    async fn connect(&self, ctx: EngineContext) -> vpn_core::Result<EstablishedTunnel> {
        let started = Instant::now();
        let deadline = ctx.deadline.with_margin(CONNECT_MARGIN);
        let (mut control, link, remote) = self.connect_any(&deadline, &ctx).await?;
        let est = control.take_established().expect("established once");
        let (config, warnings) = tunnel_config(&est.push, &self.config)?;
        let data = DataKeys::new(&est.keys, est.push.peer_id, true);
        drop(est.keys);
        tracing::debug!(
            %remote,
            tcp = link.is_stream(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            retransmits = control.retransmits(),
            tls = ?est.tls_version,
            peer_id = est.push.peer_id,
            "openvpn handshake completed"
        );
        let _ = ctx.events.try_send(SessionEvent::HandshakeCompleted);
        for warning in warnings {
            let _ = ctx.events.try_send(SessionEvent::Warning(warning));
        }
        let (packets, engine_packets) = packet_channel(ctx.packet_capacity);
        let driver = tokio::spawn(driver::run(DriverParams {
            control,
            data,
            link,
            packets: engine_packets,
            routes: config.routes.clone(),
            local: config.addresses.iter().map(IpNet::addr).collect(),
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

/// The failure to report of two in a row: a server that refused our certificate says more
/// than one that did not answer, whatever their order.
fn telling(last: Option<VpnError>, next: VpnError) -> VpnError {
    match last {
        Some(e @ VpnError::AuthenticationFailed(_)) => e,
        _ => next,
    }
}

#[cfg(test)]
mod tests;

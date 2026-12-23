//! The long-lived L2TP/PPP session of an L2TP/IPsec tunnel (RFC 2661, RFC 1661, ADR 0012).
//!
//! It sits between the driver's packet channel, which carries the L2TP UDP payloads of the
//! transport-mode child, and the netstack's packet channel, which carries inner IPv4. The
//! driver has already authenticated, decrypted and checked every payload against the
//! child's selectors, so the session treats that channel as its ESP transport and never
//! sees key material. In order, it:
//! - brings up one tunnel and one call (SCCRQ to ICCN, waiting for the ICCN's ACK);
//! - negotiates LCP, mutual EAP-TLS under the L2TP tolerances and IPCP with DNS;
//! - publishes the [`TunnelConfig`] once IPCP completes;
//! - then relays IPv4 both ways, filtered by the shared packet policy against the
//!   caller's routes, until it is cancelled, the netstack goes away, or the link is lost.
//!
//! There is no absolute deadline and no packet cap. Liveness comes from the control
//! channel and from LCP:
//! - every control message of ours is retransmitted after 1, 2 and 4 s, and the tunnel is
//!   lost when the last wait of 8 s ends unacknowledged;
//! - a Hello goes out after 60 s without anything from the peer (RFC 2661 §5.5), also
//!   while the peer has acknowledged a setup request without answering it yet, and the
//!   peer's Hellos are acknowledged;
//! - an LCP Echo-Request goes out every 20 s, and three unanswered ones lose the link.
//!
//! The peer's LCP Terminate-Request is acknowledged and ends the session; unknown LCP
//! codes get a Code-Reject and keep the link.
//!
//! Whatever ends the session, it tears down what the peer knows of: CDN and then StopCCN
//! once the call reached ICCN, StopCCN alone after SCCCN, StopCCN after the peer's CDN,
//! and a drain of re-ACKs after the peer's StopCCN. That takes at most 2 s in total,
//! including any wait for room in the driver channel; once the session is established
//! it never waits on that channel, so cancellation is always seen. The caller then drops
//! the driver channel, and the driver deletes the IKE SA.

use std::convert::Infallible;
use std::net::IpAddr;
use std::time::Duration;

use bytes::Bytes;
use ipnet::IpNet;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpn_core::{
    EnginePackets, LegacyMechanism, LegacyReporter, NetstackPackets, TunnelConfig, VpnError,
    inbound_allowed, ipv4_source, outbound_allowed,
};
use vpn_l2tp::{
    EapTlsPolicy, EspTransport, Ids, Incoming, Phase, PppAuth, PppError, PppFrame, PppLink,
    PppLinkControl, PppLinkError, PppOptions, PppSetup, ProtectedCall, ProtectedError,
};

/// Waits between the transmissions of one control message: it is sent once and
/// retransmitted after each wait but the last; the peer is lost when the last wait ends.
const CONTROL_WAITS: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];
/// A Hello goes out after this long without any control or data message from the peer.
const HELLO_IDLE: Duration = Duration::from_secs(60);
/// PPP restart timer during negotiation (RFC 1661 §4.6).
const PPP_RESTART: Duration = Duration::from_secs(3);
/// Restart timer expiries since our last fresh Configure-Request after which negotiation
/// fails (RFC 1661 §4.6, Max-Configure).
const PPP_MAX_RESTARTS: u8 = 10;
/// The longest a teardown takes, including waits for room in the driver channel.
const TEARDOWN: Duration = Duration::from_secs(2);
/// The tunnel MTU never exceeds this, whatever MRU the peer negotiates. It is also the
/// MRU our LCP Configure-Request asks for, so a peer with the default MRU of 1500 sends
/// no inbound packet larger than the tunnel MTU.
pub(crate) const MAX_MTU: usize = 1400;
/// The driver MTU for the transport child: the largest L2TP data message the session
/// sends, a [`MAX_MTU`] packet in PPP and L2TP framing, plus the IPv4 and UDP headers the
/// driver counts against it.
pub(crate) const DRIVER_MTU: usize =
    MAX_MTU + FRAMED_IPV4.len() + vpn_l2tp::DATA_HEADER_LEN + IPV4_UDP_HEADERS;
// The LCP replies of the open link carry the same four-byte PPP header as IPv4.
const _: () = assert!(vpn_l2tp::LCP_REPLY_LIMIT <= MAX_MTU);
/// IPv4 and UDP headers of a transport-mode payload (RFC 791, RFC 768).
const IPV4_UDP_HEADERS: usize = 28;
/// Data payloads that may arrive between ICCN and its ACK; they are replayed into PPP.
const EARLY_PAYLOADS: usize = 8;
/// Call serial number and transmit speed in the ICRQ and ICCN.
const SERIAL: u32 = 1;
const SPEED: u32 = 10_000_000;
/// IPv4 with address and control fields; ACFC and PFC are never negotiated.
const FRAMED_IPV4: [u8; 4] = [255, 3, 0x00, 0x21];
/// The EAP-TLS tolerances ADR 0012 approves for the L2TP path only: TLS 1.2 beside 1.3,
/// and an EAP-Success id one past the last response id, after mutual TLS.
pub(crate) const L2TP_EAP_POLICY: EapTlsPolicy = EapTlsPolicy {
    allow_tls12: true,
    success_id_plus_one: true,
};

/// What the session needs from its caller.
pub(crate) struct SessionConfig {
    /// Our L2TP tunnel and session ids.
    pub(crate) ids: Ids,
    /// The PPP EAP-TLS identities or MS-CHAPv2 credentials.
    pub(crate) auth: PppAuth,
    /// Networks routed through the tunnel; inner packets outside them are dropped.
    pub(crate) routes: Vec<IpNet>,
}

/// How the session talks to its owner.
pub(crate) struct SessionContext {
    /// Cancelled when the session must tear down and stop.
    pub(crate) cancel: CancellationToken,
    /// Receives the tunnel configuration once IPCP completes.
    pub(crate) established: oneshot::Sender<TunnelConfig>,
    /// Told when the session answers an MS-CHAPv2 challenge.
    pub(crate) legacy: LegacyReporter,
}

/// The driver's side of the transport child. The driver opens and authenticates every
/// ESP packet and seals every payload, so both directions pass L2TP through unchanged.
struct DriverTransport;

impl EspTransport for DriverTransport {
    type Packet = Vec<u8>;
    type Failure = Infallible;

    fn seal(&mut self, frame: &[u8]) -> Result<Vec<u8>, Infallible> {
        Ok(frame.to_vec())
    }

    fn open(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, Infallible> {
        Ok(Some(packet.to_vec()))
    }
}

type Call = ProtectedCall<DriverTransport>;

fn transport_stopped() -> VpnError {
    VpnError::TunnelLost("IPsec transport stopped".into())
}

/// Runs the session until cancellation, the netstack closing its channel, or the loss of
/// the link. Every way out tears down what the peer knows of, within [`TEARDOWN`]: CDN
/// and StopCCN for a call that reached ICCN, StopCCN alone for a tunnel past SCCCN.
/// Cancellation returns [`VpnError::Cancelled`] before the [`TunnelConfig`] is published
/// and `Ok` afterwards, as does a closed netstack; a lost link returns
/// [`VpnError::TunnelLost`], and a failed setup its own error.
pub(crate) async fn run(
    driver: NetstackPackets,
    netstack: EnginePackets,
    config: SessionConfig,
    ctx: SessionContext,
) -> vpn_core::Result<()> {
    let SessionConfig { ids, auth, routes } = config;
    let SessionContext {
        cancel,
        established,
        legacy,
    } = ctx;
    let mut wire = Wire {
        tx: driver.tx,
        rx: driver.rx,
    };
    let (mut call, first) = match ProtectedCall::start(DriverTransport, ids, SERIAL, SPEED) {
        Ok(started) => started,
        Err(never) => match never {},
    };
    let opened = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(VpnError::Cancelled),
        r = open_call(&mut wire, &mut call, first) => r,
    };
    let early = match opened {
        Ok(early) => early,
        Err(e) => {
            teardown(&mut wire, &mut call).await;
            return Err(e);
        }
    };
    let options = PppOptions {
        request_dns: true,
        eap: L2TP_EAP_POLICY,
        mru: Some(MAX_MTU as u16),
    };
    let (mut setup, first) = match PppSetup::try_start(call, auth, options) {
        Ok(started) => started,
        Err((mut call, e)) => {
            teardown(&mut wire, &mut call).await;
            return Err(ppp_failure(e));
        }
    };
    let negotiated = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(VpnError::Cancelled),
        r = negotiate(&mut wire, &mut setup, first, early, &legacy) => r,
    };
    if let Err(e) = negotiated {
        let mut call = setup.into_call();
        teardown(&mut wire, &mut call).await;
        return Err(e);
    }
    let Some((call, link, control)) = setup.open(Instant::now().into_std()) else {
        return Err(VpnError::Handshake(
            "incomplete L2TP PPP negotiation".into(),
        ));
    };
    // One MTU for both directions, for the session's filters and the netstack alike: no
    // more than the peer may receive, nor than it agreed to send us.
    let mtu = link.peer_mru.min(link.mru).min(MAX_MTU);
    let mut session = Data {
        wire,
        call,
        control,
        local: IpAddr::V4(link.local),
        mtu,
        routes,
        flight: None,
        idle_since: Instant::now(),
        dropped_in: 0,
        dropped_out: 0,
    };
    let published = tunnel_config(&link, mtu, &session.routes).and_then(|tunnel| {
        // A dropped receiver means the connect attempt was abandoned.
        established.send(tunnel).map_err(|_| VpnError::Cancelled)
    });
    if let Err(e) = published {
        teardown(&mut session.wire, &mut session.call).await;
        return Err(e);
    }
    let result = session.relay(netstack, &cancel).await;
    tracing::debug!(
        dropped_in = session.dropped_in,
        dropped_out = session.dropped_out,
        ok = result.is_ok(),
        "l2tp session stopped"
    );
    result
}

fn tunnel_config(link: &PppLink, mtu: usize, routes: &[IpNet]) -> vpn_core::Result<TunnelConfig> {
    let tunnel = TunnelConfig {
        addresses: vec![IpNet::from(IpAddr::V4(link.local))],
        dns: link.dns.iter().copied().map(IpAddr::V4).collect(),
        mtu: u16::try_from(mtu).map_err(|_| VpnError::Engine("L2TP MTU out of range".into()))?,
        routes: routes.to_vec(),
    };
    tunnel.validate()?;
    Ok(tunnel)
}

/// The session's side of the driver channel.
struct Wire {
    tx: tokio::sync::mpsc::Sender<Bytes>,
    rx: tokio::sync::mpsc::Receiver<Bytes>,
}

impl Wire {
    /// Waits for room in the driver channel. Only setup and teardown wait, both raced
    /// against cancellation or bounded by [`TEARDOWN`].
    async fn send(&self, payload: Vec<u8>) -> Result<(), VpnError> {
        self.tx
            .send(Bytes::from(payload))
            .await
            .map_err(|_| transport_stopped())
    }

    /// Never waits: `false` when the driver channel is full and the payload was dropped.
    /// Everything the established session sends is either lossy or retransmitted.
    fn offer(&self, payload: Vec<u8>) -> Result<bool, VpnError> {
        match self.tx.try_send(Bytes::from(payload)) {
            Ok(()) => Ok(true),
            Err(TrySendError::Full(_)) => Ok(false),
            Err(TrySendError::Closed(_)) => Err(transport_stopped()),
        }
    }
}

/// A new control message, not a ZLB acknowledgement (RFC 2661 §5.8).
fn is_message(frame: &[u8]) -> bool {
    frame.first().is_some_and(|b| b & 0x80 != 0) && frame.len() > 12
}

/// An LCP or IPCP Configure-Request in an L2TP data message of ours: the only
/// transmissions that restart the PPP restart timer (RFC 1661 §4.6).
fn is_configure_request(l2tp: &[u8]) -> bool {
    matches!(
        l2tp.get(6..11),
        Some([255, 3, 0xc0, 0x21, 1] | [255, 3, 0x80, 0x21, 1])
    ) && l2tp[0] & 0x80 == 0
}

/// Reports MS-CHAPv2 when the L2TP data message of ours carries its Response: from then on
/// the gateway can work on the password, whether or not the link comes up.
fn report_chap(l2tp: &[u8], legacy: &LegacyReporter) {
    if l2tp[0] & 0x80 == 0 && matches!(l2tp.get(6..11), Some([255, 3, 0xc2, 0x23, 2])) {
        legacy.report(LegacyMechanism::PppMschapv2);
    }
}

/// The retransmission schedule of our one outstanding control message.
struct Flight {
    /// Index into [`CONTROL_WAITS`] of the wait in progress.
    wait: usize,
    due: Instant,
}

impl Flight {
    fn start(now: Instant) -> Self {
        Self {
            wait: 0,
            due: now + CONTROL_WAITS[0],
        }
    }

    /// At `due`: `true` to retransmit and wait again, `false` when the last wait is over.
    fn next(&mut self, now: Instant) -> bool {
        if self.wait + 1 >= CONTROL_WAITS.len() {
            return false;
        }
        self.wait += 1;
        self.due = now + CONTROL_WAITS[self.wait];
        true
    }
}

/// Restarts the flight when `frame` is a new control message rather than a ZLB.
fn track(flight: &mut Option<Flight>, frame: &[u8]) {
    if is_message(frame) {
        *flight = Some(Flight::start(Instant::now()));
    }
}

/// Sends a reply of the call, and restarts the flight when it is a new control message.
async fn send_control(
    wire: &Wire,
    flight: &mut Option<Flight>,
    frame: Vec<u8>,
) -> Result<(), VpnError> {
    track(flight, &frame);
    wire.send(frame).await
}

/// The retransmission of the outstanding control message, once its wait is over. Fails,
/// closing the call, when the last wait ended without an acknowledgement.
fn retry_control(
    call: &mut Call,
    flight: &mut Option<Flight>,
) -> Result<Option<Vec<u8>>, VpnError> {
    let now = Instant::now();
    let Some(f) = flight.as_mut().filter(|f| now >= f.due) else {
        return Ok(None);
    };
    if !f.next(now) {
        call.close();
        return Err(VpnError::TunnelLost(
            "L2TP peer did not acknowledge a control message".into(),
        ));
    }
    let frame = call.retransmit().map_err(call_error)?;
    if frame.is_none() {
        *flight = None;
    }
    Ok(frame)
}

fn call_error(e: ProtectedError<Infallible>) -> VpnError {
    match e {
        ProtectedError::Call(e) => VpnError::Handshake(format!("L2TP control refused: {e:?}")),
        ProtectedError::ProtectionLost(never) => match never {},
    }
}

fn far_future() -> Instant {
    Instant::now() + Duration::from_secs(86_400)
}

/// Brings up the tunnel and the call: SCCRQ, SCCRP, SCCCN, ICRQ, ICRP, ICCN, and the
/// ACK of the ICCN. Returns the data payloads that arrived before that ACK.
///
/// A peer may acknowledge a request with a ZLB and answer it later. While it does, the
/// idle rule of the open call applies: after [`HELLO_IDLE`] without a message from the
/// peer a Hello goes out, on the usual retransmission schedule. Before SCCRP the peer's
/// tunnel id is unknown and no Hello can be addressed, so the wait simply ends there.
async fn open_call(
    wire: &mut Wire,
    call: &mut Call,
    first: Vec<u8>,
) -> Result<Vec<Bytes>, VpnError> {
    let mut flight = None;
    send_control(wire, &mut flight, first).await?;
    let mut early = Vec::new();
    let mut idle_since = Instant::now();
    loop {
        match call.phase() {
            Phase::Ppp if !call.awaiting_ack() => return Ok(early),
            Phase::WaitTunnel | Phase::WaitAck | Phase::WaitCall | Phase::Ppp => {}
            _ => {
                return Err(VpnError::Rejected(
                    "L2TP peer closed the tunnel during setup".into(),
                ));
            }
        }
        let due = flight.as_ref().map_or(idle_since + HELLO_IDLE, |f| f.due);
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(due) => {
                if flight.is_some() {
                    if let Some(frame) = retry_control(call, &mut flight)? {
                        wire.send(frame).await?;
                    }
                } else if call.phase() == Phase::WaitTunnel {
                    call.close();
                    return Err(VpnError::TunnelLost(
                        "L2TP peer did not answer the tunnel request".into(),
                    ));
                } else {
                    idle_since = Instant::now();
                    let hello = call.send_hello().map_err(call_error)?;
                    send_control(wire, &mut flight, hello).await?;
                }
            }
            p = wire.rx.recv() => {
                let p = p.ok_or_else(transport_stopped)?;
                match call.receive(&p).map_err(call_error)? {
                    Incoming::Reply(frame) => {
                        idle_since = Instant::now();
                        send_control(wire, &mut flight, frame).await?;
                    }
                    // PPP the peer started before our ICCN was acknowledged.
                    Incoming::Ppp(_) => {
                        idle_since = Instant::now();
                        if early.len() < EARLY_PAYLOADS {
                            early.push(p);
                        }
                    }
                    Incoming::Consumed => idle_since = Instant::now(),
                    Incoming::Dropped => {}
                }
                if !call.awaiting_ack() {
                    flight = None;
                }
            }
        }
    }
}

fn ppp_failure(e: PppError<Infallible>) -> VpnError {
    match e {
        PppError::Authentication => VpnError::Rejected("L2TP PPP authentication failed".into()),
        PppError::Refused(text) => VpnError::Rejected(format!(
            "L2TP gateway refused the MS-CHAPv2 credentials: {text}"
        )),
        PppError::Address(_) => VpnError::Rejected("L2TP IPCP negotiation failed".into()),
        PppError::Limit => VpnError::Handshake("L2TP PPP negotiation did not converge".into()),
        PppError::Protected(ProtectedError::ProtectionLost(never)) => match never {},
        PppError::State | PppError::Link | PppError::Protected(ProtectedError::Call(_)) => {
            VpnError::Rejected("L2TP PPP setup failed".into())
        }
    }
}

/// LCP, EAP-TLS and IPCP on the open call, through the ACK of the last IPCP request.
///
/// The restart timer runs from our last Configure-Request, sent or resent, and nothing
/// the peer sends restarts it (RFC 1661 §4.6): a peer that keeps retransmitting its own
/// request cannot starve the retransmission of a lost one of ours.
async fn negotiate(
    wire: &mut Wire,
    setup: &mut PppSetup<DriverTransport>,
    first: Vec<u8>,
    early: Vec<Bytes>,
    legacy: &LegacyReporter,
) -> Result<(), VpnError> {
    wire.send(first).await?;
    let mut restart = Instant::now() + PPP_RESTART;
    let mut restarts = 0;
    for p in early {
        if let Some(reply) = setup.receive(&p).map_err(ppp_failure)? {
            if is_configure_request(&reply) {
                restart = Instant::now() + PPP_RESTART;
                restarts = 0;
            }
            report_chap(&reply, legacy);
            wire.send(reply).await?;
        }
    }
    while setup.link().is_none() {
        match setup.phase() {
            Phase::Ppp => {}
            Phase::Closed => {
                return Err(VpnError::Rejected(
                    "L2TP PPP peer terminated the link during negotiation".into(),
                ));
            }
            _ => {
                return Err(VpnError::Rejected(
                    "L2TP peer closed the call during PPP negotiation".into(),
                ));
            }
        }
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(restart) => {
                restarts += 1;
                if restarts > PPP_MAX_RESTARTS {
                    return Err(VpnError::Timeout {
                        operation: "L2TP PPP negotiation",
                        after: PPP_RESTART * u32::from(PPP_MAX_RESTARTS),
                    });
                }
                if let Some(packet) = setup.retransmit().map_err(ppp_failure)? {
                    wire.send(packet).await?;
                }
                restart = Instant::now() + PPP_RESTART;
            }
            p = wire.rx.recv() => {
                let p = p.ok_or_else(transport_stopped)?;
                if let Some(reply) = setup.receive(&p).map_err(ppp_failure)? {
                    // A fresh request of ours, such as the first IPCP one after EAP.
                    if is_configure_request(&reply) {
                        restart = Instant::now() + PPP_RESTART;
                        restarts = 0;
                    }
                    report_chap(&reply, legacy);
                    wire.send(reply).await?;
                }
            }
        }
    }
    Ok(())
}

/// Why the relay stopped without an error.
enum Stop {
    /// Cancelled, or the netstack closed: tear the call down.
    Teardown,
}

/// The established session.
struct Data {
    wire: Wire,
    call: Call,
    control: PppLinkControl,
    local: IpAddr,
    mtu: usize,
    routes: Vec<IpNet>,
    flight: Option<Flight>,
    /// Since the last message from the peer, or our last Hello.
    idle_since: Instant,
    dropped_in: u64,
    dropped_out: u64,
}

impl Data {
    /// Relays until a stop or an error, then tears the call down whatever the reason.
    /// Nothing in here waits on the driver channel, so cancellation is always seen.
    async fn relay(
        &mut self,
        mut netstack: EnginePackets,
        cancel: &CancellationToken,
    ) -> vpn_core::Result<()> {
        let result = loop {
            if Instant::now() >= self.deadline()
                && let Err(e) = self.timers()
            {
                break Err(e);
            }
            let deadline = self.deadline();
            let step = tokio::select! {
                biased;
                _ = cancel.cancelled() => Ok(Some(Stop::Teardown)),
                _ = tokio::time::sleep_until(deadline) => self.timers().map(|()| None),
                p = self.wire.rx.recv() => match p {
                    Some(p) => self.inbound(&p, &netstack),
                    None => Err(transport_stopped()),
                },
                ip = netstack.from_netstack.recv() => match ip {
                    Some(ip) => self.outbound(&ip).map(|()| None),
                    None => Ok(Some(Stop::Teardown)),
                },
            };
            match step {
                Ok(None) => {}
                Ok(Some(Stop::Teardown)) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        teardown(&mut self.wire, &mut self.call).await;
        result
    }

    /// The earliest of the control retransmission, the LCP echo and the idle Hello.
    fn deadline(&self) -> Instant {
        let echo = Instant::from_std(self.control.next_poll());
        let hello = self.idle_since + HELLO_IDLE;
        let mut deadline = echo.min(hello);
        if let Some(f) = &self.flight {
            deadline = deadline.min(f.due);
        }
        deadline
    }

    fn timers(&mut self) -> Result<(), VpnError> {
        if let Some(frame) = retry_control(&mut self.call, &mut self.flight)? {
            self.emit(frame)?;
        }
        let now = Instant::now();
        match self.control.poll(now.into_std()) {
            Ok(Some(echo)) => self.send_ppp(&echo)?,
            Ok(None) => {}
            Err(e) => return Err(link_lost(e)),
        }
        if now >= self.idle_since + HELLO_IDLE {
            // An outstanding control message is a keepalive of its own.
            self.idle_since = now;
            if !self.call.awaiting_ack() {
                let hello = self.call.send_hello().map_err(call_error)?;
                self.send_control(hello)?;
            }
        }
        Ok(())
    }

    /// Sends without waiting; a full driver channel drops the payload.
    fn emit(&mut self, payload: Vec<u8>) -> Result<(), VpnError> {
        if !self.wire.offer(payload)? {
            self.dropped_out += 1;
        }
        Ok(())
    }

    fn send_control(&mut self, frame: Vec<u8>) -> Result<(), VpnError> {
        track(&mut self.flight, &frame);
        self.emit(frame)
    }

    fn send_ppp(&mut self, ppp: &[u8]) -> Result<(), VpnError> {
        let packet = self.call.send_ppp(ppp).map_err(call_error)?;
        self.emit(packet)
    }

    fn inbound(
        &mut self,
        payload: &[u8],
        netstack: &EnginePackets,
    ) -> Result<Option<Stop>, VpnError> {
        let incoming = match self.call.receive(payload) {
            Ok(incoming) => incoming,
            Err(e) if self.call.phase() == Phase::Closed => {
                return Err(VpnError::TunnelLost(call_error(e).to_string()));
            }
            Err(e) => {
                // A malformed or misaddressed payload does not end an open call.
                tracing::debug!(error = ?e, "L2TP payload dropped");
                self.dropped_in += 1;
                return Ok(None);
            }
        };
        let mut stop = None;
        match incoming {
            Incoming::Dropped => {}
            Incoming::Consumed => self.idle_since = Instant::now(),
            Incoming::Reply(frame) => {
                self.idle_since = Instant::now();
                self.send_control(frame)?;
            }
            Incoming::Ppp(frame) => {
                self.idle_since = Instant::now();
                match self.control.receive(&frame).map_err(link_lost)? {
                    PppFrame::Ipv4(ip) => stop = self.deliver(ip, netstack),
                    PppFrame::Reply(reply) => self.send_ppp(&reply)?,
                    PppFrame::Terminated(ack) => {
                        self.send_ppp(&ack)?;
                        return Err(VpnError::TunnelLost(
                            "L2TP PPP peer terminated the link".into(),
                        ));
                    }
                    PppFrame::Discarded => {}
                }
            }
        }
        if !self.call.awaiting_ack() {
            self.flight = None;
        }
        match self.call.phase() {
            Phase::Ppp => Ok(stop),
            _ => Err(VpnError::TunnelLost("L2TP peer closed the call".into())),
        }
    }

    /// Hands one inbound IPv4 packet to the netstack, if the policy admits it. A full
    /// channel drops it; a closed one ends the session.
    fn deliver(&mut self, ip: &[u8], netstack: &EnginePackets) -> Option<Stop> {
        if !inbound_allowed(ip, self.mtu, &self.routes, self.local) {
            self.dropped_in += 1;
            return None;
        }
        match netstack.to_netstack.try_send(Bytes::copy_from_slice(ip)) {
            Ok(()) => None,
            Err(TrySendError::Full(_)) => {
                self.dropped_in += 1;
                None
            }
            Err(TrySendError::Closed(_)) => Some(Stop::Teardown),
        }
    }

    /// Frames one netstack packet as PPP, if the policy admits it.
    fn outbound(&mut self, ip: &[u8]) -> Result<(), VpnError> {
        if !outbound_allowed(ip, self.mtu, &self.routes) || ipv4_source(ip) != Some(self.local) {
            self.dropped_out += 1;
            return Ok(());
        }
        let frame = [FRAMED_IPV4.as_slice(), ip].concat();
        self.send_ppp(&frame)
    }
}

/// Tears down whatever the peer knows of, then closes the call; returns within
/// [`TEARDOWN`] whatever the peer or the driver channel does.
async fn teardown(wire: &mut Wire, call: &mut Call) {
    if tokio::time::timeout(TEARDOWN, close_call(wire, call))
        .await
        .is_err()
    {
        tracing::debug!(phase = ?call.phase(), "L2TP teardown cut short");
    }
    call.close();
}

/// The orderly close of RFC 2661, one control message in flight at a time:
/// - an open call: CDN, then StopCCN once the CDN is acknowledged;
/// - a call the peer cleared with CDN: StopCCN;
/// - a tunnel past SCCCN without an open call: StopCCN, after any outstanding SCCCN or
///   ICRQ, which is never followed by ICRQ or ICCN;
/// - a tunnel the peer stopped: re-ACK its retransmissions until the bound;
/// - no tunnel yet, or a closed call: nothing.
async fn close_call(wire: &mut Wire, call: &mut Call) {
    let mut flight = call.awaiting_ack().then(|| Flight::start(Instant::now()));
    loop {
        let idle = !call.awaiting_ack();
        let next = match call.phase() {
            Phase::Ppp if idle => call.request_disconnect().ok(),
            Phase::WaitCall | Phase::Disconnecting if idle => call.request_stop().ok(),
            // Succeeds only after the peer's CDN; after its StopCCN, drain.
            Phase::Draining => call.request_stop().ok(),
            Phase::WaitAck | Phase::WaitCall => {
                let _ = call.stop_before_ppp();
                None
            }
            Phase::Ppp | Phase::Disconnecting | Phase::Stopping => None,
            _ => return,
        };
        if let Some(frame) = next
            && send_control(wire, &mut flight, frame).await.is_err()
        {
            return;
        }
        let due = flight.as_ref().map_or_else(far_future, |f| f.due);
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(due) => match retry_control(call, &mut flight) {
                Ok(Some(frame)) => {
                    if wire.send(frame).await.is_err() {
                        return;
                    }
                }
                Ok(None) => {}
                Err(_) => return,
            },
            p = wire.rx.recv() => {
                let Some(p) = p else { return };
                // Acknowledgements advance the teardown; PPP still in flight is dropped.
                if let Ok(Incoming::Reply(frame)) = call.receive(&p)
                    && send_control(wire, &mut flight, frame).await.is_err()
                {
                    return;
                }
                if !call.awaiting_ack() {
                    flight = None;
                }
            }
        }
    }
}

fn link_lost(e: PppLinkError) -> VpnError {
    match e {
        PppLinkError::Unresponsive => {
            VpnError::TunnelLost("L2TP PPP peer did not answer LCP echoes".into())
        }
        PppLinkError::Closed => VpnError::TunnelLost("L2TP PPP link closed by the peer".into()),
    }
}

#[cfg(test)]
pub(crate) mod tests;

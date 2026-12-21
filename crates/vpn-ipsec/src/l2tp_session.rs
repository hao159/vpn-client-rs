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
//! - a Hello goes out after 60 s without anything from the peer (RFC 2661 §5.5), and the
//!   peer's Hellos are acknowledged;
//! - an LCP Echo-Request goes out every 20 s, and three unanswered ones lose the link.
//!
//! On cancellation, or when the netstack closes its channel, the session sends CDN and
//! then StopCCN, waits at most 2 s in total for their acknowledgements and returns. The
//! caller then drops the driver channel, and the driver deletes the IKE SA.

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
    EnginePackets, NetstackPackets, TunnelConfig, VpnError, inbound_allowed, ipv4_source,
    outbound_allowed,
};
use vpn_l2tp::{
    EapTls, EapTlsPolicy, EspTransport, Ids, Incoming, Phase, PppError, PppFrame, PppLinkControl,
    PppLinkError, PppOptions, PppSetup, ProtectedCall, ProtectedError,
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
/// Restart timer expiries in a row, with no frame from the peer, after which negotiation
/// fails (RFC 1661 §4.6, Max-Configure).
const PPP_MAX_RESTARTS: u8 = 10;
/// The longest the session waits for the acknowledgements of CDN and StopCCN.
const TEARDOWN: Duration = Duration::from_secs(2);
/// The tunnel MTU never exceeds this, whatever MRU the peer negotiates.
const MAX_MTU: usize = 1400;
/// Data payloads that may arrive between ICCN and its ACK; they are replayed into PPP.
const EARLY_PAYLOADS: usize = 8;
/// Call serial number and transmit speed in the ICRQ and ICCN.
const SERIAL: u32 = 1;
const SPEED: u32 = 10_000_000;
/// IPv4 with address and control fields; ACFC and PFC are never negotiated.
const FRAMED_IPV4: [u8; 4] = [255, 3, 0x00, 0x21];
/// The EAP-TLS tolerances ADR 0012 approves for the L2TP path only: TLS 1.2 beside 1.3,
/// and an EAP-Success id one past the last response id, after mutual TLS.
const L2TP_EAP_POLICY: EapTlsPolicy = EapTlsPolicy {
    allow_tls12: true,
    success_id_plus_one: true,
};

/// What the session needs from its caller.
pub(crate) struct SessionConfig {
    /// Our L2TP tunnel and session ids.
    pub(crate) ids: Ids,
    /// The PPP EAP-TLS identities.
    pub(crate) auth: EapTls,
    /// Networks routed through the tunnel; inner packets outside them are dropped.
    pub(crate) routes: Vec<IpNet>,
}

/// How the session talks to its owner.
pub(crate) struct SessionContext {
    /// Cancelled when the session must tear down and stop.
    pub(crate) cancel: CancellationToken,
    /// Receives the tunnel configuration once IPCP completes.
    pub(crate) established: oneshot::Sender<TunnelConfig>,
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
/// the link. Before the [`TunnelConfig`] is published, a failure or cancellation returns
/// at once; afterwards cancellation and a closed netstack tear the call down and return
/// `Ok`, and a lost link returns [`VpnError::TunnelLost`].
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
    } = ctx;
    let mut wire = Wire {
        tx: driver.tx,
        rx: driver.rx,
    };
    let (call, early) = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(VpnError::Cancelled),
        r = open_call(&mut wire, ids) => r?,
    };
    let (call, link, control) = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(VpnError::Cancelled),
        r = negotiate(&mut wire, call, auth, early) => r?,
    };
    let local = link.local;
    let mtu = link.peer_mru.min(MAX_MTU);
    let tunnel = TunnelConfig {
        addresses: vec![IpNet::from(IpAddr::V4(local))],
        dns: link.dns.iter().copied().map(IpAddr::V4).collect(),
        mtu: u16::try_from(mtu).map_err(|_| VpnError::Engine("L2TP MTU out of range".into()))?,
        routes: routes.clone(),
    };
    tunnel.validate()?;
    let mut session = Data {
        wire,
        call,
        control,
        local: IpAddr::V4(local),
        mtu,
        routes,
        flight: None,
        idle_since: Instant::now(),
        dropped_in: 0,
        dropped_out: 0,
    };
    if established.send(tunnel).is_err() {
        // The connect attempt was abandoned; leave nothing behind on the peer.
        session.teardown().await;
        return Err(VpnError::Cancelled);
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

/// The session's side of the driver channel.
struct Wire {
    tx: tokio::sync::mpsc::Sender<Bytes>,
    rx: tokio::sync::mpsc::Receiver<Bytes>,
}

impl Wire {
    async fn send(&self, payload: Vec<u8>) -> Result<(), VpnError> {
        self.tx
            .send(Bytes::from(payload))
            .await
            .map_err(|_| transport_stopped())
    }
}

/// A new control message, not a ZLB acknowledgement (RFC 2661 §5.8).
fn is_message(frame: &[u8]) -> bool {
    frame.first().is_some_and(|b| b & 0x80 != 0) && frame.len() > 12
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

/// Sends a reply of the call, and restarts the flight when it is a new control message.
async fn send_control(
    wire: &Wire,
    flight: &mut Option<Flight>,
    frame: Vec<u8>,
) -> Result<(), VpnError> {
    if is_message(&frame) {
        *flight = Some(Flight::start(Instant::now()));
    }
    wire.send(frame).await
}

/// Retransmits the outstanding control message when its wait is over. Fails when the last
/// wait ended without an acknowledgement.
async fn retry_control(
    wire: &Wire,
    call: &mut Call,
    flight: &mut Option<Flight>,
) -> Result<(), VpnError> {
    let now = Instant::now();
    let Some(f) = flight.as_mut().filter(|f| now >= f.due) else {
        return Ok(());
    };
    if !f.next(now) {
        call.close();
        return Err(VpnError::TunnelLost(
            "L2TP peer did not acknowledge a control message".into(),
        ));
    }
    match call.retransmit() {
        Ok(Some(frame)) => wire.send(frame).await,
        Ok(None) => {
            *flight = None;
            Ok(())
        }
        Err(e) => Err(call_error(e)),
    }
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
async fn open_call(wire: &mut Wire, ids: Ids) -> Result<(Call, Vec<Bytes>), VpnError> {
    let (mut call, first) = match ProtectedCall::start(DriverTransport, ids, SERIAL, SPEED) {
        Ok(started) => started,
        Err(never) => match never {},
    };
    let mut flight = None;
    send_control(wire, &mut flight, first).await?;
    let mut early = Vec::new();
    loop {
        match call.phase() {
            Phase::Ppp if !call.awaiting_ack() => return Ok((call, early)),
            Phase::WaitTunnel | Phase::WaitAck | Phase::WaitCall | Phase::Ppp => {}
            _ => {
                return Err(VpnError::Rejected(
                    "L2TP peer closed the tunnel during setup".into(),
                ));
            }
        }
        let due = flight.as_ref().map_or_else(far_future, |f| f.due);
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(due) => retry_control(wire, &mut call, &mut flight).await?,
            p = wire.rx.recv() => {
                let p = p.ok_or_else(transport_stopped)?;
                match call.receive(&p).map_err(call_error)? {
                    Incoming::Reply(frame) => send_control(wire, &mut flight, frame).await?,
                    // PPP the peer started before our ICCN was acknowledged.
                    Incoming::Ppp(_) if early.len() < EARLY_PAYLOADS => early.push(p),
                    Incoming::Ppp(_) | Incoming::Consumed | Incoming::Dropped => {}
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
        PppError::Address(_) => VpnError::Rejected("L2TP IPCP negotiation failed".into()),
        PppError::Limit => VpnError::Handshake("L2TP PPP negotiation did not converge".into()),
        PppError::Protected(ProtectedError::ProtectionLost(never)) => match never {},
        PppError::State | PppError::Link | PppError::Protected(ProtectedError::Call(_)) => {
            VpnError::Rejected("L2TP PPP setup failed".into())
        }
    }
}

/// LCP, EAP-TLS and IPCP on the open call, through the ACK of the last IPCP request.
async fn negotiate(
    wire: &mut Wire,
    call: Call,
    auth: EapTls,
    early: Vec<Bytes>,
) -> Result<(Call, vpn_l2tp::PppLink, PppLinkControl), VpnError> {
    let options = PppOptions {
        request_dns: true,
        eap: L2TP_EAP_POLICY,
    };
    let (mut setup, first) = PppSetup::start_with(call, auth, options).map_err(ppp_failure)?;
    wire.send(first).await?;
    for p in early {
        if let Some(reply) = setup.receive(&p).map_err(ppp_failure)? {
            wire.send(reply).await?;
        }
    }
    let mut restart = Instant::now() + PPP_RESTART;
    let mut restarts = 0;
    while setup.link().is_none() {
        if setup.phase() != Phase::Ppp {
            setup.close();
            return Err(VpnError::Rejected(
                "L2TP peer closed the call during PPP negotiation".into(),
            ));
        }
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(restart) => {
                restarts += 1;
                if restarts > PPP_MAX_RESTARTS {
                    setup.close();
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
                    wire.send(reply).await?;
                }
                restarts = 0;
                restart = Instant::now() + PPP_RESTART;
            }
        }
    }
    setup
        .open(Instant::now().into_std())
        .ok_or_else(|| VpnError::Handshake("incomplete L2TP PPP negotiation".into()))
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
    async fn relay(
        &mut self,
        mut netstack: EnginePackets,
        cancel: &CancellationToken,
    ) -> vpn_core::Result<()> {
        let result = loop {
            if Instant::now() >= self.deadline()
                && let Err(e) = self.timers().await
            {
                break Err(e);
            }
            let deadline = self.deadline();
            let step = tokio::select! {
                biased;
                _ = cancel.cancelled() => Ok(Some(Stop::Teardown)),
                _ = tokio::time::sleep_until(deadline) => self.timers().await.map(|()| None),
                p = self.wire.rx.recv() => match p {
                    Some(p) => self.inbound(&p, &netstack).await,
                    None => Err(transport_stopped()),
                },
                ip = netstack.from_netstack.recv() => match ip {
                    Some(ip) => self.outbound(&ip).await.map(|()| None),
                    None => Ok(Some(Stop::Teardown)),
                },
            };
            match step {
                Ok(None) => {}
                Ok(Some(Stop::Teardown)) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        if result.is_ok() {
            self.teardown().await;
        } else {
            self.call.close();
        }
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

    async fn timers(&mut self) -> Result<(), VpnError> {
        retry_control(&self.wire, &mut self.call, &mut self.flight).await?;
        let now = Instant::now();
        match self.control.poll(now.into_std()) {
            Ok(Some(echo)) => self.send_ppp(&echo).await?,
            Ok(None) => {}
            Err(e) => return Err(link_lost(e)),
        }
        if now >= self.idle_since + HELLO_IDLE {
            // An outstanding control message is a keepalive of its own.
            self.idle_since = now;
            if !self.call.awaiting_ack() {
                let hello = self.call.send_hello().map_err(call_error)?;
                send_control(&self.wire, &mut self.flight, hello).await?;
            }
        }
        Ok(())
    }

    async fn send_ppp(&mut self, ppp: &[u8]) -> Result<(), VpnError> {
        let packet = self.call.send_ppp(ppp).map_err(call_error)?;
        self.wire.send(packet).await
    }

    async fn inbound(
        &mut self,
        payload: &[u8],
        netstack: &EnginePackets,
    ) -> Result<Option<Stop>, VpnError> {
        let incoming = match self.call.receive(payload) {
            Ok(incoming) => incoming,
            Err(e) if self.call.phase() == Phase::Closed => return Err(call_error(e)),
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
                send_control(&self.wire, &mut self.flight, frame).await?;
            }
            Incoming::Ppp(frame) => {
                self.idle_since = Instant::now();
                match self.control.receive(&frame).map_err(link_lost)? {
                    PppFrame::Ipv4(ip) => stop = self.deliver(ip, netstack),
                    PppFrame::Reply(reply) => self.send_ppp(&reply).await?,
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
    async fn outbound(&mut self, ip: &[u8]) -> Result<(), VpnError> {
        if !outbound_allowed(ip, self.mtu, &self.routes) || ipv4_source(ip) != Some(self.local) {
            self.dropped_out += 1;
            return Ok(());
        }
        let frame = [FRAMED_IPV4.as_slice(), ip].concat();
        self.send_ppp(&frame).await
    }

    /// CDN, then StopCCN, each once the previous control message is acknowledged; returns
    /// once the StopCCN is acknowledged, the peer closes, or [`TEARDOWN`] has passed.
    async fn teardown(&mut self) {
        let until = Instant::now() + TEARDOWN;
        loop {
            let next = match self.call.phase() {
                Phase::Ppp if !self.call.awaiting_ack() => Some(self.call.request_disconnect()),
                Phase::Disconnecting if !self.call.awaiting_ack() => Some(self.call.request_stop()),
                Phase::Ppp | Phase::Disconnecting | Phase::Stopping => None,
                _ => break,
            };
            if let Some(frame) = next {
                let Ok(frame) = frame else { break };
                if send_control(&self.wire, &mut self.flight, frame)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let due = self.flight.as_ref().map_or(until, |f| f.due.min(until));
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(due) => {
                    if Instant::now() >= until
                        || retry_control(&self.wire, &mut self.call, &mut self.flight)
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
                p = self.wire.rx.recv() => {
                    let Some(p) = p else { break };
                    // Acknowledgements advance the teardown; PPP still in flight is dropped.
                    if let Ok(Incoming::Reply(frame)) = self.call.receive(&p)
                        && self.wire.send(frame).await.is_err()
                    {
                        break;
                    }
                    if !self.call.awaiting_ack() {
                        self.flight = None;
                    }
                }
            }
        }
        self.call.close();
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
mod tests;

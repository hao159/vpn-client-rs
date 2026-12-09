//! PPP packets and the client side of option negotiation (RFC 1661).
//!
//! [`Negotiation`] is RFC 1661's option-negotiation automaton reduced to what a client
//! needs once the link is up: it starts by sending a Configure-Request, tracks whether
//! its own request was acknowledged and whether it acknowledged the peer's, and runs the
//! restart timer with the Max-Configure and Max-Failure counters. The option sets
//! themselves are in [`crate::lcp`] and [`crate::ipcp`]. [`Link`] dispatches received
//! packets by protocol and rejects the protocols it does not speak.
//!
//! A renegotiation started by the gateway after the link opened, or a Terminate-Request,
//! ends the link; the session then reconnects.

use std::net::Ipv4Addr;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use vpn_core::VpnError;

use crate::ipcp::IpcpOptions;
use crate::lcp::LcpOptions;

/// Link Control Protocol.
pub(crate) const LCP: u16 = 0xc021;
/// IP Control Protocol.
pub(crate) const IPCP: u16 = 0x8021;
/// IPv4 datagrams.
pub(crate) const IPV4: u16 = 0x0021;

/// Restart timer of a negotiation (RFC 1661 §4.6 default).
pub(crate) const RESTART: Duration = Duration::from_secs(3);
/// Configure-Requests sent without an answer before giving up (§4.6 default).
pub(crate) const MAX_CONFIGURE: u32 = 10;
/// Configure-Naks sent or received before the negotiation is deemed not to converge
/// (§4.6 default).
pub(crate) const MAX_FAILURE: u32 = 5;

/// Control packet codes (RFC 1661 §5).
pub(crate) mod code {
    pub(crate) const CONFIGURE_REQUEST: u8 = 1;
    pub(crate) const CONFIGURE_ACK: u8 = 2;
    pub(crate) const CONFIGURE_NAK: u8 = 3;
    pub(crate) const CONFIGURE_REJECT: u8 = 4;
    pub(crate) const TERMINATE_REQUEST: u8 = 5;
    pub(crate) const TERMINATE_ACK: u8 = 6;
    pub(crate) const CODE_REJECT: u8 = 7;
    pub(crate) const PROTOCOL_REJECT: u8 = 8;
    pub(crate) const ECHO_REQUEST: u8 = 9;
    pub(crate) const ECHO_REPLY: u8 = 10;
    pub(crate) const DISCARD_REQUEST: u8 = 11;
}

/// Splits a PPP packet into its protocol and information field, skipping the optional
/// `FF 03` address and control bytes. `None` when it is too short.
pub(crate) fn split(ppp: &[u8]) -> Option<(u16, usize)> {
    let start = if ppp.starts_with(&[0xff, 0x03]) { 2 } else { 0 };
    let p = ppp.get(start..start + 2)?;
    Some((u16::from_be_bytes([p[0], p[1]]), start + 2))
}

/// A PPP packet: `FF 03`, the protocol, then `info`.
pub(crate) fn packet(protocol: u16, info: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + info.len());
    out.extend_from_slice(&[0xff, 0x03]);
    out.extend_from_slice(&protocol.to_be_bytes());
    out.extend_from_slice(info);
    out
}

/// A control packet: code, identifier, length, data.
pub(crate) fn control(protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(4 + data.len()).unwrap_or(u16::MAX);
    let mut info = Vec::with_capacity(usize::from(len));
    info.extend_from_slice(&[code, id]);
    info.extend_from_slice(&len.to_be_bytes());
    info.extend_from_slice(&data[..usize::from(len) - 4]);
    packet(protocol, &info)
}

/// A received control packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Control<'a> {
    pub(crate) code: u8,
    pub(crate) id: u8,
    pub(crate) data: &'a [u8],
}

/// Parses a control packet; bytes past its length field are padding and ignored.
pub(crate) fn parse_control(info: &[u8]) -> Option<Control<'_>> {
    let len = usize::from(u16::from_be_bytes([*info.get(2)?, *info.get(3)?]));
    if len < 4 || len > info.len() {
        return None;
    }
    Some(Control {
        code: info[0],
        id: info[1],
        data: &info[4..len],
    })
}

/// One configuration option: type and value.
pub(crate) type Opt<'a> = (u8, &'a [u8]);

/// Parses configuration options; `None` when one is malformed.
pub(crate) fn parse_options(mut data: &[u8]) -> Option<Vec<Opt<'_>>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let ty = data[0];
        let len = usize::from(*data.get(1)?);
        if len < 2 || len > data.len() {
            return None;
        }
        out.push((ty, &data[2..len]));
        data = &data[len..];
    }
    Some(out)
}

/// Appends an option.
pub(crate) fn put_option(out: &mut Vec<u8>, ty: u8, value: &[u8]) {
    out.push(ty);
    out.push(u8::try_from(2 + value.len()).expect("option value fits"));
    out.extend_from_slice(value);
}

/// The client's answer to the peer's Configure-Request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Ack,
    /// Options to send in a Configure-Nak.
    Nak(Vec<u8>),
    /// Options to send in a Configure-Reject.
    Reject(Vec<u8>),
}

/// The options one protocol negotiates.
pub(crate) trait Options {
    const PROTOCOL: u16;
    const NAME: &'static str;
    /// The current Configure-Request options.
    fn request(&self) -> Vec<u8>;
    /// Applies a Configure-Nak of our request.
    fn nak(&mut self, options: &[Opt<'_>]) -> Result<(), VpnError>;
    /// Applies a Configure-Reject of our request.
    fn reject(&mut self, options: &[Opt<'_>]) -> Result<(), VpnError>;
    /// Judges the peer's Configure-Request.
    fn peer_request(&mut self, options: &[Opt<'_>]) -> Verdict;
}

/// What handling a packet or a timer produced.
#[derive(Debug, Default)]
pub(crate) struct Output {
    /// PPP packets to send, in order.
    pub(crate) replies: Vec<Vec<u8>>,
    /// An IPv4 datagram for the netstack.
    pub(crate) ip: Option<Bytes>,
    /// An LCP Echo-Reply arrived.
    pub(crate) echo_reply: bool,
    /// An LCP Terminate-Ack arrived.
    pub(crate) terminate_ack: bool,
    /// The packet was malformed or not expected and was dropped.
    pub(crate) dropped: bool,
    /// The link must end, after `replies` are sent.
    pub(crate) end: Option<VpnError>,
}

/// One protocol's negotiation.
#[derive(Debug)]
pub(crate) struct Negotiation<O> {
    pub(crate) options: O,
    /// Identifier of the outstanding Configure-Request.
    id: u8,
    next_id: u8,
    ack_received: bool,
    ack_sent: bool,
    restart_at: Option<Instant>,
    /// Configure-Requests sent since the last Nak or Reject.
    configure_count: u32,
    naks_sent: u32,
    naks_received: u32,
}

impl<O: Options> Negotiation<O> {
    pub(crate) fn new(options: O) -> Self {
        Self {
            options,
            id: 0,
            next_id: 1,
            ack_received: false,
            ack_sent: false,
            restart_at: None,
            configure_count: 0,
            naks_sent: 0,
            naks_received: 0,
        }
    }

    /// Our request was acknowledged and we acknowledged the peer's.
    pub(crate) fn is_open(&self) -> bool {
        self.ack_received && self.ack_sent
    }

    /// When the restart timer fires; `None` once open.
    pub(crate) fn restart_at(&self) -> Option<Instant> {
        self.restart_at
    }

    /// Sends a fresh Configure-Request and arms the restart timer.
    pub(crate) fn send_request(&mut self, now: Instant) -> Vec<u8> {
        self.id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.ack_received = false;
        self.configure_count += 1;
        self.restart_at = Some(now + RESTART);
        control(
            O::PROTOCOL,
            code::CONFIGURE_REQUEST,
            self.id,
            &self.options.request(),
        )
    }

    /// Handles the restart timer: resends the request, or gives up after
    /// [`MAX_CONFIGURE`] unanswered requests.
    pub(crate) fn on_timer(&mut self, now: Instant) -> Result<Option<Vec<u8>>, VpnError> {
        match self.restart_at {
            Some(at) if now >= at => {
                if self.configure_count >= MAX_CONFIGURE {
                    return Err(VpnError::Handshake(format!(
                        "{}: no answer to {MAX_CONFIGURE} Configure-Requests",
                        O::NAME
                    )));
                }
                Ok(Some(self.send_request(now)))
            }
            _ => Ok(None),
        }
    }

    /// Handles a negotiation packet (codes 1 to 7). `None` for any other code, which
    /// the caller handles.
    pub(crate) fn on_control(
        &mut self,
        ctl: &Control<'_>,
        now: Instant,
    ) -> Option<Result<Vec<Vec<u8>>, VpnError>> {
        let was_open = self.is_open();
        let renegotiation = || {
            Err(VpnError::TunnelLost(format!(
                "the gateway restarted {} negotiation",
                O::NAME
            )))
        };
        let result = match ctl.code {
            code::CONFIGURE_REQUEST => {
                if was_open {
                    return Some(renegotiation());
                }
                Ok(self.peer_request(ctl))
            }
            code::CONFIGURE_ACK => {
                // Only an Ack of the outstanding request, unchanged, counts.
                if ctl.id == self.id && ctl.data == self.options.request() {
                    self.ack_received = true;
                }
                Ok(Vec::new())
            }
            code::CONFIGURE_NAK | code::CONFIGURE_REJECT => {
                if ctl.id != self.id || self.ack_received {
                    return Some(Ok(Vec::new()));
                }
                if was_open {
                    return Some(renegotiation());
                }
                self.on_refusal(ctl, now)
            }
            code::TERMINATE_REQUEST | code::TERMINATE_ACK | code::CODE_REJECT => Ok(Vec::new()),
            _ => return None,
        };
        if self.is_open() {
            self.restart_at = None;
        }
        Some(result)
    }

    fn peer_request(&mut self, ctl: &Control<'_>) -> Vec<Vec<u8>> {
        let Some(options) = parse_options(ctl.data) else {
            // Malformed: silently discarded (RFC 1661 §5).
            return Vec::new();
        };
        match self.options.peer_request(&options) {
            Verdict::Ack => {
                self.ack_sent = true;
                vec![control(O::PROTOCOL, code::CONFIGURE_ACK, ctl.id, ctl.data)]
            }
            Verdict::Nak(opts) => {
                self.ack_sent = false;
                self.naks_sent += 1;
                // Past Max-Failure a Nak turns into a Reject (RFC 1661 §4.6).
                let code = if self.naks_sent > MAX_FAILURE {
                    code::CONFIGURE_REJECT
                } else {
                    code::CONFIGURE_NAK
                };
                vec![control(O::PROTOCOL, code, ctl.id, &opts)]
            }
            Verdict::Reject(opts) => {
                self.ack_sent = false;
                vec![control(O::PROTOCOL, code::CONFIGURE_REJECT, ctl.id, &opts)]
            }
        }
    }

    fn on_refusal(&mut self, ctl: &Control<'_>, now: Instant) -> Result<Vec<Vec<u8>>, VpnError> {
        let Some(options) = parse_options(ctl.data) else {
            return Ok(Vec::new());
        };
        self.naks_received += 1;
        if self.naks_received > MAX_FAILURE {
            return Err(VpnError::Handshake(format!(
                "{}: options did not converge after {MAX_FAILURE} refusals",
                O::NAME
            )));
        }
        if ctl.code == code::CONFIGURE_NAK {
            self.options.nak(&options)?;
        } else {
            self.options.reject(&options)?;
        }
        self.configure_count = 0;
        Ok(vec![self.send_request(now)])
    }
}

/// LCP and IPCP of one tunnel, and the dispatch of received PPP packets.
#[derive(Debug)]
pub(crate) struct Link {
    pub(crate) lcp: Negotiation<LcpOptions>,
    pub(crate) ipcp: Negotiation<IpcpOptions>,
    ipcp_started: bool,
    echo_id: u8,
    terminate_id: u8,
}

impl Link {
    /// A link that requests `mru` and expects the gateway to assign `address`.
    pub(crate) fn new(mru: u16, address: Ipv4Addr) -> Self {
        Self {
            lcp: Negotiation::new(LcpOptions::new(mru)),
            ipcp: Negotiation::new(IpcpOptions::new(address)),
            ipcp_started: false,
            echo_id: 0,
            terminate_id: 0,
        }
    }

    /// The first LCP Configure-Request.
    pub(crate) fn start(&mut self, now: Instant) -> Vec<u8> {
        self.lcp.send_request(now)
    }

    /// LCP and IPCP are both open.
    pub(crate) fn is_open(&self) -> bool {
        self.lcp.is_open() && self.ipcp.is_open()
    }

    /// The earliest restart timer.
    pub(crate) fn next_timer(&self) -> Option<Instant> {
        match (self.lcp.restart_at(), self.ipcp.restart_at()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Handles the restart timers.
    pub(crate) fn on_timer(&mut self, now: Instant) -> Result<Vec<Vec<u8>>, VpnError> {
        let mut out = Vec::new();
        out.extend(self.lcp.on_timer(now)?);
        if self.ipcp_started {
            out.extend(self.ipcp.on_timer(now)?);
        }
        Ok(out)
    }

    /// Handles one received PPP packet.
    pub(crate) fn on_packet(&mut self, ppp: Bytes, now: Instant) -> Output {
        let mut out = Output::default();
        let Some((protocol, at)) = split(&ppp) else {
            out.dropped = true;
            return out;
        };
        let info = &ppp[at..];
        match protocol {
            LCP => self.on_lcp(info, now, &mut out),
            IPCP if self.lcp.is_open() => {
                self.start_ipcp(now, &mut out);
                match parse_control(info) {
                    Some(ctl) => match self.ipcp.on_control(&ctl, now) {
                        Some(Ok(replies)) => out.replies.extend(replies),
                        Some(Err(e)) => out.end = Some(e),
                        None => out.replies.push(self.code_reject(IPCP, info)),
                    },
                    None => out.dropped = true,
                }
            }
            IPV4 if self.is_open() => out.ip = Some(ppp.slice(at..)),
            _ if self.lcp.is_open() && protocol != IPV4 && protocol != IPCP => {
                out.replies.push(self.protocol_reject(protocol, info));
            }
            _ => out.dropped = true,
        }
        out
    }

    fn start_ipcp(&mut self, now: Instant, out: &mut Output) {
        if !self.ipcp_started {
            self.ipcp_started = true;
            out.replies.push(self.ipcp.send_request(now));
        }
    }

    fn on_lcp(&mut self, info: &[u8], now: Instant, out: &mut Output) {
        let Some(ctl) = parse_control(info) else {
            out.dropped = true;
            return;
        };
        let open = self.lcp.is_open();
        match ctl.code {
            code::TERMINATE_REQUEST => {
                out.replies
                    .push(control(LCP, code::TERMINATE_ACK, ctl.id, &[]));
                out.end = Some(VpnError::TunnelLost(
                    "the gateway terminated the link".into(),
                ));
            }
            code::TERMINATE_ACK => out.terminate_ack = true,
            code::PROTOCOL_REJECT => {
                let rejected = ctl.data.get(..2).map(|p| u16::from_be_bytes([p[0], p[1]]));
                if matches!(rejected, Some(IPCP | IPV4)) {
                    out.end = Some(VpnError::Handshake(
                        "the gateway rejected IPv4 over PPP".into(),
                    ));
                }
            }
            code::ECHO_REQUEST if open => {
                let mut data = self.lcp.options.magic().to_be_bytes().to_vec();
                data.extend_from_slice(ctl.data.get(4..).unwrap_or(&[]));
                out.replies
                    .push(control(LCP, code::ECHO_REPLY, ctl.id, &data));
            }
            code::ECHO_REPLY if open => out.echo_reply = true,
            code::ECHO_REQUEST | code::ECHO_REPLY | code::DISCARD_REQUEST => {}
            _ => match self.lcp.on_control(&ctl, now) {
                Some(Ok(replies)) => {
                    out.replies.extend(replies);
                    if self.lcp.is_open() && !open {
                        self.start_ipcp(now, out);
                    }
                }
                Some(Err(e)) => out.end = Some(e),
                None => out.replies.push(self.code_reject(LCP, info)),
            },
        }
    }

    /// An LCP Protocol-Reject of `protocol`, carrying as much of `info` as fits the
    /// peer's MRU.
    fn protocol_reject(&mut self, protocol: u16, info: &[u8]) -> Vec<u8> {
        let mut data = protocol.to_be_bytes().to_vec();
        let room = usize::from(self.lcp.options.peer_mru()).saturating_sub(4 + 2);
        data.extend_from_slice(&info[..info.len().min(room)]);
        self.echo_id = self.echo_id.wrapping_add(1);
        control(LCP, code::PROTOCOL_REJECT, self.echo_id, &data)
    }

    fn code_reject(&mut self, protocol: u16, info: &[u8]) -> Vec<u8> {
        let room = usize::from(self.lcp.options.peer_mru()).saturating_sub(4);
        self.echo_id = self.echo_id.wrapping_add(1);
        control(
            protocol,
            code::CODE_REJECT,
            self.echo_id,
            &info[..info.len().min(room)],
        )
    }

    /// An LCP Echo-Request.
    pub(crate) fn echo_request(&mut self) -> Vec<u8> {
        self.echo_id = self.echo_id.wrapping_add(1);
        let magic = self.lcp.options.magic().to_be_bytes();
        control(LCP, code::ECHO_REQUEST, self.echo_id, &magic)
    }

    /// An LCP Discard-Request, the keepalive.
    pub(crate) fn discard_request(&mut self) -> Vec<u8> {
        self.echo_id = self.echo_id.wrapping_add(1);
        let magic = self.lcp.options.magic().to_be_bytes();
        control(LCP, code::DISCARD_REQUEST, self.echo_id, &magic)
    }

    /// An LCP Terminate-Request.
    pub(crate) fn terminate_request(&mut self) -> Vec<u8> {
        self.terminate_id = self.terminate_id.wrapping_add(1);
        control(LCP, code::TERMINATE_REQUEST, self.terminate_id, &[])
    }

    /// Largest PPP information field the client accepts.
    pub(crate) fn receive_mru(&self) -> u16 {
        self.lcp.options.receive_mru()
    }

    /// Largest packet the client may send.
    pub(crate) fn send_mtu(&self) -> u16 {
        self.lcp.options.peer_mru()
    }
}

#[cfg(test)]
mod tests;

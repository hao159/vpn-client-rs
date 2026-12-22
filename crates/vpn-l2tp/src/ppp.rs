//! Restricted PPP setup (RFCs 1661, 3748 and 9190) on an existing protected call.

use crate::{Error, EspTransport, Incoming, Ipcp, Phase, ProtectedCall, ProtectedError};
use std::net::Ipv4Addr;
use std::time::Instant;
use vpn_ppp_eap::{Action, ChapAction, ChapError, ChapPeer, EapTlsPolicy, Peer, PppAuth};
use zeroize::Zeroizing;

mod link;
pub use link::{PppFrame, PppLinkControl, PppLinkError};

const LCP: [u8; 2] = [0xc0, 0x21];
const EAP: [u8; 2] = [0xc2, 0x27];
const CHAP: [u8; 2] = [0xc2, 0x23];
/// LCP Authentication-Protocol options (RFC 1661 §6.2, RFC 2759 §2).
const AUTH_EAP: &[u8] = &[3, 4, 0xc2, 0x27];
const AUTH_MSCHAPV2: &[u8] = &[3, 5, 0xc2, 0x23, 0x81];
/// Naks of the peer's authentication protocol before the link fails (RFC 1661 §4.6,
/// Max-Failure).
const MAX_AUTH_NAKS: u8 = 5;
const IPCP: [u8; 2] = [0x80, 0x21];
const IPV4: [u8; 2] = [0x00, 0x21];
const CONFIGURE: [u8; 8] = [255, 3, 0xc0, 0x21, 1, 1, 0, 4];

/// The longest LCP packet, code through data, that the link sends of its own: echo
/// replies and rejects are cut to it as well as to the peer's MRU, so that with the
/// four-byte PPP address, control and protocol fields they always fit the same frame
/// as a 1400-byte IPv4 packet.
pub const LCP_REPLY_LIMIT: usize = 1400;

/// The longest LCP packet the peer with `peer_mru` accepts from us.
fn reply_limit(peer_mru: usize) -> usize {
    peer_mru.min(LCP_REPLY_LIMIT)
}
const LIMIT: usize = 1500;
/// The smallest MRU this profile requests or accepts.
const MIN_MRU: u16 = 576;

/// Our LCP Configure-Request `id`, asking for `mru` when set; without it, the
/// strict profile's request with no options.
fn configure_request(id: u8, mru: Option<u16>) -> Vec<u8> {
    match mru {
        None => [&CONFIGURE[..5], &[id, 0, 4]].concat(),
        Some(mru) => {
            let [hi, lo] = mru.to_be_bytes();
            vec![255, 3, 0xc0, 0x21, 1, id, 0, 8, 1, 4, hi, lo]
        }
    }
}

/// LCP Protocol-Reject (RFC 1661 §5.7) of `rejected`, the protocol field and
/// information of one received frame, truncated to the peer's MRU.
fn protocol_reject(id: u8, peer_mru: usize, rejected: &[u8]) -> Vec<u8> {
    // The peer MRU is at least 576, so the LCP header always fits.
    let rejected = &rejected[..rejected.len().min(reply_limit(peer_mru) - 4)];
    let [hi, lo] = ((4 + rejected.len()) as u16).to_be_bytes();
    [&[255, 3, 0xc0, 0x21, 8, id, hi, lo][..], rejected].concat()
}

/// LCP Code-Reject (RFC 1661 §5.6) of the LCP packet `rejected`, truncated to
/// the peer's MRU.
fn code_reject(id: u8, peer_mru: usize, rejected: &[u8]) -> Vec<u8> {
    let rejected = &rejected[..rejected.len().min(reply_limit(peer_mru) - 4)];
    let [hi, lo] = ((4 + rejected.len()) as u16).to_be_bytes();
    [&[255, 3, 0xc0, 0x21, 7, id, hi, lo][..], rejected].concat()
}

/// LCP Terminate-Ack (RFC 1661 §5.5) of the Terminate-Request `id`.
fn terminate_ack(id: u8) -> Vec<u8> {
    vec![255, 3, 0xc0, 0x21, 6, id, 0, 4]
}

/// LCP codes this profile knows (RFC 1661 §5); others get a Code-Reject.
fn known_lcp_code(code: u8) -> bool {
    (1..=11).contains(&code)
}

/// Terminal setup failures. None authorize a weaker authentication method.
#[derive(Debug, PartialEq, Eq)]
pub enum PppError<E> {
    /// Invalid call state, cancelled, or setup already complete.
    State,
    /// Setup packet budget consumed.
    Limit,
    /// The underlying call or SA failed.
    Protected(ProtectedError<E>),
    /// Invalid PPP framing or incompatible link configuration.
    Link,
    /// Identity, certificate, EAP or CHAP negotiation failed.
    Authentication,
    /// The peer refused the MS-CHAPv2 credentials; holds its printable text.
    Refused(String),
    /// Address negotiation failed.
    Address(Error),
}

/// Negotiated IPv4 parameters. This is not a route or a network engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PppLink {
    /// Client address.
    pub local: Ipv4Addr,
    /// Remote end of the PPP link.
    pub remote: Ipv4Addr,
    /// Maximum information bytes to send, capped at 1500.
    pub peer_mru: usize,
    /// Maximum information bytes the peer may send us: the MRU it acknowledged
    /// through [PppOptions::mru], or the default 1500.
    pub mru: usize,
    /// DNS servers learned through IPCP (RFC 1877), primary first. Empty
    /// unless requested with [PppOptions::request_dns] and offered by the peer.
    pub dns: Vec<Ipv4Addr>,
}

/// Optional negotiation beyond the strict defaults.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PppOptions {
    /// Ask IPCP for primary and secondary DNS servers (RFC 1877 options 129
    /// and 131). Off by default, so the first IPCP request carries the address only.
    pub request_dns: bool,
    /// EAP-TLS tolerances for this call's authenticator. Strict by default; see
    /// [EapTlsPolicy] for what each relaxation admits.
    pub eap: EapTlsPolicy,
    /// Ask the peer for this MRU (RFC 1661 §6.1) in our LCP Configure-Request,
    /// 576 to 1500. Off by default, so the request carries no options. A
    /// Configure-Nak may lower it to no less than 576; a larger suggestion fails
    /// the link. A Configure-Reject falls back to the default 1500.
    pub mru: Option<u16>,
}

/// How the peer answered our LCP Configure-Request.
enum Answer {
    /// It acknowledged the request as sent.
    Acked,
    /// It asked for a change: send this new request.
    Resend(Zeroizing<Vec<u8>>),
    /// Not a valid answer to the request, which fails the link.
    Other,
}

struct Exchange {
    request: Zeroizing<Vec<u8>>,
    response: Zeroizing<Vec<u8>>,
}

/// The authentication in progress.
enum Auth {
    Eap(Box<Peer>),
    Chap(ChapPeer),
}

struct Setup {
    /// Our current LCP Configure-Request, framed.
    request: Vec<u8>,
    /// The MRU it asks for, if any.
    mru: Option<u16>,
    local_acked: bool,
    peer_request: Option<Vec<u8>>,
    peer_magic: [u8; 4],
    peer_mru: usize,
    peer: Option<Auth>,
    /// The Authentication-Protocol option this link accepts, and no other.
    auth_option: &'static [u8],
    auth_naks: u8,
    last: Option<Exchange>,
    ipcp: Option<Ipcp>,
    pending: Option<Vec<u8>>,
    remaining: u16,
    options: PppOptions,
    reject_id: u8,
    /// The peer sent a Terminate-Request; its Terminate-Ack is the last reply.
    terminated: bool,
}

/// A refused [PppSetup::try_start]: the call, handed back, and the reason.
pub type Refused<T> = (ProtectedCall<T>, PppError<<T as EspTransport>::Failure>);

/// One opt-in negotiation. Requires EAP-TLS 1.3 with mutual certificates,
/// protected success, matching EAP-Success and two independent IPCP Acks;
/// [PppOptions::eap] may admit the documented EAP-TLS tolerances. A caller that
/// passes [PppAuth::Mschapv2] instead gets MS-CHAPv2 with a verified server
/// response; neither method ever falls back to the other.
///
/// Send each returned packet over the existing ESP path **before** advancing
/// or calling [Self::finish]. The caller owns timers: call [Self::close] on
/// deadline expiry, send failure or cancellation. This profile supports no
/// PAP, MS-CHAPv1, compression, reauthentication or IPv6: once LCP is open, other
/// protocols such as CCP and IPV6CP get an LCP Protocol-Reject. DNS is opt-in
/// through [PppOptions]. Continue an established link with [Self::open].
/// At most 512 incoming PPP packets and timer retries combined are allowed;
/// unrelated ESP traffic and L2TP control frames do not consume this budget.
///
/// A failure, or the peer's LCP Terminate-Request (answered with a
/// Terminate-Ack), ends the negotiation for good: [Self::phase] reports
/// [Phase::Closed]. The call itself stays as it was, so [Self::into_call] can
/// hand it back for an orderly CDN and StopCCN.
pub struct PppSetup<T: EspTransport> {
    call: ProtectedCall<T>,
    setup: Option<Setup>,
    failed: bool,
}

impl<T: EspTransport> PppSetup<T> {
    /// Consume the call after ICCN and return the protected LCP request.
    pub fn start(
        call: ProtectedCall<T>,
        auth: impl Into<PppAuth>,
    ) -> Result<(Self, T::Packet), PppError<T::Failure>> {
        Self::start_with(call, auth, PppOptions::default())
    }

    /// [Self::start] with optional negotiation enabled.
    pub fn start_with(
        call: ProtectedCall<T>,
        auth: impl Into<PppAuth>,
        options: PppOptions,
    ) -> Result<(Self, T::Packet), PppError<T::Failure>> {
        Self::try_start(call, auth, options).map_err(|refused| refused.1)
    }

    /// [Self::start_with], but a refusal hands the call back with the reason,
    /// so the caller can still tear it down.
    pub fn try_start(
        mut call: ProtectedCall<T>,
        auth: impl Into<PppAuth>,
        options: PppOptions,
    ) -> Result<(Self, T::Packet), Refused<T>> {
        if call.phase() != Phase::Ppp {
            return Err((call, PppError::State));
        }
        if options
            .mru
            .is_some_and(|mru| !(MIN_MRU..=LIMIT as u16).contains(&mru))
        {
            return Err((call, PppError::Link));
        }
        let (peer, auth_option) = match auth.into() {
            PppAuth::EapTls(auth) => match Peer::with_policy(auth, options.eap) {
                Ok(peer) => (Auth::Eap(Box::new(peer)), AUTH_EAP),
                Err(_) => return Err((call, PppError::Authentication)),
            },
            PppAuth::Mschapv2(credentials) => {
                (Auth::Chap(ChapPeer::new(credentials)), AUTH_MSCHAPV2)
            }
        };
        let request = configure_request(1, options.mru);
        let packet = match call.send_ppp(&request) {
            Ok(packet) => packet,
            Err(e) => return Err((call, PppError::Protected(e))),
        };
        let setup = Setup {
            request,
            mru: options.mru,
            local_acked: false,
            peer_request: None,
            peer_magic: [0; 4],
            peer_mru: LIMIT,
            peer: Some(peer),
            auth_option,
            auth_naks: 0,
            last: None,
            ipcp: None,
            pending: None,
            remaining: 512,
            options,
            reject_id: 0,
            terminated: false,
        };
        Ok((
            Self {
                call,
                setup: Some(setup),
                failed: false,
            },
            packet,
        ))
    }

    /// Cancel immediately and drop all authentication and transport state.
    pub fn close(&mut self) {
        self.setup = None;
        self.call.close();
    }

    /// Underlying call state, including peer-initiated teardown, or
    /// [Phase::Closed] once the negotiation has failed or the peer terminated it.
    pub fn phase(&self) -> Phase {
        if self.failed {
            Phase::Closed
        } else {
            self.call.phase()
        }
    }

    /// Give back the call, in whatever state it is, to tear it down with CDN
    /// and StopCCN after a failed or abandoned negotiation. No PPP state moves
    /// with it.
    pub fn into_call(self) -> ProtectedCall<T> {
        self.call
    }

    fn fail(&mut self) {
        self.setup = None;
        self.failed = true;
    }

    /// Returns parameters only after the full exchange, including the
    /// acknowledgement of the last L2TP control flight (ICCN).
    pub fn link(&self) -> Option<PppLink> {
        if !self.call.call_confirmed() {
            return None;
        }
        let setup = self.setup.as_ref()?;
        let ipcp = setup.ipcp.as_ref()?;
        let (local, remote) = ipcp.addresses()?;
        Some(PppLink {
            local,
            remote,
            peer_mru: setup.peer_mru,
            mru: usize::from(setup.mru.unwrap_or(LIMIT as u16)),
            dns: ipcp.dns(),
        })
    }

    /// Magic-Number agreed for incoming LCP echoes (RFC 1661 §6.4).
    /// Available only after full setup. Zero means no peer magic was negotiated.
    pub fn peer_magic(&self) -> Option<[u8; 4]> {
        self.link()?;
        Some(self.setup.as_ref()?.peer_magic)
    }

    /// Take back the same protected transport only after successful setup.
    /// Calling early discards the incomplete call.
    pub fn finish(self) -> Option<(ProtectedCall<T>, PppLink)> {
        let link = self.link()?;
        Some((self.call, link))
    }

    /// Like [Self::finish], and also hand over the opened link's LCP state for
    /// the data phase: echo keepalive from `now`, Protocol-Reject and repeated
    /// IPCP acknowledgements. Calling early discards the incomplete call.
    pub fn open(self, now: Instant) -> Option<(ProtectedCall<T>, PppLink, PppLinkControl)> {
        let link = self.link()?;
        let setup = self.setup?;
        // Our request as the peer's Ack carries it: the LCP packet with code 2.
        let mut acked = setup.request[4..].to_vec();
        acked[0] = 2;
        let control = PppLinkControl::new(
            setup.peer_magic,
            setup.peer_mru,
            setup.ipcp?,
            setup.reject_id,
            now,
        )
        .acknowledging(acked)
        .discarding_chap(setup.auth_option == AUTH_MSCHAPV2);
        Some((self.call, link, control))
    }

    /// Process one protected datagram. Invalid ESP packets are discarded by
    /// the provider, never treated as PPP. Errors end the negotiation permanently.
    /// In [Phase::Draining] only protected teardown replies remain possible.
    pub fn receive(&mut self, packet: &[u8]) -> Result<Option<T::Packet>, PppError<T::Failure>> {
        let result = self.input(packet);
        if result.is_err() || self.setup.as_ref().is_some_and(|s| s.terminated) {
            self.fail();
        }
        result
    }

    fn input(&mut self, packet: &[u8]) -> Result<Option<T::Packet>, PppError<T::Failure>> {
        if self.failed || self.link().is_some() {
            return Err(PppError::State);
        }
        let incoming = self.call.receive(packet).map_err(PppError::Protected)?;
        if self.call.phase() != Phase::Ppp {
            self.setup = None;
        }
        match incoming {
            Incoming::Dropped | Incoming::Consumed => Ok(None),
            Incoming::Reply(packet) => Ok(Some(packet)),
            Incoming::Ppp(frame) => {
                let setup = self.setup.as_mut().ok_or(PppError::State)?;
                let frame = Zeroizing::new(frame);
                let Some(response) = setup.step(&frame)? else {
                    return Ok(None);
                };
                self.call
                    .send_ppp(&response)
                    .map(Some)
                    .map_err(PppError::Protected)
            }
        }
    }

    /// Timer-driven retry. Prefer any outstanding ICCN, then the client's
    /// current Configure-Request or CHAP Response. Only the authenticator may
    /// retry EAP requests.
    /// All retransmissions receive fresh ESP sequence numbers.
    pub fn retransmit(&mut self) -> Result<Option<T::Packet>, PppError<T::Failure>> {
        if self.failed {
            return Err(PppError::State);
        }
        let result = self.retry();
        if result.is_err() {
            self.fail();
        }
        result
    }

    fn retry(&mut self) -> Result<Option<T::Packet>, PppError<T::Failure>> {
        let setup = self.setup.as_mut().ok_or(PppError::State)?;
        setup.charge()?;
        if let Some(packet) = self.call.retransmit().map_err(PppError::Protected)? {
            return Ok(Some(packet));
        }
        let request: &[u8] = if !setup.local_acked {
            &setup.request
        } else if let Some(packet) = &setup.pending {
            packet
        } else {
            return Ok(None);
        };
        self.call
            .send_ppp(request)
            .map(Some)
            .map_err(PppError::Protected)
    }
}

impl Setup {
    fn charge<E>(&mut self) -> Result<(), PppError<E>> {
        self.remaining = self.remaining.checked_sub(1).ok_or(PppError::Limit)?;
        Ok(())
    }

    fn step<E>(&mut self, ppp: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, PppError<E>> {
        self.charge()?;
        let ppp = ppp.strip_prefix(&[255, 3]).unwrap_or(ppp);
        let (proto, body) = ppp.split_first_chunk::<2>().ok_or(PppError::Link)?;
        if body.len() > LIMIT {
            return Err(PppError::Link);
        }
        // RFC 1661 §§3.4–3.5: discard known protocols until their phase.
        // Once LCP is open, reject unknown ones (§5.7) instead of failing.
        match *proto {
            LCP => self.lcp(body),
            EAP if self.local_acked
                && self.peer_request.is_some()
                && matches!(self.peer, Some(Auth::Eap(_))) =>
            {
                self.authenticate(body).map(Some)
            }
            CHAP if self.auth_option == AUTH_MSCHAPV2 => {
                if self.local_acked && self.peer_request.is_some() {
                    self.chap(body)
                } else {
                    Ok(None)
                }
            }
            IPCP if let Some(ipcp) = &mut self.ipcp => {
                let reply = ipcp.receive(ppp).map_err(PppError::Address)?;
                if let Some(request) = &reply
                    && request[4] == 1
                {
                    self.pending = Some(request.clone());
                }
                if ipcp.local_acked() {
                    self.pending = None;
                }
                Ok(reply.map(Zeroizing::new))
            }
            EAP | IPCP | IPV4 => Ok(None),
            _ if self.local_acked && self.peer_request.is_some() => {
                self.reject_id = self.reject_id.wrapping_add(1);
                let reject = protocol_reject(self.reject_id, self.peer_mru, ppp);
                Ok(Some(Zeroizing::new(reject)))
            }
            _ => Ok(None),
        }
    }

    fn lcp<E>(&mut self, packet: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, PppError<E>> {
        let &[code, id, a, b, ref options @ ..] = packet else {
            return Err(PppError::Link);
        };
        if usize::from(u16::from_be_bytes([a, b])) != packet.len() {
            return Err(PppError::Link);
        }
        if code == 5 {
            self.terminated = true;
            return Ok(Some(Zeroizing::new(terminate_ack(id))));
        }
        if !known_lcp_code(code) {
            self.reject_id = self.reject_id.wrapping_add(1);
            let reject = code_reject(self.reject_id, self.peer_mru, packet);
            return Ok(Some(Zeroizing::new(reject)));
        }
        // RFC 1661 §§5.2-5.4: an answer to an earlier request is silently discarded.
        if (2..=4).contains(&code) && id != self.request[5] {
            return Ok(None);
        }
        if (2..=4).contains(&code) {
            match self.answered(code, options)? {
                Answer::Acked => return Ok(None),
                Answer::Resend(request) => return Ok(Some(request)),
                Answer::Other => {}
            }
        }
        if code == 9 && self.local_acked && self.peer_request.is_some() {
            // RFC 1661 §5.8. No local Magic-Number was negotiated.
            if options.len() < 4 || packet.len() > self.peer_mru {
                return Err(PppError::Link);
            }
            let data = &options[4..];
            let data = &data[..data.len().min(reply_limit(self.peer_mru) - 8)];
            let [hi, lo] = ((8 + data.len()) as u16).to_be_bytes();
            let mut echo = Zeroizing::new(vec![255, 3, 0xc0, 0x21, 10, id, hi, lo, 0, 0, 0, 0]);
            echo.extend_from_slice(data);
            return Ok(Some(echo));
        }
        if (9..=11).contains(&code) {
            // RFC 1661 §§5.8, 5.9: discarded unless the link is open. The peer opens it
            // first when its Ack to us is lost.
            return Ok(None);
        }
        if code == 1 && !self.local_acked {
            // The peer may start over while our own request is open (RFC 1661 §4.1, state
            // Ack-Sent): pppd does, with another magic number, when its Ack to us was
            // lost and we repeat our request. Authentication has not begun, and the new
            // request has to name the same method.
            self.peer_request = None;
        }
        // A request repeated because our Ack was lost may have a new identifier (RFC 1661
        // §5.1). Other options than the accepted ones are a renegotiation.
        if code != 1
            || self
                .peer_request
                .as_deref()
                .is_some_and(|old| old[4..] != *options)
        {
            return Err(PppError::Link);
        }
        let mut reject = Zeroizing::new(vec![255, 3, 0xc0, 0x21, 4, id, 0, 0]);
        let mut mru = None;
        let mut auth = false;
        let mut other_auth = false;
        let mut magic = None;
        let mut rest = options;
        while !rest.is_empty() {
            let size = *rest.get(1).ok_or(PppError::Link)? as usize;
            let (option, tail) = rest.split_at_checked(size).ok_or(PppError::Link)?;
            match option {
                [1, 4, a, b] if mru.is_none() => {
                    let limit = usize::from(u16::from_be_bytes([*a, *b]));
                    if limit < 576 {
                        return Err(PppError::Link);
                    }
                    mru = Some(limit.min(LIMIT));
                }
                o if o == self.auth_option && !auth && !other_auth => auth = true,
                // A gateway without EAP may offer another method first: answer with
                // the one this link accepts (RFC 1661 §6.2), never with an Ack.
                [3, _, _, _, ..] if self.auth_option == AUTH_MSCHAPV2 && !auth && !other_auth => {
                    other_auth = true;
                }
                [5, 6, a, b, c, d] if magic.is_none() => magic = Some([*a, *b, *c, *d]),
                // Never negotiate down to another authentication protocol or
                // accept malformed/duplicate options. Reject compression etc.
                [1 | 3 | 5, ..] | [] | [_] => return Err(PppError::Link),
                _ => reject.extend_from_slice(option),
            }
            rest = tail;
        }
        if !auth && !other_auth {
            return Err(PppError::Authentication);
        }
        if reject.len() > 8 {
            let len = reject.len() - 4;
            if len > mru.unwrap_or(LIMIT) {
                return Err(PppError::Link);
            }
            reject[6..8].copy_from_slice(&(len as u16).to_be_bytes());
            return Ok(Some(reject));
        }
        if other_auth {
            if self.auth_naks >= MAX_AUTH_NAKS {
                return Err(PppError::Authentication);
            }
            self.auth_naks += 1;
            let len = 4 + self.auth_option.len() as u8;
            let nak = [&[255, 3, 0xc0, 0x21, 3, id, 0, len], self.auth_option].concat();
            return Ok(Some(Zeroizing::new(nak)));
        }
        self.peer_request = Some(packet.to_vec());
        self.peer_magic = magic.unwrap_or_default();
        self.peer_mru = mru.unwrap_or(LIMIT);
        let mut ack = Zeroizing::new(vec![255, 3, 0xc0, 0x21, 2]);
        ack.extend_from_slice(&packet[1..]);
        Ok(Some(ack))
    }

    /// The peer's Configure-Ack, -Nak or -Reject of our current request
    /// (RFC 1661 §§5.2–5.4).
    fn answered<E>(&mut self, code: u8, options: &[u8]) -> Result<Answer, PppError<E>> {
        let ours = &self.request[8..];
        let mru = match (code, self.mru) {
            (2, _) if options == ours => {
                self.local_acked = true;
                return Ok(Answer::Acked);
            }
            // A smaller MRU is always safe to receive; never raise ours.
            (3, Some(requested)) if !self.local_acked => match options {
                [1, 4, a, b] => {
                    let suggested = u16::from_be_bytes([*a, *b]);
                    if !(MIN_MRU..=requested).contains(&suggested) {
                        return Err(PppError::Link);
                    }
                    Some(suggested)
                }
                _ => return Ok(Answer::Other),
            },
            // Without the option the peer may send the default 1500.
            (4, Some(_)) if !self.local_acked && options == ours => None,
            _ => return Ok(Answer::Other),
        };
        let id = self.request[5].wrapping_add(1);
        self.mru = mru;
        self.request = configure_request(id, mru);
        Ok(Answer::Resend(Zeroizing::new(self.request.clone())))
    }

    fn authenticate<E>(&mut self, packet: &[u8]) -> Result<Zeroizing<Vec<u8>>, PppError<E>> {
        // RFC 3748 §4.1: a lost response must not advance TLS a second time.
        if let Some(last) = &self.last
            && *last.request == packet
        {
            return Ok(last.response.clone());
        }
        let Some(Auth::Eap(peer)) = &mut self.peer else {
            return Err(PppError::State);
        };
        match peer.step(packet).map_err(|_| PppError::Authentication)? {
            Action::Reply(data) => {
                let mut response = Zeroizing::new(vec![255, 3, 0xc2, 0x27]);
                response.extend_from_slice(&data);
                self.last = Some(Exchange {
                    request: Zeroizing::new(packet.to_vec()),
                    response: response.clone(),
                });
                Ok(response)
            }
            Action::Authenticated(_) => {
                // The exported SSTP key is not used for L2TP. Keep ESP mandatory.
                self.last = None;
                Ok(self.authenticated())
            }
        }
    }

    /// One CHAP packet of an open link. The verdict may repeat once we moved on, when it
    /// crossed a retransmitted response.
    fn chap<E>(&mut self, packet: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, PppError<E>> {
        let Some(Auth::Chap(peer)) = &mut self.peer else {
            return Ok(None);
        };
        let action = peer.step(packet).map_err(|e| match e {
            ChapError::Refused(text) => PppError::Refused(text),
            _ => PppError::Authentication,
        })?;
        Ok(Some(match action {
            ChapAction::Reply(data) => {
                let mut response = Zeroizing::new(vec![255, 3, 0xc2, 0x23]);
                response.extend_from_slice(&data);
                self.pending = Some(response.to_vec());
                response
            }
            // The MPPE keys are not used: ESP protects the link.
            ChapAction::Authenticated(_) => self.authenticated(),
        }))
    }

    /// Ends the authentication and returns the first IPCP request.
    fn authenticated(&mut self) -> Zeroizing<Vec<u8>> {
        self.peer = None;
        let (ipcp, first) = if self.options.request_dns {
            Ipcp::with_dns(1)
        } else {
            let (ipcp, first) = Ipcp::start(1);
            (ipcp, first.to_vec())
        };
        self.ipcp = Some(ipcp);
        self.pending = Some(first.clone());
        Zeroizing::new(first)
    }
}

#[cfg(test)]
mod tests;

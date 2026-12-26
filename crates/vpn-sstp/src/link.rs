//! Narrow, client-only PPP profile: EAP-TLS, or MS-CHAPv2 as an explicit opt-in, and
//! negotiated uncompressed IPv4.
use crate::{
    Call, Event,
    https::{interrupted_by_record, open, read_frame},
};
use std::io::{Error, ErrorKind, Result};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use vpn_core::{LegacyMechanism, LegacyReporter};
use vpn_ppp_eap::{Action, ChapAction, ChapError, ChapPeer, Peer};
pub use vpn_ppp_eap::{ChapCredentials, EapTls, Gateway, PppAuth};
use zeroize::Zeroizing;

mod engine;
pub use engine::{SstpConfig, SstpEngine};

const BAD: ErrorKind = ErrorKind::InvalidData;
const LCP: u16 = 0xc021;
const EAP: u16 = 0xc227;
const CHAP: u16 = 0xc223;
/// LCP Authentication-Protocol options (RFC 1661 §6.2, RFC 2759 §2).
const AUTH_EAP: &[u8] = &[3, 4, 0xc2, 0x27];
const AUTH_MSCHAPV2: &[u8] = &[3, 5, 0xc2, 0x23, 0x81];
const IPCP: u16 = 0x8021;
const IP: u16 = 0x0021;
pub(crate) const LIMIT: usize = 1500;

/// The authentication of one link. The link accepts its LCP option and no other.
enum Auth {
    Eap(Box<Peer>),
    /// Also tells the application once the response is about to be sent.
    Chap(ChapPeer, LegacyReporter),
}

impl Auth {
    fn option(&self) -> &'static [u8] {
        match self {
            Self::Eap(_) => AUTH_EAP,
            Self::Chap(..) => AUTH_MSCHAPV2,
        }
    }
}

struct Channel<S> {
    io: BufReader<TlsStream<S>>,
    call: Call,
    rejects: ProtocolRejects,
}

// RFC 1661 §5.7: consecutive rejects need distinct identifiers. The peer's
// negotiated MRU bounds the entire LCP packet, including its 4-byte header.
pub(crate) struct ProtocolRejects {
    pub(crate) id: u8,
    pub(crate) mru: usize,
}

impl ProtocolRejects {
    fn reply(&mut self, packet: &[u8]) -> Vec<u8> {
        self.id = self.id.wrapping_add(1);
        control(8, self.id, &packet[..packet.len().min(self.mru - 4)])
    }
}

pub(crate) enum Inbound<'a> {
    Data(u16, &'a [u8]),
    Reply(Zeroizing<Vec<u8>>, bool),
    Echoed,
}

fn encapsulate(call: &Call, proto: u16, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut frame = Zeroizing::new(vec![0xff, 3]);
    frame.extend_from_slice(&proto.to_be_bytes());
    frame.extend_from_slice(bytes);
    call.send_ppp(&frame).map_err(|_| Error::from(BAD))
}

// Both the serial link and the userspace driver enforce the same framing,
// negotiated receive limit and control packet handling.
pub(crate) fn inbound<'a>(
    call: &mut Call,
    rejects: &mut ProtocolRejects,
    frame: &'a [u8],
) -> Result<Inbound<'a>> {
    match call.receive(frame).map_err(|_| Error::from(BAD))? {
        Event::Ppp(bytes) => {
            let bytes = bytes.strip_prefix(&[0xff, 3]).unwrap_or(bytes);
            if bytes.len() > LIMIT + 2 {
                return Err(Error::from(BAD));
            }
            let proto = u16::from_be_bytes([bytes[0], bytes[1]]);
            // Peers open other NCPs in parallel: CCP, IPV6CP, and RouterOS also
            // MPLSCP. Decline what this link does not speak (RFC 1661 §5.7); do
            // not end an authenticated IPv4 call for it. Call::receive forbids
            // every NCP before successful authentication and binding.
            if !matches!(proto, LCP | CHAP | EAP | IPCP | IP) {
                let wire = encapsulate(call, LCP, &rejects.reply(bytes))?;
                return Ok(Inbound::Reply(wire, false));
            }
            if proto == LCP && bytes[2] == 9 {
                let (_, id, data) = parse(&bytes[2..])?;
                if data.len() < 4 {
                    return Err(Error::from(BAD));
                }
                let mut reply = data.to_vec();
                reply[..4].fill(0); // No Magic-Number requested by the client.
                let wire = encapsulate(call, LCP, &control(10, id, &reply))?;
                return Ok(Inbound::Reply(wire, false));
            }
            Ok(Inbound::Data(proto, &bytes[2..]))
        }
        Event::Reply(packet) => Ok(Inbound::Reply(
            Zeroizing::new(packet.to_vec()),
            packet[5] == 7,
        )),
        Event::Echoed => Ok(Inbound::Echoed),
        _ => Err(Error::from(BAD)),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.io.write_all(bytes).await?;
        self.io.flush().await
    }

    async fn send(&mut self, proto: u16, bytes: &[u8]) -> Result<()> {
        self.write(&encapsulate(&self.call, proto, bytes)?).await
    }

    async fn next(&mut self) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        loop {
            let frame = read_frame(&mut self.io).await?;
            match inbound(&mut self.call, &mut self.rejects, &frame)? {
                Inbound::Data(proto, payload) => {
                    return Ok((proto, Zeroizing::new(payload.to_vec())));
                }
                Inbound::Reply(packet, closing) => {
                    self.write(&packet).await?;
                    if closing {
                        return Err(Error::from(ErrorKind::ConnectionAborted));
                    }
                }
                Inbound::Echoed => {}
            }
        }
    }

    /// `wanted` is the only Authentication-Protocol option this link acknowledges.
    async fn lcp(&mut self, wanted: &[u8]) -> Result<usize> {
        self.send(LCP, &control(1, 1, &[])).await?;
        let mut local = false;
        let mut remote = None;
        // The peer asked to authenticate us with something else.
        let mut other_auth = false;
        for _ in 0..16 {
            let (proto, packet) = self.next().await?;
            if proto != LCP {
                return Err(Error::from(BAD));
            }
            let (code, id, body) = parse(&packet)?;
            match code {
                1 => {
                    remote = None;
                    let mut mru = LIMIT;
                    let mut auth = false;
                    let mut reject = vec![];
                    for option in options(body)? {
                        match option {
                            [1, 4, a, b] => {
                                mru = usize::from(u16::from_be_bytes([*a, *b])).min(LIMIT);
                                if mru < 576 {
                                    return Err(Error::from(BAD));
                                }
                            }
                            o if o == wanted => auth = true,
                            // RFC 1661 §6.2: an unacceptable Authentication-Protocol is
                            // answered with a Nak naming ours (below), never a Reject.
                            [3, ..] => other_auth = true,
                            [5, 6, _, _, _, _] => {}
                            _ => reject.extend_from_slice(option),
                        }
                    }
                    let response = if !reject.is_empty() {
                        control(4, id, &reject)
                    } else if !auth {
                        // Never Ack a peer configuration lacking our method.
                        control(3, id, wanted)
                    } else {
                        remote = Some(mru);
                        control(2, id, body)
                    };
                    self.send(LCP, &response).await?;
                }
                2 if id == 1 && body.is_empty() => local = true,
                5 => {
                    self.send(LCP, &control(6, id, &[])).await?;
                    return Err(no_auth(other_auth));
                }
                _ => return Err(Error::from(BAD)),
            }
            if local && let Some(mru) = remote {
                return Ok(mru);
            }
        }
        Err(no_auth(other_auth))
    }

    async fn authenticate(&mut self, auth: Auth) -> Result<()> {
        let key = match auth {
            Auth::Eap(peer) => self.eap(peer).await?,
            Auth::Chap(peer, legacy) => self.chap(peer, &legacy).await?,
        };
        let binding = self.call.bind(&key).map_err(|_| Error::from(BAD))?;
        self.write(&binding).await
    }

    /// MS-CHAPv2. Returns the higher-layer authentication key of MS-SSTP §3.2.5.2.4:
    /// the client's MPPE send key, then its receive key.
    async fn chap(
        &mut self,
        mut peer: ChapPeer,
        legacy: &LegacyReporter,
    ) -> Result<Zeroizing<[u8; 32]>> {
        // TLS delivers every packet once: one challenge, repeated at most, and a verdict.
        for _ in 0..8 {
            let (proto, packet) = self.next().await?;
            if proto != CHAP {
                return Err(Error::from(BAD));
            }
            match peer.step(&packet).map_err(refused)? {
                ChapAction::Reply(response) => {
                    legacy.report(LegacyMechanism::PppMschapv2);
                    self.send(CHAP, &response).await?;
                }
                ChapAction::Authenticated(key) => return Ok(key),
            }
        }
        Err(Error::from(BAD))
    }

    async fn eap(&mut self, mut peer: Box<Peer>) -> Result<Zeroizing<[u8; 32]>> {
        // RFC 3748 §4.1: answer a repeated Request with the exact previous
        // Response. Re-entering TLS would advance the fragment/handshake state.
        // Only a byte-identical Request on this link can use the one-entry
        // cache. Success/Failure (including a reused ID) still go through Peer.
        let mut last = None::<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)>;
        for _ in 0..256 {
            let (proto, packet) = self.next().await?;
            if proto != EAP {
                return Err(Error::from(BAD));
            }
            if let Some((request, response)) = &last
                && packet.as_slice() == request.as_slice()
            {
                self.send(EAP, response).await?;
                continue;
            }
            match peer.step(&packet).map_err(crate::https::eap_error)? {
                Action::Reply(bytes) => {
                    let response = Zeroizing::new(bytes);
                    self.send(EAP, &response).await?;
                    last = Some((packet, response));
                }
                Action::Authenticated(msk) => {
                    let mut key = Zeroizing::new([0; 32]);
                    key.copy_from_slice(&msk[..32]);
                    return Ok(key);
                }
            }
        }
        Err(Error::from(BAD))
    }

    async fn ipcp(&mut self) -> Result<(Ipv4Addr, Vec<Ipv4Addr>)> {
        let mut client = Ipv4Addr::UNSPECIFIED;
        let mut dns = [Some(Ipv4Addr::UNSPECIFIED); 2];
        let mut id = 1;
        let mut local = false;
        let mut remote = false;
        let mut wanted = config(client, dns);
        self.send(IPCP, &control(1, id, &wanted)).await?;
        for _ in 0..24 {
            let (proto, packet) = self.next().await?;
            if proto != IPCP {
                return Err(Error::from(BAD));
            }
            let (code, received, body) = parse(&packet)?;
            match code {
                1 => {
                    let mut reject = vec![];
                    for option in options(body)? {
                        if !matches!(option, [3, 6, _, _, _, _]) {
                            reject.extend_from_slice(option);
                        }
                    }
                    remote = reject.is_empty();
                    let response = if remote {
                        control(2, received, body)
                    } else {
                        control(4, received, &reject)
                    };
                    self.send(IPCP, &response).await?;
                }
                2 if received == id && body == wanted && usable(client) => {
                    local = true;
                }
                3 | 4 if !local && received == id && !body.is_empty() => {
                    for option in options(body)? {
                        let [kind, 6, a, b, c, d] = *option else {
                            return Err(Error::from(BAD));
                        };
                        let address = Ipv4Addr::new(a, b, c, d);
                        match (code, kind) {
                            (3, 3) if usable(address) => client = address,
                            (_, 129 | 131) => {
                                let entry = &mut dns[usize::from(kind == 131)];
                                let current = entry.ok_or(Error::from(BAD))?;
                                *entry = match code {
                                    3 if usable(address) => Some(address),
                                    4 if current == address => None,
                                    _ => return Err(Error::from(BAD)),
                                };
                            }
                            _ => return Err(Error::from(BAD)),
                        }
                    }
                    id += 1;
                    wanted = config(client, dns);
                    self.send(IPCP, &control(1, id, &wanted)).await?;
                }
                _ => return Err(Error::from(BAD)),
            }
            if local && remote {
                return Ok((
                    client,
                    dns.into_iter().flatten().filter(|ip| usable(*ip)).collect(),
                ));
            }
        }
        Err(Error::from(BAD))
    }
}

fn usable(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && !ip.is_loopback()
}

fn config(address: Ipv4Addr, dns: [Option<Ipv4Addr>; 2]) -> Vec<u8> {
    let mut body = vec![3, 6];
    body.extend_from_slice(&address.octets());
    for (key, value) in [129, 131].into_iter().zip(dns) {
        if let Some(ip) = value {
            body.extend_from_slice(&[key, 6]);
            body.extend_from_slice(&ip.octets());
        }
    }
    body
}

/// LCP ended without our authentication method: `Unsupported` when the peer only
/// offered others (RouterOS offers MS-CHAP and no EAP), else malformed.
fn no_auth(other_auth: bool) -> Error {
    if other_auth {
        Error::new(ErrorKind::Unsupported, "peer offers other authentication")
    } else {
        Error::from(BAD)
    }
}

/// `PermissionDenied` with the reason when the credentials were refused or the server
/// did not prove that it knows the password, else malformed.
fn refused(error: ChapError) -> Error {
    match error {
        ChapError::Refused(_) | ChapError::ServerNotAuthenticated => {
            Error::new(ErrorKind::PermissionDenied, error)
        }
        _ => Error::from(BAD),
    }
}

fn control(code: u8, id: u8, body: &[u8]) -> Vec<u8> {
    let mut packet = vec![code, id];
    packet.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
    packet.extend_from_slice(body);
    packet
}

pub(crate) fn parse(pkt: &[u8]) -> Result<(u8, u8, &[u8])> {
    let [code, id, hi, lo, ..] = *pkt else {
        return Err(Error::from(BAD));
    };
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    Ok((code, id, pkt.get(4..len).ok_or(Error::from(BAD))?))
}

pub(crate) fn options(mut body: &[u8]) -> Result<Vec<&[u8]>> {
    let mut values = vec![];
    let mut seen = [false; 256];
    while let [kind, len, ..] = *body {
        if len < 2 || std::mem::replace(&mut seen[kind as usize], true) {
            return Err(Error::from(BAD));
        }
        let (value, rest) = body
            .split_at_checked(usize::from(len))
            .ok_or(Error::from(BAD))?;
        values.push(value);
        body = rest;
    }
    if !body.is_empty() {
        return Err(Error::from(BAD));
    }
    Ok(values)
}

/// An authenticated SSTP link. The raw TLS stream cannot be detached.
/// Operations are serial; dropping a pending read/write closes the link to
/// prevent resuming with a partially consumed frame. No host routes are added.
pub struct Session<S> {
    channel: Option<Channel<S>>,
    address: Ipv4Addr,
    dns: Vec<Ipv4Addr>,
    mtu: usize,
}

/// Run verified HTTPS, LCP, mutual EAP-TLS 1.3, SHA-256 crypto binding and IPCP.
/// Uses no machine trust store or resolver. The caller supplies a connected,
/// full-duplex transport and owns its deadline for opening that transport.
/// The entire negotiation (after transport creation) has a 60 second bound.
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    gateway: Gateway,
    auth: EapTls,
) -> Result<Session<S>> {
    negotiate(stream, gateway, 443, Auth::Eap(Box::new(Peer::new(auth)?))).await
}

async fn negotiate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    gateway: Gateway,
    port: u16,
    auth: Auth,
) -> Result<Session<S>> {
    timeout(Duration::from_secs(60), async move {
        let (io, call) = open(stream, gateway.ca, &gateway.name, port).await?;
        let mut channel = Channel {
            io,
            call,
            rejects: ProtocolRejects { id: 0, mru: LIMIT },
        };
        async {
            let mtu = channel.lcp(auth.option()).await?;
            channel.rejects.mru = mtu;
            channel.authenticate(auth).await?;
            let (address, dns) = channel.ipcp().await?;
            Ok((address, dns, mtu))
        }
        .await
        .map_err(interrupted_by_record)
        .map(|(address, dns, mtu)| Session {
            channel: Some(channel),
            address,
            dns,
            mtu,
        })
    })
    .await?
}

pub(crate) fn check_ip(packet: &[u8], limit: usize, address: Ipv4Addr, at: usize) -> Result<()> {
    if packet.len() < 20
        || packet.len() > limit
        || packet[0] >> 4 != 4
        || packet[0] & 15 < 5
        || usize::from(packet[0] & 15) * 4 > packet.len()
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
        || packet[at..at + 4] != address.octets()
    {
        return Err(Error::from(BAD));
    }
    Ok(())
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<S> {
    /// Address assigned by the peer in IPCP.
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// Non-empty DNS assignments, in primary then secondary order.
    pub fn dns(&self) -> &[Ipv4Addr] {
        &self.dns
    }

    /// Maximum outgoing IPv4 datagram length for this session.
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    fn take(&mut self) -> Result<Channel<S>> {
        self.channel
            .take()
            .ok_or(Error::from(ErrorKind::NotConnected))
    }

    /// Send a single IPv4 datagram from the IPCP-assigned address.
    /// A write error or cancellation closes the link.
    pub async fn send_ipv4(&mut self, packet: &[u8]) -> Result<()> {
        check_ip(packet, self.mtu, self.address, 12)?;
        let mut link = self.take()?;
        link.send(IP, packet).await?;
        self.channel = Some(link);
        Ok(())
    }

    /// Read a single IPv4 datagram to the IPCP-assigned address and handle
    /// peer echos until then. Apply a caller deadline; cancellation closes the link.
    pub async fn recv_ipv4(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        let mut link = self.take()?;
        let (proto, packet) = link.next().await?;
        if proto != IP {
            return Err(Error::from(BAD));
        }
        check_ip(&packet, LIMIT, self.address, 16)?;
        self.channel = Some(link);
        Ok(packet)
    }

    /// End the SSTP call and wait up to five seconds for a disconnect ACK.
    pub async fn disconnect(mut self) -> Result<()> {
        let mut link = self.take()?;
        timeout(Duration::from_secs(5), async {
            let close = link.call.disconnect().map_err(|_| Error::from(BAD))?;
            link.write(&close).await?;
            let reply = read_frame(&mut link.io).await?;
            match link.call.receive(&reply).map_err(|_| Error::from(BAD))? {
                Event::Disconnected => Ok(()),
                Event::Reply(ack) if ack[5] == 7 => link.write(&ack).await,
                _ => Err(Error::from(BAD)),
            }
        })
        .await?
    }
}

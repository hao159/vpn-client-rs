//! Bounded IPCP negotiation (RFC 1332 §3.3; RFC 1661 §§5.1–5.4), optionally with
//! the DNS server options of RFC 1877. Independent of LCP/authentication: this
//! cannot authorize a network session.

use super::Error;
use std::net::Ipv4Addr;

const REQUEST: u8 = 1;
const ACK: u8 = 2;
const NAK: u8 = 3;
const REJECT: u8 = 4;
const ADDRESS: u8 = 3;
/// Primary and secondary DNS server options (RFC 1877 §§1.1, 1.3).
const DNS: [u8; 2] = [129, 131];

fn packet(code: u8, id: u8, ip: Ipv4Addr) -> [u8; 14] {
    let [a, b, c, d] = ip.octets();
    [0xff, 3, 0x80, 0x21, code, id, 0, 10, 3, 6, a, b, c, d]
}

fn frame(code: u8, id: u8, options: &[u8]) -> Vec<u8> {
    // Options always come from a peer frame bounded by its u16 length field,
    // or from at most three locally built 6-byte options.
    let [hi, lo] = ((4 + options.len()) as u16).to_be_bytes();
    [&[0xff, 3, 0x80, 0x21, code, id, hi, lo][..], options].concat()
}

fn usable(ip: Ipv4Addr) -> bool {
    (1..224).contains(&ip.octets()[0]) && !ip.is_loopback()
}

/// Code, identifier and options of one IPCP frame; padding past the declared
/// length is ignored.
fn parse(ppp: &[u8]) -> Result<(u8, u8, &[u8]), Error> {
    let frame = ppp.strip_prefix(&[0xff, 3]).unwrap_or(ppp);
    let &[0x80, 0x21, code, id, a, b, ref rest @ ..] = frame else {
        return Err(Error::Format);
    };
    let options = usize::from(u16::from_be_bytes([a, b]))
        .checked_sub(4)
        .and_then(|len| rest.get(..len))
        .ok_or(Error::Format)?;
    Ok((code, id, options))
}

/// Split a Configure option list into whole options (type, length, value).
fn split(mut options: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut out = Vec::new();
    while !options.is_empty() {
        let len = usize::from(*options.get(1).ok_or(Error::Format)?);
        if len < 2 {
            return Err(Error::Format);
        }
        let (option, rest) = options.split_at_checked(len).ok_or(Error::Format)?;
        out.push(option);
        options = rest;
    }
    Ok(out)
}

fn address(value: &[u8]) -> Result<Ipv4Addr, Error> {
    <[u8; 4]>::try_from(value)
        .map(Ipv4Addr::from)
        .map_err(|_| Error::Format)
}

/// One IPv4 address negotiation, not a PPP authentication mechanism.
///
/// The driver must complete LCP and its configured authentication policy first,
/// then route only authenticated IPCP frames to this object. It must supply a
/// deadline and abandon the exchange on link loss or an error. Both directions
/// need exactly one usable IP-Address option. Every other option the peer
/// requests, VJ compression included, is answered with Configure-Reject.
pub struct Ipcp {
    id: u8,
    local: Ipv4Addr,
    /// DNS servers still requested, primary then secondary.
    dns: [Option<Ipv4Addr>; 2],
    acked: bool,
    peer: Option<Ipv4Addr>,
    /// The Configure-Ack sent for the peer's accepted request.
    peer_ack: Option<Vec<u8>>,
    remaining: u8,
}

impl Ipcp {
    fn new(id: u8, dns: [Option<Ipv4Addr>; 2]) -> Self {
        Self {
            id,
            local: Ipv4Addr::UNSPECIFIED,
            dns,
            acked: false,
            peer: None,
            peer_ack: None,
            remaining: 24,
        }
    }

    /// Start by asking for an address only. Send this PPP packet via
    /// [crate::ProtectedCall::send_ppp], not a socket.
    pub fn start(id: u8) -> (Self, [u8; 14]) {
        (
            Self::new(id, [None; 2]),
            packet(REQUEST, id, Ipv4Addr::UNSPECIFIED),
        )
    }

    /// Start by asking for an address plus primary and secondary DNS servers.
    /// A peer that Configure-Rejects the DNS options is asked again without them.
    pub fn with_dns(id: u8) -> (Self, Vec<u8>) {
        let ipcp = Self::new(id, [Some(Ipv4Addr::UNSPECIFIED); 2]);
        let request = ipcp.request();
        (ipcp, request)
    }

    fn options(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(18);
        let requested = DNS.iter().zip(self.dns).filter_map(|(&k, v)| Some((k, v?)));
        for (kind, ip) in [(ADDRESS, self.local)].into_iter().chain(requested) {
            out.extend_from_slice(&[kind, 6]);
            out.extend_from_slice(&ip.octets());
        }
        out
    }

    fn request(&self) -> Vec<u8> {
        frame(REQUEST, self.id, &self.options())
    }

    /// The (local, remote) addresses only after both directions have been
    /// acknowledged. The driver must successfully send any reply before use.
    pub fn addresses(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        if self.acked {
            Some((self.local, self.peer?))
        } else {
            None
        }
    }

    /// DNS servers the peer acknowledged, primary first. Empty until both
    /// directions completed, or when the peer offered none.
    pub fn dns(&self) -> Vec<Ipv4Addr> {
        if self.addresses().is_none() {
            return Vec::new();
        }
        self.dns
            .into_iter()
            .flatten()
            .filter(|ip| usable(*ip))
            .collect()
    }

    #[cfg(feature = "eap-tls")]
    pub(super) fn local_acked(&self) -> bool {
        self.acked
    }

    /// After completion, answer a repeated peer request whose Ack was lost and
    /// ignore a repeated Ack of our request. Anything else is a renegotiation
    /// this profile does not support.
    #[cfg(feature = "eap-tls")]
    pub(super) fn repeated(&self, ppp: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let ack = self.peer_ack.as_deref().ok_or(Error::State)?;
        let (code, id, options) = parse(ppp)?;
        match code {
            // The identifier may be a new one (RFC 1661 §5.1).
            REQUEST if parse(ack)?.2 == options => Ok(Some(frame(ACK, id, options))),
            ACK if self.acked && id == self.id && options == self.options() => Ok(None),
            _ => Err(Error::Unsupported),
        }
    }

    /// Process one PPP IPCP frame, returning any PPP reply. A stale identifier
    /// or mismatched Ack cannot advance the exchange. Stop after completion;
    /// unsupported negotiation, errors or more than 24 attempts end this run.
    pub fn receive(&mut self, ppp: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        if self.addresses().is_some() || self.remaining == 0 {
            return Err(Error::State);
        }
        self.remaining -= 1;
        let result = self.step(ppp);
        if result.is_err() {
            self.remaining = 0;
        }
        result
    }

    fn step(&mut self, ppp: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let (code, id, options) = parse(ppp)?;
        match code {
            REQUEST => self.peer_request(id, options),
            ACK | NAK | REJECT if id != self.id || self.acked => Ok(None),
            ACK if options != self.options() => Ok(None),
            ACK if usable(self.local) => {
                self.acked = true;
                Ok(None)
            }
            NAK => {
                for option in split(options)? {
                    match *option {
                        [ADDRESS, 6, ..] => {
                            let ip = address(&option[2..])?;
                            if !usable(ip) || self.peer == Some(ip) {
                                return Err(Error::Unsupported);
                            }
                            self.local = ip;
                        }
                        [ADDRESS, ..] => return Err(Error::Format),
                        [kind, 6, ..] if let Some(slot) = DNS.iter().position(|&k| k == kind) => {
                            // Stop asking for a server the peer cannot name usefully.
                            let ip = address(&option[2..])?;
                            if self.dns[slot].is_some() {
                                self.dns[slot] = usable(ip).then_some(ip);
                            }
                        }
                        // Unrequested hints are ignored (RFC 1661 §5.3).
                        _ => {}
                    }
                }
                self.retry()
            }
            REJECT => {
                for option in split(options)? {
                    match option[0] {
                        ADDRESS => return Err(Error::Unsupported),
                        kind => {
                            if let Some(slot) = DNS.iter().position(|&k| k == kind) {
                                self.dns[slot] = None;
                            }
                        }
                    }
                }
                self.retry()
            }
            _ => Err(Error::Unsupported),
        }
    }

    fn retry(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.id = self.id.wrapping_add(1);
        Ok(Some(self.request()))
    }

    // RFC 1661 §5.4: reject every option except the address, whatever its
    // position, before judging the address itself.
    fn peer_request(&mut self, id: u8, options: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let mut reject = Vec::new();
        let mut remote = None;
        for option in split(options)? {
            match *option {
                [ADDRESS, 6, ..] if remote.is_none() => remote = Some(address(&option[2..])?),
                [ADDRESS, ..] => return Err(Error::Format),
                _ => reject.extend_from_slice(option),
            }
        }
        if !reject.is_empty() {
            return Ok(Some(frame(REJECT, id, &reject)));
        }
        let remote = remote.ok_or(Error::Format)?;
        if !usable(remote) || remote == self.local {
            return Err(Error::Unsupported);
        }
        self.peer = Some(remote);
        let ack = frame(ACK, id, options);
        self.peer_ack = Some(ack.clone());
        Ok(Some(ack))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    #[test]
    fn ipcp_local_first_requires_exact_ack_and_distinct_peer() {
        let (mut client, _) = Ipcp::start(255);
        let nak = packet(NAK, 255, LOCAL);
        assert_eq!(
            client.receive(&nak[2..]),
            Ok(Some(packet(REQUEST, 0, LOCAL).to_vec()))
        );
        for stale in [nak, packet(ACK, 255, LOCAL), packet(ACK, 0, PEER)] {
            assert_eq!(client.receive(&stale), Ok(None));
        }
        assert!(!client.acked);
        assert_eq!(client.receive(&packet(ACK, 0, LOCAL)), Ok(None));
        assert_eq!(client.addresses(), None);
        let mut padded = packet(REQUEST, 12, PEER).to_vec();
        padded.extend([42, 42]);
        assert_eq!(
            client.receive(&padded),
            Ok(Some(packet(ACK, 12, PEER).to_vec()))
        );
        assert_eq!(client.addresses(), Some((LOCAL, PEER)));
    }

    #[test]
    fn ipcp_cannot_converge_on_invalid_or_rejected_addresses() {
        for bad in [
            packet(ACK, 1, Ipv4Addr::UNSPECIFIED),
            packet(NAK, 1, Ipv4Addr::LOCALHOST),
            packet(NAK, 1, Ipv4Addr::BROADCAST),
            packet(NAK, 1, PEER),
            packet(4, 1, Ipv4Addr::UNSPECIFIED),
        ] {
            let (mut client, _) = Ipcp::start(1);
            client.receive(&packet(REQUEST, 4, PEER)).unwrap();
            assert_eq!(client.receive(&bad), Err(Error::Unsupported));
            assert_eq!(client.receive(&packet(NAK, 1, LOCAL)), Err(Error::State));
            assert_eq!(client.addresses(), None);
        }
    }

    #[test]
    fn ipcp_bounds_repeated_proposals_and_requires_complete_address() {
        let (mut client, _) = Ipcp::start(1);
        for id in 1..=24 {
            client.receive(&packet(NAK, id, LOCAL)).unwrap();
        }
        assert_eq!(client.receive(&packet(ACK, 25, LOCAL)), Err(Error::State));
        let (mut client, _) = Ipcp::start(1);
        assert_eq!(
            client.receive(&packet(NAK, 1, LOCAL)[..13]),
            Err(Error::Format)
        );
    }

    const DNS1: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 53);
    const DNS2: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 54);

    fn ipcp(code: u8, id: u8, options: &[&[u8]]) -> Vec<u8> {
        frame(code, id, &options.concat())
    }

    fn opt(kind: u8, ip: Ipv4Addr) -> Vec<u8> {
        [&[kind, 6][..], &ip.octets()].concat()
    }

    /// Ack whatever the client asked for and let the peer's own request in.
    fn finish(client: &mut Ipcp, request: &[u8]) {
        let mut ack = request.to_vec();
        ack[4] = ACK;
        assert_eq!(client.receive(&ack), Ok(None));
        let peer = ipcp(REQUEST, 40, &[&opt(3, PEER)]);
        let reply = client.receive(&peer).unwrap().unwrap();
        assert_eq!(reply, ipcp(ACK, 40, &[&opt(3, PEER)]));
    }

    #[test]
    fn ipcp_learns_dns_from_nak() {
        let (mut client, first) = Ipcp::with_dns(1);
        let zero = Ipv4Addr::UNSPECIFIED;
        assert_eq!(
            first,
            ipcp(
                REQUEST,
                1,
                &[&opt(3, zero), &opt(129, zero), &opt(131, zero)]
            )
        );
        // The Nak may list the options in any order.
        let nak = ipcp(NAK, 1, &[&opt(131, DNS2), &opt(3, LOCAL), &opt(129, DNS1)]);
        let request = client.receive(&nak).unwrap().unwrap();
        assert_eq!(
            request,
            ipcp(
                REQUEST,
                2,
                &[&opt(3, LOCAL), &opt(129, DNS1), &opt(131, DNS2)]
            )
        );
        assert!(client.dns().is_empty(), "no servers before completion");
        finish(&mut client, &request);
        assert_eq!(client.addresses(), Some((LOCAL, PEER)));
        assert_eq!(client.dns(), [DNS1, DNS2]);
    }

    #[test]
    fn ipcp_without_dns_offer_completes_with_empty_dns() {
        // The peer suggests only an address and acks zero DNS values: no server.
        let (mut client, _) = Ipcp::with_dns(1);
        let request = client
            .receive(&ipcp(NAK, 1, &[&opt(3, LOCAL)]))
            .unwrap()
            .unwrap();
        let zero = Ipv4Addr::UNSPECIFIED;
        assert_eq!(
            request,
            ipcp(
                REQUEST,
                2,
                &[&opt(3, LOCAL), &opt(129, zero), &opt(131, zero)]
            )
        );
        finish(&mut client, &request);
        assert_eq!(client.addresses(), Some((LOCAL, PEER)));
        assert!(client.dns().is_empty());
        // The address-only profile never asks for DNS at all.
        let (mut plain, first) = Ipcp::start(1);
        assert_eq!(first, packet(REQUEST, 1, Ipv4Addr::UNSPECIFIED));
        let request = plain.receive(&packet(NAK, 1, LOCAL)).unwrap().unwrap();
        finish(&mut plain, &request);
        assert!(plain.dns().is_empty());
    }

    #[test]
    fn ipcp_rejecting_dns_options_retries_without_them() {
        let (mut client, _) = Ipcp::with_dns(1);
        let zero = Ipv4Addr::UNSPECIFIED;
        let reject = ipcp(REJECT, 1, &[&opt(129, zero), &opt(131, zero)]);
        let request = client.receive(&reject).unwrap().unwrap();
        assert_eq!(request, ipcp(REQUEST, 2, &[&opt(3, zero)]));
        // A later Nak naming a DNS server cannot bring a rejected option back.
        let nak = ipcp(NAK, 2, &[&opt(3, LOCAL), &opt(129, DNS1)]);
        let request = client.receive(&nak).unwrap().unwrap();
        assert_eq!(request, packet(REQUEST, 3, LOCAL));
        finish(&mut client, &request);
        assert_eq!(client.addresses(), Some((LOCAL, PEER)));
        assert!(client.dns().is_empty());
        // Rejecting the address itself still ends the negotiation.
        let (mut client, _) = Ipcp::with_dns(1);
        let reject = ipcp(REJECT, 1, &[&opt(131, zero), &opt(3, zero)]);
        assert_eq!(client.receive(&reject), Err(Error::Unsupported));
    }

    #[test]
    fn ipcp_config_rejects_vj_and_other_peer_options_in_any_order() {
        // RFC 1332 §3.2 VJ compression, as stock pppd sends it before the address.
        let vj = [2, 6, 0, 0x2d, 0x0f, 1];
        let ms_dns = opt(129, DNS1);
        let address = opt(3, PEER);
        for options in [
            vec![&vj[..], &address[..]],
            vec![&address[..], &vj[..]],
            vec![&ms_dns[..], &address[..], &vj[..]],
        ] {
            let (mut client, _) = Ipcp::start(1);
            let rejected: Vec<&[u8]> = options
                .iter()
                .copied()
                .filter(|o| o[0] != ADDRESS)
                .collect();
            let reply = client.receive(&ipcp(REQUEST, 7, &options)).unwrap();
            assert_eq!(reply, Some(ipcp(REJECT, 7, &rejected)));
            // The peer then asks for the address alone, which is acknowledged.
            let reply = client.receive(&ipcp(REQUEST, 8, &[&address])).unwrap();
            assert_eq!(reply, Some(ipcp(ACK, 8, &[&address])));
            let request = client.receive(&packet(NAK, 1, LOCAL)).unwrap().unwrap();
            let mut ack = request;
            ack[4] = ACK;
            assert_eq!(client.receive(&ack), Ok(None));
            assert_eq!(client.addresses(), Some((LOCAL, PEER)));
        }
        // An unknown option alone still needs the address before completion.
        let (mut client, _) = Ipcp::start(1);
        let reply = client.receive(&ipcp(REQUEST, 3, &[&[200, 2][..]])).unwrap();
        assert_eq!(reply, Some(ipcp(REJECT, 3, &[&[200, 2][..]])));
        for malformed in [
            ipcp(REQUEST, 4, &[&[2, 1][..]]),
            ipcp(REQUEST, 4, &[&[2, 9, 0][..]]),
            ipcp(REQUEST, 4, &[&address, &address]),
        ] {
            let (mut client, _) = Ipcp::start(1);
            assert_eq!(client.receive(&malformed), Err(Error::Format));
        }
    }
}

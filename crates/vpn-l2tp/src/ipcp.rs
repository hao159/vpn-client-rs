//! Bounded, address-only IPCP negotiation (RFC 1332 §3.3; RFC 1661 §§5.1–5.4).
//! Independent of LCP/authentication: this cannot authorize a network session.

use super::Error;
use std::net::Ipv4Addr;

const REQUEST: u8 = 1;
const ACK: u8 = 2;
const NAK: u8 = 3;

fn packet(code: u8, id: u8, ip: Ipv4Addr) -> [u8; 14] {
    let [a, b, c, d] = ip.octets();
    [0xff, 3, 0x80, 0x21, code, id, 0, 10, 3, 6, a, b, c, d]
}

fn usable(ip: Ipv4Addr) -> bool {
    (1..224).contains(&ip.octets()[0]) && !ip.is_loopback()
}

/// One IPv4 address negotiation, not a PPP authentication mechanism.
///
/// The driver must complete LCP and its configured authentication policy first,
/// then route only authenticated IPCP frames to this object. It must supply a
/// deadline and abandon the exchange on link loss or an error. This strict
/// profile requires one IP-Address option in both directions, no DNS or VJ.
pub struct Ipcp {
    id: u8,
    local: Ipv4Addr,
    acked: bool,
    peer: Option<Ipv4Addr>,
    remaining: u8,
}

impl Ipcp {
    /// Start by asking for an address. Send this PPP packet via
    /// [crate::ProtectedCall::send_ppp], not a socket.
    pub fn start(id: u8) -> (Self, [u8; 14]) {
        let local = Ipv4Addr::UNSPECIFIED;
        (
            Self {
                id,
                local,
                acked: false,
                peer: None,
                remaining: 24,
            },
            packet(REQUEST, id, local),
        )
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

    #[cfg(feature = "eap-tls")]
    pub(super) fn local_acked(&self) -> bool {
        self.acked
    }

    /// Process one PPP IPCP frame, returning any PPP reply. A stale identifier
    /// or mismatched Ack cannot advance the exchange. Stop after completion;
    /// unsupported negotiation, errors or more than 24 attempts end this run.
    pub fn receive(&mut self, ppp: &[u8]) -> Result<Option<[u8; 14]>, Error> {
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

    fn step(&mut self, ppp: &[u8]) -> Result<Option<[u8; 14]>, Error> {
        let frame = ppp.strip_prefix(&[0xff, 3]).unwrap_or(ppp);
        let &[0x80, 0x21, code, id, 0, 10, 3, 6, a, b, c, d, ..] = frame else {
            return Err(Error::Format);
        };
        let address = Ipv4Addr::new(a, b, c, d);
        match code {
            REQUEST if usable(address) && address != self.local => {
                self.peer = Some(address);
                Ok(Some(packet(ACK, id, address)))
            }
            ACK | NAK | 4 if id != self.id || self.acked => Ok(None),
            ACK if address != self.local => Ok(None),
            ACK if usable(address) => {
                self.acked = true;
                Ok(None)
            }
            NAK if usable(address) && self.peer != Some(address) => {
                self.local = address;
                self.id = self.id.wrapping_add(1);
                Ok(Some(packet(REQUEST, self.id, address)))
            }
            _ => Err(Error::Unsupported),
        }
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
            Ok(Some(packet(REQUEST, 0, LOCAL)))
        );
        for stale in [nak, packet(ACK, 255, LOCAL), packet(ACK, 0, PEER)] {
            assert_eq!(client.receive(&stale), Ok(None));
        }
        assert!(!client.acked);
        assert_eq!(client.receive(&packet(ACK, 0, LOCAL)), Ok(None));
        assert_eq!(client.addresses(), None);
        let mut padded = packet(REQUEST, 12, PEER).to_vec();
        padded.extend([42, 42]);
        assert_eq!(client.receive(&padded), Ok(Some(packet(ACK, 12, PEER))));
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
}

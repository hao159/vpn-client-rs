//! ESP protecting only UDP on the two fixed negotiated IPv4 selectors.
//! No NAT, outer framing, key negotiation or fallback to bare UDP here.

use std::net::SocketAddrV4;
use std::time::Instant;

use smoltcp::wire::{IpAddress, UdpPacket};
use vpn_l2tp::EspTransport;

use super::{EspInbound, EspSa, Payload, SealError};
use crate::l2tp_policy::Agreement;

pub(crate) struct Transport {
    pub(super) esp: EspSa,
    pub(super) local: SocketAddrV4,
    pub(super) remote: SocketAddrV4,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Size,
    Protection(SealError),
}

impl Transport {
    pub(crate) fn new(esp: EspSa, agreed: &Agreement) -> Self {
        Self {
            esp,
            local: agreed.local,
            remote: agreed.peer,
        }
    }

    /// A transport on fixed selectors, for the fuzz harness.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn fixed(esp: EspSa, local: SocketAddrV4, remote: SocketAddrV4) -> Self {
        Self { esp, local, remote }
    }

    /// Seals arbitrary bytes as transport-mode UDP plaintext, so the fuzz harness can
    /// hand `open` UDP headers, lengths, ports and checksums that `seal` never builds.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn seal_udp_bytes(&mut self, udp: &[u8]) -> Result<Vec<u8>, Failure> {
        let mut packet = Vec::new();
        self.esp
            .seal_as(Payload::TransportUdp, udp, &mut packet)
            .map_err(Failure::Protection)?;
        Ok(packet)
    }
}

impl EspTransport for Transport {
    type Packet = Vec<u8>;
    type Failure = Failure;

    fn seal(&mut self, frame: &[u8]) -> Result<Vec<u8>, Failure> {
        // RFC 4303 transport-mode plaintext starts with UDP, not an IP header.
        let len = u16::try_from(8 + frame.len()).map_err(|_| Failure::Size)?;
        let mut udp = UdpPacket::new_unchecked(vec![0; usize::from(len)]);
        udp.set_src_port(self.local.port());
        udp.set_dst_port(self.remote.port());
        udp.set_len(len);
        udp.payload_mut().copy_from_slice(frame);
        udp.fill_checksum(
            &IpAddress::Ipv4(*self.local.ip()),
            &IpAddress::Ipv4(*self.remote.ip()),
        );
        let mut packet = Vec::new();
        self.esp
            .seal_as(Payload::TransportUdp, udp.as_ref(), &mut packet)
            .map_err(Failure::Protection)?;
        Ok(packet)
    }

    fn open(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
        let Ok(EspInbound::Packet(bytes)) =
            self.esp
                .open_as(Payload::TransportUdp, packet, Instant::now())
        else {
            return Ok(None);
        };
        let Ok(udp) = UdpPacket::new_checked(bytes.as_slice()) else {
            return Ok(None);
        };
        if usize::from(udp.len()) != bytes.len()
            || udp.src_port() != self.remote.port()
            || udp.dst_port() != self.local.port()
        {
            return Ok(None);
        }
        if udp.checksum() == 0 {
            #[cfg(test)]
            super::l2tp::observe_missing_checksum(udp.payload());
            return Ok(None);
        }
        if !udp.verify_checksum(
            &IpAddress::Ipv4(*self.remote.ip()),
            &IpAddress::Ipv4(*self.local.ip()),
        ) {
            return Ok(None);
        }
        Ok(Some(udp.payload().to_vec()))
    }
}

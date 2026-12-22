//! ESP protecting only UDP on the two fixed negotiated IPv4 selectors.
//! No outer framing, key negotiation or fallback to bare UDP here.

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

    /// Opens a packet from beyond a translator, as a server does.
    #[cfg(test)]
    pub(crate) fn open_translated(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let (esp, local, remote) = (&mut self.esp, self.local, self.remote);
        match open_udp(
            esp,
            local,
            remote,
            packet,
            Instant::now(),
            Checksum::Ignored,
        ) {
            Ok(Some(EspInbound::Packet(p))) => Some(p),
            _ => None,
        }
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

/// Whether an inbound UDP datagram may carry no checksum (zero).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Checksum {
    Required,
    /// Accept zero, as stock xl2tpd sends: RFC 768 allows it for IPv4, and the ESP
    /// integrity check already covers the datagram. A non-zero wrong checksum still drops it.
    ZeroAllowed,
    /// Accept any: an address translator changed the addresses the peer computed it over
    /// (RFC 3948 §3.1.2). The ESP integrity check covers the datagram.
    Ignored,
}

/// Seals `payload` into `out` (cleared first) as transport-mode UDP from `local` to
/// `remote`, with a correct checksum, or none (zero, RFC 768) when a translator would make
/// it wrong for the receiver. RFC 4303 transport-mode plaintext starts with the
/// UDP header, not an IP header.
pub(crate) fn seal_udp(
    esp: &mut EspSa,
    local: SocketAddrV4,
    remote: SocketAddrV4,
    checksum: bool,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Failure> {
    let len = u16::try_from(8 + payload.len()).map_err(|_| Failure::Size)?;
    let mut udp = UdpPacket::new_unchecked(vec![0; usize::from(len)]);
    udp.set_src_port(local.port());
    udp.set_dst_port(remote.port());
    udp.set_len(len);
    udp.payload_mut().copy_from_slice(payload);
    if checksum {
        udp.fill_checksum(
            &IpAddress::Ipv4(*local.ip()),
            &IpAddress::Ipv4(*remote.ip()),
        );
    }
    esp.seal_as(Payload::TransportUdp, udp.as_ref(), out)
        .map_err(Failure::Protection)
}

/// Opens one transport-mode ESP packet. `Ok(None)` is authenticated ESP carrying UDP that
/// is not ours: the wrong length, ports or checksum. A dummy packet is `Dummy`.
pub(crate) fn open_udp(
    esp: &mut EspSa,
    local: SocketAddrV4,
    remote: SocketAddrV4,
    packet: &[u8],
    now: std::time::Instant,
    checksum: Checksum,
) -> Result<Option<EspInbound>, super::EspDrop> {
    Ok(match esp.open_as(Payload::TransportUdp, packet, now)? {
        EspInbound::Packet(udp) => {
            udp_payload(&udp, local, remote, checksum).map(EspInbound::Packet)
        }
        EspInbound::Dummy => Some(EspInbound::Dummy),
    })
}

/// The payload of a datagram from `remote` to `local`, if its header holds.
fn udp_payload(
    bytes: &[u8],
    local: SocketAddrV4,
    remote: SocketAddrV4,
    checksum: Checksum,
) -> Option<Vec<u8>> {
    let udp = UdpPacket::new_checked(bytes).ok()?;
    if usize::from(udp.len()) != bytes.len()
        || udp.src_port() != remote.port()
        || udp.dst_port() != local.port()
    {
        return None;
    }
    if checksum == Checksum::Ignored {
        return Some(udp.payload().to_vec());
    }
    if udp.checksum() == 0 {
        #[cfg(test)]
        if checksum == Checksum::Required {
            super::l2tp::observe_missing_checksum(udp.payload());
        }
        return (checksum == Checksum::ZeroAllowed).then(|| udp.payload().to_vec());
    }
    udp.verify_checksum(
        &IpAddress::Ipv4(*remote.ip()),
        &IpAddress::Ipv4(*local.ip()),
    )
    .then(|| udp.payload().to_vec())
}

impl EspTransport for Transport {
    type Packet = Vec<u8>;
    type Failure = Failure;

    fn seal(&mut self, frame: &[u8]) -> Result<Vec<u8>, Failure> {
        let mut packet = Vec::new();
        seal_udp(
            &mut self.esp,
            self.local,
            self.remote,
            true,
            frame,
            &mut packet,
        )?;
        Ok(packet)
    }

    fn open(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
        // The private lab path still refuses a zero checksum; see `Checksum`.
        let Ok(EspInbound::Packet(udp)) =
            self.esp
                .open_as(Payload::TransportUdp, packet, Instant::now())
        else {
            return Ok(None);
        };
        Ok(udp_payload(
            &udp,
            self.local,
            self.remote,
            Checksum::Required,
        ))
    }
}

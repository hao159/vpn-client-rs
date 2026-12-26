//! Reads and rewrites the TCP segments between smoltcp and the tunnel.

use std::net::SocketAddr;

use bytes::{Bytes, BytesMut};
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6ExtHeader, Ipv6Packet, TcpPacket};

/// A TCP segment located in an IP packet.
pub(crate) struct Segment {
    source: IpAddress,
    destination: IpAddress,
    /// Where the TCP header starts.
    offset: usize,
    /// Where the segment ends; smoltcp ignores bytes behind the IP packet.
    end: usize,
}

impl Segment {
    /// Finds the segment in a whole packet. A packet that smoltcp would refuse, or that is
    /// not TCP, has none.
    pub(crate) fn find(packet: &[u8]) -> Option<Self> {
        let (source, destination, protocol, offset, end) = match packet.first()? >> 4 {
            4 => {
                let ip = Ipv4Packet::new_checked(packet).ok()?;
                (
                    ip.src_addr().into(),
                    ip.dst_addr().into(),
                    ip.next_header(),
                    usize::from(ip.header_len()),
                    usize::from(ip.total_len()),
                )
            }
            6 => {
                let ip = Ipv6Packet::new_checked(packet).ok()?;
                let (mut protocol, mut offset) = (ip.next_header(), ip.header_len());
                // The one extension header that smoltcp accepts in front of TCP.
                if protocol == IpProtocol::HopByHop {
                    let options = Ipv6ExtHeader::new_checked(ip.payload()).ok()?;
                    protocol = options.next_header();
                    offset += (usize::from(options.header_len()) + 1) * 8;
                }
                (
                    ip.src_addr().into(),
                    ip.dst_addr().into(),
                    protocol,
                    offset,
                    ip.total_len(),
                )
            }
            _ => return None,
        };
        if protocol != IpProtocol::Tcp {
            return None;
        }
        TcpPacket::new_checked(packet.get(offset..end)?).ok()?;
        Some(Self {
            source,
            destination,
            offset,
            end,
        })
    }

    /// Whether the checksums are right. smoltcp drops the packet otherwise.
    pub(crate) fn is_intact(&self, packet: &[u8]) -> bool {
        let header = match self.source {
            IpAddress::Ipv4(_) => Ipv4Packet::new_unchecked(packet).verify_checksum(),
            IpAddress::Ipv6(_) => true,
        };
        header
            && self
                .tcp(packet)
                .verify_checksum(&self.source, &self.destination)
    }

    /// The segment of the packet in which it was found.
    pub(crate) fn tcp<'a>(&self, packet: &'a [u8]) -> TcpPacket<&'a [u8]> {
        TcpPacket::new_unchecked(&packet[self.offset..self.end])
    }

    pub(crate) fn source(&self, packet: &[u8]) -> SocketAddr {
        SocketAddr::new(self.source.into(), self.tcp(packet).src_port())
    }

    pub(crate) fn destination(&self, packet: &[u8]) -> SocketAddr {
        SocketAddr::new(self.destination.into(), self.tcp(packet).dst_port())
    }

    /// Changes the TCP header and corrects its checksum.
    pub(crate) fn edit(&self, packet: &mut [u8], change: impl FnOnce(&mut TcpPacket<&mut [u8]>)) {
        let mut tcp = TcpPacket::new_unchecked(&mut packet[self.offset..self.end]);
        change(&mut tcp);
        tcp.fill_checksum(&self.source, &self.destination);
    }

    /// The bare ACK that the segment contains: without data, and numbered as sent after it.
    pub(crate) fn bare_ack(&self, packet: &[u8]) -> Bytes {
        let tcp = self.tcp(packet);
        let end = tcp.seq_number() + tcp.segment_len();
        let len = self.offset + usize::from(tcp.header_len());
        let mut out = BytesMut::from(&packet[..len]);
        // Shorter than the packet it comes from, whose length fits.
        let set = |len: usize| u16::try_from(len).expect("length of a part of a packet");
        match self.source {
            IpAddress::Ipv4(_) => {
                let mut ip = Ipv4Packet::new_unchecked(&mut out[..]);
                ip.set_total_len(set(len));
                ip.fill_checksum();
            }
            IpAddress::Ipv6(_) => {
                let mut ip = Ipv6Packet::new_unchecked(&mut out[..]);
                let header = ip.header_len();
                ip.set_payload_len(set(len - header));
            }
        }
        let ack = Self { end: len, ..*self };
        ack.edit(&mut out, |ack| {
            ack.set_seq_number(end);
            ack.set_psh(false);
            ack.set_fin(false);
        });
        out.freeze()
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpRepr, TcpControl, TcpRepr, TcpSeqNumber};

    use super::*;

    fn packet(source: IpAddr, destination: IpAddr) -> Vec<u8> {
        let checksums = ChecksumCapabilities::default();
        let tcp = TcpRepr {
            src_port: 7,
            dst_port: 5000,
            control: TcpControl::Fin,
            seq_number: TcpSeqNumber(-3),
            ack_number: Some(TcpSeqNumber(9)),
            window_len: 100,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [Some((20, 30)), None, None],
            timestamp: None,
            payload: b"data",
        };
        let (source, destination) = (source.into(), destination.into());
        let ip = IpRepr::new(source, destination, IpProtocol::Tcp, tcp.buffer_len(), 64);
        let mut out = vec![0; ip.buffer_len()];
        ip.emit(&mut out[..], &checksums);
        let mut segment = TcpPacket::new_unchecked(&mut out[ip.header_len()..]);
        tcp.emit(&mut segment, &source, &destination, &checksums);
        out
    }

    fn check(packet: &[u8], source: IpAddr, destination: IpAddr) {
        let segment = Segment::find(packet).unwrap();
        assert_eq!(segment.source(packet), (source, 7).into());
        assert_eq!(segment.destination(packet), (destination, 5000).into());

        let ack = segment.bare_ack(packet);
        let found = Segment::find(&ack).unwrap();
        let tcp = found.tcp(&ack);
        assert!(tcp.verify_checksum(&source.into(), &destination.into()));
        assert_eq!(
            tcp.seq_number(),
            TcpSeqNumber(2),
            "behind the data and the FIN"
        );
        assert_eq!(tcp.ack_number(), TcpSeqNumber(9));
        assert_eq!(tcp.window_len(), 100);
        assert!(tcp.ack() && !tcp.fin() && !tcp.psh());
        assert!(tcp.payload().is_empty());
        assert_eq!(ack.len(), packet.len() - 4);
        if source.is_ipv4() {
            assert!(Ipv4Packet::new_checked(&ack[..]).unwrap().verify_checksum());
        }

        let mut longer = packet.to_vec();
        longer.extend([1; 9]);
        let segment = Segment::find(&longer).unwrap();
        assert!(segment.is_intact(&longer));
        assert_eq!(segment.bare_ack(&longer), ack, "bytes behind the packet");

        for at in [segment.offset, packet.len() - 1] {
            let mut damaged = packet.to_vec();
            damaged[at] ^= 1;
            assert!(!Segment::find(&damaged).unwrap().is_intact(&damaged));
        }

        for len in 0..packet.len() {
            assert!(Segment::find(&packet[..len]).is_none(), "{len}");
        }
    }

    #[test]
    fn segments_are_found_and_reduced_to_their_ack() {
        let [own, peer] = ["10.0.0.2", "10.0.0.1"].map(|ip| ip.parse().unwrap());
        check(&packet(peer, own), peer, own);

        let [own, peer] = ["fd00::2", "fd00::1"].map(|ip| ip.parse().unwrap());
        let plain = packet(peer, own);
        check(&plain, peer, own);

        // Eight bytes of options: the next header, length 0 and a PadN over the rest.
        let mut options = plain;
        let len = u16::try_from(options.len() - 40 + 8).unwrap();
        options[4..6].copy_from_slice(&len.to_be_bytes());
        options[6] = 0;
        options.splice(40..40, [6, 0, 1, 4, 0, 0, 0, 0]);
        check(&options, peer, own);
    }
}

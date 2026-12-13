//! Short, fixed-endpoint IPv4 exchange. No subnet or default route, public
//! session, host interface or independent association. Both endpoints must
//! match the caller's policy in addition to the authenticated IPCP result.

use super::{Control, Ppp, lost};
use ipnet::IpNet;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, TcpPacket, UdpPacket};
use std::net::{IpAddr, Ipv4Addr};
use vpn_core::{VpnError, inbound_allowed, ipv4_source, outbound_allowed};
use vpn_l2tp::{Incoming, Phase, ProtectedError};
use zeroize::Zeroizing;

#[cfg(feature = "l2tp-rekey")]
pub(in crate::handshake) mod renewal;

const PPP_IP: [u8; 4] = [255, 3, 0, 0x21];
const MAX_PACKETS: usize = 1024;

pub(in crate::handshake) struct PointToPoint<'a> {
    control: Control<'a>,
    local: IpAddr,
    route: [IpNet; 1],
    mtu: usize,
    remaining: usize,
}

pub(in crate::handshake) enum Received {
    Dropped,
    // A freshly sealed L2TP control reply, never an IP packet.
    Reply(Vec<u8>),
    Packet(Zeroizing<Vec<u8>>),
}

impl<'a> Ppp<'a> {
    pub(in crate::handshake) fn into_ipv4(
        self,
        local: Ipv4Addr,
        remote: Ipv4Addr,
    ) -> Result<PointToPoint<'a>, VpnError> {
        let (link, control) = self.finish()?;
        if (link.local, link.remote) != (local, remote) {
            return Err(VpnError::Rejected("IPCP endpoints outside policy".into()));
        }
        Ok(PointToPoint {
            control,
            local: local.into(),
            route: [IpNet::from(IpAddr::V4(remote))],
            mtu: link.peer_mru.min(1400),
            remaining: MAX_PACKETS,
        })
    }
}

impl PointToPoint<'_> {
    pub(in crate::handshake) fn mtu(&self) -> usize {
        self.mtu
    }

    fn charge(&mut self) -> Result<(), VpnError> {
        if self.remaining == 0 {
            self.cancel();
            return Err(VpnError::TunnelLost("bounded L2TP exchange ended".into()));
        }
        self.remaining -= 1;
        Ok(())
    }

    /// Out-of-policy packets are dropped before PPP framing or ESP sealing.
    pub(in crate::handshake) fn send(&mut self, ip: &[u8]) -> Result<Option<Vec<u8>>, VpnError> {
        self.control.check()?;
        if self.control.phase() != Phase::Ppp {
            return Err(VpnError::SessionClosed);
        }
        if !outbound_allowed(ip, self.mtu, &self.route)
            || ipv4_source(ip) != Some(self.local)
            || !valid(ip)
        {
            return Ok(None);
        }
        self.charge()?;
        let frame = Zeroizing::new([PPP_IP.as_slice(), ip].concat());
        self.control.call.send_ppp(&frame).map(Some).map_err(|_| {
            self.cancel();
            lost()
        })
    }

    /// Accept only transport-authenticated data for this exact PPP call.
    /// Treat renegotiation or a change of PPP protocol as loss of the link.
    pub(in crate::handshake) fn receive(&mut self, esp: &[u8]) -> Result<Received, VpnError> {
        self.control.check()?;
        match self.control.call.receive(esp) {
            Ok(Incoming::Dropped | Incoming::Consumed) => Ok(Received::Dropped),
            Ok(Incoming::Reply(reply)) => Ok(Received::Reply(reply)),
            Ok(Incoming::Ppp(frame)) => {
                let frame = Zeroizing::new(frame);
                let Some(ip) = frame.strip_prefix(&PPP_IP) else {
                    self.cancel();
                    return Err(VpnError::Unsupported("non-IPv4 PPP after IPCP"));
                };
                if !inbound_allowed(ip, self.mtu, &self.route, self.local) || !valid(ip) {
                    return Ok(Received::Dropped);
                }
                self.charge()?;
                Ok(Received::Packet(Zeroizing::new(ip.to_vec())))
            }
            Err(ProtectedError::ProtectionLost(_)) => Err(lost()),
            Err(ProtectedError::Call(_)) => {
                self.cancel();
                Err(VpnError::Rejected("invalid protected L2TP frame".into()))
            }
        }
    }

    pub(in crate::handshake) fn closed(&self) -> bool {
        self.control.phase() == Phase::Closed
    }

    pub(in crate::handshake) fn stop(&mut self) -> Result<Vec<u8>, VpnError> {
        self.control.stop()
    }

    pub(in crate::handshake) fn tick(&mut self) -> Result<Option<Vec<u8>>, VpnError> {
        self.control.tick()
    }

    pub(in crate::handshake) fn cancel(&mut self) {
        self.control.cancel();
    }
}

// No IP options, fragments, non-TCP/UDP or optional UDP checksums in this
// profile. Do not rely on the downstream stack to enforce these bounds.
fn valid(bytes: &[u8]) -> bool {
    let Ok(ip) = Ipv4Packet::new_checked(bytes) else {
        return false;
    };
    if ip.version() != 4
        || ip.header_len() != 20
        || usize::from(ip.total_len()) != bytes.len()
        || ip.hop_limit() == 0
        || ip.more_frags()
        || ip.frag_offset() != 0
        || bytes[6] & 0x80 != 0
        || !ip.verify_checksum()
    {
        return false;
    }
    let from = IpAddress::Ipv4(ip.src_addr());
    let to = IpAddress::Ipv4(ip.dst_addr());
    match ip.next_header() {
        IpProtocol::Udp => UdpPacket::new_checked(ip.payload()).is_ok_and(|udp| {
            udp.src_port() != 0
                && udp.dst_port() != 0
                && usize::from(udp.len()) == ip.payload().len()
                && udp.checksum() != 0
                && udp.verify_checksum(&from, &to)
        }),
        IpProtocol::Tcp => TcpPacket::new_checked(ip.payload()).is_ok_and(|tcp| {
            tcp.src_port() != 0 && tcp.dst_port() != 0 && tcp.verify_checksum(&from, &to)
        }),
        _ => false,
    }
}

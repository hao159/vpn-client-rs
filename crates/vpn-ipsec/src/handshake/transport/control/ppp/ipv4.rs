//! Short, fixed-endpoint IPv4 exchange. No subnet or default route, public
//! session, host interface or independent association. Both endpoints must
//! match the caller's policy in addition to the authenticated IPCP result.

use super::{Control, Ppp, lost};
use ipnet::IpNet;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, TcpPacket, UdpPacket};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::time::Instant;
use vpn_core::{VpnError, inbound_allowed, ipv4_source, outbound_allowed};
use vpn_l2tp::{Incoming, Phase, ProtectedError};
use zeroize::Zeroizing;

#[cfg(feature = "l2tp-rekey")]
pub(in crate::handshake) mod renewal;

const PPP_IP: [u8; 4] = [255, 3, 0, 0x21];
const MAX_PACKETS: usize = 1024;
const LCP: [u8; 2] = [0xc0, 0x21];
// Short intervals for the private 30-second lab, not production defaults.
const PROBE_INTERVAL: Duration = Duration::from_secs(5);
const MISSED_PROBES: u8 = 3;
const MAX_ECHOES: u8 = 64;

struct Echo {
    peer_magic: [u8; 4],
    peer_mru: usize,
    due: Instant,
    id: u8,
    missed: u8,
    budget: u8,
}

impl Echo {
    fn heard(&mut self, now: Instant) {
        self.missed = 0;
        self.due = now + PROBE_INTERVAL;
    }
}

pub(in crate::handshake) struct PointToPoint<'a> {
    control: Control<'a>,
    local: IpAddr,
    route: [IpNet; 1],
    mtu: usize,
    remaining: usize,
    echo: Echo,
}

pub(in crate::handshake) enum Received {
    Dropped,
    // A freshly sealed L2TP control or PPP echo reply, never an IP packet.
    Reply(Vec<u8>),
    Packet(Zeroizing<Vec<u8>>),
}

impl<'a> Ppp<'a> {
    pub(in crate::handshake) fn into_ipv4(
        self,
        local: Ipv4Addr,
        remote: Ipv4Addr,
    ) -> Result<PointToPoint<'a>, VpnError> {
        let peer_magic = self
            .setup
            .peer_magic()
            .ok_or_else(|| VpnError::Handshake("incomplete L2TP PPP negotiation".into()))?;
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
            echo: Echo {
                peer_magic,
                peer_mru: link.peer_mru,
                due: Instant::now() + PROBE_INTERVAL,
                id: 0,
                missed: 0,
                budget: MAX_ECHOES,
            },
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
        let now = self.control.check()?;
        match self.control.call.receive(esp) {
            Ok(Incoming::Dropped | Incoming::Consumed) => Ok(Received::Dropped),
            Ok(Incoming::Reply(reply)) => Ok(Received::Reply(reply)),
            Ok(Incoming::Ppp(frame)) => {
                let frame = Zeroizing::new(frame);
                // The setup path accepts LCP with or without address/control.
                // Do not relax IPv4 framing or grant any other PPP protocol.
                let ppp = frame.strip_prefix(&[255, 3]).unwrap_or(&frame);
                if let Some(lcp) = ppp.strip_prefix(&LCP) {
                    return self.lcp(lcp, now);
                }
                let Some(ip) = frame.strip_prefix(&PPP_IP) else {
                    self.cancel();
                    return Err(VpnError::Unsupported("non-IPv4 PPP after IPCP"));
                };
                if !inbound_allowed(ip, self.mtu, &self.route, self.local) || !valid(ip) {
                    return Ok(Received::Dropped);
                }
                self.charge()?;
                self.echo.heard(now);
                Ok(Received::Packet(Zeroizing::new(ip.to_vec())))
            }
            Err(ProtectedError::ProtectionLost(_)) => Err(lost()),
            Err(ProtectedError::Call(_)) => {
                self.cancel();
                Err(VpnError::Rejected("invalid protected L2TP frame".into()))
            }
        }
    }

    fn seal_echo(&mut self, ppp: &[u8]) -> Result<Vec<u8>, VpnError> {
        if self.echo.budget == 0 {
            self.cancel();
            return Err(VpnError::TunnelLost(
                "bounded PPP echo exchange ended".into(),
            ));
        }
        self.echo.budget -= 1;
        self.control.call.send_ppp(ppp).map_err(|_| {
            self.cancel();
            lost()
        })
    }

    // RFC 1661 §§5.8, 6.4. We never requested our own Magic-Number,
    // so it is zero on *both* our requests and our replies. Do not
    // reflect the peer's magic or deliver a probe to the IP stack.
    fn lcp(&mut self, packet: &[u8], now: Instant) -> Result<Received, VpnError> {
        // Only the two echo codes are allowed after setup. In particular
        // a short Terminate-Request or new Configure-Request must still stop.
        if !matches!(packet.first(), Some(9 | 10)) {
            self.cancel();
            return Err(VpnError::Unsupported("LCP changed after IPCP"));
        }
        let Some((&[code, id, a, b, m1, m2, m3, m4], data)) = packet.split_first_chunk::<8>()
        else {
            return Ok(Received::Dropped);
        };
        if usize::from(u16::from_be_bytes([a, b])) != packet.len()
            || packet.len() > 1500
            || [m1, m2, m3, m4] != self.echo.peer_magic
        {
            return Ok(Received::Dropped);
        }
        match code {
            9 => {
                // Never exceed the peer's MRU even when the two differ.
                let data = &data[..data.len().min(self.echo.peer_mru - 8)];
                let [hi, lo] = ((8 + data.len()) as u16).to_be_bytes();
                let mut reply =
                    Zeroizing::new(vec![255, 3, 0xc0, 0x21, 10, id, hi, lo, 0, 0, 0, 0]);
                reply.extend_from_slice(data);
                self.seal_echo(&reply).map(Received::Reply)
            }
            10 => {
                if self.echo.missed != 0 && self.echo.id == id {
                    self.echo.heard(now);
                }
                Ok(Received::Dropped)
            }
            _ => unreachable!("only echo requests and replies passed the code check"),
        }
    }

    pub(in crate::handshake) fn closed(&self) -> bool {
        self.control.phase() == Phase::Closed
    }

    pub(in crate::handshake) fn stop(&mut self) -> Result<Vec<u8>, VpnError> {
        self.control.stop()
    }

    pub(in crate::handshake) fn tick(&mut self) -> Result<Option<Vec<u8>>, VpnError> {
        if let Some(retry) = self.control.tick()? {
            return Ok(Some(retry));
        }
        let now = Instant::now();
        if self.control.phase() != Phase::Ppp || now < self.echo.due {
            return Ok(None);
        }
        if self.echo.missed >= MISSED_PROBES {
            self.cancel();
            return Err(VpnError::TunnelLost("L2TP PPP peer did not respond".into()));
        }
        // At most one fresh, ESP-protected probe on wake; never catch up
        // with a burst or move the parent deadline or packet budget.
        self.echo.id = self.echo.id.wrapping_add(1);
        self.echo.missed += 1;
        self.echo.due = now + PROBE_INTERVAL;
        self.seal_echo(&[255, 3, 0xc0, 0x21, 9, self.echo.id, 0, 8, 0, 0, 0, 0])
            .map(Some)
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

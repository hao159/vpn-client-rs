//! Detects streams whose peer has gone silent.
//!
//! smoltcp has a timeout of its own, but it only counts segments inside the receive
//! window. While the application does not read, the peer's answers can all lie outside:
//! window scaling rounds the advertised window down, so its right edge can move back by a
//! few bytes that the peer has already sent, and window probes carry an old sequence number
//! by design. smoltcp would then abort a stream whose peer answers every probe. Here any
//! segment of the connection counts.

use std::collections::HashMap;
use std::net::SocketAddr;

use smoltcp::iface::SocketHandle;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6ExtHeader, Ipv6Packet, TcpPacket};

/// The two ends of a connection.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Flow {
    pub(crate) local: SocketAddr,
    pub(crate) remote: SocketAddr,
}

struct Peer {
    handle: SocketHandle,
    last_heard: Instant,
}

/// When the peer of each tracked stream was last heard. Only [`Self::track`] adds entries,
/// so a peer cannot make the table grow.
#[derive(Default)]
pub(crate) struct Liveness {
    peers: HashMap<Flow, Peer>,
    flows: HashMap<SocketHandle, Flow>,
    /// No peer is overdue before this time.
    next_check: Option<Instant>,
}

impl Liveness {
    /// Starts watching the peer of `handle`, as if it had been heard at `now`.
    pub(crate) fn track(&mut self, handle: SocketHandle, flow: Flow, now: Instant) {
        self.forget(handle);
        self.flows.insert(handle, flow);
        let peer = Peer {
            handle,
            last_heard: now,
        };
        // A new connection may reuse the ends of one that is closed but not yet removed.
        if let Some(previous) = self.peers.insert(flow, peer) {
            self.flows.remove(&previous.handle);
        }
        self.next_check.get_or_insert(now);
    }

    /// Stops watching the peer of `handle`.
    pub(crate) fn forget(&mut self, handle: SocketHandle) {
        if let Some(flow) = self.flows.remove(&handle) {
            self.peers.remove(&flow);
        }
    }

    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }

    /// Notes an inbound IP packet.
    pub(crate) fn heard(&mut self, packet: &[u8], now: Instant) {
        if self.peers.is_empty() {
            return;
        }
        if let Some(peer) = flow_of(packet).and_then(|flow| self.peers.get_mut(&flow)) {
            peer.last_heard = now;
        }
    }

    /// Stops watching the peers not heard for `timeout` and returns their sockets.
    pub(crate) fn overdue(&mut self, now: Instant, timeout: Duration) -> Vec<SocketHandle> {
        if self.next_check.is_none_or(|at| now < at) {
            return Vec::new();
        }
        let overdue: Vec<SocketHandle> = self
            .peers
            .values()
            .filter(|peer| now >= peer.last_heard + timeout)
            .map(|peer| peer.handle)
            .collect();
        for &handle in &overdue {
            self.forget(handle);
        }
        self.next_check = self
            .peers
            .values()
            .map(|peer| peer.last_heard + timeout)
            .min();
        overdue
    }

    /// Time until [`Self::overdue`] has to run again, if any peer is watched.
    pub(crate) fn delay(&self, now: Instant) -> Option<Duration> {
        self.next_check
            .map(|at| if at > now { at - now } else { Duration::ZERO })
    }
}

/// The connection that an inbound packet shows to be alive. SYN and RST do not: they come
/// from a peer that has lost the connection.
fn flow_of(packet: &[u8]) -> Option<Flow> {
    let (source, destination, protocol, payload): (IpAddress, IpAddress, _, _) =
        match packet.first()? >> 4 {
            4 => {
                let ip = Ipv4Packet::new_checked(packet).ok()?;
                let (source, destination) = (ip.src_addr(), ip.dst_addr());
                (
                    source.into(),
                    destination.into(),
                    ip.next_header(),
                    ip.payload(),
                )
            }
            6 => {
                let ip = Ipv6Packet::new_checked(packet).ok()?;
                let (mut protocol, mut payload) = (ip.next_header(), ip.payload());
                // The one extension header that smoltcp accepts in front of TCP.
                if protocol == IpProtocol::HopByHop {
                    let options = Ipv6ExtHeader::new_checked(payload).ok()?;
                    protocol = options.next_header();
                    payload = payload.get((usize::from(options.header_len()) + 1) * 8..)?;
                }
                (
                    ip.src_addr().into(),
                    ip.dst_addr().into(),
                    protocol,
                    payload,
                )
            }
            _ => return None,
        };
    if protocol != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(payload).ok()?;
    if tcp.syn() || tcp.rst() {
        return None;
    }
    Some(Flow {
        local: SocketAddr::new(destination.into(), tcp.dst_port()),
        remote: SocketAddr::new(source.into(), tcp.src_port()),
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use bytes::Bytes;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::socket::tcp::{self, State};
    use smoltcp::wire::{IpRepr, TcpControl, TcpRepr, TcpSeqNumber};
    use vpn_core::{EnginePackets, TunnelConfig, packet_channel};

    use super::*;
    use crate::stack::{new_shared, now, poll_step};
    use crate::tcp::{STREAM_TIMEOUT, TcpStream};
    use crate::{NetStack, NetStackConfig};

    const OWN: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    /// First sequence number of the peer's data.
    const PEER_DATA: usize = 1001;

    fn packet(source: IpAddress, destination: IpAddress, tcp: &TcpRepr<'_>) -> Vec<u8> {
        let checksums = ChecksumCapabilities::default();
        let ip = IpRepr::new(source, destination, IpProtocol::Tcp, tcp.buffer_len(), 64);
        let mut out = vec![0; ip.buffer_len()];
        ip.emit(&mut out[..], &checksums);
        let mut segment = TcpPacket::new_unchecked(&mut out[ip.header_len()..]);
        tcp.emit(&mut segment, &source, &destination, &checksums);
        out
    }

    /// A stream of a stack without a task, joined to a peer that the test plays.
    struct Scene {
        stack: NetStack,
        engine: EnginePackets,
        stream: Option<TcpStream>,
        handle: SocketHandle,
        ack: TcpSeqNumber,
        local_port: u16,
        time: Instant,
    }

    impl Scene {
        fn connected() -> Self {
            let config = NetStackConfig::from_tunnel(&TunnelConfig {
                addresses: vec!["10.0.0.2/24".parse().unwrap()],
                dns: Vec::new(),
                mtu: 1400,
                routes: Vec::new(),
            });
            let (packets, engine) = packet_channel(64);
            let stack = NetStack::without_task(new_shared(config, packets.tx, None, || 7, now()));
            let stream = stack.start_connect((PEER, 7).into(), false).unwrap();
            let handle = stack.shared.lock().sockets.iter().next().unwrap().0;
            let mut scene = Self {
                stack,
                engine,
                stream: Some(stream),
                handle,
                ack: TcpSeqNumber(0),
                local_port: 0,
                time: now(),
            };
            let syn = scene.poll().remove(0);
            let ip = Ipv4Packet::new_checked(&syn[..]).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            scene.ack = tcp.seq_number() + 1;
            scene.local_port = tcp.src_port();
            scene.send(TcpControl::Syn, PEER_DATA - 1);
            assert_eq!(scene.state(), State::Established);
            scene
        }

        /// Runs the stack at the scene's time and returns what it sent.
        fn poll(&mut self) -> Vec<Bytes> {
            for _ in 0..4 {
                poll_step(&mut self.stack.shared.lock(), self.time);
            }
            std::iter::from_fn(|| self.engine.from_netstack.try_recv().ok()).collect()
        }

        /// The peer sends a segment without data.
        fn send(&mut self, control: TcpControl, seq: usize) -> Vec<Bytes> {
            let tcp = TcpRepr {
                src_port: 7,
                dst_port: self.local_port,
                control,
                seq_number: TcpSeqNumber(0) + seq,
                ack_number: Some(self.ack),
                window_len: 1000,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None; 3],
                timestamp: None,
                payload: &[],
            };
            let packet = packet(PEER.into(), OWN.into(), &tcp);
            self.stack
                .shared
                .lock()
                .device
                .push_inbound(packet.into(), self.time);
            self.poll()
        }

        fn wait(&mut self, seconds: u64) {
            self.time += Duration::from_secs(seconds);
        }

        fn state(&self) -> State {
            let inner = self.stack.shared.lock();
            inner.sockets.get::<tcp::Socket>(self.handle).state()
        }
    }

    fn is_reset(packet: &Bytes) -> bool {
        let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
        TcpPacket::new_checked(ip.payload()).unwrap().rst()
    }

    /// The last byte before the window, which window probes repeat, and one far behind it,
    /// where the answers of a peer lie that has sent more than the window now admits.
    const OUTSIDE_THE_WINDOW: [usize; 2] = [PEER_DATA - 1, PEER_DATA + 10_000_000];

    #[test]
    fn a_peer_that_answers_outside_the_receive_window_is_alive() {
        for seq in OUTSIDE_THE_WINDOW {
            let mut scene = Scene::connected();
            for _ in 0..20 {
                scene.wait(60);
                scene.send(TcpControl::None, seq);
                assert_eq!(scene.state(), State::Established);
            }
        }
    }

    #[test]
    fn a_silent_peer_is_given_up_with_a_reset() {
        let mut scene = Scene::connected();
        scene.wait(60);
        scene.send(TcpControl::None, PEER_DATA);
        scene.wait(STREAM_TIMEOUT.secs() - 1);
        scene.poll();
        assert_eq!(scene.state(), State::Established);
        scene.wait(1);
        assert!(scene.poll().iter().any(is_reset));
        assert_eq!(scene.state(), State::Closed);
    }

    #[test]
    fn a_peer_that_lost_the_connection_does_not_keep_it_open() {
        for control in [TcpControl::Syn, TcpControl::Rst] {
            let mut scene = Scene::connected();
            for _ in 0..3 {
                scene.wait(60);
                scene.send(control, OUTSIDE_THE_WINDOW[1]);
            }
            assert_eq!(scene.state(), State::Closed, "{control:?}");
        }
    }

    #[test]
    fn a_probing_peer_does_not_keep_a_released_stream() {
        let mut scene = Scene::connected();
        scene.stream = None;
        for _ in 0..3 {
            scene.wait(60);
            scene.send(TcpControl::None, OUTSIDE_THE_WINDOW[1]);
        }
        let inner = scene.stack.shared.lock();
        assert_eq!(inner.sockets.iter().count(), 0);
        assert!(inner.device.liveness.peers.is_empty());
        assert!(inner.device.liveness.flows.is_empty());
    }

    #[test]
    fn the_flow_is_found_behind_ipv6_options() {
        let [own, peer] = ["fd00::2", "fd00::1"].map(|ip| ip.parse::<IpAddr>().unwrap());
        let tcp = TcpRepr {
            src_port: 7,
            dst_port: 5000,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(1),
            ack_number: Some(TcpSeqNumber(1)),
            window_len: 1,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        let expected = Flow {
            local: (own, 5000).into(),
            remote: (peer, 7).into(),
        };
        let plain = packet(peer.into(), own.into(), &tcp);
        assert!(flow_of(&plain) == Some(expected));

        // Eight bytes of options: the next header, length 0 and a PadN over the rest.
        let mut options = plain.clone();
        options[4..6].copy_from_slice(&28u16.to_be_bytes());
        options[6] = 0;
        options.splice(40..40, [6, 0, 1, 4, 0, 0, 0, 0]);
        assert!(flow_of(&options) == Some(expected));
        for len in 0..options.len() {
            assert!(flow_of(&options[..len]).is_none(), "{len}");
        }
    }
}

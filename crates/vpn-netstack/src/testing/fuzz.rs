//! Entry point for coverage-guided fuzzing of the stack's ingress path.
//!
//! [`netstack_ingress`] builds a stack with the production interface setup, opens the
//! sockets an application typically holds, and then delivers peer packets through the
//! device and the same poll step the stack task runs. A deterministic clock replaces
//! real time and smoltcp gets a fixed seed, so every input replays identically. Nothing
//! here does I/O or relaxes a check.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use ipnet::IpNet;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::time::{Duration as SmolDuration, Instant};
use smoltcp::wire::{
    Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpAddress, IpProtocol, IpRepr, Ipv4Packet,
    TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};
use tokio::sync::mpsc;

use crate::config::NetStackConfig;
use crate::ports::PortAllocator;
use crate::stack::{MIN_POLL, NetStack, new_shared, poll_step};
use crate::tcp::{TcpListener, TcpStream};
use crate::udp::UdpSocket;

/// Our tunnel addresses.
const OWN_V4: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 2);
const OWN_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 7, 0, 0, 0, 0, 0, 2);
/// The peer that our outbound connection targets and the seeds come from.
const PEER_V4: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);
const PEER_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 7, 0, 0, 0, 0, 0, 1);
const MTU: u16 = 1420;
/// Port of the listening socket pool.
const LISTEN_PORT: u16 = 8080;
/// Port of the bound UDP sockets, one per family.
const UDP_PORT: u16 = 5353;
/// Remote port of the outbound connection.
const REMOTE_PORT: u16 = 443;
/// Local port of the outbound connection, fixed instead of drawn from the OS RNG.
const CONNECT_PORT: u16 = 50000;
/// Fixed smoltcp seed (sequence numbers, IP identifiers).
const RANDOM_SEED: u64 = 0x6e65_7473_7461_636b;
/// Clock at stack creation.
const START: Instant = Instant::from_micros_const(1_000_000);
/// Clock advance per delivered packet; equal to the stack's minimum retransmission
/// timeout so retransmit timers fire within a few packets.
const STEP: SmolDuration = SmolDuration::from_millis(200);
/// Polls after the last packet, each advanced to smoltcp's next timer, so timeouts run.
const SETTLE_ROUNDS: usize = 4;

/// Feeds `data` to a fresh stack as a sequence of peer packets, each framed by a 2-byte
/// big-endian length (a short final frame takes what is left). Every frame is followed
/// by one poll and a clock advance; then pending timers run.
pub fn netstack_ingress(data: &[u8]) {
    let (mut harness, _) = Harness::start();
    for packet in frames(data) {
        harness.deliver(packet);
    }
    harness.settle();
}

/// Seed inputs for `netstack_ingress`: IPv4 and IPv6 handshakes, data, FIN and RST on
/// both the outbound connection and the listener, UDP datagrams and ICMP echo requests.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let peer_v4 = IpAddress::Ipv4(PEER_V4);
    let peer_v6 = IpAddress::Ipv6(PEER_V6);
    let own_v4 = IpAddress::Ipv4(OWN_V4);
    let own_v6 = IpAddress::Ipv6(OWN_V6);

    let (connect_ok, connect_rst) = outbound_connection_seeds();
    let inputs = vec![
        connect_ok,
        connect_rst,
        frame(&[passive_handshake(peer_v4, own_v4).0]),
        frame(&passive_connection(peer_v4, own_v4)),
        frame(&passive_connection(peer_v6, own_v6)),
        frame(&[udp_packet(peer_v4, own_v4, b"query")]),
        frame(&[udp_packet(peer_v6, own_v6, b"query")]),
        frame(&fragments_v4(&udp_packet(peer_v4, own_v4, &[b'q'; 64]))),
        frame(&fragments_v6(&udp_packet(peer_v6, own_v6, &[b'q'; 64]))),
        frame(&[icmpv4_echo(PEER_V4, OWN_V4)]),
        frame(&[icmpv6_echo(PEER_V6, OWN_V6)]),
    ];
    inputs
        .into_iter()
        .map(|input| ("netstack_ingress", input))
        .collect()
}

/// A stack driven synchronously, with the sockets an application holds.
pub(crate) struct Harness {
    stack: NetStack,
    /// Outbound packets; drained after every poll as the engine would.
    outbound: mpsc::Receiver<Bytes>,
    clock: Instant,
    /// Held so their sockets stay open for the whole input.
    _listener: TcpListener,
    _stream: TcpStream,
    _udp: [UdpSocket; 2],
}

impl Harness {
    /// Builds the stack, listens, binds UDP on both families and starts an outbound
    /// connection, then polls once. Returns the packets of that poll (the SYN).
    pub(crate) fn start() -> (Harness, Vec<Bytes>) {
        let config = NetStackConfig {
            addresses: vec![
                IpNet::new(IpAddr::V4(OWN_V4), 24).expect("valid prefix"),
                IpNet::new(IpAddr::V6(OWN_V6), 64).expect("valid prefix"),
            ],
            mtu: MTU,
            // The smallest accepted buffers, so window exhaustion is reachable.
            tcp_rx_buffer: 4096,
            tcp_tx_buffer: 4096,
            max_sockets: 64,
            connect_timeout: Duration::from_secs(10),
        };
        config.validate().expect("fixed config is valid");
        let (packets, engine) = vpn_core::packet_channel(vpn_core::DEFAULT_PACKET_CAPACITY);
        let shared = new_shared(config, packets.tx, None, RANDOM_SEED, START);
        shared.lock().ports = PortAllocator::with_start(CONNECT_PORT);
        let stack = NetStack::without_task(shared);

        let listener =
            ready(stack.tcp_listen(LISTEN_PORT)).expect("listen on a fresh stack succeeds");
        let stream = stack
            .start_connect(SocketAddr::new(IpAddr::V4(PEER_V4), REMOTE_PORT), false)
            .expect("connect on a fresh stack succeeds");
        let udp = [
            stack
                .udp_bind(SocketAddr::new(IpAddr::V4(OWN_V4), UDP_PORT))
                .expect("IPv4 bind on a fresh stack succeeds"),
            stack
                .udp_bind(SocketAddr::new(IpAddr::V6(OWN_V6), UDP_PORT))
                .expect("IPv6 bind on a fresh stack succeeds"),
        ];
        let mut harness = Harness {
            stack,
            outbound: engine.from_netstack,
            clock: START,
            _listener: listener,
            _stream: stream,
            _udp: udp,
        };
        let sent = harness.poll().1;
        (harness, sent)
    }

    /// Delivers one peer packet if it is addressed to us, as every engine's inbound
    /// filter requires, then polls and advances the clock. Returns the packets sent.
    pub(crate) fn deliver(&mut self, packet: &[u8]) -> Vec<Bytes> {
        if addressed_to_us(packet) {
            self.stack
                .shared
                .lock()
                .device
                .push_inbound(Bytes::copy_from_slice(packet), self.clock);
        }
        let sent = self.poll().1;
        self.clock += STEP;
        sent
    }

    /// Runs smoltcp's pending timers by jumping the clock to each next deadline.
    pub(crate) fn settle(&mut self) {
        for _ in 0..SETTLE_ROUNDS {
            let Some(delay) = self.poll().0 else {
                break;
            };
            self.clock += delay.max(SmolDuration::from(MIN_POLL));
        }
    }

    /// One stack step at the current clock; drains the outbound channel.
    fn poll(&mut self) -> (Option<SmolDuration>, Vec<Bytes>) {
        let delay = poll_step(&mut self.stack.shared.lock(), self.clock);
        let mut sent = Vec::new();
        while let Ok(packet) = self.outbound.try_recv() {
            sent.push(packet);
        }
        (delay, sent)
    }
}

/// Destination check shared by every engine's inbound filter: one of our addresses.
fn addressed_to_us(packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => packet.get(16..20) == Some(&OWN_V4.octets()[..]),
        Some(6) => packet.get(24..40) == Some(&OWN_V6.octets()[..]),
        _ => false,
    }
}

/// Splits `data` into frames of a 2-byte big-endian length and that many bytes.
fn frames(mut data: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let (len, rest) = data.split_first_chunk::<2>()?;
        let len = usize::from(u16::from_be_bytes(*len)).min(rest.len());
        let (packet, rest) = rest.split_at(len);
        data = rest;
        Some(packet)
    })
}

/// Joins packets into one input in the framing [`frames`] reads.
fn frame(packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for packet in packets {
        let len = u16::try_from(packet.len()).expect("seed packet fits a frame");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(packet);
    }
    out
}

/// Polls a future that never waits to completion.
fn ready<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("future was expected to complete without waiting"),
    }
}

/// Peer initial sequence number in every seed.
const PEER_ISN: TcpSeqNumber = TcpSeqNumber(0x1000_0000);
/// Peer source port for connections to the listener.
const PEER_PORT: u16 = 40000;

/// Sequence number and source port of the first TCP segment in `sent`.
fn first_tcp(sent: &[Bytes]) -> (TcpSeqNumber, u16) {
    sent.iter()
        .find_map(|p| {
            let header = match p.first()? >> 4 {
                4 => usize::from(p[0] & 0x0f) * 4,
                6 => 40,
                _ => return None,
            };
            let tcp = TcpPacket::new_checked(p.get(header..)?).ok()?;
            Some((tcp.seq_number(), tcp.src_port()))
        })
        .expect("the stack sent a TCP segment")
}

/// The outbound connection accepted and fed data then FIN; and the same connection reset.
fn outbound_connection_seeds() -> (Vec<u8>, Vec<u8>) {
    let (_, sent) = Harness::start();
    let (our_isn, our_port) = first_tcp(&sent);
    let peer = IpAddress::Ipv4(PEER_V4);
    let own = IpAddress::Ipv4(OWN_V4);
    let ack = Some(our_isn + 1);
    let segment = |control, seq, payload| {
        tcp_packet(
            peer,
            own,
            &tcp_repr(REMOTE_PORT, our_port, control, seq, ack, payload),
        )
    };
    let syn_ack = segment(TcpControl::Syn, PEER_ISN, &[]);
    let data = segment(TcpControl::Psh, PEER_ISN + 1, b"hello");
    let fin = segment(TcpControl::Fin, PEER_ISN + 6, &[]);
    let rst = segment(TcpControl::Rst, PEER_ISN + 1, &[]);
    (frame(&[syn_ack.clone(), data, fin]), frame(&[syn_ack, rst]))
}

/// A SYN to the listener and the stack's initial sequence number in its SYN-ACK.
fn passive_handshake(peer: IpAddress, own: IpAddress) -> (Vec<u8>, TcpSeqNumber) {
    let syn = tcp_packet(
        peer,
        own,
        &tcp_repr(PEER_PORT, LISTEN_PORT, TcpControl::Syn, PEER_ISN, None, &[]),
    );
    let (mut harness, _) = Harness::start();
    let (our_isn, _) = first_tcp(&harness.deliver(&syn));
    (syn, our_isn)
}

/// SYN, the handshake ACK carrying data, and FIN on a connection to the listener.
fn passive_connection(peer: IpAddress, own: IpAddress) -> [Vec<u8>; 3] {
    let (syn, our_isn) = passive_handshake(peer, own);
    let ack = Some(our_isn + 1);
    let data = tcp_packet(
        peer,
        own,
        &tcp_repr(
            PEER_PORT,
            LISTEN_PORT,
            TcpControl::Psh,
            PEER_ISN + 1,
            ack,
            b"hello",
        ),
    );
    let fin = tcp_packet(
        peer,
        own,
        &tcp_repr(
            PEER_PORT,
            LISTEN_PORT,
            TcpControl::Fin,
            PEER_ISN + 6,
            ack,
            &[],
        ),
    );
    [syn, data, fin]
}

/// A TCP segment with the options a typical peer sends on SYN.
fn tcp_repr<'a>(
    src_port: u16,
    dst_port: u16,
    control: TcpControl,
    seq_number: TcpSeqNumber,
    ack_number: Option<TcpSeqNumber>,
    payload: &'a [u8],
) -> TcpRepr<'a> {
    let syn = control == TcpControl::Syn;
    TcpRepr {
        src_port,
        dst_port,
        control,
        seq_number,
        ack_number,
        window_len: 64240,
        window_scale: syn.then_some(7),
        max_seg_size: syn.then_some(1360),
        sack_permitted: syn,
        sack_ranges: [None; 3],
        timestamp: None,
        payload,
    }
}

/// An IP packet with a valid header and checksum around a transport payload.
fn ip_packet(
    src: IpAddress,
    dst: IpAddress,
    protocol: IpProtocol,
    payload_len: usize,
    emit: impl FnOnce(&mut [u8]),
) -> Vec<u8> {
    let ip = IpRepr::new(src, dst, protocol, payload_len, 64);
    let mut buf = vec![0u8; ip.buffer_len()];
    ip.emit(&mut buf[..], &ChecksumCapabilities::default());
    emit(&mut buf[ip.header_len()..]);
    buf
}

fn tcp_packet(src: IpAddress, dst: IpAddress, repr: &TcpRepr<'_>) -> Vec<u8> {
    ip_packet(src, dst, IpProtocol::Tcp, repr.buffer_len(), |buf| {
        repr.emit(
            &mut TcpPacket::new_unchecked(buf),
            &src,
            &dst,
            &ChecksumCapabilities::default(),
        );
    })
}

fn udp_packet(src: IpAddress, dst: IpAddress, payload: &[u8]) -> Vec<u8> {
    let repr = UdpRepr {
        src_port: 53000,
        dst_port: UDP_PORT,
    };
    ip_packet(
        src,
        dst,
        IpProtocol::Udp,
        repr.header_len() + payload.len(),
        |buf| {
            repr.emit(
                &mut UdpPacket::new_unchecked(buf),
                &src,
                &dst,
                payload.len(),
                |out| out.copy_from_slice(payload),
                &ChecksumCapabilities::default(),
            );
        },
    )
}

/// `packet` in two IPv4 fragments.
fn fragments_v4(packet: &[u8]) -> [Vec<u8>; 2] {
    [(0, true, &packet[20..60]), (40, false, &packet[60..])].map(|(offset, more, data)| {
        let mut out = [&packet[..20], data].concat();
        let len = u16::try_from(out.len()).expect("small packet");
        let mut ip = Ipv4Packet::new_unchecked(&mut out[..]);
        ip.set_total_len(len);
        ip.set_dont_frag(false);
        ip.set_more_frags(more);
        ip.set_frag_offset(offset);
        ip.fill_checksum();
        out
    })
}

/// `packet` in two IPv6 fragments.
fn fragments_v6(packet: &[u8]) -> [Vec<u8>; 2] {
    [(0u8, 1u8, &packet[40..80]), (40, 0, &packet[80..])].map(|(offset, more, data)| {
        let header = [packet[6], 0, 0, offset | more, 0, 0, 0, 1];
        let mut out = [&packet[..40], &header, data].concat();
        out[5] = u8::try_from(out.len() - 40).expect("small packet");
        out[6] = IpProtocol::Ipv6Frag.into();
        out
    })
}

fn icmpv4_echo(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let repr = Icmpv4Repr::EchoRequest {
        ident: 1,
        seq_no: 1,
        data: b"ping",
    };
    ip_packet(
        IpAddress::Ipv4(src),
        IpAddress::Ipv4(dst),
        IpProtocol::Icmp,
        repr.buffer_len(),
        |buf| {
            repr.emit(
                &mut Icmpv4Packet::new_unchecked(buf),
                &ChecksumCapabilities::default(),
            )
        },
    )
}

fn icmpv6_echo(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
    let repr = Icmpv6Repr::EchoRequest {
        ident: 1,
        seq_no: 1,
        data: b"ping",
    };
    ip_packet(
        IpAddress::Ipv6(src),
        IpAddress::Ipv6(dst),
        IpProtocol::Icmpv6,
        repr.buffer_len(),
        |buf| {
            repr.emit(
                &src,
                &dst,
                &mut Icmpv6Packet::new_unchecked(buf),
                &ChecksumCapabilities::default(),
            );
        },
    )
}

#[cfg(test)]
mod tests {
    use smoltcp::socket::{tcp, udp};

    use super::*;

    fn run_frames(harness: &mut Harness, input: &[u8]) -> Vec<Bytes> {
        frames(input).flat_map(|p| harness.deliver(p)).collect()
    }

    fn tcp_state(harness: &Harness, stream: bool) -> Vec<tcp::State> {
        let inner = harness.stack.shared.lock();
        let handles: Vec<_> = if stream {
            inner.local_ports.keys().copied().collect()
        } else {
            inner.listeners[&LISTEN_PORT].clone()
        };
        handles
            .into_iter()
            .map(|h| inner.sockets.get::<tcp::Socket>(h).state())
            .collect()
    }

    #[test]
    fn entry_survives_seeds_and_junk() {
        let mut long_prefix = vec![0xff, 0xff];
        long_prefix.extend_from_slice(&[0x45; 40]);
        let junk = [
            Vec::new(),
            vec![0x00],
            vec![0x00, 0x00],
            vec![0xff; 64],
            long_prefix,
            [0x00, 0x00].repeat(64),
        ];
        for input in seeds().into_iter().map(|(_, s)| s).chain(junk) {
            netstack_ingress(&input);
        }
    }

    #[test]
    fn frames_split_on_length_prefix() {
        let input = [0, 2, 1, 2, 0, 0, 0, 5, 9];
        let parts: Vec<&[u8]> = frames(&input).collect();
        assert_eq!(parts, [&[1, 2][..], &[], &[9]]);
        assert_eq!(frames(&[7]).count(), 0);
    }

    #[test]
    fn harness_is_deterministic() {
        assert_eq!(Harness::start().1, Harness::start().1);
        assert_eq!(seeds(), seeds());
    }

    #[test]
    fn every_seed_is_accepted_by_the_device() {
        for (_, input) in seeds() {
            let (mut harness, _) = Harness::start();
            for packet in frames(&input) {
                assert!(addressed_to_us(packet));
                harness.deliver(packet);
            }
            assert_eq!(harness.stack.dropped_inbound(), 0);
        }
    }

    #[test]
    fn outbound_seeds_drive_the_connection() {
        let seeds = seeds();
        let (mut harness, _) = Harness::start();
        let sent = run_frames(&mut harness, &seeds[0].1);
        assert_eq!(tcp_state(&harness, true), [tcp::State::CloseWait]);
        assert!(!sent.is_empty(), "the stack acknowledged the segments");

        let (mut harness, _) = Harness::start();
        run_frames(&mut harness, &seeds[1].1);
        assert_eq!(tcp_state(&harness, true), [tcp::State::Closed]);
    }

    #[test]
    fn listener_seeds_reach_established_and_close_wait() {
        let seeds = seeds();
        let (mut harness, _) = Harness::start();
        run_frames(&mut harness, &seeds[2].1);
        assert!(tcp_state(&harness, false).contains(&tcp::State::SynReceived));
        for input in [&seeds[3].1, &seeds[4].1] {
            let (mut harness, _) = Harness::start();
            run_frames(&mut harness, input);
            assert!(tcp_state(&harness, false).contains(&tcp::State::CloseWait));
        }
    }

    #[test]
    fn udp_seeds_reach_the_bound_sockets() {
        let seeds = seeds();
        for (input, own) in [
            (&seeds[5].1, IpAddr::V4(OWN_V4)),
            (&seeds[6].1, IpAddr::V6(OWN_V6)),
        ] {
            let (mut harness, _) = Harness::start();
            run_frames(&mut harness, input);
            let inner = harness.stack.shared.lock();
            let (&handle, _) = inner
                .udp_sockets
                .iter()
                .find(|(_, addr)| addr.ip() == own)
                .expect("bound UDP socket");
            assert!(inner.sockets.get::<udp::Socket>(handle).can_recv());
        }
    }

    #[test]
    fn settle_advances_the_clock() {
        let (mut harness, _) = Harness::start();
        harness.settle();
        assert!(harness.clock > START);
    }

    #[test]
    fn unanswered_syn_is_retransmitted_as_the_clock_advances() {
        let (mut harness, syn) = Harness::start();
        harness.clock += SmolDuration::from_secs(2);
        assert_eq!(first_tcp(&harness.poll().1), first_tcp(&syn));
    }
}

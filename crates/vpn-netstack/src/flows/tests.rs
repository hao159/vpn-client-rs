use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::socket::tcp::{self, State};
use smoltcp::wire::{IpAddress, IpProtocol, IpRepr, Ipv4Packet, TcpControl, TcpRepr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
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
    /// The window that the peer announces.
    window: u16,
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
            window: 60_000,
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
        self.send_segment(control, seq, 0, None, b"")
    }

    /// The peer sends a segment that acknowledges `acked` bytes of the stream and reports
    /// the bytes of `held` as received.
    fn send_segment(
        &mut self,
        control: TcpControl,
        seq: usize,
        acked: usize,
        held: Option<(usize, usize)>,
        payload: &[u8],
    ) -> Vec<Bytes> {
        let ack = self.ack + acked;
        let held = held.map(|(start, end)| {
            [start, end]
                .map(|at| (self.ack + at).0.cast_unsigned())
                .into()
        });
        let tcp = TcpRepr {
            src_port: 7,
            dst_port: self.local_port,
            control,
            seq_number: TcpSeqNumber(0) + seq,
            ack_number: Some(ack),
            window_len: self.window,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: control == TcpControl::Syn,
            sack_ranges: [held, None, None],
            timestamp: None,
            payload,
        };
        let packet = packet(PEER.into(), OWN.into(), &tcp);
        self.stack
            .shared
            .lock()
            .device
            .push_inbound(packet.into(), self.time);
        self.poll()
    }

    /// The application writes `len` bytes, and the stack sends what it may.
    fn write(&mut self, len: usize) -> Vec<Bytes> {
        let stream = Pin::new(self.stream.as_mut().unwrap());
        let written = stream.poll_write(&mut Context::from_waker(Waker::noop()), &vec![5; len]);
        assert!(matches!(written, Poll::Ready(Ok(n)) if n == len));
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
    Segment::find(packet).unwrap().tcp(packet).rst()
}

/// Where the segment starts in the stream, and the length of its data.
fn data_at(scene: &Scene, packet: &Bytes) -> (i32, usize) {
    let segment = Segment::find(packet).unwrap();
    let tcp = segment.tcp(packet);
    (
        tcp.seq_number().0.wrapping_sub(scene.ack.0),
        tcp.payload().len(),
    )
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
    assert!(inner.device.flows.streams.is_empty());
    assert!(inner.device.flows.flows.is_empty());
}

#[test]
fn a_reported_loss_is_repeated_before_the_timer_fires() {
    let mut scene = Scene::connected();
    // Opens the congestion window.
    let mut acked = 0;
    for _ in 0..8 {
        acked += 1300;
        scene.write(1300);
        scene.send_segment(TcpControl::None, PEER_DATA, acked, None, b"");
    }
    let sent = scene.write(9000);
    let lengths: Vec<usize> = sent.iter().map(|p| data_at(&scene, p).1).collect();
    assert!(lengths.len() >= 6, "{lengths:?}");
    let end = acked + lengths.iter().sum::<usize>();

    // One ACK, and on data: smoltcp would not count it as a duplicate.
    let hole = acked + lengths[0];
    let held = Some((hole + lengths[1], end));
    let repeated = scene.send_segment(TcpControl::Psh, PEER_DATA, hole, held, b"data");
    let hole = i32::try_from(hole).unwrap();
    let count = |sent: &[Bytes]| {
        sent.iter()
            .filter(|packet| data_at(&scene, packet) == (hole, lengths[1]))
            .count()
    };
    assert_eq!(count(&repeated), 1);
}

#[test]
fn few_bytes_behind_a_gap_do_not_count_as_a_loss() {
    let mut scene = Scene::connected();
    let sent = scene.write(9000);
    let first = data_at(&scene, &sent[0]).1;
    let held = Some((first, first + 2 * 1400));
    let answer = scene.send_segment(TcpControl::None, PEER_DATA, 0, held, b"");
    assert!(answer.iter().all(|packet| data_at(&scene, packet).0 != 0));
}

#[test]
fn a_bare_ack_after_a_timeout_carries_the_highest_number_sent() {
    let mut scene = Scene::connected();
    let sent = scene.write(9000);
    let (start, len) = data_at(&scene, sent.last().unwrap());
    let end = start + i32::try_from(len).unwrap();
    assert!(sent.len() > 1);
    scene.wait(2);
    let repeated = scene.poll();
    assert_eq!(
        data_at(&scene, &repeated[0]).0,
        0,
        "the timer repeats the first segment"
    );

    // Out of order, so it is acknowledged at once.
    let answer = scene.send_segment(TcpControl::None, PEER_DATA + 10, 0, None, b"data");
    let acks: Vec<_> = answer
        .iter()
        .map(|packet| data_at(&scene, packet))
        .filter(|(_, len)| *len == 0)
        .collect();
    assert!(!acks.is_empty());
    assert!(
        acks.iter().all(|(seq, _)| *seq == end),
        "{acks:?}, not {end}"
    );

    scene
        .stack
        .shared
        .lock()
        .sockets
        .get_mut::<tcp::Socket>(scene.handle)
        .abort();
    let reset = scene.poll();
    assert!(is_reset(&reset[0]));
    assert_eq!(data_at(&scene, &reset[0]).0, end);
}

#[test]
fn a_bare_ack_after_a_window_probe_stays_in_the_closed_window() {
    let mut scene = Scene::connected();
    let sent = scene.write(500);
    assert_eq!(data_at(&scene, &sent[0]), (0, 500));
    scene.window = 0;
    scene.send_segment(TcpControl::None, PEER_DATA, 500, None, b"");
    scene.write(500);
    scene.wait(2);
    let probe = scene.poll();
    assert_eq!(data_at(&scene, &probe[0]), (500, 1));

    let answer = scene.send_segment(TcpControl::None, PEER_DATA + 10, 500, None, b"data");
    let acks: Vec<_> = answer.iter().map(|p| data_at(&scene, p)).collect();
    assert_eq!(acks, [(500, 0)]);
}

/// A table with one stream whose SYN carried number 999, and the packets of its two ends.
struct Table(Flows);

impl Table {
    fn new() -> Self {
        let mut flows = Flows::default();
        let handle = smoltcp::iface::SocketSet::new(Vec::new()).add(tcp::Socket::new(
            tcp::SocketBuffer::new(Vec::new()),
            tcp::SocketBuffer::new(Vec::new()),
        ));
        let flow = Flow {
            local: (OWN, 5000).into(),
            remote: (PEER, 7).into(),
        };
        flows.track(handle, flow, Instant::ZERO);
        let mut table = Self(flows);
        table.sends(TcpControl::Syn, 999, None, 0);
        table
    }

    /// The number with which a segment of the stack leaves.
    fn sends(&mut self, control: TcpControl, seq: i32, ack: Option<i32>, len: usize) -> i32 {
        let data = vec![0; len];
        let mut tcp = segment(control, seq, ack, &data);
        (tcp.src_port, tcp.dst_port) = (5000, 7);
        let mut packet = packet(OWN.into(), PEER.into(), &tcp);
        self.0.outbound(&mut packet);
        let segment = Segment::find(&packet).unwrap();
        assert!(segment.is_intact(&packet));
        segment.tcp(&packet).seq_number().0
    }

    fn bare_ack(&mut self, seq: i32) -> i32 {
        self.sends(TcpControl::None, seq, Some(1), 0)
    }

    fn peer_packet(ack: i32, window: u16, held: &[(u32, u32)]) -> Vec<u8> {
        let mut tcp = segment(TcpControl::None, 1, Some(ack), b"data");
        (tcp.src_port, tcp.dst_port, tcp.window_len) = (7, 5000, window);
        for (range, held) in tcp.sack_ranges.iter_mut().zip(held) {
            *range = Some(*held);
        }
        packet(PEER.into(), OWN.into(), &tcp)
    }

    /// Whether the ACK shows a loss.
    fn hears(&mut self, ack: i32, window: u16, held: &[(u32, u32)]) -> bool {
        let packet = Self::peer_packet(ack, window, held);
        self.0.inbound(&packet, 1000, Instant::ZERO).is_some()
    }
}

fn segment(control: TcpControl, seq: i32, ack: Option<i32>, payload: &[u8]) -> TcpRepr<'_> {
    TcpRepr {
        src_port: 0,
        dst_port: 0,
        control,
        seq_number: TcpSeqNumber(seq),
        ack_number: ack.map(TcpSeqNumber),
        window_len: 1000,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload,
    }
}

#[test]
fn a_forged_ack_does_not_change_the_numbers_of_bare_acks() {
    let mut table = Table::new();
    table.sends(TcpControl::None, 1000, Some(1), 500);
    for window in [0, 1000] {
        for ack in [1501, 1_000_000, -5, i32::MIN + 1600] {
            table.hears(ack, window, &[]);
            assert_eq!(table.bare_ack(1000), 1500, "{ack}");
        }
    }
    // Later genuine ACKs still count.
    table.hears(1500, 0, &[]);
    table.sends(TcpControl::None, 1500, Some(1), 1);
    assert_eq!(table.bare_ack(1501), 1500);
}

#[test]
fn a_reset_that_answers_a_segment_keeps_its_number() {
    let mut table = Table::new();
    table.sends(TcpControl::None, 1000, Some(1), 500);
    assert_eq!(table.sends(TcpControl::Rst, 77, None, 0), 77);
    assert_eq!(table.sends(TcpControl::Rst, 1000, Some(1), 0), 1500);
}

#[test]
fn a_new_connection_between_the_same_ends_has_its_own_numbers() {
    let mut table = Table::new();
    table.sends(TcpControl::None, 1000, Some(1), 5000);
    table.hears(6000, 0, &[]);
    assert_eq!(table.sends(TcpControl::Syn, 99, Some(1), 0), 99);
    assert_eq!(table.bare_ack(100), 100);
}

#[test]
fn only_an_intact_and_current_ack_reports_a_loss() {
    let held = [(3000, 6000)];
    let mut table = Table::new();
    table.sends(TcpControl::None, 1000, Some(1), 9000);

    let mut damaged = Table::peer_packet(2000, 1000, &held);
    *damaged.last_mut().unwrap() ^= 1;
    assert!(table.0.inbound(&damaged, 1000, Instant::ZERO).is_none());

    assert!(table.hears(2000, 1000, &held));
    assert!(!table.hears(2000, 1000, &held), "reported before");
    assert!(!table.hears(1000, 1000, &held), "overtaken by a later ACK");
    assert!(!table.hears(2000, 1000, &held), "reported before");
}

#[test]
fn a_repeated_block_counts_once() {
    let mut table = Table::new();
    table.sends(TcpControl::None, 1000, Some(1), 9000);
    assert!(!table.hears(2000, 1000, &[(3000, 4000), (3000, 5000)]));
    assert!(table.hears(2000, 1000, &[(7000, 8000), (3000, 5000)]));
}

/// Echoes `size` bytes between two stacks over a path with 5 ms of delay that loses `loss`
/// of the packets, and returns the time it took. The clock is simulated.
fn echo_over_lossy_path(seed: u64, loss: f64, size: usize) -> Duration {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut lost = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        ((state >> 11) as f64 / (1u64 << 53) as f64) < loss
    };
    let mut ends = ["10.0.0.2/24", "10.0.0.1/24"].map(|address| {
        let config = NetStackConfig::from_tunnel(&TunnelConfig {
            addresses: vec![address.parse().unwrap()],
            dns: Vec::new(),
            mtu: 1420,
            routes: Vec::new(),
        });
        let (packets, engine) = packet_channel(1024);
        let shared = new_shared(config, packets.tx, None, || 7, now());
        (NetStack::without_task(shared), engine)
    });
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Ok(mut listener)) = std::pin::pin!(ends[1].0.tcp_listen(7)).poll(&mut cx)
    else {
        panic!("a fresh stack can listen");
    };
    let mut client = ends[0].0.start_connect((PEER, 7).into(), false).unwrap();
    let mut server: Option<TcpStream> = None;
    let start = now();
    let mut time = start;
    /// Arrival, a number that keeps the order, the receiving end and the packet.
    type InFlight = Reverse<(Instant, u64, usize, Bytes)>;
    let mut path: BinaryHeap<InFlight> = BinaryHeap::new();
    let (mut packets, mut written, mut read, mut held) = (0u64, 0, 0, 0);
    let mut buffer = vec![0u8; 65536];
    while read < size {
        assert!(
            time - start < Duration::from_secs(120),
            "stuck, seed {seed}"
        );
        while let Some(Reverse((at, ..))) = path.peek()
            && *at <= time
        {
            let Some(Reverse((_, _, to, packet))) = path.pop() else {
                unreachable!()
            };
            ends[to].0.shared.lock().device.push_inbound(packet, time);
        }
        let mut next = time + Duration::from_millis(250);
        for (from, (stack, engine)) in ends.iter_mut().enumerate() {
            if let Some(delay) = poll_step(&mut stack.shared.lock(), time) {
                next = next.min(time + delay);
            }
            while let Ok(packet) = engine.from_netstack.try_recv() {
                packets += 1;
                if !lost() {
                    let arrival = time + Duration::from_millis(5);
                    path.push(Reverse((arrival, packets, 1 - from, packet)));
                }
            }
        }

        let mut progress = false;
        if let Some(server) = &mut server {
            let mut free = ReadBuf::new(&mut buffer[held..]);
            if Pin::new(&mut *server)
                .poll_read(&mut cx, &mut free)
                .is_ready()
            {
                held += free.filled().len();
            }
            // The bytes are all equal, so it does not matter which of them stay.
            if held > 0
                && let Poll::Ready(sent) = Pin::new(server).poll_write(&mut cx, &buffer[..held])
            {
                held -= sent.expect("server write");
                progress = true;
            }
            let some = [0; 65536];
            let some = &some[..some.len().min(size - written)];
            if !some.is_empty()
                && let Poll::Ready(sent) = Pin::new(&mut client).poll_write(&mut cx, some)
            {
                written += sent.expect("client write");
                progress = true;
            }
            let mut data = [0; 65536];
            let mut data = ReadBuf::new(&mut data);
            if let Poll::Ready(result) = Pin::new(&mut client).poll_read(&mut cx, &mut data) {
                result.expect("client read");
                read += data.filled().len();
                progress = true;
            }
        } else if let Poll::Ready(accepted) = std::pin::pin!(listener.accept()).poll(&mut cx) {
            server = Some(accepted.expect("accept").0);
            progress = true;
        }
        if !progress {
            if let Some(Reverse((at, ..))) = path.peek() {
                next = next.min(*at);
            }
            time = next.max(time + Duration::from_micros(10));
        }
    }
    time - start
}

/// With these seeds both ends time out together. They then refused each other's ACKs for
/// good.
#[test]
fn streams_in_both_directions_survive_timeouts_at_both_ends() {
    for seed in [605, 794, 1121, 1279, 1566] {
        echo_over_lossy_path(seed, 0.05, 1 << 19);
    }
}

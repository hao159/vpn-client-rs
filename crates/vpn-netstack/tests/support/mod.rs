//! Helpers for tests that join stacks with in-memory packet channels.

use std::net::Ipv4Addr;
use std::pin::Pin;
use std::task::{Context, Waker};

use bytes::Bytes;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    UdpPacket, UdpRepr,
};
use tokio::sync::mpsc;
use vpn_core::NetstackPackets;
use vpn_netstack::TcpListener;

/// Polls a future without yielding to another task on the current-thread runtime.
#[allow(dead_code)]
pub fn assert_pending<F: Future>(future: Pin<&mut F>) {
    let mut cx = Context::from_waker(Waker::noop());
    assert!(future.poll(&mut cx).is_pending(), "future did not wait");
}

/// Two netstack channel ends crossed: what one sends, the other receives.
pub fn pipe(capacity: usize) -> (NetstackPackets, NetstackPackets) {
    let (a_tx, b_rx) = mpsc::channel(capacity);
    let (b_tx, a_rx) = mpsc::channel(capacity);
    (
        NetstackPackets { tx: a_tx, rx: a_rx },
        NetstackPackets { tx: b_tx, rx: b_rx },
    )
}

/// Two netstack ends bridged by forwarding tasks so shutting down stack B stops
/// forwarding to B without closing stack A's packet channels.
#[allow(dead_code)]
pub fn bridged_pipe(capacity: usize) -> (NetstackPackets, NetstackPackets) {
    let (a_out_tx, mut a_out_rx) = mpsc::channel(capacity);
    let (a_in_tx, a_in_rx) = mpsc::channel(capacity);
    let (b_out_tx, mut b_out_rx) = mpsc::channel(capacity);
    let (b_in_tx, b_in_rx) = mpsc::channel(capacity);

    // Keep A's channels open even if B shuts down (dropping packets destined for a dead B).
    tokio::spawn(async move {
        while let Some(pkt) = a_out_rx.recv().await {
            let _ = b_in_tx.send(pkt).await;
        }
    });
    tokio::spawn(async move {
        let _keep_a_in_open = a_in_tx.clone();
        while let Some(pkt) = b_out_rx.recv().await {
            if a_in_tx.send(pkt).await.is_err() {
                break;
            }
        }
        // Hold `a_in_tx` until A drops its receiver so B shutting down does not close A's RX.
        _keep_a_in_open.closed().await;
    });

    (
        NetstackPackets {
            tx: a_out_tx,
            rx: a_in_rx,
        },
        NetstackPackets {
            tx: b_out_tx,
            rx: b_in_rx,
        },
    )
}

/// Deterministic xorshift64 bytes.
pub fn pattern(seed: u64, len: usize) -> Vec<u8> {
    // Mixing in a constant keeps the xorshift state non-zero for small seeds.
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&state.to_le_bytes()[..take]);
    }
    out
}

/// Echoes every accepted stream back to its sender until the listener fails.
#[allow(dead_code)]
pub async fn echo_server(mut listener: TcpListener) {
    while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });
    }
}

/// A bare IPv4 TCP SYN with valid checksums.
#[allow(dead_code)]
pub fn raw_syn(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, seq: u32) -> Bytes {
    raw_syn_segment(src, dst, src_port, dst_port, TcpSeqNumber(seq as i32), None)
}

/// The wire reply to an outbound IPv4 SYN, for a handshake with a manually driven peer.
#[allow(dead_code)]
pub fn raw_syn_ack(src: Ipv4Addr, dst: Ipv4Addr, syn: &TcpPacket<&[u8]>) -> Bytes {
    raw_syn_segment(
        src,
        dst,
        syn.dst_port(),
        syn.src_port(),
        TcpSeqNumber(0x1000_0000),
        Some(syn.seq_number() + 1),
    )
}

fn raw_syn_segment(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq_number: TcpSeqNumber,
    ack_number: Option<TcpSeqNumber>,
) -> Bytes {
    let tcp = TcpRepr {
        src_port,
        dst_port,
        control: TcpControl::Syn,
        seq_number,
        ack_number,
        window_len: 64240,
        window_scale: None,
        max_seg_size: Some(1360),
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let ip = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let checksums = ChecksumCapabilities::default();
    let mut buf = vec![0u8; ip.buffer_len() + tcp.buffer_len()];
    let mut ip_packet = Ipv4Packet::new_unchecked(&mut buf);
    ip.emit(&mut ip_packet, &checksums);
    let mut tcp_packet = TcpPacket::new_unchecked(ip_packet.payload_mut());
    tcp.emit(
        &mut tcp_packet,
        &IpAddress::from(src),
        &IpAddress::from(dst),
        &checksums,
    );
    Bytes::from(buf)
}

/// A bare IPv4 UDP datagram with valid checksums.
#[allow(dead_code)]
pub fn raw_udp_v4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Bytes {
    let udp = UdpRepr { src_port, dst_port };
    let ip = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 64,
    };
    let checksums = ChecksumCapabilities::default();
    let mut buf = vec![0u8; ip.buffer_len() + udp.header_len() + payload.len()];
    let mut ip_packet = Ipv4Packet::new_unchecked(&mut buf);
    ip.emit(&mut ip_packet, &checksums);
    let mut udp_packet = UdpPacket::new_unchecked(ip_packet.payload_mut());
    udp.emit(
        &mut udp_packet,
        &IpAddress::from(src),
        &IpAddress::from(dst),
        payload.len(),
        |dst_payload| dst_payload.copy_from_slice(payload),
        &checksums,
    );
    Bytes::from(buf)
}

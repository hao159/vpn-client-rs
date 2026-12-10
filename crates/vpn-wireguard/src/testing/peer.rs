//! An in-process boringtun peer with its own netstack and TCP and UDP echo servers on
//! port 7.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use boringtun::noise::{Tunn, TunnResult};
use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use vpn_core::{EnginePackets, MAX_IP_PACKET, TunnelConfig, packet_channel};
use vpn_netstack::{NetStack, NetStackConfig, TcpListener};

use crate::PublicKey;

/// TCP buffer, and so the largest window, of both netstacks. The loopback path has no
/// pacing and its only queue is the kernel UDP receive buffer (about 93 full-size
/// datagrams by default on Linux); a window that fits in it cannot lose packets, and
/// smoltcp recovers a dropped burst only through retransmission timeouts of 1 s or more.
pub const TCP_BUFFER: usize = 64 * 1024;

/// Peer inner address.
pub const PEER_ADDR: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);
/// Client inner address.
const CLIENT_ADDR: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
/// How long a flooding peer floods after its handshake.
const FLOOD_FOR: Duration = Duration::from_secs(3);
/// Total length of each flood packet.
const FLOOD_PACKET_LEN: usize = 1200;

/// How a [`TestPeer`] is started.
#[derive(Default, Clone, Copy)]
pub struct PeerOptions {
    /// UDP port to bind on 127.0.0.1; 0 picks an ephemeral port.
    pub port: u16,
    /// Static private key bytes; `None` generates a random key.
    pub secret: Option<[u8; 32]>,
    /// Flood the client with inbound packets for 3 s after the handshake.
    pub flood: bool,
}

/// A boringtun responder bound to loopback.
pub struct TestPeer {
    /// UDP address of the peer.
    pub addr: SocketAddr,
    /// Peer static public key.
    pub public_key: PublicKey,
    /// Peer static private key bytes.
    pub secret: [u8; 32],
    /// Keepalive datagrams received from the client.
    pub keepalives_received: Arc<AtomicU64>,
    /// Peer task.
    pub handle: JoinHandle<()>,
}

impl TestPeer {
    /// Starts a peer with default options.
    pub async fn start(client_public: PublicKey) -> TestPeer {
        TestPeer::start_with(client_public, PeerOptions::default()).await
    }

    /// Starts a peer that accepts `client_public`.
    pub async fn start_with(client_public: PublicKey, opts: PeerOptions) -> TestPeer {
        let secret = opts.secret.unwrap_or_else(|| {
            let mut b = [0u8; 32];
            getrandom::fill(&mut b).expect("OS RNG unavailable");
            b
        });
        let peer_secret = boringtun::x25519::StaticSecret::from(secret);
        let pk = boringtun::x25519::PublicKey::from(&peer_secret);
        let public_key = PublicKey::from_base64(&STANDARD.encode(pk.to_bytes())).unwrap();
        let client_bytes: [u8; 32] = STANDARD
            .decode(client_public.to_base64())
            .unwrap()
            .try_into()
            .unwrap();

        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, opts.port))
            .await
            .expect("bind peer socket");
        let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(4 * 1024 * 1024);
        let addr = socket.local_addr().unwrap();
        let tunn = Tunn::new(
            peer_secret,
            boringtun::x25519::PublicKey::from(client_bytes),
            None,
            None,
            1,
            None,
        );
        let (stack_side, loop_side) = packet_channel(1024);
        let mut stack_config = NetStackConfig::from_tunnel(&TunnelConfig {
            addresses: vec!["10.99.0.1/24".parse().unwrap()],
            dns: Vec::new(),
            mtu: 1420,
            routes: Vec::new(),
        });
        stack_config.tcp_rx_buffer = TCP_BUFFER;
        stack_config.tcp_tx_buffer = TCP_BUFFER;
        let stack = NetStack::spawn(stack_config, stack_side).expect("spawn peer netstack");
        let listener = stack.tcp_listen(7).await.expect("listen on 7");
        tokio::spawn(echo_server(listener));
        let udp = stack
            .udp_bind(SocketAddr::from((PEER_ADDR, 7)))
            .expect("bind UDP 7");
        tokio::spawn(udp_echo(udp));

        let keepalives_received = Arc::new(AtomicU64::new(0));
        let handle = tokio::spawn(peer_loop(
            tunn,
            socket,
            loop_side,
            stack,
            Arc::clone(&keepalives_received),
            opts.flood,
        ));
        TestPeer {
            addr,
            public_key,
            secret,
            keepalives_received,
            handle,
        }
    }

    /// Stops the peer (its socket and netstack are dropped) and returns its key and port.
    pub async fn stop(self) -> ([u8; 32], u16) {
        self.handle.abort();
        let _ = self.handle.await;
        (self.secret, self.addr.port())
    }
}

/// Echoes every accepted stream back to its sender until the listener fails.
async fn echo_server(mut listener: TcpListener) {
    while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });
    }
}

/// Echoes every datagram back to its sender until the socket fails.
async fn udp_echo(socket: vpn_netstack::UdpSocket) {
    let mut buf = vec![0u8; MAX_IP_PACKET];
    while let Ok((n, from)) = socket.recv_from(&mut buf).await {
        let _ = socket.send_to(&buf[..n], from).await;
    }
}

/// A 1200-byte IPv4/UDP packet from the peer to the client with a valid header checksum.
pub(super) fn flood_packet() -> Vec<u8> {
    let mut p = vec![0u8; FLOOD_PACKET_LEN];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(FLOOD_PACKET_LEN as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&PEER_ADDR.octets());
    p[16..20].copy_from_slice(&CLIENT_ADDR.octets());
    let sum = p[..20]
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum::<u32>();
    let folded = (sum & 0xffff) + (sum >> 16);
    let checksum = !(((folded & 0xffff) + (folded >> 16)) as u16);
    p[10..12].copy_from_slice(&checksum.to_be_bytes());
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&9u16.to_be_bytes());
    p[24..26].copy_from_slice(&((FLOOD_PACKET_LEN - 20) as u16).to_be_bytes());
    p
}

async fn peer_loop(
    mut tunn: Tunn,
    socket: UdpSocket,
    mut packets: EnginePackets,
    _stack: NetStack,
    keepalives_received: Arc<AtomicU64>,
    flood: bool,
) {
    let mut out = vec![0u8; MAX_IP_PACKET + 32];
    let mut inb = vec![0u8; MAX_IP_PACKET + 32];
    let mut client: Option<SocketAddr> = None;
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let flood_packet = flood_packet();
    let mut flood_until: Option<Instant> = None;

    loop {
        if flood && flood_until.is_none() && tunn.time_since_last_handshake().is_some() {
            flood_until = Some(Instant::now() + FLOOD_FOR);
        }
        let flooding = flood_until.is_some_and(|until| Instant::now() < until);
        tokio::select! {
            biased;
            r = socket.recv_from(&mut inb) => {
                let Ok((n, from)) = r else { continue };
                let client_addr = from;
                let datagram = &inb[..n];
                if n == 32 && datagram[0] == 4 {
                    keepalives_received.fetch_add(1, Ordering::Relaxed);
                }
                let result = tunn.decapsulate(Some(client_addr.ip()), datagram, &mut out);
                // Like WireGuard, follow the client to the address of its latest
                // authenticated datagram, so a new session from another port is answered.
                if !matches!(result, TunnResult::Err(_)) {
                    client = Some(from);
                }
                match result {
                    TunnResult::WriteToNetwork(b) => {
                        let _ = socket.send_to(b, client_addr).await;
                        while let TunnResult::WriteToNetwork(b) =
                            tunn.decapsulate(Some(client_addr.ip()), &[], &mut out)
                        {
                            let _ = socket.send_to(b, client_addr).await;
                        }
                    }
                    TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                        let _ = packets.to_netstack.try_send(Bytes::copy_from_slice(p));
                    }
                    _ => {}
                }
            }
            Some(p) = packets.from_netstack.recv() => {
                if let (TunnResult::WriteToNetwork(b), Some(to)) =
                    (tunn.encapsulate(&p, &mut out), client)
                {
                    let _ = socket.send_to(b, to).await;
                }
            }
            _ = tick.tick() => {
                if let (TunnResult::WriteToNetwork(b), Some(to)) =
                    (tunn.update_timers(&mut out), client)
                {
                    let _ = socket.send_to(b, to).await;
                }
            }
            _ = std::future::ready(()), if flooding => {
                if let (TunnResult::WriteToNetwork(b), Some(to)) =
                    (tunn.encapsulate(&flood_packet, &mut out), client)
                {
                    let _ = socket.send_to(b, to).await;
                }
                tokio::task::yield_now().await;
            }
        }
    }
}

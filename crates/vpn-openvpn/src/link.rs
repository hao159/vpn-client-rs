//! The connection to the server: a UDP socket, or a TCP stream with openvpn's framing.
//!
//! On TCP every packet follows its length as a big-endian u16 (openvpn `socket.c`,
//! `stream_buf`). Everything above this module sees packets and is the same for both.
//!
//! A TCP send never waits. What the kernel does not take stays in a buffer that
//! [`Link::recv`] flushes while it waits, so a server that stops reading cannot stop this
//! side from reading, and two full directions cannot block each other for good. The
//! driver takes no more tunnel traffic while [`Link::has_room`] is false; that is the
//! backpressure. A framing error or a closed stream ends the connection: there is no way
//! to find the next packet in a stream that lost its framing.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncWriteExt, Interest};
use tokio::net::{TcpStream, UdpSocket};
use vpn_core::VpnError;

/// Bytes of the length in front of each packet.
const LENGTH: usize = 2;
/// Room kept for one read.
const READ_CHUNK: usize = 32 * 1024;
/// Unsent bytes above which the driver takes no more tunnel traffic.
const HIGH_WATER: usize = 64 * 1024;
/// Unsent bytes above which a packet is dropped. Only control packets, which the
/// reliability layer repeats, and keepalives are sent past [`HIGH_WATER`].
const HARD_LIMIT: usize = 256 * 1024;
/// How long closing waits for the unsent rest.
const CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

/// Splits a byte stream into packets. Holds at most one incomplete packet and one read.
#[derive(Default)]
pub(crate) struct Deframer(BytesMut);

impl Deframer {
    /// Where the next read goes.
    fn space(&mut self) -> &mut BytesMut {
        self.0.reserve(READ_CHUNK);
        &mut self.0
    }

    /// Bytes read from the stream, for tests and fuzzing.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// Copies the next complete packet to the start of `out` and returns its length.
    /// An empty packet, or one longer than `out`, is an error.
    pub(crate) fn next(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(length) = self.0.first_chunk::<LENGTH>() else {
            return Ok(None);
        };
        let n = usize::from(u16::from_be_bytes(*length));
        if n == 0 || n > out.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad packet length {n} in the stream"),
            ));
        }
        if self.0.len() < LENGTH + n {
            return Ok(None);
        }
        self.0.advance(LENGTH);
        out[..n].copy_from_slice(&self.0[..n]);
        self.0.advance(n);
        Ok(Some(n))
    }
}

/// Appends `packet` with its length.
fn frame(packet: &[u8], out: &mut BytesMut) -> io::Result<()> {
    let length = u16::try_from(packet.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(packet);
    Ok(())
}

/// What [`Link::recv`] saw.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LinkEvent {
    /// A packet of this length is at the start of the buffer.
    Packet(usize),
    /// [`Link::has_room`] is true again.
    Room,
}

/// A TCP stream to the server and what it has not delivered or sent yet.
pub(crate) struct TcpLink {
    stream: TcpStream,
    rx: Deframer,
    tx: BytesMut,
}

impl TcpLink {
    /// Gives the kernel as much as it takes without waiting.
    fn flush(&mut self) -> io::Result<()> {
        while !self.tx.is_empty() {
            match self.stream.try_write(&self.tx) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => self.tx.advance(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.tx.len() <= HARD_LIMIT {
            frame(packet, &mut self.tx)?;
        }
        self.flush()
    }

    /// Cancel safe: everything read or left to send stays in `self`.
    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<LinkEvent> {
        loop {
            // Neither a buffered packet nor `ready` spends tokio's budget, so a server that
            // keeps sending would otherwise never let another task or timer run.
            tokio::task::consume_budget().await;
            if let Some(n) = self.rx.next(buf)? {
                return Ok(LinkEvent::Packet(n));
            }
            let interest = if self.tx.is_empty() {
                Interest::READABLE
            } else {
                Interest::READABLE | Interest::WRITABLE
            };
            let ready = self.stream.ready(interest).await?;
            if ready.is_writable() && !self.tx.is_empty() {
                let full = self.tx.len() >= HIGH_WATER;
                self.flush()?;
                if full && self.tx.len() < HIGH_WATER {
                    return Ok(LinkEvent::Room);
                }
            }
            if ready.is_readable() {
                match self.stream.try_read_buf(self.rx.space()) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "the server closed it",
                        ));
                    }
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

/// The connection to the server.
pub(crate) enum Link {
    /// One packet per datagram, on a connected socket.
    Udp(UdpSocket),
    /// Packets with a length on a stream.
    Tcp(TcpLink),
}

impl Link {
    /// Connects to `remote` over TCP.
    pub(crate) async fn connect_tcp(remote: SocketAddr) -> io::Result<Self> {
        let stream = TcpStream::connect(remote).await?;
        // Packets of the tunnel are latency bound, and most are smaller than a segment.
        stream.set_nodelay(true)?;
        Ok(Self::tcp(stream))
    }

    pub(crate) fn tcp(stream: TcpStream) -> Self {
        Self::Tcp(TcpLink {
            stream,
            rx: Deframer::default(),
            tx: BytesMut::new(),
        })
    }

    /// True for TCP.
    pub(crate) fn is_stream(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }

    /// Whether the driver may send more tunnel traffic now.
    pub(crate) fn has_room(&self) -> bool {
        match self {
            Self::Udp(_) => true,
            Self::Tcp(t) => t.tx.len() < HIGH_WATER,
        }
    }

    /// Sends one packet. Errors that ICMP or a local condition can cause on UDP are
    /// counted in `transient`; every error on TCP is a lost connection.
    pub(crate) async fn send(
        &mut self,
        packet: &[u8],
        transient: &mut u64,
    ) -> vpn_core::Result<()> {
        match self {
            Self::Udp(s) => check_udp(s.send(packet).await, transient).map(drop),
            Self::Tcp(t) => t.send(packet).map_err(lost),
        }
    }

    /// Waits for the next packet and puts it into `buf`; `None` after a transient UDP
    /// error. On TCP it also sends what is left to send. Cancel safe.
    pub(crate) async fn recv(
        &mut self,
        buf: &mut [u8],
        transient: &mut u64,
    ) -> vpn_core::Result<Option<LinkEvent>> {
        match self {
            Self::Udp(s) => Ok(check_udp(s.recv(buf).await, transient)?.map(LinkEvent::Packet)),
            Self::Tcp(t) => t.recv(buf).await.map(Some).map_err(lost),
        }
    }

    /// Sends one packet without waiting, for the best-effort sends on the way out. On UDP
    /// a direct non-blocking syscall: tokio's `try_send` refuses without one whenever its
    /// cached readiness says not writable, which would silently drop the exit notification.
    pub(crate) fn send_now(&mut self, packet: &[u8]) {
        let sent = match self {
            Self::Udp(s) => socket2::SockRef::from(&*s).send(packet).map(drop),
            Self::Tcp(t) => t.send(packet),
        };
        if let Err(e) = sent {
            tracing::debug!(error = %e, "best-effort send on exit failed");
        }
    }

    /// Ends a TCP connection in order after a short wait for the unsent rest. The server
    /// frees the client's slot when it sees the stream end.
    pub(crate) async fn close(self) {
        if let Self::Tcp(mut t) = self {
            let end = async {
                t.stream.write_all(&t.tx).await?;
                t.stream.shutdown().await
            };
            match tokio::time::timeout(CLOSE_TIMEOUT, end).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::debug!(error = %e, "closing the stream failed"),
                Err(_) => tracing::debug!("the server did not take the last packets in time"),
            }
        }
    }
}

fn lost(e: io::Error) -> VpnError {
    VpnError::TunnelLost(format!("TCP connection to the server: {e}"))
}

/// Maps a UDP I/O result: errors that ICMP or a local condition can cause are counted
/// and ignored (`Ok(None)`), as unauthenticated input must not end the tunnel; any
/// other error ends the caller.
fn check_udp<T>(r: io::Result<T>, transient: &mut u64) -> vpn_core::Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if vpn_core::is_transient_udp_error(&e) => {
            *transient += 1;
            Ok(None)
        }
        Err(e) => Err(VpnError::Io(e)),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    fn framed(packets: &[&[u8]]) -> Vec<u8> {
        let mut out = BytesMut::new();
        for p in packets {
            frame(p, &mut out).unwrap();
        }
        out.to_vec()
    }

    #[test]
    fn transient_errors_are_counted() {
        let mut n = 0;
        let r: io::Result<()> = Err(io::ErrorKind::ConnectionRefused.into());
        assert!(matches!(check_udp(r, &mut n), Ok(None)));
        #[cfg(unix)]
        {
            // Protocol unreachable: an ICMP error with no portable ErrorKind.
            let r: io::Result<()> = Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT));
            assert!(matches!(check_udp(r, &mut n), Ok(None)));
            n -= 1;
        }
        let r: io::Result<()> = Err(io::ErrorKind::InvalidInput.into());
        assert!(matches!(check_udp(r, &mut n), Err(VpnError::Io(_))));
        assert_eq!(n, 1);
    }

    #[test]
    fn packets_are_found_wherever_the_stream_is_cut() {
        let long = vec![7u8; 1500];
        let stream = framed(&[b"a", &long, b"bc"]);
        assert_eq!(stream[..3], [0, 1, b'a']);
        for chunk in [1, 2, 3, 7, 1499, stream.len()] {
            let mut d = Deframer::default();
            let mut out = [0u8; 1500];
            let mut got = Vec::new();
            for part in stream.chunks(chunk) {
                d.push(part);
                while let Some(n) = d.next(&mut out).unwrap() {
                    got.push(out[..n].to_vec());
                }
            }
            assert_eq!(
                got,
                [b"a".to_vec(), long.clone(), b"bc".to_vec()],
                "{chunk}"
            );
            assert!(d.0.is_empty());
        }
    }

    #[test]
    fn an_empty_or_oversized_packet_ends_the_stream() {
        let mut out = [0u8; 100];
        for length in [0u16, 101, u16::MAX] {
            let mut d = Deframer::default();
            d.push(&length.to_be_bytes());
            let e = d.next(&mut out).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{length}");
        }
        assert!(frame(&[0; 65536], &mut BytesMut::new()).is_err());
    }

    async fn pair() -> (Link, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (link, accepted) = tokio::join!(Link::connect_tcp(addr), listener.accept());
        (link.unwrap(), accepted.unwrap().0)
    }

    /// The peer stops reading: sends return at once, the room runs out, memory stays
    /// bounded, packets still arrive, and once the peer reads everything arrives in order.
    #[tokio::test]
    async fn a_peer_that_stops_reading_limits_sending_but_not_receiving() {
        let (mut link, mut peer) = pair().await;
        // Fixed sizes: buffers the kernel grows would take everything at some point.
        let Link::Tcp(t) = &link else { unreachable!() };
        let sock = socket2::SockRef::from(&t.stream);
        sock.set_send_buffer_size(32 * 1024).unwrap();
        let sock = socket2::SockRef::from(&peer);
        sock.set_recv_buffer_size(32 * 1024).unwrap();
        let (mut n, mut buf) = (0, vec![0u8; 2000]);
        let mut sent = 0u32;
        while link.has_room() {
            let mut p = vec![1u8; 1400];
            p[..4].copy_from_slice(&sent.to_be_bytes());
            link.send(&p, &mut n).await.unwrap();
            sent += 1;
        }
        peer.write_all(&framed(&[b"still here"])).await.unwrap();
        // The kernel may take more first.
        let mut event = link.recv(&mut buf, &mut n).await.unwrap();
        while event == Some(LinkEvent::Room) {
            event = link.recv(&mut buf, &mut n).await.unwrap();
        }
        assert_eq!(event, Some(LinkEvent::Packet(10)));
        // Control packets go on past the mark, up to the hard limit.
        for _ in 0..1000 {
            link.send(&[9; 1000], &mut n).await.unwrap();
        }
        let Link::Tcp(t) = &link else { unreachable!() };
        assert!(t.tx.len() <= HARD_LIMIT + 1002);

        let (all_seen, seen) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            let mut next = 0;
            while next < sent {
                let len = peer.read_u16().await.unwrap();
                let mut p = vec![0; usize::from(len)];
                peer.read_exact(&mut p).await.unwrap();
                assert_eq!(p[..4], next.to_be_bytes());
                next += 1;
            }
            all_seen.send(()).unwrap();
            // The control packets behind them.
            tokio::io::copy(&mut peer, &mut tokio::io::sink()).await
        });
        let event = link.recv(&mut buf, &mut n).await.unwrap();
        assert_eq!(event, Some(LinkEvent::Room));
        assert!(link.has_room());
        // Keep flushing until the reader has seen every packet.
        tokio::select! {
            r = link.recv(&mut buf, &mut n) => panic!("unexpected {r:?}"),
            r = seen => r.unwrap(),
        }
        reader.abort();
    }

    #[tokio::test]
    async fn the_end_of_the_stream_is_a_lost_tunnel() {
        let (mut link, peer) = pair().await;
        drop(peer);
        let r = link.recv(&mut [0; 100], &mut 0).await;
        assert!(matches!(r, Err(VpnError::TunnelLost(m)) if m.contains("closed")));
    }

    #[tokio::test]
    async fn closing_delivers_the_rest_and_ends_the_stream() {
        let (mut link, mut peer) = pair().await;
        link.send_now(b"last");
        link.close().await;
        let mut all = Vec::new();
        peer.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, framed(&[b"last"]));
    }
}

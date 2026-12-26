//! The UDP request/response loop for IKE messages on port 4500 (RFC 3948 §2.2: each IKE
//! message is preceded by a four-byte zero non-ESP marker).
//!
//! The socket is connected to the gateway, so the kernel drops datagrams from any other
//! address. A request is retransmitted byte for byte: the first wait is one second and
//! each later one doubles, capped by the time left before the deadline. A response is
//! accepted only when the caller's matcher says so; anything else is ignored and the
//! wait continues.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::Instant;
use vpn_core::ConnectDeadline;

use crate::sk::{IkeSaCrypto, SkError};
use crate::wire::{Header, Payload, exchange, flags};

/// The non-ESP marker before every IKE message on port 4500.
pub(crate) const NON_ESP_MARKER: [u8; 4] = [0; 4];
/// First retransmission wait.
const FIRST_WAIT: Duration = Duration::from_secs(1);
/// Largest datagram read.
const RECV_BUF: usize = 65_536 + 4;

/// Why an exchange failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ExchangeError {
    /// The request could not be protected.
    #[error("cannot protect the request: {0}")]
    Sk(#[from] SkError),
    /// No acceptable response arrived before the deadline.
    #[error("no response before the deadline")]
    Timeout,
    /// The socket failed.
    #[error("socket error: {0}")]
    Io(#[from] io::Error),
}

/// What the caller makes of one received IKE message.
pub(crate) enum Verdict<T> {
    /// The response the exchange waited for.
    Done(T),
    /// Not it: keep waiting (and retransmitting).
    Ignore,
}

/// A UDP socket connected to the gateway's port 4500 and a deadline for all exchanges.
pub(crate) struct Exchanger {
    socket: UdpSocket,
    deadline: ConnectDeadline,
}

impl Exchanger {
    /// Binds an ephemeral local port of the gateway's address family and connects it.
    pub(crate) async fn connect(
        gateway: SocketAddr,
        deadline: ConnectDeadline,
    ) -> io::Result<Self> {
        let local: SocketAddr = if gateway.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()
        .expect("literal");
        let socket = UdpSocket::bind(local).await?;
        socket.connect(gateway).await?;
        Ok(Self { socket, deadline })
    }

    /// The local address, for NAT detection.
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// The address to which the protected transport is bound.
    #[cfg(any(feature = "l2tp", feature = "l2tp-transport"))]
    pub(crate) fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.socket.peer_addr()
    }

    /// The deadline every exchange observes, read anew on each call: an interactive wait
    /// or an extension moves it.
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline.instant()
    }

    /// Moves the deadline `by` later, for every exchange and for the session's own wait.
    pub(crate) fn extend_deadline(&self, by: Duration) {
        self.deadline.extend(by);
    }

    /// Sends one IKE message with the non-ESP marker.
    pub(crate) async fn send(&self, msg: &[u8]) -> io::Result<()> {
        let mut datagram = Vec::with_capacity(NON_ESP_MARKER.len() + msg.len());
        datagram.extend_from_slice(&NON_ESP_MARKER);
        datagram.extend_from_slice(msg);
        self.send_raw(&datagram).await
    }

    /// Sends a raw datagram (ESP or a NAT keepalive).
    pub(crate) async fn send_raw(&self, datagram: &[u8]) -> io::Result<()> {
        let r = self.socket.send(datagram).await;
        #[cfg(test)]
        crate::testing::in_flight::client_sent(&r);
        r.map(|_| ())
    }

    /// Sends an IKE message without waiting for socket space; for a last message on the
    /// way out, which is best effort.
    pub(crate) fn try_send(&self, msg: &[u8]) -> io::Result<()> {
        self.try_send_raw(&[&NON_ESP_MARKER[..], msg].concat())
    }

    /// Sends a raw datagram without waiting for socket space; best effort.
    pub(crate) fn try_send_raw(&self, datagram: &[u8]) -> io::Result<()> {
        // A direct non-blocking send: tokio's `try_send` refuses without a syscall until the
        // socket has once been polled writable, which a quiet tunnel may never have been.
        let r = socket2::SockRef::from(&self.socket).send(datagram);
        #[cfg(test)]
        crate::testing::in_flight::client_sent(&r);
        r.map(|_| ())
    }

    /// Receives one raw datagram of any kind.
    pub(crate) async fn recv_raw(&self, buf: &mut [u8]) -> io::Result<usize> {
        let r = self.socket.recv(buf).await;
        #[cfg(test)]
        crate::testing::in_flight::client_read(&r);
        r
    }

    /// Receives the next IKE message (marker stripped) before `until`; datagrams without
    /// the marker (ESP, keepalives) are skipped. `None` when `until` passes.
    pub(crate) async fn recv_until(&self, until: Instant) -> io::Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; RECV_BUF];
        loop {
            let n = match tokio::time::timeout_at(until, self.recv_raw(&mut buf)).await {
                Err(_) => return Ok(None),
                Ok(Err(e)) if vpn_core::is_transient_udp_error(&e) => continue,
                Ok(r) => r?,
            };
            if n > NON_ESP_MARKER.len() && buf[..NON_ESP_MARKER.len()] == NON_ESP_MARKER {
                return Ok(Some(buf[NON_ESP_MARKER.len()..n].to_vec()));
            }
        }
    }

    /// Sends `request` and retransmits it until `on_message` accepts a received message or
    /// the deadline passes.
    pub(crate) async fn round_trip<T>(
        &self,
        request: &[u8],
        on_message: impl FnMut(&[u8]) -> Verdict<T>,
    ) -> Result<T, ExchangeError> {
        self.round_trip_until(request, self.deadline(), on_message)
            .await
    }

    /// [`round_trip`](Self::round_trip) with its own deadline, which may lie before or
    /// after the handshake deadline.
    pub(crate) async fn round_trip_until<T>(
        &self,
        request: &[u8],
        until: Instant,
        mut on_message: impl FnMut(&[u8]) -> Verdict<T>,
    ) -> Result<T, ExchangeError> {
        let mut wait = FIRST_WAIT;
        loop {
            let now = Instant::now();
            if now >= until {
                return Err(ExchangeError::Timeout);
            }
            // An ICMP error from an earlier datagram can surface on this send; like on
            // receive, it does not end the exchange.
            match self.send(request).await {
                Err(e) if !vpn_core::is_transient_udp_error(&e) => return Err(e.into()),
                _ => {}
            }
            let resend_at = (now + wait).min(until);
            while let Some(msg) = self.recv_until(resend_at).await? {
                if let Verdict::Done(t) = on_message(&msg) {
                    return Ok(t);
                }
            }
            wait = wait.saturating_mul(2);
        }
    }
}

/// The parts of an IKE SA an INFORMATIONAL exchange needs.
pub(crate) struct SaContext<'a> {
    /// Our IKE SPI.
    pub(crate) spi_i: [u8; 8],
    /// The gateway's IKE SPI.
    pub(crate) spi_r: [u8; 8],
    /// SK keys and the outbound IV counter.
    pub(crate) crypto: &'a mut IkeSaCrypto,
    /// Message id of our next request; advanced when the request is sealed.
    pub(crate) next_request_id: &'a mut u32,
}

/// Sends an INFORMATIONAL request (a DELETE, or none for a liveness check) and returns the
/// payloads of the matching response.
pub(crate) async fn informational(
    ex: &Exchanger,
    sa: SaContext<'_>,
    payloads: &[Payload],
    until: Instant,
) -> Result<Vec<Payload>, ExchangeError> {
    let message_id = *sa.next_request_id;
    let header = Header {
        spi_i: sa.spi_i,
        spi_r: sa.spi_r,
        exchange: exchange::INFORMATIONAL,
        flags: flags::INITIATOR,
        message_id,
    };
    let request = sa.crypto.seal(&header, payloads)?;
    *sa.next_request_id = message_id.wrapping_add(1);
    let crypto: &IkeSaCrypto = sa.crypto;
    ex.round_trip_until(&request, until, |m| match crypto.open(m) {
        Ok((h, p))
            if h.spi_i == sa.spi_i
                && h.spi_r == sa.spi_r
                && h.exchange == exchange::INFORMATIONAL
                && h.is_response()
                && h.message_id == message_id =>
        {
            Verdict::Done(p)
        }
        _ => Verdict::Ignore,
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::in_flight::Link;

    async fn peer() -> (UdpSocket, SocketAddr) {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        (s, addr)
    }

    #[tokio::test(start_paused = true)]
    async fn retransmits_identically_and_doubles_the_wait() {
        // Holds the clock while a datagram is on its way: it could run past the deadline.
        let link = Link::install();
        let gateway = link.clone();
        let (gw, addr) = peer().await;
        let start = Instant::now();
        let ex = Exchanger::connect(
            addr,
            ConnectDeadline::new(Duration::from_secs(20), Duration::ZERO),
        )
        .await
        .unwrap();
        let task = tokio::spawn(async move {
            let mut seen = Vec::new();
            let mut buf = [0u8; 64];
            for _ in 0..3 {
                let (n, from) = gw.recv_from(&mut buf).await.unwrap();
                gateway.gateway_read();
                seen.push(buf[..n].to_vec());
                if seen.len() == 3 {
                    gw.send_to(&[0, 0, 0, 0, b'o', b'k'], from).await.unwrap();
                    gateway.gateway_sent();
                }
            }
            seen
        });
        let got = ex
            .round_trip(b"req", |m| {
                if m == b"ok" {
                    Verdict::Done(())
                } else {
                    Verdict::Ignore
                }
            })
            .await;
        let elapsed = Instant::now() - start;
        link.close();
        assert!(got.is_ok());
        let seen = task.await.unwrap();
        assert!(
            seen.iter().all(|d| d == b"\0\0\0\0req"),
            "byte-identical with the marker"
        );
        // The third send waits 1 s and then 2 s; a constant 1 s wait would answer at 2 s.
        assert!(elapsed >= Duration::from_secs(3), "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn ignores_unmatched_and_unmarked_datagrams() {
        let link = Link::install();
        let gateway = link.clone();
        let (gw, addr) = peer().await;
        let ex = Exchanger::connect(
            addr,
            ConnectDeadline::new(Duration::from_secs(5), Duration::ZERO),
        )
        .await
        .unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (_, from) = gw.recv_from(&mut buf).await.unwrap();
            gateway.gateway_read();
            let answers: [&[u8]; 4] = [
                &[0xff],             // NAT keepalive
                &[1, 2, 3, 4, 5, 6], // ESP-shaped
                b"\0\0\0\0no",
                b"\0\0\0\0ok",
            ];
            for answer in answers {
                gw.send_to(answer, from).await.unwrap();
                gateway.gateway_sent();
            }
        });
        let mut offered = Vec::new();
        let got = ex
            .round_trip(b"req", |m| {
                offered.push(m.to_vec());
                if m == b"ok" {
                    Verdict::Done(7)
                } else {
                    Verdict::Ignore
                }
            })
            .await
            .unwrap();
        link.close();
        task.await.unwrap();
        assert_eq!(got, 7);
        assert_eq!(offered, vec![b"no".to_vec(), b"ok".to_vec()]);
    }

    #[tokio::test]
    async fn drops_datagrams_from_other_addresses() {
        let (gw, addr) = peer().await;
        let (stranger, _) = peer().await;
        let ex = Exchanger::connect(
            addr,
            ConnectDeadline::new(Duration::from_millis(1500), Duration::ZERO),
        )
        .await
        .unwrap();
        let local = ex.local_addr().unwrap();
        stranger
            .send_to(&[0, 0, 0, 0, b'o', b'k'], local)
            .await
            .unwrap();
        let got = ex
            .round_trip(b"req", |m| {
                if m == b"ok" {
                    Verdict::Done(())
                } else {
                    Verdict::Ignore
                }
            })
            .await;
        assert!(matches!(got, Err(ExchangeError::Timeout)));
        drop(gw);
    }

    #[tokio::test(start_paused = true)]
    async fn stops_at_the_deadline() {
        let (_gw, addr) = peer().await;
        let start = Instant::now();
        let ex = Exchanger::connect(
            addr,
            ConnectDeadline::new(Duration::from_millis(2500), Duration::ZERO),
        )
        .await
        .unwrap();
        let got = ex.round_trip(b"req", |_| Verdict::<()>::Ignore).await;
        assert!(matches!(got, Err(ExchangeError::Timeout)));
        assert_eq!(Instant::now() - start, Duration::from_millis(2500));
    }
}

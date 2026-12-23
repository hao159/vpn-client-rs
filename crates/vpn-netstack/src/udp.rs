//! Async UDP datagram sockets over the userspace network stack.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll};

use smoltcp::iface::SocketHandle;
use smoltcp::socket::udp::{self, UdpMetadata};
use smoltcp::wire::{IpAddress, IpListenEndpoint};
use tokio::sync::Mutex as AsyncMutex;

use crate::config::NetStackConfig;
use crate::error::NetStackError;
use crate::stack::{NetStack, Shared};

/// Datagrams that wait on one UDP socket to be sent. A sender waits for a free place.
///
/// Because smoltcp stores payloads in a contiguous byte ring buffer that inserts wrap
/// padding when a datagram does not fit at the tail, eight is an upper bound rather than
/// a guaranteed usable queue depth for mixed-size datagrams.
pub(crate) const UDP_TX_DATAGRAMS: usize = 8;

/// Datagrams that wait on one UDP socket to be read; a new one is lost when all places are
/// taken. It holds several batches of the stack, because a tunnel over TCP delivers in
/// bursts.
pub(crate) const UDP_RX_DATAGRAMS: usize = 256;

/// Bytes for received datagrams on one UDP socket, for a tunnel with a large MTU, which a
/// server can choose. A batch of the stack fits at an MTU of 9000. The memory is used once
/// filled, and kept until the socket closes.
pub(crate) const UDP_RX_BYTES: usize = 600 * 1024;

/// IPv4 (20 B) + UDP (8 B) header overhead.
const IPV4_UDP_OVERHEAD: usize = 28;
/// IPv6 (40 B) + UDP (8 B) header overhead.
const IPV6_UDP_OVERHEAD: usize = 48;

/// Maximum UDP payload size for a socket of family `is_ipv4` at the given IP MTU.
pub(crate) fn max_udp_payload(mtu: u16, is_ipv4: bool) -> usize {
    let overhead = if is_ipv4 {
        IPV4_UDP_OVERHEAD
    } else {
        IPV6_UDP_OVERHEAD
    };
    usize::from(mtu).saturating_sub(overhead)
}

/// Rejects IPv6 addresses carrying non-zero scope_id or flowinfo.
fn validate_ipv6_fields(addr: SocketAddr) -> Result<(), NetStackError> {
    if let SocketAddr::V6(v6) = addr
        && (v6.scope_id() != 0 || v6.flowinfo() != 0)
    {
        return Err(NetStackError::InvalidAddress(format!(
            "unsupported IPv6 scope_id or flowinfo on {addr}"
        )));
    }
    Ok(())
}

/// Resolves a requested local bind address to the stack's concrete interface address.
fn resolve_bind_addr(
    config: &NetStackConfig,
    requested: SocketAddr,
) -> Result<SocketAddr, NetStackError> {
    validate_ipv6_fields(requested)?;
    let configured = config
        .addresses
        .iter()
        .map(|net| net.addr())
        .find(|ip| ip.is_ipv4() == requested.is_ipv4())
        .ok_or(NetStackError::AddressFamily(requested))?;

    if configured.is_unspecified() {
        return Err(NetStackError::InvalidAddress(format!(
            "stack has no concrete local address for {requested}"
        )));
    }
    let requested_ip = requested.ip();
    if !requested_ip.is_unspecified() && requested_ip != configured {
        return Err(NetStackError::InvalidAddress(format!(
            "local address {requested_ip} is not configured on this stack"
        )));
    }
    Ok(SocketAddr::new(configured, requested.port()))
}

impl NetStack {
    /// Binds a UDP socket on this stack.
    ///
    /// An unspecified IP (`0.0.0.0` or `::`) resolves to the stack's configured address
    /// for that family. Port `0` allocates an ephemeral port starting from an OS-random
    /// offset. UDP port reservations are family- and stack-scoped, separate from TCP.
    pub fn udp_bind(&self, local: SocketAddr) -> Result<UdpSocket, NetStackError> {
        let resolved = resolve_bind_addr(&self.shared.config, local)?;
        let is_ipv4 = resolved.is_ipv4();
        let max_payload = max_udp_payload(self.shared.config.mtu, is_ipv4);

        let (handle, bound) = {
            let mut guard = self.shared.lock();
            let inner = &mut *guard;
            if inner.admissions_closed() {
                return Err(NetStackError::Closed);
            }
            if inner.sockets.iter().count() >= self.shared.config.max_sockets {
                return Err(NetStackError::TooManySockets(
                    self.shared.config.max_sockets,
                ));
            }
            let table = if is_ipv4 {
                &mut inner.udp_ports_v4
            } else {
                &mut inner.udp_ports_v6
            };
            let port = if resolved.port() == 0 {
                table
                    .allocate_ephemeral()
                    .ok_or(NetStackError::NoFreePorts)?
            } else if table.reserve_specific(resolved.port()) {
                resolved.port()
            } else {
                return Err(NetStackError::AddressInUse(resolved));
            };
            let bound = SocketAddr::new(resolved.ip(), port);
            let buffer = |datagrams: usize, bytes: usize| {
                udp::PacketBuffer::new(
                    vec![udp::PacketMetadata::EMPTY; datagrams],
                    vec![0u8; bytes],
                )
            };
            let rx_bytes = (UDP_RX_DATAGRAMS * max_payload).min(UDP_RX_BYTES);
            let rx_buf = buffer(UDP_RX_DATAGRAMS, rx_bytes);
            let tx_buf = buffer(UDP_TX_DATAGRAMS, UDP_TX_DATAGRAMS * max_payload);
            let mut socket = udp::Socket::new(rx_buf, tx_buf);
            socket
                .bind(IpListenEndpoint {
                    addr: Some(bound.ip().into()),
                    port: bound.port(),
                })
                .expect("validated concrete non-zero UDP endpoint");
            let handle = inner.sockets.add(socket);
            inner.udp_sockets.insert(handle, bound);
            (handle, bound)
        };

        Ok(UdpSocket {
            shared: Arc::clone(&self.shared),
            handle,
            local: bound,
            max_payload,
            send_gate: AsyncMutex::new(()),
            recv_gate: AsyncMutex::new(()),
        })
    }
}

/// A session-scoped UDP datagram socket on a [`NetStack`].
pub struct UdpSocket {
    shared: Arc<Shared>,
    handle: SocketHandle,
    local: SocketAddr,
    max_payload: usize,
    /// Serializes concurrent senders because smoltcp keeps one TX waker per socket.
    send_gate: AsyncMutex<()>,
    /// Serializes concurrent receivers independently of sending.
    recv_gate: AsyncMutex<()>,
}

impl UdpSocket {
    /// Concrete local address and port bound by this socket.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Enqueues a single datagram addressed to `target`.
    ///
    /// Returns `Ok(buf.len())` once the whole datagram is queued in the stack's transmit
    /// ring (this does not guarantee delivery). Waits while the transmit ring is full.
    pub async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize, NetStackError> {
        validate_ipv6_fields(target)?;
        if target.is_ipv4() != self.local.is_ipv4() {
            return Err(NetStackError::AddressFamily(target));
        }
        if target.port() == 0 || target.ip().is_unspecified() {
            return Err(NetStackError::InvalidAddress(format!(
                "invalid UDP target address: {target}"
            )));
        }
        if buf.len() > self.max_payload {
            return Err(NetStackError::DatagramTooLarge {
                len: buf.len(),
                max: self.max_payload,
            });
        }

        let _send_guard = self.send_gate.lock().await;
        poll_fn(|cx| self.poll_send_to(cx, buf, target)).await
    }

    /// Receives a single datagram into `buf`, returning its length and source endpoint.
    ///
    /// Broadcast and multicast datagrams that do not match this socket's concrete local
    /// address are discarded. If `buf` is shorter than the received datagram, that
    /// datagram is consumed and [`NetStackError::DatagramTruncated`] is returned.
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), NetStackError> {
        let _recv_guard = self.recv_gate.lock().await;
        poll_fn(|cx| self.poll_recv_from(cx, buf)).await
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> Poll<Result<usize, NetStackError>> {
        let mut guard = self.shared.lock();
        let inner = &mut *guard;
        if inner.closed || !inner.udp_sockets.contains_key(&self.handle) {
            return Poll::Ready(Err(NetStackError::Closed));
        }
        let socket = inner.sockets.get_mut::<udp::Socket>(self.handle);
        if !socket.is_open() {
            return Poll::Ready(Err(NetStackError::Closed));
        }
        let meta = UdpMetadata {
            endpoint: target.into(),
            local_address: Some(self.local.ip().into()),
            meta: Default::default(),
        };
        match socket.send_slice(buf, meta) {
            Ok(()) => {
                drop(guard);
                self.shared.notify.notify_one();
                Poll::Ready(Ok(buf.len()))
            }
            Err(udp::SendError::BufferFull) => {
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
            Err(udp::SendError::Unaddressable) => Poll::Ready(Err(NetStackError::InvalidAddress(
                format!("unaddressable UDP target: {target}"),
            ))),
        }
    }

    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<(usize, SocketAddr), NetStackError>> {
        let mut guard = self.shared.lock();
        let inner = &mut *guard;
        if inner.closed || !inner.udp_sockets.contains_key(&self.handle) {
            return Poll::Ready(Err(NetStackError::Closed));
        }
        let socket = inner.sockets.get_mut::<udp::Socket>(self.handle);
        if !socket.is_open() {
            return Poll::Ready(Err(NetStackError::Closed));
        }
        let expected_local = IpAddress::from(self.local.ip());
        loop {
            match socket.recv() {
                Ok((payload, meta)) => {
                    // smoltcp accepts broadcast/multicast even on concrete binds; honor
                    // `local_address` so only unicast packets for our concrete bind surface.
                    if meta.local_address != Some(expected_local) {
                        continue;
                    }
                    let actual = payload.len();
                    if buf.len() < actual {
                        return Poll::Ready(Err(NetStackError::DatagramTruncated {
                            actual,
                            capacity: buf.len(),
                        }));
                    }
                    buf[..actual].copy_from_slice(payload);
                    let src = SocketAddr::from(meta.endpoint);
                    return Poll::Ready(Ok((actual, src)));
                }
                Err(udp::RecvError::Exhausted) => {
                    socket.register_recv_waker(cx.waker());
                    return Poll::Pending;
                }
                Err(udp::RecvError::Truncated) => {
                    return Poll::Ready(Err(NetStackError::DatagramTruncated {
                        actual: 0,
                        capacity: buf.len(),
                    }));
                }
            }
        }
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        let Ok(mut guard) = self.shared.inner.lock() else {
            return;
        };
        let inner = &mut *guard;
        if inner.closed {
            return;
        }
        if let Some(addr) = inner.udp_sockets.remove(&self.handle) {
            inner.sockets.get_mut::<udp::Socket>(self.handle).close();
            inner.sockets.remove(self.handle);
            match addr {
                SocketAddr::V4(v4) => inner.udp_ports_v4.release(v4.port()),
                SocketAddr::V6(v6) => inner.udp_ports_v6.release(v6.port()),
            }
            inner.wake_listener_waiters();
            drop(guard);
            self.shared.notify.notify_one();
        }
    }
}

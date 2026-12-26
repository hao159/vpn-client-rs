//! Async TCP streams and listeners over the stack.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::{self, CongestionControl, State};
use smoltcp::time::Duration as SmolDuration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::config::NetStackConfig;
use crate::error::NetStackError;
use crate::liveness::Flow;
use crate::stack::{Inner, NetStack, Shared, now};

/// Listening sockets pooled per [`TcpListener`]; smoltcp has no listen backlog, so
/// each pending handshake occupies one pooled socket.
pub const LISTEN_BACKLOG: usize = 16;

/// Keep-alive interval for every socket.
const KEEP_ALIVE: SmolDuration = SmolDuration::from_secs(25);
/// How long the peer of a stream may stay silent. It must exceed smoltcp's 60 s maximum
/// retransmit/zero-window-probe back-off by a full interval, or a stream whose peer
/// stops reading for a long time is aborted although the peer still answers probes.
/// While the application holds the stream, [`crate::liveness`] applies it, not smoltcp.
pub(crate) const STREAM_TIMEOUT: SmolDuration = SmolDuration::from_secs(130);
/// Timeout of a pooled listening socket, so a half-open handshake frees its slot.
const HANDSHAKE_TIMEOUT: SmolDuration = SmolDuration::from_secs(10);
/// Lower bound of the retransmission timeout. smoltcp defaults to 1 s, so on a path
/// with a round trip of a few milliseconds every loss that fast retransmit cannot
/// repair stalls the stream for a full second. 200 ms is the Linux value and is not
/// below a Linux peer's delayed-ACK timer.
const MIN_RTO: SmolDuration = SmolDuration::from_millis(200);

/// Creates a socket with the configured buffers, Nagle disabled and keep-alive on.
fn new_socket(config: &NetStackConfig, timeout: Option<SmolDuration>) -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; config.tcp_rx_buffer]),
        tcp::SocketBuffer::new(vec![0; config.tcp_tx_buffer]),
    );
    socket.set_nagle_enabled(false);
    socket.set_min_rto(MIN_RTO);
    socket.set_keep_alive(Some(KEEP_ALIVE));
    socket.set_timeout(timeout);
    socket
}

/// The two ends of `socket`, which is connected or connecting to `remote`.
fn flow(socket: &tcp::Socket<'_>, remote: SocketAddr) -> Flow {
    let local = socket
        .local_endpoint()
        .expect("socket with a peer has a local endpoint");
    Flow {
        local: local.into(),
        // Without the scope and flow label of an IPv6 address: packets carry none.
        remote: SocketAddr::new(remote.ip(), remote.port()),
    }
}

/// Creates a pooled listening socket on `port`.
fn new_listen_socket(config: &NetStackConfig, port: u16) -> tcp::Socket<'static> {
    let mut socket = new_socket(config, Some(HANDSHAKE_TIMEOUT));
    socket
        .listen(port)
        .expect("fresh socket can listen on a non-zero port");
    socket
}

impl NetStack {
    /// Opens a TCP connection to `remote`, waiting at most the configured connect timeout.
    ///
    /// Dropping the returned future releases the half-open socket.
    pub async fn tcp_connect(&self, remote: SocketAddr) -> Result<TcpStream, NetStackError> {
        self.tcp_connect_inner(remote, false).await
    }

    /// Opens a short-lived TCP connection whose socket is aborted and removed immediately
    /// on drop (including if cancelled mid-handshake), with a best-effort reset to the peer.
    pub async fn tcp_connect_oneshot(
        &self,
        remote: SocketAddr,
    ) -> Result<TcpStream, NetStackError> {
        self.tcp_connect_inner(remote, true).await
    }

    async fn tcp_connect_inner(
        &self,
        remote: SocketAddr,
        abort_on_drop: bool,
    ) -> Result<TcpStream, NetStackError> {
        let stream = self.start_connect(remote, abort_on_drop)?;
        let config = &self.shared.config;
        let error = match tokio::time::timeout(
            config.connect_timeout,
            poll_fn(|cx| stream.poll_established(cx)),
        )
        .await
        {
            Ok(Ok(())) => return Ok(stream),
            Ok(Err(error)) => error,
            Err(_) => NetStackError::ConnectTimeout,
        };
        if !abort_on_drop {
            stream.socket_abort();
        }
        Err(error)
    }

    /// Admits a connecting socket to `remote` and wakes the stack task to send its SYN.
    pub(crate) fn start_connect(
        &self,
        remote: SocketAddr,
        abort_on_drop: bool,
    ) -> Result<TcpStream, NetStackError> {
        let shared = &self.shared;
        let config = &shared.config;
        if !config
            .addresses
            .iter()
            .any(|net| net.addr().is_ipv4() == remote.is_ipv4())
        {
            return Err(NetStackError::AddressFamily(remote));
        }

        let stream = {
            let mut guard = shared.lock();
            let inner = &mut *guard;
            if inner.admissions_closed() {
                return Err(NetStackError::Closed);
            }
            if inner.sockets.iter().count() >= config.max_sockets {
                return Err(NetStackError::TooManySockets(config.max_sockets));
            }
            let local_port = inner
                .ports
                .allocate_ephemeral()
                .ok_or(NetStackError::NoFreePorts)?;
            let mut socket = new_socket(config, None);
            socket.set_congestion_control(CongestionControl::Cubic);
            inner.reseed(now());
            if socket
                .connect(inner.iface.context(), remote, local_port)
                .is_err()
            {
                // Port 0 or an unspecified address: nothing can answer it.
                inner.ports.release(local_port);
                return Err(NetStackError::ConnectionReset);
            }
            let flow = flow(&socket, remote);
            let handle = inner.sockets.add(socket);
            inner.device.liveness.track(handle, flow, now());
            inner.local_ports.insert(handle, local_port);
            TcpStream {
                shared: Arc::clone(shared),
                handle,
                peer: remote,
                abort_on_drop,
            }
        };
        shared.notify.notify_one();
        Ok(stream)
    }

    /// Listens on `port` with a pool of [`LISTEN_BACKLOG`] listening sockets.
    pub async fn tcp_listen(&self, port: u16) -> Result<TcpListener, NetStackError> {
        if port == 0 {
            return Err(NetStackError::Config("listen port must be non-zero".into()));
        }
        let config = &self.shared.config;
        let mut guard = self.shared.lock();
        let inner = &mut *guard;
        if inner.admissions_closed() {
            return Err(NetStackError::Closed);
        }
        if inner.sockets.iter().count() + LISTEN_BACKLOG > config.max_sockets {
            return Err(NetStackError::TooManySockets(config.max_sockets));
        }
        let id = inner.next_listener_id;
        inner.next_listener_id = inner.next_listener_id.wrapping_add(1);
        let pool: Vec<SocketHandle> = (0..LISTEN_BACKLOG)
            .map(|_| inner.sockets.add(new_listen_socket(config, port)))
            .collect();
        inner.listeners.entry(port).or_default().extend(&pool);
        drop(guard);
        Ok(TcpListener {
            shared: Arc::clone(&self.shared),
            id,
            port,
            pool,
        })
    }
}

/// A TCP connection on a [`NetStack`].
pub struct TcpStream {
    shared: Arc<Shared>,
    handle: SocketHandle,
    /// Kept here because smoltcp clears the endpoint once the connection closes.
    peer: SocketAddr,
    /// When true, `Drop` aborts and removes the socket immediately instead of waiting for FIN.
    abort_on_drop: bool,
}

impl TcpStream {
    /// Remote address of the connection.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// Ready once the handshake left `SynSent`.
    fn poll_established(&self, cx: &mut Context<'_>) -> Poll<Result<(), NetStackError>> {
        let mut inner = self.shared.lock();
        if inner.closed {
            return Poll::Ready(Err(NetStackError::Closed));
        }
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        match socket.state() {
            State::SynSent => {
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
            State::Closed => Poll::Ready(Err(NetStackError::ConnectionReset)),
            // The peer may already have sent FIN.
            _ => Poll::Ready(Ok(())),
        }
    }

    fn socket_abort(&self) {
        let mut guard = self.shared.lock();
        if guard.closed {
            return;
        }
        guard.sockets.get_mut::<tcp::Socket>(self.handle).abort();
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = this.shared.lock();
        let inner = &mut *guard;
        if inner.closed {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        }
        let socket = inner.sockets.get_mut::<tcp::Socket>(this.handle);
        if socket.can_recv() {
            let n = socket
                .recv_slice(buf.initialize_unfilled())
                .map_err(io::Error::other)?;
            buf.advance(n);
            drop(guard);
            this.shared.notify.notify_one();
            return Poll::Ready(Ok(()));
        }
        if !socket.may_recv() {
            return Poll::Ready(match socket.state() {
                // Closed without a FIN from the peer: reset or timeout, even after our
                // own close (a half-closed stream must not report truncated data as EOF).
                State::Closed if !inner.peer_fin.contains(&this.handle) => {
                    Err(io::ErrorKind::ConnectionReset.into())
                }
                // CloseWait, LastAck, Closing, TimeWait (peer sent FIN), Closed after the
                // peer's FIN, and any other state: end of stream.
                _ => Ok(()),
            });
        }
        socket.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut guard = this.shared.lock();
        if guard.closed {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        }
        let socket = guard.sockets.get_mut::<tcp::Socket>(this.handle);
        if socket.can_send() {
            let n = socket.send_slice(data).map_err(io::Error::other)?;
            drop(guard);
            this.shared.notify.notify_one();
            return Poll::Ready(Ok(n));
        }
        if !socket.may_send() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        socket.register_send_waker(cx.waker());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = this.shared.lock();
        let inner = &mut *guard;
        if inner.closed {
            return Poll::Ready(Ok(()));
        }
        close_stream(inner, this.handle);
        drop(guard);
        this.shared.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let Ok(mut guard) = self.shared.inner.lock() else {
            return;
        };
        let inner = &mut *guard;
        if inner.closed {
            return;
        }
        if self.abort_on_drop {
            inner.abort_tcp_and_remove(self.handle);
            inner.shutdown_called.remove(&self.handle);
            inner.peer_fin.remove(&self.handle);
            if let Some(port) = inner.local_ports.remove(&self.handle) {
                inner.ports.release(port);
            }
            inner.wake_listener_waiters();
            drop(guard);
            self.shared.notify.notify_one();
            return;
        }
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        if socket.state() != State::Closed {
            // An orphan must not be kept alive by keep-alives, nor by a peer that probes a
            // receive window which nobody will open again: smoltcp's own timeout aborts it.
            socket.set_keep_alive(None);
            socket.set_timeout(Some(STREAM_TIMEOUT));
            inner.device.liveness.forget(self.handle);
            close_stream(inner, self.handle);
        }
        inner.closing.push(self.handle);
        drop(guard);
        self.shared.notify.notify_one();
    }
}

/// Closes the transmit half and records whether the peer had already sent FIN, which
/// `record_peer_fin` cannot observe once the socket leaves `CloseWait`/`LastAck`.
fn close_stream(inner: &mut Inner, handle: SocketHandle) {
    let socket = inner.sockets.get_mut::<tcp::Socket>(handle);
    if matches!(socket.state(), State::CloseWait | State::LastAck) {
        inner.peer_fin.insert(handle);
    }
    socket.close();
    inner.shutdown_called.insert(handle);
}

/// Accepts TCP connections on one port of a [`NetStack`].
pub struct TcpListener {
    shared: Arc<Shared>,
    id: u64,
    port: u16,
    /// Up to [`LISTEN_BACKLOG`] listening sockets; shrinks temporarily when `max_sockets` is full.
    pool: Vec<SocketHandle>,
}

/// Refills `pool` up to [`LISTEN_BACKLOG`] without exceeding `config.max_sockets`.
/// Returns `true` if at least one new listening socket was added.
fn replenish_listener_pool(
    inner: &mut Inner,
    config: &NetStackConfig,
    port: u16,
    pool: &mut Vec<SocketHandle>,
) -> bool {
    let mut added = false;
    while !inner.admissions_closed()
        && pool.len() < LISTEN_BACKLOG
        && inner.sockets.iter().count() < config.max_sockets
    {
        let replacement = inner.sockets.add(new_listen_socket(config, port));
        pool.push(replacement);
        inner.listeners.entry(port).or_default().push(replacement);
        added = true;
    }
    added
}

impl TcpListener {
    /// Waits for the next established connection. Returns [`NetStackError::Closed`] once
    /// the stack has shut down.
    pub async fn accept(&mut self) -> Result<(TcpStream, SocketAddr), NetStackError> {
        poll_fn(|cx| self.poll_accept(cx)).await
    }

    fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(TcpStream, SocketAddr), NetStackError>> {
        let mut guard = self.shared.lock();
        let inner = &mut *guard;
        if inner.closed || (inner.admissions_closed() && self.pool.is_empty()) {
            return Poll::Ready(Err(NetStackError::Closed));
        }
        let replenished =
            replenish_listener_pool(inner, &self.shared.config, self.port, &mut self.pool);
        let ready = self.pool.iter().position(|&handle| {
            matches!(
                inner.sockets.get::<tcp::Socket>(handle).state(),
                State::Established | State::CloseWait
            )
        });
        let Some(index) = ready else {
            for &handle in &self.pool {
                inner
                    .sockets
                    .get_mut::<tcp::Socket>(handle)
                    .register_recv_waker(cx.waker());
            }
            if self.pool.len() < LISTEN_BACKLOG {
                inner.listener_waiters.insert(self.id, cx.waker().clone());
            } else {
                inner.listener_waiters.remove(&self.id);
            }
            drop(guard);
            if replenished {
                self.shared.notify.notify_one();
            }
            return Poll::Pending;
        };

        let handle = self.pool.remove(index);
        if let Some(listening) = inner.listeners.get_mut(&self.port) {
            listening.retain(|&h| h != handle);
        }
        let socket = inner.sockets.get_mut::<tcp::Socket>(handle);
        // The handshake timeout only covers half-open connections.
        socket.set_timeout(None);
        let peer = SocketAddr::from(
            socket
                .remote_endpoint()
                .expect("synchronized socket has a remote endpoint"),
        );
        let flow = flow(socket, peer);
        inner.device.liveness.track(handle, flow, now());
        replenish_listener_pool(inner, &self.shared.config, self.port, &mut self.pool);
        if self.pool.len() == LISTEN_BACKLOG {
            inner.listener_waiters.remove(&self.id);
        }
        drop(guard);
        self.shared.notify.notify_one();
        let stream = TcpStream {
            shared: Arc::clone(&self.shared),
            handle,
            peer,
            abort_on_drop: false,
        };
        Poll::Ready(Ok((stream, peer)))
    }
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        let Ok(mut guard) = self.shared.inner.lock() else {
            return;
        };
        let inner = &mut *guard;
        inner.listener_waiters.remove(&self.id);
        if inner.closed {
            return;
        }
        for &handle in &self.pool {
            inner.sockets.get_mut::<tcp::Socket>(handle).abort();
            inner.closing.push(handle);
        }
        if let Some(listening) = inner.listeners.get_mut(&self.port) {
            listening.retain(|h| !self.pool.contains(h));
            if listening.is_empty() {
                inner.listeners.remove(&self.port);
            }
        }
        drop(guard);
        self.shared.notify.notify_one();
    }
}

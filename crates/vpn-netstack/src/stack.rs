//! Stack task: owns the smoltcp interface and drives it from the packet channel.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::task::Waker;
use std::time::Duration;

use bytes::Bytes;
use smoltcp::iface::{
    Config, Interface, PollIngressSingleResult, SocketHandle, SocketSet, SocketStorage,
};
use smoltcp::socket::{AnySocket, Socket, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use vpn_core::NetstackPackets;

use crate::config::NetStackConfig;
use crate::device::{ChannelDevice, DropCounters};
use crate::error::NetStackError;
use crate::ports::PortTable;
use crate::tcp::STREAM_TIMEOUT;

/// Inbound packets moved from the channel into the device per loop iteration. Tokio lets a
/// reader take about 128 datagrams in one turn, so a batch stays below that: a reader that
/// keeps up then finds room in its socket however long a burst is.
const INBOUND_BATCH: usize = 64;
/// Wake-up interval when smoltcp has no timer pending.
const IDLE_POLL: Duration = Duration::from_millis(250);
/// Lower bound of the wake-up interval.
pub(crate) const MIN_POLL: Duration = Duration::from_millis(1);

/// Process-wide monotonic origin for smoltcp timestamps.
static EPOCH: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);

/// Monotonic smoltcp timestamp. `smoltcp::time::Instant::now()` reads the wall clock,
/// which would fire TCP timers early or late when the system clock is adjusted.
pub(crate) fn now() -> Instant {
    Instant::from_micros(i64::try_from(EPOCH.elapsed().as_micros()).unwrap_or(i64::MAX))
}

/// State shared by the stack task, [`NetStack`] and its sockets.
pub(crate) struct Shared {
    pub(crate) inner: Mutex<Inner>,
    /// Wakes the stack task after socket operations that need a poll.
    pub(crate) notify: Notify,
    pub(crate) counters: Arc<DropCounters>,
    pub(crate) config: NetStackConfig,
}

impl Shared {
    /// Locks the stack state; never held across `.await`.
    ///
    /// A panic while the lock was held (inside smoltcp, on peer input) poisons it. The
    /// stack is then closed instead: sockets fail with [`NetStackError::Closed`] rather
    /// than panicking in the application's tasks or in disconnect.
    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|poisoned| {
            let mut guard = poisoned.into_inner();
            guard.close_after_failure();
            // Lets the stack task see `closed` and exit.
            self.notify.notify_one();
            guard
        })
    }
}

/// Closes the stack if its task unwinds, so waiting sockets wake with
/// [`NetStackError::Closed`] instead of waiting forever.
struct CloseOnUnwind<'a>(&'a Shared);

impl Drop for CloseOnUnwind<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.lock().close_after_failure();
        }
    }
}

/// A seed for smoltcp's generator from the OS RNG.
fn os_seed() -> u64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("OS RNG unavailable");
    u64::from_le_bytes(b)
}

/// Stack state guarded by [`Shared::inner`].
pub(crate) struct Inner {
    pub(crate) iface: Interface,
    /// Where [`Self::reseed`] takes its seeds from; fixed when an input must replay.
    seed: fn() -> u64,
    pub(crate) sockets: SocketSet<'static>,
    pub(crate) device: ChannelDevice,
    pub(crate) ports: PortTable,
    /// Sockets released by their owner; removed once `Closed` or `TimeWait`.
    pub(crate) closing: Vec<SocketHandle>,
    /// Sockets whose owner closed the transmit half.
    pub(crate) shutdown_called: HashSet<SocketHandle>,
    /// Sockets whose peer sent FIN (observed in `CloseWait`, `LastAck`, `Closing` or
    /// `TimeWait`); a later `Closed` is then an orderly end, not a reset.
    pub(crate) peer_fin: HashSet<SocketHandle>,
    /// Ephemeral port of each outbound socket; smoltcp forgets the endpoint once a socket closes.
    pub(crate) local_ports: HashMap<SocketHandle, u16>,
    /// Listening socket pools by port, re-armed when a pooled socket closes.
    pub(crate) listeners: HashMap<u16, Vec<SocketHandle>>,
    /// Family-scoped UDP port reservations, separate from TCP.
    pub(crate) udp_ports_v4: PortTable,
    pub(crate) udp_ports_v6: PortTable,
    /// Active UDP sockets and their concrete bound addresses.
    pub(crate) udp_sockets: HashMap<SocketHandle, SocketAddr>,
    /// Monotonic identifier generator for `TcpListener` instances.
    pub(crate) next_listener_id: u64,
    /// Wakers for `TcpListener`s whose pool is below `LISTEN_BACKLOG` due to the socket cap.
    pub(crate) listener_waiters: HashMap<u64, Waker>,
    /// Set synchronously on retirement/shutdown to prevent any new socket admissions.
    admissions_fenced: bool,
    /// The session cancellation token fences admission, not existing I/O or stack lifetime.
    admission_cancel: Option<CancellationToken>,
    /// Set when the stack task has exited.
    pub(crate) closed: bool,
}

impl Inner {
    /// Replaces the interface by an equal one with a new random seed.
    ///
    /// smoltcp draws initial sequence numbers from a generator that is not cryptographic:
    /// a peer that sees three of them can compute all later ones, and forge the answer of
    /// another host. So no seed serves two connections. The interface keeps nothing else:
    /// for IP packets it has no neighbors, and fragments are joined before it.
    pub(crate) fn reseed(&mut self, now: Instant) {
        let addresses: Vec<IpCidr> = self.iface.ip_addrs().to_vec();
        self.iface = interface(&addresses, &mut self.device, (self.seed)(), now);
    }

    /// Marks the stack closed, closes UDP sockets and aborts TCP sockets, waking every
    /// task that waits on one of them.
    fn close_sockets(&mut self) {
        self.closed = true;
        self.admissions_fenced = true;
        // Close and wake UDP sockets before final TCP RST polling so smoltcp-queued
        // UDP datagrams are discarded and pending send/recv tasks wake promptly.
        for (handle, addr) in self.udp_sockets.drain() {
            self.sockets.get_mut::<udp::Socket>(handle).close();
            self.sockets.remove(handle);
            match addr {
                SocketAddr::V4(v4) => self.udp_ports_v4.release(v4.port()),
                SocketAddr::V6(v6) => self.udp_ports_v6.release(v6.port()),
            }
        }
        self.wake_listener_waiters();
        for (_, socket) in self.sockets.iter_mut() {
            if let Some(socket) = tcp::Socket::downcast_mut(socket) {
                socket.abort();
            }
        }
    }

    /// Releases all socket and buffer storage; surviving stale handles check
    /// `closed` before looking up any handle.
    fn release_storage(&mut self) {
        self.sockets = SocketSet::new(Vec::new());
        self.closing.clear();
        self.shutdown_called.clear();
        self.peer_fin.clear();
        self.local_ports.clear();
        self.listeners.clear();
    }

    /// Closes the stack after a panic, without polling smoltcp again. Closing the
    /// device ends the engine's packet channel once the stack task exits, so the
    /// session learns that the tunnel is gone.
    fn close_after_failure(&mut self) {
        if !self.closed {
            self.close_sockets();
            self.device.close();
            self.release_storage();
        }
    }

    /// Checks the admission fence while the socket table is locked.
    pub(crate) fn admissions_closed(&self) -> bool {
        self.closed
            || self.admissions_fenced
            || self
                .admission_cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
    }

    /// Removes one TCP socket and gives its reset a best-effort egress pass in isolation.
    pub(crate) fn abort_tcp_and_remove(&mut self, handle: SocketHandle) {
        self.device.liveness.forget(handle);
        let Socket::Tcp(mut socket) = self.sockets.remove(handle) else {
            unreachable!("stream handle belongs to a TCP socket");
        };
        socket.abort();
        let mut storage = [SocketStorage::EMPTY];
        let mut isolated = SocketSet::new(&mut storage[..]);
        isolated.add(socket);
        self.iface
            .poll_egress(now(), &mut self.device, &mut isolated);
    }

    /// Wakes every `TcpListener` waiting for a socket slot or stack shutdown.
    pub(crate) fn wake_listener_waiters(&mut self) {
        for (_, waker) in self.listener_waiters.drain() {
            waker.wake();
        }
    }
}

/// One smoltcp TCP/IP stack running as a Tokio task over a packet channel.
pub struct NetStack {
    pub(crate) shared: Arc<Shared>,
    cancel: CancellationToken,
    task: AsyncMutex<Option<JoinHandle<()>>>,
}

impl NetStack {
    /// Validates `config` and starts the stack task over `packets`.
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime or when the OS RNG is unavailable.
    pub fn spawn(
        config: NetStackConfig,
        packets: NetstackPackets,
    ) -> Result<NetStack, NetStackError> {
        Self::spawn_inner(config, packets, None)
    }

    /// Starts a stack that also rejects new socket admissions when `cancel` is cancelled.
    ///
    /// This does not stop the stack or interrupt existing sockets. The owner must call
    /// [`Self::stop`] when ready to shut down the stack and perform best-effort TCP reset egress.
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime or when the OS RNG is unavailable.
    pub fn spawn_with_admission_cancel(
        config: NetStackConfig,
        packets: NetstackPackets,
        cancel: CancellationToken,
    ) -> Result<NetStack, NetStackError> {
        Self::spawn_inner(config, packets, Some(cancel))
    }

    fn spawn_inner(
        config: NetStackConfig,
        packets: NetstackPackets,
        admission_cancel: Option<CancellationToken>,
    ) -> Result<NetStack, NetStackError> {
        config.validate()?;
        let run_tx = packets.tx.clone();
        let shared = new_shared(config, packets.tx, admission_cancel, os_seed, now());
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run(Arc::clone(&shared), packets.rx, run_tx, cancel.clone()));
        Ok(NetStack {
            shared,
            cancel,
            task: AsyncMutex::new(Some(task)),
        })
    }

    /// A stack over `shared` without a task; the caller drives it with [`poll_step`].
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn without_task(shared: Arc<Shared>) -> NetStack {
        NetStack {
            shared,
            cancel: CancellationToken::new(),
            task: AsyncMutex::new(None),
        }
    }

    /// Packets dropped inside the netstack (outbound: channel full/closed; inbound:
    /// malformed or larger than MTU). Driver-side drops are reported separately by the
    /// protocol engine.
    pub fn dropped_outbound(&self) -> u64 {
        self.shared.counters.dropped_out.load(Ordering::Relaxed)
    }

    /// Packets dropped inside the netstack (outbound: channel full/closed; inbound:
    /// malformed or larger than MTU). Driver-side drops are reported separately by the
    /// protocol engine.
    pub fn dropped_inbound(&self) -> u64 {
        self.shared.counters.dropped_in.load(Ordering::Relaxed)
    }

    /// Synchronously fences all further TCP and UDP socket admissions on this stack.
    ///
    /// Cloned `Arc<NetStack>` handles that attempt to admit sockets after this call
    /// observe [`NetStackError::Closed`] under the stack's socket admission lock.
    pub fn fence_admissions(&self) {
        let mut guard = self.shared.lock();
        guard.admissions_fenced = true;
        guard.wake_listener_waiters();
    }

    /// Fences admissions, stops the stack task, and waits for final TCP RST polling and
    /// socket/buffer release to complete. Safe to call through a shared `Arc<NetStack>`.
    pub async fn stop(&self) {
        self.fence_admissions();
        self.cancel.cancel();
        let mut task = self.task.lock().await;
        // Await by reference so another caller can join if this waiter is cancelled.
        if let Some(handle) = task.as_mut() {
            let _ = handle.await;
            *task = None;
        }
    }

    /// Stops the stack task. TCP sockets are aborted and their RSTs are queued to the
    /// outbound channel if capacity is available; surviving handles report closure.
    pub async fn shutdown(self) {
        self.stop().await;
    }
}

impl Drop for NetStack {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// An interface with `addresses`, which [`NetStackConfig::validate`] accepted, and a default
/// route for each family.
fn interface(
    addresses: &[IpCidr],
    device: &mut ChannelDevice,
    random_seed: u64,
    now: Instant,
) -> Interface {
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = random_seed;
    let mut iface = Interface::new(config, device, now);
    iface.update_ip_addrs(|addrs| {
        addrs
            .extend_from_slice(addresses)
            .expect("validate limits the address count");
    });
    for net in addresses {
        // The own address as gateway is valid for Medium::Ip: every packet leaves
        // through the single channel.
        match net.address() {
            IpAddress::Ipv4(own_v4) => iface.routes_mut().add_default_ipv4_route(own_v4),
            IpAddress::Ipv6(own_v6) => iface.routes_mut().add_default_ipv6_route(own_v6),
        }
        .expect("route table has capacity");
    }
    iface
}

/// Builds the interface, routes and empty socket state of a stack whose outbound packets
/// go to `tx`. `config` must already be validated.
pub(crate) fn new_shared(
    config: NetStackConfig,
    tx: mpsc::Sender<Bytes>,
    admission_cancel: Option<CancellationToken>,
    seed: fn() -> u64,
    now: Instant,
) -> Arc<Shared> {
    let counters = Arc::new(DropCounters::default());
    let mut device = ChannelDevice::new(tx, usize::from(config.mtu), Arc::clone(&counters));

    let addresses: Vec<IpCidr> = config
        .addresses
        .iter()
        .map(|net| IpCidr::new(net.addr().into(), net.prefix_len()))
        .collect();
    let iface = interface(&addresses, &mut device, seed(), now);

    Arc::new(Shared {
        inner: Mutex::new(Inner {
            iface,
            seed,
            sockets: SocketSet::new(Vec::new()),
            device,
            ports: PortTable::default(),
            closing: Vec::new(),
            shutdown_called: HashSet::new(),
            peer_fin: HashSet::new(),
            local_ports: HashMap::new(),
            listeners: HashMap::new(),
            udp_ports_v4: PortTable::default(),
            udp_ports_v6: PortTable::default(),
            udp_sockets: HashMap::new(),
            next_listener_id: 1,
            listener_waiters: HashMap::new(),
            admissions_fenced: false,
            admission_cancel,
            closed: false,
        }),
        notify: Notify::new(),
        counters,
        config,
    })
}

/// Stack task loop: feed inbound packets, poll smoltcp, then sleep until the next
/// smoltcp deadline, an inbound packet, a socket notification, outbound capacity
/// (only while the channel is full) or cancellation.
async fn run(
    shared: Arc<Shared>,
    mut rx: mpsc::Receiver<Bytes>,
    tx: mpsc::Sender<Bytes>,
    cancel: CancellationToken,
) {
    let _close_on_unwind = CloseOnUnwind(&shared);
    loop {
        if cancel.is_cancelled() || rx.is_closed() || tx.is_closed() {
            break;
        }
        let mut more = true;
        let (delay, tx_blocked) = {
            let mut guard = shared.lock();
            if guard.closed {
                // Closed after a panic: the sockets and device are already shut.
                return;
            }
            let inner = &mut *guard;
            for _ in 0..INBOUND_BATCH {
                let Ok(packet) = rx.try_recv() else {
                    more = false;
                    break;
                };
                inner.device.push_inbound(packet, now());
            }
            // Closure is terminal even when the inbound channel still has buffered packets.
            if cancel.is_cancelled() || rx.is_closed() || tx.is_closed() {
                break;
            }
            let delay = poll_step(inner, now());
            (delay, inner.device.tx_blocked)
        };
        if more {
            // Lets the readers empty their sockets before the next batch fills them.
            tokio::task::yield_now().await;
        }
        let delay = delay
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(IDLE_POLL)
            .max(MIN_POLL);

        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = tx.closed() => break,
            // An Ok permit is dropped right away, returning the slot to the device.
            permit = tx.reserve(), if tx_blocked => {
                if permit.is_err() {
                    break;
                }
            }
            packet = rx.recv() => match packet {
                Some(packet) => {
                    if cancel.is_cancelled() || rx.is_closed() || tx.is_closed() {
                        break;
                    }
                    shared.lock().device.push_inbound(packet, now());
                }
                None => break,
            },
            () = shared.notify.notified() => {}
            () = tokio::time::sleep(delay), if !tx_blocked => {}
        }
    }

    {
        let mut guard = shared.lock();
        let inner = &mut *guard;
        inner.close_sockets();
        let Inner {
            iface,
            device,
            sockets,
            ..
        } = inner;
        iface.poll_egress(now(), device, sockets);
        device.close();
        inner.release_storage();
    }
    shared.notify.notify_waiters();
}

/// One stack iteration over the packets already queued in the device: polls smoltcp at
/// `now`, aborts streams whose peer has gone silent, then reaps released sockets and
/// re-arms listeners. Returns the delay until the next timer, if any.
pub(crate) fn poll_step(inner: &mut Inner, now: Instant) -> Option<smoltcp::time::Duration> {
    inner.device.tx_blocked = false;
    // Any packet may open a connection to a listening socket.
    while !inner.listeners.is_empty() {
        inner.reseed(now);
        let Inner {
            iface,
            device,
            sockets,
            ..
        } = &mut *inner;
        if let PollIngressSingleResult::None = iface.poll_ingress_single(now, device, sockets) {
            break;
        }
    }
    {
        let Inner {
            iface,
            device,
            sockets,
            ..
        } = &mut *inner;
        iface.poll(now, device, sockets);
        // The next poll, which an aborted socket asks for at once, sends its reset.
        for handle in device.liveness.overdue(now, STREAM_TIMEOUT) {
            sockets.get_mut::<tcp::Socket>(handle).abort();
        }
    }
    record_peer_fin(inner);
    reap_closing(inner);
    refill_listeners(inner);
    let timers = inner.iface.poll_delay(now, &inner.sockets);
    let liveness = inner.device.liveness.delay(now);
    timers.into_iter().chain(liveness).min()
}

/// Removes released sockets that reached `Closed` or `TimeWait` and frees their ports.
fn reap_closing(inner: &mut Inner) {
    let mut freed = false;
    {
        let Inner {
            sockets,
            ports,
            closing,
            shutdown_called,
            local_ports,
            peer_fin,
            device,
            ..
        } = inner;
        closing.retain(|&handle| {
            let state = sockets.get::<tcp::Socket>(handle).state();
            if !matches!(state, tcp::State::Closed | tcp::State::TimeWait) {
                return true;
            }
            sockets.remove(handle);
            shutdown_called.remove(&handle);
            peer_fin.remove(&handle);
            device.liveness.forget(handle);
            if let Some(port) = local_ports.remove(&handle) {
                ports.release(port);
            }
            freed = true;
            false
        });
    }
    if freed {
        inner.wake_listener_waiters();
    }
}

/// Records sockets that the owner closed and whose peer then sent FIN. Called after
/// every poll; `TimeWait` lasts long enough that no transition is missed.
fn record_peer_fin(inner: &mut Inner) {
    let Inner {
        sockets,
        shutdown_called,
        peer_fin,
        ..
    } = inner;
    for &handle in shutdown_called.iter() {
        if matches!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Closing | tcp::State::TimeWait
        ) {
            peer_fin.insert(handle);
        }
    }
}

/// Re-arms pooled listening sockets that closed (half-open timeout or reset) in place,
/// so the handles held by each `TcpListener` stay valid.
fn refill_listeners(inner: &mut Inner) {
    let Inner {
        listeners, sockets, ..
    } = inner;
    for (port, pool) in listeners.iter() {
        for &handle in pool {
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            if socket.state() == tcp::State::Closed {
                socket.listen(*port).expect("closed socket can listen");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::time::Duration;

    use vpn_core::{TunnelConfig, packet_channel};

    use super::*;

    /// smoltcp's generator tells its later numbers to whoever sees three of them. With one
    /// fixed seed for all, equal numbers show that every connection starts from a seed of
    /// its own, those that arrive in one batch too.
    #[test]
    fn no_two_connections_share_a_seed() {
        use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, TcpSeqNumber};

        let own = std::net::Ipv4Addr::new(10, 0, 0, 2);
        let peer = std::net::Ipv4Addr::new(10, 0, 0, 1);
        let syn = |port: u16| {
            let mut out = vec![0u8; 40];
            let mut ip = Ipv4Packet::new_unchecked(&mut out[..]);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(40);
            ip.set_hop_limit(64);
            ip.set_next_header(IpProtocol::Tcp);
            ip.set_src_addr(peer);
            ip.set_dst_addr(own);
            ip.fill_checksum();
            let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
            tcp.set_src_port(port);
            tcp.set_dst_port(80);
            tcp.set_seq_number(TcpSeqNumber(1));
            tcp.set_header_len(20);
            tcp.set_syn(true);
            tcp.set_window_len(1000);
            tcp.fill_checksum(&peer.into(), &own.into());
            Bytes::from(out)
        };
        let numbers = |seed: fn() -> u64| {
            let config = NetStackConfig::from_tunnel(&TunnelConfig {
                addresses: vec!["10.0.0.2/24".parse().unwrap()],
                dns: Vec::new(),
                mtu: 1400,
                routes: Vec::new(),
            });
            let (packets, mut engine) = packet_channel(64);
            let stack = NetStack::without_task(new_shared(config, packets.tx, None, seed, now()));
            let listen = std::pin::pin!(stack.tcp_listen(80));
            let mut context = std::task::Context::from_waker(Waker::noop());
            let std::task::Poll::Ready(Ok(_listener)) = listen.poll(&mut context) else {
                panic!("a fresh stack can listen");
            };
            let _streams = [1, 2, 3].map(|port| {
                let remote = SocketAddr::from((peer, port));
                stack.start_connect(remote, false).unwrap()
            });
            let mut inner = stack.shared.lock();
            for port in [4, 5, 6] {
                inner.device.push_inbound(syn(port), now());
            }
            poll_step(&mut inner, now());
            let sent: Vec<i32> = std::iter::from_fn(|| engine.from_netstack.try_recv().ok())
                .map(|packet| {
                    let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
                    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                    assert!(tcp.syn());
                    tcp.seq_number().0
                })
                .collect();
            assert_eq!(sent.len(), 6);
            sent
        };
        let fixed = numbers(|| 7);
        assert!(fixed.iter().all(|n| *n == fixed[0]), "{fixed:?}");
        let random: HashSet<i32> = numbers(os_seed).into_iter().collect();
        assert_eq!(random.len(), 6);
    }

    #[tokio::test]
    async fn a_panic_under_the_stack_lock_closes_sockets_instead_of_spreading() {
        let config = NetStackConfig::from_tunnel(&TunnelConfig {
            addresses: vec!["10.0.0.2/32".parse().unwrap()],
            dns: Vec::new(),
            mtu: 1400,
            routes: Vec::new(),
        });
        let (packets, mut engine) = packet_channel(64);
        let stack = NetStack::spawn(config, packets).unwrap();
        let socket = Arc::new(stack.udp_bind("10.0.0.2:5000".parse().unwrap()).unwrap());
        let reader = tokio::spawn({
            let socket = Arc::clone(&socket);
            async move { socket.recv_from(&mut [0u8; 64]).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!reader.is_finished());

        // As a smoltcp panic on peer input would, while the stack task polls.
        let shared = Arc::clone(&stack.shared);
        let poisoner = std::thread::spawn(move || {
            let _guard = shared.inner.lock().unwrap();
            panic!("simulated panic inside the stack lock");
        });
        assert!(poisoner.join().is_err());
        assert!(stack.shared.inner.is_poisoned());

        let sent = socket.send_to(b"x", "10.0.0.1:53".parse().unwrap()).await;
        assert!(matches!(sent, Err(NetStackError::Closed)), "{sent:?}");
        let received = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("the waiting reader woke")
            .unwrap();
        assert!(
            matches!(received, Err(NetStackError::Closed)),
            "{received:?}"
        );
        assert!(matches!(
            stack.udp_bind("10.0.0.2:5001".parse().unwrap()),
            Err(NetStackError::Closed)
        ));
        // The engine's packet channel ends, so the session learns the tunnel is gone.
        let ended = tokio::time::timeout(Duration::from_secs(5), engine.from_netstack.recv())
            .await
            .expect("the packet channel closed");
        assert!(ended.is_none());
        stack.stop().await;
    }
}

//! Stack task: owns the smoltcp interface and drives it from the packet channel.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::Duration;

use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{AnySocket, tcp};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpCidr};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use vpn_core::NetstackPackets;

use crate::config::NetStackConfig;
use crate::device::{ChannelDevice, DropCounters};
use crate::error::NetStackError;
use crate::ports::PortAllocator;

/// Inbound packets moved from the channel into the device per loop iteration.
const INBOUND_BATCH: usize = 256;
/// Wake-up interval when smoltcp has no timer pending.
const IDLE_POLL: Duration = Duration::from_millis(250);
/// Lower bound of the wake-up interval.
const MIN_POLL: Duration = Duration::from_millis(1);

/// Process-wide monotonic origin for smoltcp timestamps.
static EPOCH: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);

/// Monotonic smoltcp timestamp. `smoltcp::time::Instant::now()` reads the wall clock,
/// which would fire TCP timers early or late when the system clock is adjusted.
fn now() -> Instant {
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
    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("netstack state lock poisoned")
    }
}

/// Stack state guarded by [`Shared::inner`].
pub(crate) struct Inner {
    pub(crate) iface: Interface,
    pub(crate) sockets: SocketSet<'static>,
    pub(crate) device: ChannelDevice,
    pub(crate) ports: PortAllocator,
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
    /// Set when the stack task has exited.
    pub(crate) closed: bool,
}

/// One smoltcp TCP/IP stack running as a Tokio task over a packet channel.
pub struct NetStack {
    pub(crate) shared: Arc<Shared>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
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
        config.validate()?;
        let counters = Arc::new(DropCounters::default());
        let run_tx = packets.tx.clone();
        let mut device =
            ChannelDevice::new(packets.tx, usize::from(config.mtu), Arc::clone(&counters));

        let mut iface_config = Config::new(HardwareAddress::Ip);
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).expect("OS RNG unavailable");
        iface_config.random_seed = u64::from_le_bytes(b);
        let mut iface = Interface::new(iface_config, &mut device, now());
        iface.update_ip_addrs(|addrs| {
            for net in &config.addresses {
                addrs
                    .push(IpCidr::new(net.addr().into(), net.prefix_len()))
                    .expect("validate limits the address count");
            }
        });
        for net in &config.addresses {
            // The own address as gateway is valid for Medium::Ip: every packet leaves
            // through the single channel.
            match net.addr() {
                IpAddr::V4(own_v4) => {
                    iface
                        .routes_mut()
                        .add_default_ipv4_route(own_v4)
                        .expect("route table has capacity");
                }
                IpAddr::V6(own_v6) => {
                    iface
                        .routes_mut()
                        .add_default_ipv6_route(own_v6)
                        .expect("route table has capacity");
                }
            }
        }

        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner {
                iface,
                sockets: SocketSet::new(Vec::new()),
                device,
                ports: PortAllocator::new(),
                closing: Vec::new(),
                shutdown_called: HashSet::new(),
                peer_fin: HashSet::new(),
                local_ports: HashMap::new(),
                listeners: HashMap::new(),
                closed: false,
            }),
            notify: Notify::new(),
            counters,
            config,
        });
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run(Arc::clone(&shared), packets.rx, run_tx, cancel.clone()));
        Ok(NetStack {
            shared,
            cancel,
            task: Some(task),
        })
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

    /// Stops the stack task. Every socket is aborted and the resulting RSTs are queued
    /// to the outbound channel before this returns; open streams and listeners then
    /// report the stack as closed.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for NetStack {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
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
    loop {
        let (delay, tx_blocked) = {
            let mut guard = shared.lock();
            let inner = &mut *guard;
            for _ in 0..INBOUND_BATCH {
                match rx.try_recv() {
                    Ok(packet) => inner.device.push_inbound(packet),
                    Err(_) => break,
                }
            }
            inner.device.tx_blocked = false;
            let now = now();
            {
                let Inner {
                    iface,
                    device,
                    sockets,
                    ..
                } = &mut *inner;
                iface.poll(now, device, sockets);
            }
            record_peer_fin(inner);
            reap_closing(inner);
            refill_listeners(inner);
            let delay = inner.iface.poll_delay(now, &inner.sockets);
            (delay, inner.device.tx_blocked)
        };
        let delay = delay
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(IDLE_POLL)
            .max(MIN_POLL);

        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            // An Ok permit is dropped right away, returning the slot to the device.
            permit = tx.reserve(), if tx_blocked => {
                if permit.is_err() {
                    break;
                }
            }
            packet = rx.recv() => match packet {
                Some(packet) => {
                    shared.lock().device.push_inbound(packet);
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
        inner.closed = true;
        for (_, socket) in inner.sockets.iter_mut() {
            if let Some(socket) = tcp::Socket::downcast_mut(socket) {
                socket.abort();
            }
        }
        let Inner {
            iface,
            device,
            sockets,
            ..
        } = inner;
        iface.poll(now(), device, sockets);
    }
    shared.notify.notify_waiters();
}

/// Removes released sockets that reached `Closed` or `TimeWait` and frees their ports.
fn reap_closing(inner: &mut Inner) {
    let Inner {
        sockets,
        ports,
        closing,
        shutdown_called,
        local_ports,
        peer_fin,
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
        if let Some(port) = local_ports.remove(&handle) {
            ports.release(port);
        }
        false
    });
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

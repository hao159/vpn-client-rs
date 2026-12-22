//! The scripted gateway as an L2TP/IPsec peer on loopback: it confirms a transport-mode
//! child, opens each ESP packet as transport-mode UDP and hands the L2TP payload to the
//! test's LNS for the current IKE SA, and seals the LNS's payloads back to the client.
//!
//! A transport child never accepts loopback endpoints, so [`serve_l2tp`] lists its own
//! address, and only for a listed gateway the handshake offers the transport review's
//! fixed selectors in place of the loopback addresses. NAT detection, the IKE exchange and
//! ESP-in-UDP still run on the real loopback sockets.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::mpsc;
use vpn_core::{EnginePackets, NetstackPackets, packet_channel};
use vpn_l2tp::EspTransport as _;

use super::transport_review::{GW, LOCAL, Reply};
use super::*;
use crate::esp::l2tp::responder;
use crate::esp::transport::Transport;

/// The gateways [`serve_l2tp`] runs; only these get the fixed transport selectors.
static LISTED: Mutex<Vec<SocketAddr>> = Mutex::new(Vec::new());

/// The transport selector addresses for `gateway`, (ours, the gateway's), when it is a
/// listed scripted gateway; `None` for every other gateway.
pub(crate) fn transport_selectors(gateway: SocketAddr) -> Option<(Ipv4Addr, Ipv4Addr)> {
    lock_listed()
        .contains(&gateway)
        .then_some((*LOCAL.ip(), *GW.ip()))
}

/// A gateway's entry in [`LISTED`], removed when the peer serving it is dropped: when
/// the gateway task ends, panics or is dropped with a failing test's runtime.
struct Listing(SocketAddr);

impl Listing {
    fn new(gateway: SocketAddr) -> Self {
        lock_listed().push(gateway);
        Self(gateway)
    }
}

impl Drop for Listing {
    fn drop(&mut self) {
        lock_listed().retain(|a| *a != self.0);
    }
}

/// [`LISTED`], usable after a test that held it panicked.
fn lock_listed() -> std::sync::MutexGuard<'static, Vec<SocketAddr>> {
    LISTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Our L2TP port in the fixed selectors.
pub(crate) const LOCAL_PORT: u16 = LOCAL.port();

/// What the gateway's NAT detection shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Path {
    /// The loopback addresses it sees.
    Direct,
    /// Translators on both sides; it narrows the child to the addresses it sees.
    Translated,
    /// Nothing: it does not detect NAT.
    Undetected,
}

/// A gateway that confirms the transport child over `path`.
pub(crate) fn behaviour(path: Path) -> Behaviour {
    let elsewhere: SocketAddr = "198.51.100.7:4500".parse().unwrap();
    Behaviour {
        transport: Some(match path {
            Path::Translated => Reply::Translated,
            _ => Reply::Confirm,
        }),
        natd: (path == Path::Translated).then_some((elsewhere, elsewhere)),
        natd_untranslated: path == Path::Direct,
        ..Behaviour::default()
    }
}

/// The test's side of a running L2TP peer.
pub(crate) struct L2tpPeer {
    /// The LNS end of each new IKE SA's call: payloads from and to the client.
    pub(crate) calls: mpsc::UnboundedReceiver<EnginePackets>,
    /// While set, the gateway drops every datagram but a new IKE_SA_INIT, which clears it.
    pub(crate) blackhole: Arc<AtomicBool>,
}

/// The call of the current IKE SA.
struct Call {
    transport: Transport,
    lns: NetstackPackets,
}

struct Peer {
    /// Lists the gateway for as long as this peer serves it.
    _listing: Listing,
    call: Option<Call>,
    calls: mpsc::UnboundedSender<EnginePackets>,
    blackhole: Arc<AtomicBool>,
}

impl DataPeer for Peer {
    fn after_ike(&mut self, gw: &mut Gateway) {
        // A new transport child: its call replaces the last one, whose LNS sees its
        // channel close.
        if let Some(esp) = gw.esp.take() {
            let (lns, call) = packet_channel(256);
            self.call = Some(Call {
                transport: responder(esp),
                lns,
            });
            let _ = self.calls.send(call);
        }
    }

    fn drops(&mut self, ike_sa_init: bool) -> bool {
        if ike_sa_init {
            self.blackhole.store(false, Ordering::SeqCst);
        }
        self.blackhole.load(Ordering::SeqCst)
    }

    fn on_datagram(&mut self, _gw: &mut Gateway, datagram: &[u8]) -> Option<Vec<u8>> {
        let call = self.call.as_mut()?;
        if let Some(l2tp) = call.transport.open_translated(datagram) {
            // An LNS that is gone or behind drops the payload, as a lossy path would.
            let _ = call.lns.tx.try_send(l2tp.into());
        }
        None
    }

    async fn outbound(&mut self) -> Vec<u8> {
        loop {
            let Some(call) = self.call.as_mut() else {
                return std::future::pending().await;
            };
            match call.lns.rx.recv().await {
                Some(l2tp) => match call.transport.seal(&l2tp) {
                    Ok(packet) => return packet,
                    Err(e) => panic!("the scripted LNS sent what ESP cannot carry: {e:?}"),
                },
                // The LNS finished; nothing more to send for this call.
                None => self.call = None,
            }
        }
    }
}

/// Runs `gw` on loopback as an L2TP/IPsec peer, listed for the fixed selectors until the
/// gateway task ends or is dropped; see [`serve`].
pub(crate) async fn serve_l2tp(
    gw: Gateway,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<Gateway>,
    tokio::sync::oneshot::Sender<()>,
    L2tpPeer,
) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (tx, calls) = mpsc::unbounded_channel();
    let blackhole = Arc::new(AtomicBool::new(false));
    let peer = Peer {
        _listing: Listing::new(addr),
        call: None,
        calls: tx,
        blackhole: Arc::clone(&blackhole),
    };
    let (addr, task, stop) = serve_with(gw, socket, peer);
    (addr, task, stop, L2tpPeer { calls, blackhole })
}

#[tokio::test]
async fn a_gateway_is_listed_only_while_its_task_lives() {
    let ca = TestCa::new("listing");
    for finish in [true, false] {
        let (addr, task, stop, _peer) =
            serve_l2tp(Gateway::new(behaviour(Path::Direct), &ca)).await;
        assert!(transport_selectors(addr).is_some());
        if finish {
            stop.send(()).unwrap();
            task.await.unwrap();
        } else {
            // As when a failing test's runtime drops the gateway task.
            task.abort();
            assert!(task.await.is_err_and(|e| e.is_cancelled()));
        }
        assert_eq!(transport_selectors(addr), None, "finished: {finish}");
    }
}

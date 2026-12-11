//! Keeps a paused test clock still while a datagram between the client and a scripted
//! gateway is crossing loopback.
//!
//! The unit tests run the client against a scripted gateway over real loopback UDP with
//! tokio's clock paused. The clock jumps to the next timer as soon as every task waits, and
//! a task waiting on a socket read counts as waiting even while a datagram for it has been
//! sent but not yet delivered (macOS delivers loopback datagrams asynchronously). Such a
//! jump fires the client's own timers, so a slow runner could see a retransmission, an
//! expired first-AUTH wait, or a handshake restart that no real exchange caused.
//!
//! A [`Link`] counts the datagrams each side has sent and read. Every send starts a
//! blocking task, which inhibits auto-advance, that ends once the other side has read
//! that many datagrams. Virtual time therefore moves only while nothing is in flight, and
//! every virtual-time assertion keeps its meaning. A datagram that is never read (one to a
//! socket that has closed) holds the clock for [`MAX_FLIGHT`] of real time and is then
//! written off.
//!
//! The scripted gateway reports its own sends and reads to the [`Link`] it installs; the
//! client's [`Exchanger`](crate::exchange::Exchanger) reports through [`client_sent`] and
//! [`client_read`], which find the link of the current thread: a paused-clock test runs on
//! a current-thread runtime, so the client and the gateway share the test's thread.

use std::cell::RefCell;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// Longest real time one datagram may hold the clock; well beyond any loopback delivery.
const MAX_FLIGHT: Duration = Duration::from_millis(250);

thread_local! {
    static CURRENT: RefCell<Option<Link>> = const { RefCell::new(None) };
}

/// Datagrams sent and read in one direction.
#[derive(Default)]
struct Direction {
    sent: u64,
    read: u64,
}

#[derive(Default)]
struct State {
    to_gateway: Direction,
    to_client: Direction,
    closed: bool,
}

#[derive(Clone, Copy)]
enum Way {
    ToGateway,
    ToClient,
}

impl State {
    fn direction(&mut self, way: Way) -> &mut Direction {
        match way {
            Way::ToGateway => &mut self.to_gateway,
            Way::ToClient => &mut self.to_client,
        }
    }
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    landed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The in-flight datagrams between the client and the scripted gateway of one test.
#[derive(Clone)]
pub(crate) struct Link(Arc<Shared>);

impl Link {
    /// A new link that the client side of the current thread reports to.
    pub(crate) fn install() -> Self {
        let link = Self(Arc::default());
        CURRENT.with(|c| *c.borrow_mut() = Some(link.clone()));
        link
    }

    /// The gateway sent a datagram to the client.
    pub(crate) fn gateway_sent(&self) {
        self.sent(Way::ToClient);
    }

    /// The gateway read a datagram.
    pub(crate) fn gateway_read(&self) {
        self.read(Way::ToGateway);
    }

    /// Releases the clock for good and detaches the link from the current thread.
    pub(crate) fn close(&self) {
        self.0.lock().closed = true;
        self.0.landed.notify_all();
        CURRENT.with(|c| {
            let mut c = c.borrow_mut();
            if c.as_ref().is_some_and(|l| Arc::ptr_eq(&l.0, &self.0)) {
                *c = None;
            }
        });
    }

    fn sent(&self, way: Way) {
        // Outside a runtime there is no clock to hold.
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let seq = {
            let mut state = self.0.lock();
            if state.closed {
                return;
            }
            let d = state.direction(way);
            d.sent += 1;
            d.sent
        };
        let shared = Arc::clone(&self.0);
        // The blocking task keeps the paused clock from advancing until it ends; its
        // handle is not needed.
        drop(rt.spawn_blocking(move || {
            let state = shared.lock();
            let (mut state, wait) = shared
                .landed
                .wait_timeout_while(state, MAX_FLIGHT, |s| {
                    !s.closed && s.direction(way).read < seq
                })
                .unwrap_or_else(PoisonError::into_inner);
            if wait.timed_out() {
                // Lost: count it as read so later datagrams are not held for it.
                let d = state.direction(way);
                d.read = d.read.max(seq);
            }
        }));
    }

    fn read(&self, way: Way) {
        self.0.lock().direction(way).read += 1;
        self.0.landed.notify_all();
    }
}

fn current() -> Option<Link> {
    CURRENT.with(|c| c.borrow().clone())
}

/// The client's send `result`, reported to the current thread's link if there is one.
pub(crate) fn client_sent<T>(result: &io::Result<T>) {
    if result.is_ok()
        && let Some(link) = current()
    {
        link.sent(Way::ToGateway);
    }
}

/// The client's read `result`, reported to the current thread's link if there is one.
pub(crate) fn client_read<T>(result: &io::Result<T>) {
    if result.is_ok()
        && let Some(link) = current()
    {
        link.read(Way::ToClient);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether the paused clock advanced by `by` within a real-time `window`.
    async fn advanced_within(by: Duration, window: Duration) -> bool {
        let start = tokio::time::Instant::now();
        // A plain thread, not a blocking task, so the window itself does not hold the
        // clock.
        let (tx, window_over) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            std::thread::sleep(window);
            let _ = tx.send(());
        });
        tokio::select! {
            () = tokio::time::sleep(by) => {}
            _ = window_over => {}
        }
        tokio::time::Instant::now() - start >= by
    }

    #[tokio::test(start_paused = true)]
    async fn an_unread_datagram_holds_the_clock_until_it_is_read() {
        let link = Link::install();
        client_sent(&Ok(()));
        assert!(
            !advanced_within(Duration::from_secs(1), Duration::from_millis(50)).await,
            "the clock moved while a datagram was in flight"
        );
        link.gateway_read();
        assert!(advanced_within(Duration::from_secs(1), MAX_FLIGHT).await);
        link.close();
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_datagram_is_written_off_after_the_limit() {
        let link = Link::install();
        link.gateway_sent();
        // Held for at most `MAX_FLIGHT`, then the clock moves again.
        assert!(advanced_within(Duration::from_secs(1), MAX_FLIGHT * 4).await);
        // Written off: the next datagram is held only until it is read itself.
        link.gateway_sent();
        client_read(&Ok(()));
        assert!(advanced_within(Duration::from_secs(1), MAX_FLIGHT / 2).await);
        link.close();
    }

    #[tokio::test(start_paused = true)]
    async fn failed_io_and_a_closed_link_hold_nothing() {
        let link = Link::install();
        client_sent::<()>(&Err(io::ErrorKind::WouldBlock.into()));
        assert!(advanced_within(Duration::from_secs(1), MAX_FLIGHT / 2).await);
        link.close();
        assert!(current().is_none());
        client_sent(&Ok(()));
        link.gateway_sent();
        assert!(advanced_within(Duration::from_secs(1), MAX_FLIGHT / 2).await);
    }
}

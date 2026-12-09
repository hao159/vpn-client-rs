//! A connect deadline that interactive waits pause.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::error::{Result, VpnError};

#[derive(Debug)]
struct State {
    /// The deadline as of the last resume, before any margin.
    deadline: Instant,
    /// Start of the open interactive wait, if any.
    paused_since: Option<Instant>,
    /// Number of nested interactive waits that are open.
    depth: u32,
    /// Interactive time already spent in this attempt.
    interactive_used: Duration,
}

impl State {
    fn current(&self, now: Instant) -> Instant {
        match self.paused_since {
            Some(since) => self.deadline + now.saturating_duration_since(since),
            None => self.deadline,
        }
    }
}

#[derive(Debug)]
struct Shared {
    state: watch::Sender<State>,
    timeout: Duration,
    interactive_timeout: Duration,
}

/// The deadline of one connect attempt, shared by the session and the engine.
///
/// Time spent inside [`interactive`](Self::interactive), waiting on the user, does not
/// count: the deadline moves by that much when the wait ends. Engines read the deadline
/// through this handle on every wait, never once at the start, so a pause also moves
/// the deadlines they derive from it. Cloning is cheap; every clone sees the same
/// deadline.
#[derive(Debug, Clone)]
pub struct ConnectDeadline {
    shared: Arc<Shared>,
    margin: Duration,
}

impl ConnectDeadline {
    /// A deadline `timeout` from now. Interactive waits may pause it for at most
    /// `interactive_timeout` in total.
    pub fn new(timeout: Duration, interactive_timeout: Duration) -> Self {
        let (state, _) = watch::channel(State {
            deadline: Instant::now() + timeout,
            paused_since: None,
            depth: 0,
            interactive_used: Duration::ZERO,
        });
        Self {
            shared: Arc::new(Shared {
                state,
                timeout,
                interactive_timeout,
            }),
            margin: Duration::ZERO,
        }
    }

    /// A view of the same deadline that ends `margin` earlier, so an engine can fail with
    /// its own error before the session's limit. Margins add up.
    pub fn with_margin(&self, margin: Duration) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            margin: self.margin.saturating_add(margin),
        }
    }

    /// The configured time limit, without pauses or margins; for error messages.
    pub fn timeout(&self) -> Duration {
        self.shared.timeout
    }

    /// The current deadline. While an interactive wait is open, it moves with the clock.
    pub fn instant(&self) -> Instant {
        let now = Instant::now();
        let deadline = self.shared.state.borrow().current(now);
        deadline.checked_sub(self.margin).unwrap_or(now)
    }

    /// True while an interactive wait is open.
    pub fn is_paused(&self) -> bool {
        self.shared.state.borrow().paused_since.is_some()
    }

    /// True once the deadline has passed (never while paused).
    pub fn has_passed(&self) -> bool {
        !self.is_paused() && Instant::now() >= self.instant()
    }

    /// Completes once the deadline passes. It re-arms when the deadline moves and does not
    /// complete while an interactive wait is open.
    pub async fn sleep_until(&self) {
        let mut rx = self.shared.state.subscribe();
        loop {
            let paused = rx.borrow_and_update().paused_since.is_some();
            if paused {
                // The sender lives in `self.shared`, so `changed` cannot fail here.
                let _ = rx.changed().await;
                continue;
            }
            tokio::select! {
                _ = tokio::time::sleep_until(self.instant()) => {
                    if self.has_passed() {
                        return;
                    }
                }
                _ = rx.changed() => {}
            }
        }
    }

    /// Moves the deadline `by` later; for a wait the protocol must allow beyond the
    /// normal limit, such as an out-of-band push approval. Unlike an interactive wait,
    /// this is not bounded by the interactive budget.
    pub fn extend(&self, by: Duration) {
        self.shared.state.send_modify(|s| s.deadline += by);
    }

    /// Runs `fut` with the deadline paused. Fails with [`VpnError::Timeout`] when this
    /// attempt's interactive budget runs out first. Dropping the returned future resumes
    /// the deadline.
    pub async fn interactive<F: Future>(&self, fut: F) -> Result<F::Output> {
        let remaining = {
            let s = self.shared.state.borrow();
            let open = s
                .paused_since
                .map_or(Duration::ZERO, |since| since.elapsed());
            self.shared
                .interactive_timeout
                .saturating_sub(s.interactive_used + open)
        };
        let _pause = Pause::start(&self.shared.state);
        tokio::time::timeout(remaining, fut)
            .await
            .map_err(|_| VpnError::Timeout {
                operation: "interactive authentication",
                after: self.shared.interactive_timeout,
            })
    }
}

/// An open interactive wait; resumes the deadline when dropped.
struct Pause<'a> {
    state: &'a watch::Sender<State>,
}

impl<'a> Pause<'a> {
    fn start(state: &'a watch::Sender<State>) -> Self {
        state.send_modify(|s| {
            if s.depth == 0 {
                s.paused_since = Some(Instant::now());
            }
            s.depth += 1;
        });
        Self { state }
    }
}

impl Drop for Pause<'_> {
    fn drop(&mut self) {
        self.state.send_modify(|s| {
            s.depth -= 1;
            if s.depth == 0
                && let Some(since) = s.paused_since.take()
            {
                let paused = since.elapsed();
                s.deadline += paused;
                s.interactive_used += paused;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: fn(u64) -> Duration = Duration::from_secs;

    #[tokio::test(start_paused = true)]
    async fn passes_after_the_timeout_and_honours_margins() {
        let start = Instant::now();
        let d = ConnectDeadline::new(S(15), S(300));
        let early = d.with_margin(S(1));
        assert_eq!(early.instant(), start + S(14));
        early.sleep_until().await;
        assert_eq!(Instant::now(), start + S(14));
        assert!(!d.has_passed());
        d.sleep_until().await;
        assert_eq!(Instant::now(), start + S(15));
        assert!(d.has_passed());
    }

    #[tokio::test(start_paused = true)]
    async fn an_interactive_wait_moves_the_deadline() {
        let start = Instant::now();
        let d = ConnectDeadline::new(S(15), S(300));
        let sleeper = tokio::spawn({
            let d = d.clone();
            async move {
                d.sleep_until().await;
                Instant::now()
            }
        });
        tokio::time::sleep(S(5)).await;
        let got = d.interactive(async {
            assert!(d.is_paused());
            tokio::time::sleep(S(60)).await;
            7
        });
        assert_eq!(got.await.unwrap(), 7);
        assert!(!d.is_paused());
        assert_eq!(d.instant(), start + S(75));
        assert_eq!(sleeper.await.unwrap(), start + S(75));
    }

    #[tokio::test(start_paused = true)]
    async fn the_interactive_budget_is_shared_by_every_wait_of_the_attempt() {
        let d = ConnectDeadline::new(S(15), S(100));
        d.interactive(tokio::time::sleep(S(70))).await.unwrap();
        let start = Instant::now();
        let r = d.interactive(tokio::time::sleep(S(60))).await;
        assert!(matches!(r, Err(VpnError::Timeout { .. })), "{r:?}");
        assert_eq!(Instant::now() - start, S(30));
        assert!(!d.is_paused(), "a timed-out wait resumes the deadline");
    }

    #[tokio::test(start_paused = true)]
    async fn nested_waits_count_once_and_a_dropped_wait_resumes() {
        let start = Instant::now();
        let d = ConnectDeadline::new(S(10), S(300));
        d.interactive(async {
            tokio::time::sleep(S(5)).await;
            d.interactive(tokio::time::sleep(S(5))).await.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(d.instant(), start + S(20));
        let dropped = tokio::time::timeout(S(3), d.interactive(std::future::pending::<()>()));
        assert!(dropped.await.is_err());
        assert!(!d.is_paused());
        assert_eq!(d.instant(), start + S(23));
    }

    #[tokio::test(start_paused = true)]
    async fn extend_moves_the_deadline_without_using_the_budget() {
        let start = Instant::now();
        let d = ConnectDeadline::new(S(10), S(1));
        d.extend(S(30));
        assert_eq!(d.instant(), start + S(40));
        d.sleep_until().await;
        assert_eq!(Instant::now(), start + S(40));
    }
}

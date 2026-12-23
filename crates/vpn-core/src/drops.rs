//! Counting dropped packets for an engine's events.

use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until};

use crate::{Direction, SessionEvent};

/// Reports dropped packets at most once a second: one event for each packet would crowd
/// other events out of the queue.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct DropReport {
    inbound: u64,
    outbound: u64,
    due: Option<Instant>,
}

impl DropReport {
    /// Counts one packet.
    pub fn add(&mut self, direction: Direction) {
        match direction {
            Direction::Inbound => self.inbound += 1,
            Direction::Outbound => self.outbound += 1,
        }
        self.due
            .get_or_insert_with(|| Instant::now() + Duration::from_secs(1));
    }

    /// Waits until [`Self::send`] is due; forever while nothing was dropped. Cancel safe.
    pub async fn due(&self) {
        match self.due {
            Some(due) => sleep_until(due).await,
            None => std::future::pending().await,
        }
    }

    /// Sends the counts, unless the event queue is full, and starts again.
    pub fn send(&mut self, events: &mpsc::Sender<SessionEvent>) {
        let counts = std::mem::take(self);
        for (direction, count) in [
            (Direction::Inbound, counts.inbound),
            (Direction::Outbound, counts.outbound),
        ] {
            if count > 0 {
                let _ = events.try_send(SessionEvent::PacketsDropped { direction, count });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_burst_is_one_event_for_each_direction() {
        let (events, mut seen) = mpsc::channel(8);
        let mut drops = DropReport::default();
        let start = Instant::now();
        for _ in 0..200 {
            drops.add(Direction::Inbound);
        }
        drops.add(Direction::Outbound);
        drops.due().await;
        assert_eq!(start.elapsed(), Duration::from_secs(1));
        drops.send(&events);
        for (direction, count) in [(Direction::Inbound, 200), (Direction::Outbound, 1)] {
            assert_eq!(
                seen.recv().await,
                Some(SessionEvent::PacketsDropped { direction, count })
            );
        }
        let idle = tokio::time::timeout(Duration::from_secs(60), drops.due()).await;
        assert!(idle.is_err(), "nothing was dropped since");
    }
}

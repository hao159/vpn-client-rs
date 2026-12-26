//! Renegotiation: key slots after the first, the client's triggers, the send-key switch
//! and key retirement (openvpn 2.6 `ssl.c`: `key_state_soft_reset`,
//! `tls_select_encryption_key`, `lame_duck_must_die`).
//!
//! Either side starts a renegotiation with `SOFT_RESET_V1` on the next key id (1..=7,
//! wrapping from 7 to 1 and skipping ids a live key holds; 0 is the first key only), a
//! fresh reliability layer, a fresh TLS session and key method 2 without `PUSH_REQUEST`,
//! on the same session ids. The
//! client starts one when `reneg-sec` has passed since the current key was established,
//! or when the data channel's packet ids reach their trigger. A server `SOFT_RESET_V1`
//! for the next key id opens the same slot; one that crosses ours on the wire is simply
//! the server's first message on that slot, so a simultaneous start yields one key.
//!
//! Starting a renegotiation sets the current key's end of life `tran-window` later. When
//! the new key is ready it becomes current and the old one the lame duck, which keeps
//! opening inbound packets until that end of life. Sending moves to the new key
//! `min(hand-window, reneg-sec / 2)` after the renegotiation started, or earlier when the
//! first authenticated packet arrives on it (`DataKeys`). A renegotiation not ready
//! within `hand-window`, or whose exchange fails, is dropped and retried later while the
//! current key stays in use; when that key's end of life passes without a successor the
//! tunnel ends with `TunnelLost`, and a rebinding session reconnects.
//!
//! A server whose own renegotiation got no answer within its `hand-window` gives the whole
//! session up: it keeps the old key for `tran-window`, ignores every control packet of that
//! session and offers a new one with `HARD_RESET_SERVER_V2`. openvpn's client runs the new
//! session inside the old tunnel; this one reconnects. Anyone can forge that reset, so it
//! only makes the client ask whether the server still has this session: it repeats message
//! 0, without content. A receiver acknowledges every message it already has again, or a lost
//! acknowledgement would stall the channel. openvpn does so only on the key id it holds for
//! current: after a renegotiation that only the server finished, a forged offer can cost the
//! tunnel. Only when no acknowledgement comes within `hand-window` is the tunnel lost. A renegotiation would answer the same question, but it sends the
//! password again, and a one-time password would end the session.

use std::collections::VecDeque;
use std::fmt::Display;
use std::time::{Duration, Instant};

use vpn_core::VpnError;

use super::{ControlChannel, KeyMaterial, KeySlot, Phase};
use crate::config::DEFAULT_RENEG_SEC;
use crate::wire::{CONTROL_V1, ControlPacket, SOFT_RESET_V1};

/// openvpn `hand-window` default: a renegotiation must finish this long after it starts.
pub(crate) const HAND_WINDOW: Duration = Duration::from_secs(60);
/// openvpn `tran-window` default: a replaced key stays usable this long after the
/// renegotiation that replaces it starts.
pub(crate) const TRAN_WINDOW: Duration = Duration::from_secs(3600);

/// Interval between two questions whether the server still has the session.
const CHECK_INTERVAL: Duration = Duration::from_secs(2);

/// Whether the server still has this session, after it offered another one.
#[derive(Debug, Clone, Copy)]
enum ServerCheck {
    Asking {
        since: Instant,
        next: Instant,
    },
    /// It has; offers before this time are ignored.
    Answered {
        until: Option<Instant>,
    },
}

/// Renegotiation timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RekeyTimers {
    /// Client-started renegotiation interval, counted from each key's establishment;
    /// `None` leaves renegotiation to the server and the packet-id trigger.
    pub(crate) reneg: Option<Duration>,
    /// Deadline of one renegotiation.
    pub(crate) hand_window: Duration,
    /// Lifetime of a key after a renegotiation to replace it started.
    pub(crate) tran_window: Duration,
}

impl RekeyTimers {
    /// openvpn's `hand-window` and `tran-window` defaults with the client's `reneg_sec`;
    /// zero disables the client timer.
    pub(crate) fn new(reneg_sec: Duration) -> Self {
        Self {
            reneg: (!reneg_sec.is_zero()).then_some(reneg_sec),
            hand_window: HAND_WINDOW,
            tran_window: TRAN_WINDOW,
        }
    }

    /// Delay from the start of a renegotiation to sending on its key (openvpn
    /// `auth_deferred_expire`).
    fn switch_delay(&self) -> Duration {
        self.reneg
            .map_or(self.hand_window, |r| self.hand_window.min(r / 2))
    }
}

impl Default for RekeyTimers {
    fn default() -> Self {
        Self::new(DEFAULT_RENEG_SEC)
    }
}

/// A change of the data channel's keys, for the driver to apply in order.
pub(crate) enum KeyEvent {
    /// Keys of a completed renegotiation: open inbound packets on them at once.
    Install { key_id: u8, keys: Box<KeyMaterial> },
    /// Send on `key_id` from now on.
    Switch { key_id: u8 },
    /// Drop `key_id`: its end of life passed, or a newer key replaced it.
    Retire { key_id: u8 },
}

/// The key id after `key_id`: 1..=7, wrapping from 7 to 1.
pub(crate) fn next_key_id(key_id: u8) -> u8 {
    if key_id >= 7 { 1 } else { key_id + 1 }
}

/// Renegotiation state of a session.
pub(super) struct Rekey {
    timers: RekeyTimers,
    /// Key id of the next renegotiation, whoever starts it.
    next_key_id: u8,
    /// When the client starts the next renegotiation; `None` while one runs or when
    /// the timer is disabled.
    reneg_at: Option<Instant>,
    /// Pending timed send-key switch.
    switch_at: Option<(u8, Instant)>,
    /// No client-started renegotiation before this, after a failed one: holds back the
    /// packet-id trigger as well as the timer.
    not_before: Option<Instant>,
    /// Key id and end of life of a lame duck whose control state was dropped after an
    /// exchange failure; its data keys stay until then.
    lame_duck_data: Option<(u8, Instant)>,
    server_check: Option<ServerCheck>,
    events: VecDeque<KeyEvent>,
}

impl Rekey {
    pub(super) fn new() -> Self {
        Self {
            timers: RekeyTimers::default(),
            next_key_id: 1,
            reneg_at: None,
            switch_at: None,
            not_before: None,
            lame_duck_data: None,
            server_check: None,
            events: VecDeque::new(),
        }
    }
}

impl ControlChannel {
    /// Sets the renegotiation timers; call before the handshake completes.
    pub(crate) fn set_rekey_timers(&mut self, timers: RekeyTimers) {
        self.rekey.timers = timers;
    }

    /// Next change of the data channel's keys.
    pub(crate) fn poll_key_event(&mut self) -> Option<KeyEvent> {
        self.rekey.events.pop_front()
    }

    /// Starts a renegotiation now, for the data channel's packet-id trigger. Does
    /// nothing while one runs, before the session is established, or within one
    /// `hand-window` of a failed attempt.
    pub(crate) fn request_renegotiation(&mut self, now: Instant) -> Result<(), VpnError> {
        if self.rekey.not_before.is_some_and(|t| now < t) {
            return Ok(());
        }
        self.open_slot(now)
    }

    /// The server sent the first packet of another session: asks whether it still has this
    /// one, at most once per `hand-window`.
    pub(super) fn on_new_server_session(&mut self, now: Instant) {
        let busy = match self.rekey.server_check {
            None => false,
            Some(ServerCheck::Asking { .. }) => true,
            Some(ServerCheck::Answered { until }) => until.is_none_or(|t| now < t),
        };
        if busy || !self.is_established() {
            return;
        }
        tracing::debug!("openvpn server offers another session; asking about this one");
        self.rekey.server_check = Some(ServerCheck::Asking {
            since: now,
            next: now,
        });
    }

    /// The server acknowledged `acks` in this session.
    pub(super) fn on_session_acks(&mut self, acks: &[u32], now: Instant) {
        if acks.contains(&0) && matches!(self.rekey.server_check, Some(ServerCheck::Asking { .. }))
        {
            self.rekey.server_check = Some(ServerCheck::Answered {
                until: after(now, self.rekey.timers.hand_window),
            });
        }
    }

    /// The question whether the server still has this session, when it is due.
    pub(super) fn poll_server_check(&mut self, now: Instant) -> Option<ControlPacket> {
        let Some(ServerCheck::Asking { next, .. }) = &mut self.rekey.server_check else {
            return None;
        };
        if *next > now {
            return None;
        }
        *next = now + CHECK_INTERVAL;
        Some(ControlPacket {
            opcode: CONTROL_V1,
            key_id: self.current.key_id,
            session_id: self.local_sid,
            acks: Vec::new(),
            ack_session_id: None,
            message_id: Some(0),
            payload: Vec::new(),
        })
    }

    /// Runs the renegotiation timers: the send-key switch, lame-duck retirement, the
    /// `hand-window` deadline and the client's `reneg-sec` trigger. Fails with
    /// `TunnelLost` when the current key's end of life passed without a successor, or when
    /// the server no longer has this session.
    pub(crate) fn handle_timeout(&mut self, now: Instant) -> Result<(), VpnError> {
        if let Some((key_id, at)) = self.rekey.switch_at
            && at <= now
        {
            self.rekey.switch_at = None;
            self.rekey.events.push_back(KeyEvent::Switch { key_id });
        }
        if self
            .lame_duck
            .as_ref()
            .is_some_and(|s| s.must_die.is_some_and(|t| t <= now))
            && let Some(old) = self.lame_duck.take()
        {
            tracing::debug!(key_id = old.key_id, "openvpn lame-duck key expired");
            self.rekey
                .events
                .push_back(KeyEvent::Retire { key_id: old.key_id });
        }
        if let Some((key_id, at)) = self.rekey.lame_duck_data
            && at <= now
        {
            self.rekey.lame_duck_data = None;
            self.rekey.events.push_back(KeyEvent::Retire { key_id });
        }
        let hand_window = self.rekey.timers.hand_window;
        if self
            .pending
            .as_ref()
            .is_some_and(|s| after(s.opened, hand_window).is_some_and(|t| t <= now))
        {
            self.fail_renegotiation(
                now,
                &format_args!(
                    "not complete within {}s (hand-window)",
                    hand_window.as_secs()
                ),
            );
        }
        if self.current.must_die.is_some_and(|t| t <= now) {
            return Err(VpnError::TunnelLost(
                "the data channel key expired (tran-window) before a renegotiation replaced it"
                    .into(),
            ));
        }
        if let Some(ServerCheck::Asking { since, .. }) = self.rekey.server_check
            && after(since, hand_window).is_some_and(|t| t <= now)
        {
            return Err(VpnError::TunnelLost(
                "the server started another session and no longer answers this one".into(),
            ));
        }
        if self.rekey.reneg_at.is_some_and(|t| t <= now) {
            self.open_slot(now)?;
        }
        Ok(())
    }

    /// Earliest renegotiation deadline.
    pub(super) fn rekey_timeout(&self) -> Option<Instant> {
        let hand_window = self.rekey.timers.hand_window;
        [
            self.rekey.switch_at.map(|(_, t)| t),
            self.lame_duck.as_ref().and_then(|s| s.must_die),
            self.rekey.lame_duck_data.map(|(_, t)| t),
            self.pending
                .as_ref()
                .and_then(|s| after(s.opened, hand_window)),
            self.current.must_die,
            self.rekey.reneg_at,
            match self.rekey.server_check {
                Some(ServerCheck::Asking { since, next }) => {
                    Some(after(since, hand_window).map_or(next, |t| t.min(next)))
                }
                _ => None,
            },
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// True for a server `SOFT_RESET_V1` that starts a renegotiation: message 0 of the
    /// next free key id, on an established session with no renegotiation running.
    pub(super) fn accepts_soft_reset(&self, p: &ControlPacket) -> bool {
        p.opcode == SOFT_RESET_V1
            && p.message_id == Some(0)
            && self.pending.is_none()
            && p.key_id == self.fresh_key_id()
            && self.is_established()
    }

    /// Opens the slot of the next key id and queues our `SOFT_RESET_V1`. Does nothing
    /// while a renegotiation runs or before the session is established.
    pub(super) fn open_slot(&mut self, now: Instant) -> Result<(), VpnError> {
        let Some(remote) = self.remote_sid else {
            return Ok(());
        };
        if self.pending.is_some() || !self.is_established() {
            return Ok(());
        }
        let key_id = self.fresh_key_id();
        let mut slot = KeySlot::new(
            self.tls_config.clone(),
            self.server,
            self.local_sid,
            Some(remote),
            key_id,
            self.auth.overhead(),
            now,
        )?;
        slot.policy = self.policy;
        slot.options = self.current.options;
        slot.derivation = self.current.derivation;
        self.rekey.next_key_id = next_key_id(key_id);
        self.rekey.reneg_at = None;
        if self.current.must_die.is_none() {
            self.current.must_die = after(now, self.rekey.timers.tran_window);
        }
        self.pending = Some(slot);
        tracing::debug!(key_id, "openvpn renegotiation started");
        Ok(())
    }

    /// Key id of the next renegotiation: the planned one, stepped past every id a live
    /// key still holds (the current key, the lame duck, or a lame duck's data keys).
    /// Failed renegotiations the server answered keep advancing the planned id, so
    /// without this it would come round to the current key's id, every packet on it
    /// would reach the current key, and no renegotiation could succeed again.
    fn fresh_key_id(&self) -> u8 {
        let in_use = |id: u8| {
            self.slots().any(|s| s.key_id == id)
                || self.rekey.lame_duck_data.is_some_and(|(d, _)| d == id)
        };
        // At most three of the seven ids are in use, so one of them is free.
        let mut id = self.rekey.next_key_id;
        for _ in 0..7 {
            if !in_use(id) {
                break;
            }
            id = next_key_id(id);
        }
        id
    }

    /// Key id 0 is established: arm the client timer.
    pub(super) fn on_first_key(&mut self, now: Instant) {
        self.current.established_at = Some(now);
        self.rekey.reneg_at = self.rekey.timers.reneg.and_then(|r| after(now, r));
    }

    /// Makes a renegotiation whose keys are exported the current key, and the current
    /// one the lame duck.
    pub(super) fn promote(&mut self, now: Instant) {
        if !self
            .pending
            .as_ref()
            .is_some_and(|s| s.phase == Phase::Established)
        {
            return;
        }
        let Some(mut new) = self.pending.take() else {
            return;
        };
        let Some(keys) = new.keys.take() else {
            debug_assert!(false, "an established renegotiation has keys");
            return;
        };
        new.established_at = Some(now);
        let key_id = new.key_id;
        let switch = after(new.opened, self.rekey.timers.switch_delay());
        if let Some(old) = self.lame_duck.take() {
            self.rekey
                .events
                .push_back(KeyEvent::Retire { key_id: old.key_id });
        }
        if let Some((old, _)) = self.rekey.lame_duck_data.take() {
            self.rekey
                .events
                .push_back(KeyEvent::Retire { key_id: old });
        }
        let mut old = std::mem::replace(&mut self.current, new);
        if old.must_die.is_none() {
            old.must_die = after(now, self.rekey.timers.tran_window);
        }
        self.lame_duck = Some(old);
        self.rekey.events.push_back(KeyEvent::Install {
            key_id,
            keys: Box::new(keys),
        });
        match switch {
            Some(t) if t > now => self.rekey.switch_at = Some((key_id, t)),
            _ => {
                self.rekey.switch_at = None;
                self.rekey.events.push_back(KeyEvent::Switch { key_id });
            }
        }
        self.rekey.not_before = None;
        self.rekey.reneg_at = self.rekey.timers.reneg.and_then(|r| after(now, r));
        tracing::debug!(key_id, "openvpn renegotiation completed");
    }

    /// Drops the running renegotiation; the current key stays in use.
    ///
    /// The client retries at the earlier of its `reneg-sec` timer and one `hand-window`
    /// before the current key's end of life, but no earlier than one `hand-window` from
    /// now; neither does the packet-id trigger. So a retry comes before the key expires
    /// even with the client timer disabled or longer than `tran-window`.
    pub(super) fn fail_renegotiation(&mut self, now: Instant, reason: &dyn Display) {
        let Some(slot) = self.pending.take() else {
            return;
        };
        if slot.delivered == 0 {
            // The server never answered, so it still expects this key id.
            self.rekey.next_key_id = slot.key_id;
        }
        let hand_window = self.rekey.timers.hand_window;
        let timer = self
            .rekey
            .timers
            .reneg
            .zip(self.current.established_at)
            .and_then(|(r, t)| after(t, r));
        let before_expiry = self
            .current
            .must_die
            .and_then(|t| t.checked_sub(hand_window));
        let earliest = after(now, hand_window);
        self.rekey.not_before = earliest;
        self.rekey.reneg_at = match (timer.into_iter().chain(before_expiry).min(), earliest) {
            (Some(t), Some(e)) => Some(t.max(e)),
            (t, e) => t.or(e),
        };
        tracing::warn!(
            key_id = slot.key_id,
            %reason,
            "openvpn renegotiation failed; the current key stays in use"
        );
    }
}

impl ControlChannel {
    /// Drops the lame duck's control state after its exchange failed (control packets
    /// are unauthenticated, so garbage on a replaced key must not end the tunnel). Its
    /// data keys keep opening inbound packets until its end of life; later control
    /// packets on its key id are dropped as unknown.
    pub(super) fn drop_lame_duck_control(&mut self, now: Instant, reason: &dyn Display) {
        let Some(old) = self.lame_duck.take() else {
            return;
        };
        self.drops.lame_duck_failed += 1;
        self.rekey.lame_duck_data = Some((old.key_id, old.must_die.unwrap_or(now)));
        tracing::debug!(
            key_id = old.key_id,
            %reason,
            "openvpn lame-duck control exchange failed; its data keys stay until they expire"
        );
    }
}

/// `t + d`, or `None` past the end of the clock: a deadline that never comes.
fn after(t: Instant, d: Duration) -> Option<Instant> {
    t.checked_add(d)
}

/// Key ids of the live slots, for tests.
#[cfg(test)]
impl ControlChannel {
    pub(crate) fn current_key_id(&self) -> u8 {
        self.current.key_id
    }

    pub(crate) fn lame_duck_key_id(&self) -> Option<u8> {
        self.lame_duck.as_ref().map(|s| s.key_id)
    }

    pub(crate) fn pending_key_id(&self) -> Option<u8> {
        self.pending.as_ref().map(|s| s.key_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_ids_wrap_from_seven_to_one_never_zero() {
        let mut id = 0;
        let seq: Vec<u8> = (0..9)
            .map(|_| {
                id = next_key_id(id);
                id
            })
            .collect();
        assert_eq!(seq, vec![1, 2, 3, 4, 5, 6, 7, 1, 2]);
    }

    #[test]
    fn switch_delay_is_the_shorter_of_hand_window_and_half_reneg_sec() {
        assert_eq!(RekeyTimers::default().switch_delay(), HAND_WINDOW);
        assert_eq!(
            RekeyTimers::new(Duration::from_secs(60)).switch_delay(),
            Duration::from_secs(30)
        );
        assert_eq!(RekeyTimers::new(Duration::ZERO).switch_delay(), HAND_WINDOW);
        assert_eq!(RekeyTimers::new(Duration::ZERO).reneg, None);
    }
}

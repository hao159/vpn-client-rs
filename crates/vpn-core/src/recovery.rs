//! When and how a managed session replaces a tunnel it lost.

use std::time::Duration;

use crate::error::VpnError;
use crate::session::ReconnectPolicy;

/// How a session reconnects after an established tunnel is lost, for
/// [`TunnelSession::connect_managed_with`](crate::TunnelSession::connect_managed_with).
/// [`SessionOptions::reconnect`](crate::SessionOptions::reconnect) still governs the first
/// connect alone.
///
/// Every reconnect authenticates both sides anew. The session never retries what another
/// attempt cannot change: refused credentials, a certificate that fails validation, or a
/// refusal by a security policy ([`VpnError::Rejected`],
/// [`VpnError::AuthenticationFailed`]).
///
/// One recovery lasts from the loss until a tunnel has been up for `max_backoff`, and for
/// at least 30 seconds. A
/// tunnel lost sooner counts as a failed attempt of the same recovery, so a server that
/// accepts a client and drops it at once uses up the attempts too.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecoveryPolicy {
    /// Failed attempts after which a recovery gives up; 0 counts as 1.
    pub max_attempts: u32,
    /// Delay after the first failed attempt; it doubles with each further one.
    pub initial_backoff: Duration,
    /// Upper bound of the delay.
    pub max_backoff: Duration,
    /// Up to this share of each delay, in percent, is taken off at random. The first
    /// attempt, which has no delay, waits a random time up to `initial_backoff` instead
    /// unless this is 0. It keeps the clients of a restarted server from returning all at
    /// once.
    pub jitter_percent: u8,
    /// Time limit of one recovery, with its delays and the time a user takes to answer a
    /// prompt, but without the time a new tunnel was up. `None` leaves only `max_attempts`,
    /// which also is what ends a recovery from a server that keeps accepting and dropping
    /// the client.
    pub timeout: Option<Duration>,
    /// Also reconnect after the server ended the tunnel in order, as SSTP and CSTP
    /// gateways do when they restart, but also when an administrator disconnects the user
    /// ([`VpnError::ServerClosed`]). Off by default. A user who lost access is refused by
    /// the next authentication, which ends the session.
    ///
    /// It has no effect on the other protocols. IKE gateways also delete an SA whose
    /// lifetime ended, L2TP servers close calls and OpenVPN servers announce a restart, and
    /// none of them says whether the client may return: those are lost tunnels, and the
    /// session authenticates in full again. An OpenVPN server that wants the client to stay
    /// away sends `HALT`, which is final.
    ///
    /// All of this is about a tunnel that is up. A gateway that closes the connection while
    /// a new tunnel is being set up refuses it, except for the restart notice of OpenVPN and
    /// an HTTP 401 or 502 to 504 of SSTP; a CSTP gateway that answers so ends the session.
    pub after_server_close: bool,
}

impl Default for RecoveryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 10,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
            jitter_percent: 50,
            timeout: Some(Duration::from_secs(300)),
            after_server_close: false,
        }
    }
}

impl RecoveryPolicy {
    /// Refuses values that have no meaning.
    pub fn validate(&self) -> Result<(), VpnError> {
        if self.jitter_percent > 100 {
            return Err(VpnError::Config(
                "recovery: jitter_percent must be 0 to 100".into(),
            ));
        }
        if self.initial_backoff > self.max_backoff {
            return Err(VpnError::Config(
                "recovery: initial_backoff exceeds max_backoff".into(),
            ));
        }
        if self.timeout == Some(Duration::ZERO) {
            return Err(VpnError::Config(
                "recovery: timeout must not be zero; leave it out for no limit".into(),
            ));
        }
        if self.timeout.is_some_and(|t| t <= self.initial_backoff) {
            return Err(VpnError::Config(
                "recovery: timeout must exceed initial_backoff".into(),
            ));
        }
        Ok(())
    }
}

/// Why a session stopped trying to reconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecoveryStop {
    /// The server or this client refused the connection: credentials, a certificate or a
    /// security policy.
    Refused,
    /// The server ended the tunnel in order, and the policy does not reconnect then.
    ServerClosed,
    /// The new tunnel has another configuration, which the session does not accept
    /// ([`SessionOptions::accept_new_tunnel_config`](crate::SessionOptions::accept_new_tunnel_config)).
    ConfigurationChanged,
    /// Every attempt failed.
    AttemptsExhausted,
    /// The time limit of the recovery passed.
    TimedOut,
    /// The user dismissed a prompt.
    PromptDismissed,
    /// A failure inside this client.
    Internal,
}

/// The rules one supervised session follows, from either entry point.
#[derive(Debug, Clone)]
pub(crate) struct Recovery {
    pub(crate) policy: RecoveryPolicy,
    /// False for sessions that take their rules from [`ReconnectPolicy`]. Tunnels lost soon
    /// after they came up then delay the next attempt but use up none, each loss has all
    /// the attempts, a failed authentication that may be forged is retried, and a socket
    /// error ends the session.
    pub(crate) bounded: bool,
}

impl From<RecoveryPolicy> for Recovery {
    fn from(policy: RecoveryPolicy) -> Self {
        Self {
            policy,
            bounded: true,
        }
    }
}

impl From<&ReconnectPolicy> for Recovery {
    fn from(p: &ReconnectPolicy) -> Self {
        Self {
            policy: RecoveryPolicy {
                max_attempts: p.max_attempts,
                initial_backoff: p.initial_backoff,
                max_backoff: p.max_backoff,
                jitter_percent: 0,
                timeout: None,
                after_server_close: false,
            },
            bounded: false,
        }
    }
}

/// Under a [`RecoveryPolicy`], how long a tunnel must last at least to end a recovery.
/// Without it, small backoffs would start the limits anew at every loss.
const MIN_LIFETIME: Duration = Duration::from_secs(30);

/// No delay is longer, whatever the policy says.
const MAX_DELAY: Duration = Duration::from_secs(24 * 3600);

impl Recovery {
    /// How long a tunnel must have been up for its loss to start a new recovery.
    pub(crate) fn lasting(&self) -> Duration {
        let min = if self.bounded {
            MIN_LIFETIME
        } else {
            Duration::ZERO
        };
        self.policy.max_backoff.max(min)
    }

    /// Delay after `failed` failed attempts in a row.
    pub(crate) fn delay(&self, failed: u32) -> Duration {
        self.delay_with(failed, random_fraction())
    }

    /// [`Self::delay`] for `random` between 0 and 1.
    fn delay_with(&self, failed: u32, random: f64) -> Duration {
        let p = &self.policy;
        if failed == 0 {
            return if p.jitter_percent == 0 {
                Duration::ZERO
            } else {
                p.initial_backoff.min(MAX_DELAY).mul_f64(random)
            };
        }
        let full = ReconnectPolicy {
            max_attempts: p.max_attempts,
            initial_backoff: p.initial_backoff,
            max_backoff: p.max_backoff,
        }
        .backoff(failed)
        .min(MAX_DELAY);
        full.mul_f64(1.0 - random * f64::from(p.jitter_percent.min(100)) / 100.0)
    }
}

/// Between 0 and 1. It only spreads load, so the hasher's random keys are enough.
fn random_fraction() -> f64 {
    use std::hash::{BuildHasher, RandomState};
    let bits = RandomState::new().hash_one(std::time::Instant::now());
    (bits >> 11) as f64 / (1u64 << 53) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[test]
    fn delays_double_up_to_the_maximum_and_jitter_only_shortens_them() {
        let mut r = Recovery::from(RecoveryPolicy::default());
        let full: Vec<_> = (1..=7).map(|n| r.delay_with(n, 0.0)).collect();
        assert_eq!(full, [1, 2, 4, 8, 16, 30, 30].map(secs));
        assert_eq!(r.delay_with(3, 1.0), secs(2));
        assert_eq!(r.delay_with(u32::MAX, 0.0), secs(30));
        assert_eq!(r.delay_with(0, 0.5), Duration::from_millis(500));
        for _ in 0..1000 {
            let d = r.delay(4);
            assert!((secs(4)..=secs(8)).contains(&d), "{d:?}");
        }
        r.policy.jitter_percent = 0;
        assert_eq!((r.delay(0), r.delay(2)), (Duration::ZERO, secs(2)));
    }

    #[test]
    fn extreme_values_neither_overflow_nor_end_a_recovery_early() {
        let r = Recovery::from(RecoveryPolicy {
            initial_backoff: Duration::MAX,
            max_backoff: Duration::MAX,
            ..RecoveryPolicy::default()
        });
        assert_eq!(r.delay_with(0, 1.0), MAX_DELAY);
        assert_eq!(r.delay_with(u32::MAX, 0.0), MAX_DELAY);
        let r = Recovery::from(RecoveryPolicy {
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
            ..RecoveryPolicy::default()
        });
        assert_eq!(r.lasting(), MIN_LIFETIME);
        // A `ReconnectPolicy` keeps its own measure.
        let old = ReconnectPolicy::default();
        assert_eq!(Recovery::from(&old).lasting(), old.max_backoff);
    }

    #[test]
    fn meaningless_values_are_refused() {
        let ok = RecoveryPolicy::default();
        ok.validate().unwrap();
        for bad in [
            RecoveryPolicy {
                jitter_percent: 101,
                ..ok.clone()
            },
            RecoveryPolicy {
                initial_backoff: secs(31),
                ..ok.clone()
            },
            RecoveryPolicy {
                timeout: Some(Duration::ZERO),
                ..ok.clone()
            },
            RecoveryPolicy {
                timeout: Some(ok.initial_backoff),
                ..ok
            },
        ] {
            assert!(
                matches!(bad.validate(), Err(VpnError::Config(_))),
                "{bad:?}"
            );
        }
    }
}

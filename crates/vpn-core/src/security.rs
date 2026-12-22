//! The security policy of one connection: secure by default, compatibility by opt-in.
//!
//! Every engine refuses mechanisms with a known weakness unless the connection's
//! [`SecurityPolicy`] names them. The policy belongs to one connection's configuration:
//! there is no global switch, no vendor preset, and no fallback. An engine never tries a
//! weaker mechanism because a stronger one failed; it only stops refusing what the
//! policy allows, and reports each allowed mechanism when it uses it, through the
//! attempt's [`LegacyReporter`].
//!
//! No policy turns off certificate or identity checks, or admits DES, 3DES, RC4, MD5
//! integrity, MS-CHAPv1 or PPTP: those have no [`LegacyMechanism`].

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::sync::mpsc;

use crate::error::VpnError;
use crate::state::SessionEvent;

/// A mechanism with a known weakness that a connection may allow for an old peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum LegacyMechanism {
    /// OpenVPN over TLS 1.2 without the Extended Master Secret (RFC 7627).
    OpenVpnTls12WithoutEms,
    /// OpenVPN data keys from the TLS 1.0 PRF (MD5 and SHA-1) instead of the TLS exporter.
    OpenVpnTls1PrfDataKeys,
    /// An IKEv2 gateway AUTH made with RSA PKCS#1 v1.5 and SHA-1 (RFC 7296 method 1).
    IkeRsaSha1Auth,
    /// Mutual pre-shared key authentication in IKE, without a gateway certificate.
    IkePresharedKey,
    /// The IKEv1 protocol (RFC 2409), obsoleted by RFC 9395.
    IkeV1,
    /// PPP authentication with MS-CHAPv2 (RFC 2759) inside the protected tunnel.
    PppMschapv2,
}

impl LegacyMechanism {
    /// Every mechanism, in declaration order.
    pub const ALL: [Self; 6] = [
        Self::OpenVpnTls12WithoutEms,
        Self::OpenVpnTls1PrfDataKeys,
        Self::IkeRsaSha1Auth,
        Self::IkePresharedKey,
        Self::IkeV1,
        Self::PppMschapv2,
    ];

    /// The stable name profiles use in `allow_legacy`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::OpenVpnTls12WithoutEms => "openvpn-tls12-without-ems",
            Self::OpenVpnTls1PrfDataKeys => "openvpn-tls1-prf-data-keys",
            Self::IkeRsaSha1Auth => "ike-rsa-sha1-auth",
            Self::IkePresharedKey => "ike-preshared-key",
            Self::IkeV1 => "ikev1",
            Self::PppMschapv2 => "ppp-mschapv2",
        }
    }

    /// The mechanism with this [`name`](Self::name).
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }

    /// What the user gives up, in one sentence fit for a user interface.
    pub const fn risk(self) -> &'static str {
        match self {
            Self::OpenVpnTls12WithoutEms => {
                "The TLS session secret is not bound to the whole handshake, so protection \
                 against a malicious server relaying the session is weaker."
            }
            Self::OpenVpnTls1PrfDataKeys => {
                "The data keys come from an old MD5 and SHA-1 construction fed with random \
                 values sent inside TLS, instead of from TLS itself."
            }
            Self::IkeRsaSha1Auth => {
                "The gateway proves its identity with a SHA-1 signature, which a \
                 well-funded attacker may be able to forge."
            }
            Self::IkePresharedKey => {
                "Anyone who knows the shared key can pose as the gateway, and an attacker \
                 who answers in its place can guess a weak key offline."
            }
            Self::IkeV1 => "IKEv1 is obsolete and no longer maintained as a standard.",
            Self::PppMschapv2 => {
                "MS-CHAPv2 rests on DES and MD4: only the tunnel around it protects the \
                 password, and a peer that can end that tunnel can recover it."
            }
        }
    }

    const fn bit(self) -> u32 {
        1 << self as u32
    }
}

impl fmt::Display for LegacyMechanism {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The legacy mechanisms one connection may use. The default allows none.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct SecurityPolicy {
    allowed: u32,
}

impl SecurityPolicy {
    /// Allows nothing beyond the secure defaults; the same as [`Default`].
    pub const STRICT: Self = Self { allowed: 0 };

    /// This policy, also allowing `mechanism`.
    #[must_use]
    pub const fn allow(self, mechanism: LegacyMechanism) -> Self {
        Self {
            allowed: self.allowed | mechanism.bit(),
        }
    }

    /// Whether the connection may use `mechanism`.
    pub const fn allows(self, mechanism: LegacyMechanism) -> bool {
        self.allowed & mechanism.bit() != 0
    }

    /// The mechanisms allowed, in declaration order.
    pub fn allowed(self) -> impl Iterator<Item = LegacyMechanism> {
        LegacyMechanism::ALL
            .into_iter()
            .filter(move |m| self.allows(*m))
    }

    /// Fails with [`VpnError::Config`] unless `mechanism` is allowed; `what` names the
    /// setting that needs it.
    pub fn require(self, mechanism: LegacyMechanism, what: &str) -> Result<(), VpnError> {
        if self.allows(mechanism) {
            return Ok(());
        }
        Err(VpnError::Config(format!(
            "{what} is a legacy mechanism: allow {mechanism:?} (allow_legacy = [\"{mechanism}\"]) \
             for this connection to use it"
        )))
    }

    /// Fails with [`VpnError::Config`] when the policy allows a mechanism outside
    /// `known`, the ones `protocol` can use: an opt-in without effect is a mistake.
    pub fn only(self, known: &[LegacyMechanism], protocol: &str) -> Result<(), VpnError> {
        match self.allowed().find(|m| !known.contains(m)) {
            Some(m) => Err(VpnError::Config(format!(
                "legacy mechanism {m} does not apply to {protocol}"
            ))),
            None => Ok(()),
        }
    }
}

impl fmt::Debug for SecurityPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.allowed()).finish()
    }
}

impl FromIterator<LegacyMechanism> for SecurityPolicy {
    fn from_iter<I: IntoIterator<Item = LegacyMechanism>>(iter: I) -> Self {
        iter.into_iter().fold(Self::STRICT, Self::allow)
    }
}

/// A legacy mechanism the current tunnel really uses, for the application to show.
/// Its [`Display`](fmt::Display) form is a complete sentence for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SecurityWarning {
    /// The mechanism in use.
    pub mechanism: LegacyMechanism,
}

impl SecurityWarning {
    /// The warning for `mechanism`.
    pub const fn new(mechanism: LegacyMechanism) -> Self {
        Self { mechanism }
    }
}

impl fmt::Display for SecurityWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "legacy mechanism {} in use. {}",
            self.mechanism,
            self.mechanism.risk()
        )
    }
}

/// Where an engine reports the legacy mechanisms of one connect attempt and its tunnel.
///
/// Engines report a mechanism when they use it, not when the connect succeeds: a peer that
/// makes the attempt fail afterwards has already seen what the mechanism exposes. Each
/// mechanism is announced once per attempt, as [`SessionEvent::SecurityWarning`] and in the
/// log. The session keeps the set as well, because events are dropped when nobody reads
/// them: see [`TunnelSession::legacy_mechanisms`](crate::TunnelSession::legacy_mechanisms).
#[derive(Debug, Clone)]
pub struct LegacyReporter {
    events: mpsc::Sender<SessionEvent>,
    attempt: Arc<AtomicU32>,
    session: Arc<AtomicU32>,
}

impl LegacyReporter {
    /// A reporter for the first attempt of a session that sends its events to `events`.
    pub fn new(events: mpsc::Sender<SessionEvent>) -> Self {
        Self {
            events,
            attempt: Arc::default(),
            session: Arc::default(),
        }
    }

    /// A reporter for another attempt of the same session.
    pub(crate) fn next_attempt(&self) -> Self {
        Self {
            events: self.events.clone(),
            attempt: Arc::default(),
            session: Arc::clone(&self.session),
        }
    }

    /// Reports that `mechanism` is in use. Only the first call per attempt announces it.
    pub fn report(&self, mechanism: LegacyMechanism) {
        let bit = mechanism.bit();
        self.session.fetch_or(bit, Ordering::Relaxed);
        if self.attempt.fetch_or(bit, Ordering::Relaxed) & bit != 0 {
            return;
        }
        let warning = SecurityWarning::new(mechanism);
        tracing::warn!(mechanism = mechanism.name(), "{warning}");
        let _ = self.events.try_send(SessionEvent::SecurityWarning(warning));
    }

    /// The mechanisms reported so far by every attempt of the session, in declaration
    /// order.
    pub fn used(&self) -> Vec<LegacyMechanism> {
        let allowed = self.session.load(Ordering::Relaxed);
        SecurityPolicy { allowed }.allowed().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_policy_allows_nothing() {
        let policy = SecurityPolicy::default();
        assert_eq!(policy, SecurityPolicy::STRICT);
        assert_eq!(policy.allowed().count(), 0);
        for m in LegacyMechanism::ALL {
            assert!(!policy.allows(m));
            let error = policy.require(m, "this setting").unwrap_err().to_string();
            assert!(error.contains(m.name()), "{error}");
        }
    }

    #[test]
    fn allowing_one_mechanism_allows_no_other() {
        for m in LegacyMechanism::ALL {
            let policy = SecurityPolicy::STRICT.allow(m);
            assert_eq!(policy.allowed().collect::<Vec<_>>(), [m]);
            policy.require(m, "x").unwrap();
            policy.only(&[m], "x").unwrap();
            assert!(policy.only(&[], "x").is_err());
        }
    }

    #[test]
    fn names_are_unique_and_round_trip() {
        for m in LegacyMechanism::ALL {
            assert_eq!(LegacyMechanism::from_name(m.name()), Some(m));
            assert!(SecurityWarning::new(m).to_string().contains(m.name()));
        }
        for bad in ["", "all", "*", "ppp-mschapv1", "PPP-MSCHAPV2"] {
            assert_eq!(LegacyMechanism::from_name(bad), None);
        }
    }

    #[test]
    fn each_attempt_announces_a_mechanism_once_and_the_session_remembers_it() {
        // Room for one event: the second attempt's is lost, the set is not.
        let (tx, mut rx) = mpsc::channel(1);
        let first = LegacyReporter::new(tx);
        first.report(LegacyMechanism::IkeV1);
        first.clone().report(LegacyMechanism::IkeV1);
        let expected = SessionEvent::SecurityWarning(SecurityWarning::new(LegacyMechanism::IkeV1));
        assert_eq!(rx.try_recv(), Ok(expected.clone()));
        assert!(rx.try_recv().is_err(), "announced once");

        let second = first.next_attempt();
        second.report(LegacyMechanism::IkeV1);
        second.report(LegacyMechanism::PppMschapv2);
        assert_eq!(rx.try_recv(), Ok(expected));
        assert!(rx.try_recv().is_err(), "the queue was full");
        let used = [LegacyMechanism::IkeV1, LegacyMechanism::PppMschapv2];
        assert_eq!(first.used(), used);
        assert_eq!(second.used(), used);
    }
}

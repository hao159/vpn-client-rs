//! Connection settings for one IKEv2 gateway.

use std::fmt;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use vpn_core::{LegacyMechanism, OtpMode, SecurityPolicy, VpnError};

use crate::verifier::{GatewayId, GatewayTrust};

/// Tunnel MTU used by default.
pub const DEFAULT_MTU: u16 = 1400;
/// Default idle time after which the client checks that the gateway is alive.
pub const DEFAULT_DPD_INTERVAL: Duration = Duration::from_secs(30);
/// Shortest allowed liveness interval.
const MIN_DPD_INTERVAL: Duration = Duration::from_secs(10);
/// Longest allowed liveness interval.
const MAX_DPD_INTERVAL: Duration = Duration::from_secs(3600);
/// Longest EAP identity accepted.
const MAX_IDENTITY_LEN: usize = 253;
/// Shortest allowed push wait.
const MIN_PUSH_WAIT: Duration = Duration::from_secs(5);
/// Longest allowed push wait.
const MAX_PUSH_WAIT: Duration = Duration::from_secs(120);

/// The EAP-MSCHAPv2 password. Held in a [`secrecy::SecretString`], zeroized on drop and
/// never printed; load it from a 0600 file, never from an environment variable or a
/// command-line argument (ADR 0005).
#[derive(Default)]
pub struct EapPassword(SecretString);

impl EapPassword {
    /// Wraps the password text.
    pub fn new(password: String) -> Self {
        Self(SecretString::from(password))
    }

    /// A copy for the EAP exchange.
    pub(crate) fn secret(&self) -> SecretString {
        SecretString::from(self.0.expose_secret().to_owned())
    }

    fn is_empty(&self) -> bool {
        self.0.expose_secret().is_empty()
    }
}

impl fmt::Debug for EapPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EapPassword(<redacted>)")
    }
}

/// Settings for one IKEv2 gateway reached over UDP port 4500 with EAP-MSCHAPv2 client
/// authentication and a certificate-authenticated gateway.
///
/// Experimental: one child SA, no MOBIKE; see ADR 0007 and, for the FortiGate settings,
/// ADR 0008. Build it with `..IpsecConfig::default()` so that new fields keep their
/// defaults. [`Default`] alone is not a valid configuration: `gateway`, `ca_pem`,
/// `gateway_id` and `eap_identity` have no usable default. Its `eap_password` of `None`
/// is valid and means the password is prompted.
#[derive(Debug)]
pub struct IpsecConfig {
    /// Gateway UDP endpoint as `host:port` (`[v6]:port` for an IPv6 literal), normally
    /// port 4500. A host name is resolved again on every connect attempt; its first IPv4
    /// address is used, or its first address when it has no IPv4 one.
    pub gateway: String,
    /// PEM certificate(s) of the CA that signed the gateway certificate. Only this CA is
    /// trusted; the system trust store is never used.
    pub ca_pem: String,
    /// The gateway's identity: a DNS name or an IP address. It must match the gateway's
    /// IDr and a subjectAltName of its certificate.
    pub gateway_id: String,
    /// EAP identity, an RFC 822 address; also sent as `ID_RFC822_ADDR` in IDi.
    pub eap_identity: String,
    /// EAP-MSCHAPv2 password; not empty. `None` asks for it through the session's
    /// prompter (`PromptRequest::Secret`) once per connect attempt, before the one-time
    /// code when [`otp`](Self::otp) is [`OtpMode::Append`].
    pub eap_password: Option<EapPassword>,
    /// Tunnel MTU; default [`DEFAULT_MTU`].
    pub mtu: u16,
    /// After this long without traffic from the gateway, the client checks that it is
    /// alive; default [`DEFAULT_DPD_INTERVAL`], allowed 10 s to 3600 s.
    pub dpd_interval: Duration,
    /// The legacy mechanisms this connection may use; none by default. An IKEv2 tunnel
    /// knows [`LegacyMechanism::IkeRsaSha1Auth`].
    pub security: SecurityPolicy,
    /// Shorthand for allowing [`LegacyMechanism::IkeRsaSha1Auth`] in
    /// [`security`](Self::security), which FortiGate gateways with an RSA certificate
    /// need. It changes nothing else: AES-CBC with HMAC-SHA2 is always offered after
    /// AES-GCM.
    pub fortigate_compat: bool,
    /// With [`OtpMode::Append`], each attempt prompts for a one-time code and sends the
    /// password followed by the code as the MSCHAPv2 secret.
    pub otp: OtpMode,
    /// How long, beyond the connect deadline, the client waits for the gateway after the
    /// MSCHAPv2 response, for an out-of-band push approval; allowed 5 s to 120 s. When
    /// that wait runs out, the connection is rejected and not retried, so the user is
    /// not pushed twice.
    pub push_wait: Option<Duration>,
}

impl Default for IpsecConfig {
    fn default() -> Self {
        Self {
            gateway: String::new(),
            ca_pem: String::new(),
            gateway_id: String::new(),
            eap_identity: String::new(),
            eap_password: None,
            mtu: DEFAULT_MTU,
            dpd_interval: DEFAULT_DPD_INTERVAL,
            security: SecurityPolicy::STRICT,
            fortigate_compat: false,
            otp: OtpMode::None,
            push_wait: None,
        }
    }
}

impl IpsecConfig {
    /// Checks every field; fails on anything unusable.
    pub fn validate(&self) -> Result<(), VpnError> {
        self.validate_for(&[LegacyMechanism::IkeRsaSha1Auth], "an IKEv2 tunnel")
    }

    /// [`Self::validate`] for a connection of kind `what`, whose policy may allow only
    /// the `known` legacy mechanisms.
    pub(crate) fn validate_for(
        &self,
        known: &[LegacyMechanism],
        what: &str,
    ) -> Result<(), VpnError> {
        validate_gateway(&self.gateway)?;
        self.security.only(known, what)?;
        GatewayTrust::from_pem(&self.ca_pem).map_err(|e| VpnError::Config(format!("ca: {e}")))?;
        GatewayId::parse(&self.gateway_id)
            .map_err(|e| VpnError::Config(format!("gateway_id: {e}")))?;
        validate_rfc822(&self.eap_identity)?;
        if self
            .eap_password
            .as_ref()
            .is_some_and(EapPassword::is_empty)
        {
            return Err(VpnError::Config(
                "eap_password is empty (leave it unset to be prompted)".into(),
            ));
        }
        if !(576..=9000).contains(&self.mtu) {
            return Err(VpnError::Config(format!(
                "mtu {} outside 576..=9000",
                self.mtu
            )));
        }
        if !(MIN_DPD_INTERVAL..=MAX_DPD_INTERVAL).contains(&self.dpd_interval) {
            return Err(VpnError::Config(format!(
                "dpd_interval {:?} outside {MIN_DPD_INTERVAL:?}..={MAX_DPD_INTERVAL:?}",
                self.dpd_interval
            )));
        }
        if let Some(wait) = self.push_wait
            && !(MIN_PUSH_WAIT..=MAX_PUSH_WAIT).contains(&wait)
        {
            return Err(VpnError::Config(format!(
                "push_wait {wait:?} outside {MIN_PUSH_WAIT:?}..={MAX_PUSH_WAIT:?}"
            )));
        }
        Ok(())
    }

    /// The legacy mechanisms allowed, with [`fortigate_compat`](Self::fortigate_compat)
    /// spelled out.
    pub(crate) fn policy(&self) -> SecurityPolicy {
        if self.fortigate_compat {
            self.security.allow(LegacyMechanism::IkeRsaSha1Auth)
        } else {
            self.security
        }
    }

    /// True when connecting prompts the user: for the password when it is not set, or
    /// for a one-time code.
    pub fn needs_prompter(&self) -> bool {
        self.eap_password.is_none() || self.otp == OtpMode::Append
    }
}

/// `host:port` with a non-empty host of printable ASCII and a non-zero port; an IPv6
/// literal is bracketed. Resolution happens on each connect attempt.
fn validate_gateway(gateway: &str) -> Result<(), VpnError> {
    let bad = || {
        VpnError::Config(format!(
            "gateway {:?}: expected host:port",
            vpn_core::sanitize_text(gateway.as_bytes(), 64)
        ))
    };
    let (host, port) = gateway.rsplit_once(':').ok_or_else(bad)?;
    let host = match host.strip_prefix('[') {
        Some(rest) => {
            let v6 = rest.strip_suffix(']').ok_or_else(bad)?;
            v6.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
            v6
        }
        None if host.contains(':') => return Err(bad()),
        None => host,
    };
    let printable = host.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if host.is_empty() || host.len() > 253 || !printable {
        return Err(bad());
    }
    match port.parse::<u16>() {
        Ok(p) if p != 0 => Ok(()),
        _ => Err(bad()),
    }
}

/// `local@domain`, printable ASCII without spaces, one `@`, both parts non-empty.
fn validate_rfc822(identity: &str) -> Result<(), VpnError> {
    let printable = identity.bytes().all(|b| (0x21..=0x7e).contains(&b));
    let parts: Vec<&str> = identity.split('@').collect();
    let ok = printable
        && identity.len() <= MAX_IDENTITY_LEN
        && parts.len() == 2
        && !parts[0].is_empty()
        && !parts[1].is_empty();
    if ok {
        Ok(())
    } else {
        Err(VpnError::Config(
            "eap_identity must be an address of the form user@domain".into(),
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub(crate) use crate::testing::config;

    #[test]
    fn push_wait_is_bounded_and_otp_needs_a_prompter() {
        let ca = crate::verifier::tests::TestCa::new("ca");
        let mut c = config("192.0.2.1:4500".parse().unwrap(), ca.pem.clone());
        c.gateway_id = crate::verifier::tests::GATEWAY.into();
        c.validate().unwrap();
        assert!(!c.needs_prompter());
        for (wait, ok) in [(4, false), (5, true), (120, true), (121, false)] {
            c.push_wait = Some(Duration::from_secs(wait));
            assert_eq!(c.validate().is_ok(), ok, "{wait} s");
        }
        c.otp = OtpMode::Append;
        assert!(c.needs_prompter());
    }

    #[test]
    fn a_missing_password_is_prompted_and_an_empty_one_refused() {
        let ca = crate::verifier::tests::TestCa::new("ca");
        let mut c = config("192.0.2.1:4500".parse().unwrap(), ca.pem.clone());
        c.gateway_id = crate::verifier::tests::GATEWAY.into();
        c.eap_password = None;
        c.validate().unwrap();
        assert!(c.needs_prompter());
        c.eap_password = Some(EapPassword::new(String::new()));
        assert!(matches!(c.validate(), Err(VpnError::Config(m)) if m.contains("eap_password")));
        // Only the other required fields make the default invalid.
        let defaults = IpsecConfig::default();
        assert!(defaults.eap_password.is_none());
        assert!(defaults.validate().is_err());
    }

    #[test]
    fn the_gateway_is_a_host_and_port() {
        let ca = crate::verifier::tests::TestCa::new("ca");
        let mut c = config("192.0.2.1:4500".parse().unwrap(), ca.pem.clone());
        c.gateway_id = crate::verifier::tests::GATEWAY.into();
        for ok in [
            "vpn.example.test:4500",
            "192.0.2.1:4500",
            "[2001:db8::1]:4500",
        ] {
            c.gateway = ok.into();
            c.validate().unwrap();
        }
        for bad in [
            "",
            "vpn.example.test",
            ":4500",
            "host:0",
            "host:70000",
            "2001:db8::1:4500",
            "[nope]:4500",
            "two words:4500",
        ] {
            c.gateway = bad.into();
            assert!(
                matches!(c.validate(), Err(VpnError::Config(ref m)) if m.contains("expected host:port")),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn identity_must_be_an_rfc822_address() {
        for good in ["user@example.test", "a@b"] {
            assert!(validate_rfc822(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "user",
            "@example.test",
            "user@",
            "a@b@c",
            "us er@x",
            "user@\u{e9}x",
        ] {
            assert!(validate_rfc822(bad).is_err(), "{bad:?}");
        }
        assert!(validate_rfc822(&format!("{}@x", "a".repeat(260))).is_err());
    }

    #[test]
    fn password_debug_is_redacted() {
        let p = EapPassword::new("hunter2".into());
        assert_eq!(format!("{p:?}"), "EapPassword(<redacted>)");
        assert_eq!(p.secret().expose_secret(), "hunter2");
    }
}

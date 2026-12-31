//! Connection settings for one IKEv2 gateway.

use std::fmt;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use vpn_core::{LegacyMechanism, MIN_IPV6_MTU, OtpMode, SecurityPolicy, VpnError};

use vpn_ppp_eap::{EapTls, EapTlsPolicy, PeerFactory};

use crate::verifier::{GatewayId, GatewayTrust};
use crate::wire::{Identification, id_type};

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

/// The EAP-TLS tolerances of IKEv2: TLS 1.2 beside 1.3, with ECDHE, AEAD ciphers and the
/// extended master secret only, since many RADIUS servers stop at TLS 1.2.
pub(crate) const EAP_TLS_POLICY: EapTlsPolicy = EapTlsPolicy {
    allow_tls12: true,
    success_id_plus_one: false,
};

/// An IKE pre-shared key. Zeroized on drop and never printed; load it from a 0600 file.
#[derive(Clone)]
pub struct IkePresharedKey(SecretString);

impl IkePresharedKey {
    /// Wraps the key text, whose bytes are used as they are.
    pub fn new(key: String) -> Self {
        Self(SecretString::from(key))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.expose_secret().as_bytes()
    }

    /// Whether the key is short enough that guessing it offline deserves a warning. Whoever
    /// answers in the gateway's place gets a value to test guesses against (RFC 7296 §2.15).
    pub(crate) fn is_short(&self) -> bool {
        self.as_bytes().len() < 20
    }
}

/// What a session reports about a short pre-shared key. It does not name the length.
pub(crate) const SHORT_PSK_WARNING: &str = "the IKE pre-shared key is short: someone who \
    answers in the gateway's place can guess it offline; use 20 random characters or more";

impl fmt::Debug for IkePresharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IkePresharedKey(<redacted>)")
    }
}

/// Settings for one IKEv2 gateway reached over UDP port 4500. The gateway authenticates
/// with a certificate and the client with one method: EAP-MSCHAPv2 (a password), EAP-TLS
/// (a certificate) with [`eap_tls`](Self::eap_tls), or, as a legacy opt-in for both
/// sides, a pre-shared key with [`psk`](Self::psk). None ever falls back to another.
///
/// Experimental: one child SA, no MOBIKE; see ADR 0007 and, for the FortiGate settings,
/// ADR 0008. Build it with `..IpsecConfig::default()` so that new fields keep their
/// defaults. [`Default`] alone is not a valid configuration: `gateway`, `ca_pem`,
/// `gateway_id` and `eap_identity` have no usable default. Its `eap_password` of `None`
/// is valid and means the password is prompted.
///
/// Start from [`IpsecConfig::default`] and set fields; later versions may add some.
#[derive(Debug)]
#[non_exhaustive]
pub struct IpsecConfig {
    /// Gateway UDP endpoint as `host:port` (`[v6]:port` for an IPv6 literal), normally
    /// port 4500. A host name is resolved again on every connect attempt; its first IPv4
    /// address is used, or its first address when it has no IPv4 one.
    pub gateway: String,
    /// PEM certificate(s) of the CA that signed the gateway certificate. Only this CA is
    /// trusted; the system trust store is never used. With `X509 CRL` blocks beside it,
    /// every certificate of the gateway's chain needs a current revocation list of its
    /// issuer that does not name it. They do not apply to the server of
    /// [`eap_tls`](Self::eap_tls); see [`vpn_ppp_eap::Gateway::with_crls`].
    pub ca_pem: String,
    /// The gateway's identity: a DNS name or an IP address. It must match the gateway's
    /// IDr and, unless `psk` is set, a subjectAltName of its certificate.
    pub gateway_id: String,
    /// EAP identity: `user@domain`, also sent as `ID_RFC822_ADDR` in IDi, or a name without
    /// a domain, sent as `ID_KEY_ID`, such as a local account of a Windows server. With a
    /// pre-shared key: our IKE identity, an RFC 822 address, a DNS name or an IP address,
    /// or empty for the address we connect from.
    pub eap_identity: String,
    /// EAP-MSCHAPv2 password; not empty. `None` asks for it through the session's
    /// prompter (`PromptRequest::Secret`) once per connect attempt, before the one-time
    /// code when [`otp`](Self::otp) is [`OtpMode::Append`].
    pub eap_password: Option<EapPassword>,
    /// EAP-TLS instead of a password: the authentication server's name and CA, which may
    /// differ from the gateway's, and our certificate and key.
    pub eap_tls: Option<EapTls>,
    /// A pre-shared key instead of EAP and of the gateway certificate; `ca_pem` is then
    /// unused and may be empty. Needs [`LegacyMechanism::IkePresharedKey`] in
    /// [`security`](Self::security).
    pub psk: Option<IkePresharedKey>,
    /// Tunnel MTU; default [`DEFAULT_MTU`].
    pub mtu: u16,
    /// Ask the gateway for an IPv6 address and IPv6 networks beside the IPv4 ones; default
    /// false. A gateway that gives none leaves the session with IPv4 and a warning. Some
    /// gateways refuse the whole tunnel when asked for both (`TS_UNACCEPTABLE`). Needs an
    /// MTU of 1280 or more, and excludes [`fortigate_compat`](Self::fortigate_compat),
    /// with which it was never tested.
    pub ipv6: bool,
    /// After this long without traffic from the gateway, the client checks that it is
    /// alive; default [`DEFAULT_DPD_INTERVAL`], allowed 10 s to 3600 s.
    pub dpd_interval: Duration,
    /// The legacy mechanisms this connection may use; none by default. An IKEv2 tunnel
    /// knows [`LegacyMechanism::IkeRsaSha1Auth`] and [`LegacyMechanism::IkePresharedKey`].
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
            eap_tls: None,
            psk: None,
            mtu: DEFAULT_MTU,
            ipv6: false,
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
        self.validate_for(
            &[
                LegacyMechanism::IkeRsaSha1Auth,
                LegacyMechanism::IkePresharedKey,
            ],
            "an IKEv2 tunnel",
        )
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
        self.validate_client_auth()?;
        if self.psk.is_none() {
            GatewayTrust::from_pem(&self.ca_pem)
                .map_err(|e| VpnError::Config(format!("ca: {e}")))?;
        }
        GatewayId::parse(&self.gateway_id)
            .map_err(|e| VpnError::Config(format!("gateway_id: {e}")))?;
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
        if self.ipv6 && self.mtu < MIN_IPV6_MTU {
            return Err(VpnError::Config(format!(
                "ipv6 needs an mtu of {MIN_IPV6_MTU} or more, not {}",
                self.mtu
            )));
        }
        if self.ipv6 && self.fortigate_compat {
            return Err(VpnError::Config(
                "ipv6 and fortigate_compat exclude each other: IPv6 was never tested with a \
                 FortiGate"
                    .into(),
            ));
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

    /// One method, with what it needs and nothing of another.
    fn validate_client_auth(&self) -> Result<(), VpnError> {
        let refuse = |why: &str| Err(VpnError::Config(why.into()));
        if self.eap_tls.is_some() || self.psk.is_some() {
            if self.eap_tls.is_some() && self.psk.is_some() {
                return refuse("eap_tls and psk exclude each other");
            }
            if self.eap_password.is_some() || self.otp != OtpMode::None || self.push_wait.is_some()
            {
                return refuse("eap_password, otp and push_wait belong to EAP-MSCHAPv2 only");
            }
        }
        if let Some(psk) = &self.psk {
            self.security
                .require(LegacyMechanism::IkePresharedKey, "an IKE pre-shared key")?;
            if psk.as_bytes().is_empty() {
                return refuse("psk is empty");
            }
            if self.policy().allows(LegacyMechanism::IkeRsaSha1Auth) {
                return refuse(
                    "ike-rsa-sha1-auth and fortigate_compat are about the gateway \
                     certificate, which a psk connection does not use",
                );
            }
            if !self.eap_identity.is_empty() {
                client_id(&self.eap_identity)?;
            }
            return Ok(());
        }
        eap_id(&self.eap_identity)?;
        if let Some(auth) = &self.eap_tls {
            PeerFactory::with_policy(auth.clone(), EAP_TLS_POLICY).map_err(|e| {
                VpnError::Config(format!("invalid IKEv2 EAP-TLS configuration: {e}"))
            })?;
        }
        Ok(())
    }

    /// True when the client authenticates with a password over EAP-MSCHAPv2.
    pub(crate) fn uses_password(&self) -> bool {
        self.eap_tls.is_none() && self.psk.is_none()
    }

    /// True when connecting prompts the user: for the password when it is not set, or
    /// for a one-time code.
    pub fn needs_prompter(&self) -> bool {
        self.uses_password() && (self.eap_password.is_none() || self.otp == OtpMode::Append)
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

/// The IDi of a pre-shared key connection: an address, an RFC 822 address or a DNS name.
pub(crate) fn client_id(identity: &str) -> Result<Identification, VpnError> {
    if identity.contains('@') {
        validate_rfc822(identity)?;
        return Ok(Identification::new(
            id_type::RFC822_ADDR,
            identity.as_bytes().to_vec(),
        ));
    }
    GatewayId::parse(identity)
        .map(|id| id.idr())
        .map_err(|_| VpnError::Config("invalid IKE identity".into()))
}

/// The IDi of an EAP login: an RFC 822 address, or an opaque key id for a name without a
/// domain, such as the local account of a Windows server (`alice` or `HOST\alice`).
pub(crate) fn eap_id(identity: &str) -> Result<Identification, VpnError> {
    if identity.contains('@') {
        return client_id(identity);
    }
    let printable = identity.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if identity.is_empty() || identity.len() > MAX_IDENTITY_LEN || !printable {
        return Err(VpnError::Config(
            "eap_identity must be user@domain or a user name of printable ASCII without spaces"
                .into(),
        ));
    }
    Ok(Identification::new(
        id_type::KEY_ID,
        identity.as_bytes().to_vec(),
    ))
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
    fn ipv6_needs_its_minimum_mtu_and_excludes_fortigate() {
        let ca = crate::verifier::tests::TestCa::new("ca");
        let mut c = config("192.0.2.1:4500".parse().unwrap(), ca.pem.clone());
        c.gateway_id = crate::verifier::tests::GATEWAY.into();
        assert!(!c.ipv6, "off by default");
        c.mtu = 1279;
        c.validate().unwrap();
        c.ipv6 = true;
        assert!(matches!(c.validate(), Err(VpnError::Config(m)) if m.contains("1280")));
        c.mtu = 1280;
        c.validate().unwrap();
        c.fortigate_compat = true;
        assert!(matches!(c.validate(), Err(VpnError::Config(m)) if m.contains("fortigate_compat")));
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
    fn an_eap_login_may_be_a_name_without_a_domain() {
        for (name, kind) in [
            ("user@example.test", id_type::RFC822_ADDR),
            ("alice", id_type::KEY_ID),
            (r"HOST\alice", id_type::KEY_ID),
        ] {
            let expected = Identification::new(kind, name.as_bytes().to_vec());
            assert_eq!(eap_id(name).unwrap(), expected);
        }
        for bad in ["", "two words", "user@", "@x", "a@b@c", "\u{e9}ve", "a\nb"] {
            assert!(eap_id(bad).is_err(), "{bad:?}");
        }
        assert!(eap_id(&"a".repeat(MAX_IDENTITY_LEN)).is_ok());
        assert!(eap_id(&"a".repeat(MAX_IDENTITY_LEN + 1)).is_err());
    }

    #[test]
    fn password_debug_is_redacted() {
        let p = EapPassword::new("hunter2".into());
        assert_eq!(format!("{p:?}"), "EapPassword(<redacted>)");
        assert_eq!(p.secret().expose_secret(), "hunter2");
    }
}

//! Connection settings for one IKEv2 gateway.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use vpn_core::VpnError;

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

/// The EAP-MSCHAPv2 password. Held in a [`secrecy::SecretString`], zeroized on drop and
/// never printed; load it from a 0600 file, never from an environment variable or a
/// command-line argument (ADR 0005).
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
/// authentication and an ECDSA gateway certificate.
///
/// Experimental: AES-GCM only, one child SA, no rekeying, no MOBIKE, no fragmentation;
/// see ADR 0007.
#[derive(Debug)]
pub struct IpsecConfig {
    /// Gateway UDP endpoint (normally port 4500).
    pub gateway: SocketAddr,
    /// PEM certificate(s) of the CA that signed the gateway certificate. Only this CA is
    /// trusted; the system trust store is never used.
    pub ca_pem: String,
    /// The gateway's identity: a DNS name or an IP address. It must match the gateway's
    /// IDr and a subjectAltName of its certificate.
    pub gateway_id: String,
    /// EAP identity, an RFC 822 address; also sent as `ID_RFC822_ADDR` in IDi.
    pub eap_identity: String,
    /// EAP-MSCHAPv2 password.
    pub eap_password: EapPassword,
    /// Tunnel MTU; default [`DEFAULT_MTU`].
    pub mtu: u16,
    /// After this long without traffic from the gateway, the client checks that it is
    /// alive; default [`DEFAULT_DPD_INTERVAL`], allowed 10 s to 3600 s.
    pub dpd_interval: Duration,
}

impl IpsecConfig {
    /// Checks every field; fails on anything unusable.
    pub fn validate(&self) -> Result<(), VpnError> {
        GatewayTrust::from_pem(&self.ca_pem).map_err(|e| VpnError::Config(format!("ca: {e}")))?;
        GatewayId::parse(&self.gateway_id)
            .map_err(|e| VpnError::Config(format!("gateway_id: {e}")))?;
        validate_rfc822(&self.eap_identity)?;
        if self.eap_password.is_empty() {
            return Err(VpnError::Config("eap_password is empty".into()));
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
        Ok(())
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

    /// A valid configuration for `ca_pem`; tests change single fields.
    pub(crate) fn config(gateway: SocketAddr, ca_pem: String) -> IpsecConfig {
        IpsecConfig {
            gateway,
            ca_pem,
            gateway_id: "gw.example.test".into(),
            eap_identity: "user@example.test".into(),
            eap_password: EapPassword::new("not-a-real-password".into()),
            mtu: DEFAULT_MTU,
            dpd_interval: DEFAULT_DPD_INTERVAL,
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

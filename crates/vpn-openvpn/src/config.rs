//! Connection settings for one OpenVPN server.

use std::fmt;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use vpn_core::{LegacyMechanism, SecurityPolicy, VpnError};
use vpn_trust::TrustStore;

use crate::static_key::StaticKey;

/// Tunnel MTU used when the server pushes no `tun-mtu`.
pub const DEFAULT_MTU: u16 = 1400;
/// Default client renegotiation interval: openvpn's `reneg-sec` default.
pub const DEFAULT_RENEG_SEC: Duration = Duration::from_secs(3600);
/// Largest accepted `reneg_sec`, as in openvpn's 32-bit option.
const MAX_RENEG_SEC: Duration = Duration::from_secs(u32::MAX as u64);

/// PEM-encoded client private key. Held in a [`secrecy::SecretBox`] that is zeroized
/// on drop and never printed. Zeroization is partial: rustls and ring keep their own
/// copies of the parsed key for the lifetime of a connection.
pub struct ClientKey(SecretBox<Vec<u8>>);

impl ClientKey {
    /// Wraps PEM text (`PRIVATE KEY`, `EC PRIVATE KEY` or `RSA PRIVATE KEY`).
    pub fn from_pem(pem: Vec<u8>) -> Self {
        Self(SecretBox::new(Box::new(pem)))
    }

    /// Parses the key into rustls' DER form.
    pub(crate) fn to_der(&self) -> Result<PrivateKeyDer<'static>, VpnError> {
        PrivateKeyDer::from_pem_slice(self.0.expose_secret())
            .map_err(|_| VpnError::Config("client key: no valid PEM private key".into()))
    }
}

impl fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientKey(<redacted>)")
    }
}

/// Digest of tls-auth control packet HMACs: openvpn's `auth` option.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TlsAuthDigest {
    /// HMAC-SHA1, openvpn's default when `auth` is not set.
    #[default]
    Sha1,
    /// HMAC-SHA256 (`auth SHA256`).
    Sha256,
    /// HMAC-SHA512 (`auth SHA512`).
    Sha512,
}

/// Protection of the control channel with a pre-shared static key. With either mode,
/// a control packet that fails authentication or the replay check is dropped before
/// the reliability layer and TLS see it.
#[derive(Debug, Default)]
pub enum ControlAuthConfig {
    /// No static key: control packets are neither authenticated nor encrypted.
    #[default]
    None,
    /// openvpn `tls-auth <file> 1` (or `key-direction 1`): every control packet carries
    /// an HMAC with `digest`, a packet id and a time. The client sends with the second
    /// key set of the file and receives with the first, so the server must use key
    /// direction 0; a server without a key direction does not interoperate.
    TlsAuth {
        /// The static key file shared with the server.
        key: StaticKey,
        /// The server's `auth` digest.
        digest: TlsAuthDigest,
    },
    /// openvpn `tls-crypt <file>` (version 1): every control packet is authenticated
    /// with HMAC-SHA256 and encrypted with AES-256-CTR. The key direction is fixed by
    /// the role, so the same file serves the server and every client.
    TlsCrypt(StaticKey),
}

/// Most remotes one configuration may list.
pub const MAX_REMOTES: usize = 8;
/// Longest username or password in bytes: openvpn's `USER_PASS_LEN` (128 with the NUL)
/// in builds without PKCS#11, the common server build.
pub const MAX_CREDENTIAL_LEN: usize = 127;

/// Client certificate authentication: openvpn `cert` and `key`.
#[derive(Debug)]
pub struct ClientCert {
    /// PEM client certificate, followed by any intermediates.
    pub cert_chain_pem: String,
    /// Private key matching the first certificate of `cert_chain_pem`.
    pub key: ClientKey,
}

/// Username and password authentication: openvpn `auth-user-pass`.
///
/// The password is sent in key method 2 of the handshake and of every renegotiation
/// until the server pushes an `auth-token`, which then replaces it.
pub struct UserAuth {
    /// Username, sent as is: printable characters, at most [`MAX_CREDENTIAL_LEN`] bytes.
    pub username: String,
    /// Password, at most [`MAX_CREDENTIAL_LEN`] bytes and no NUL. `None` asks for it
    /// through the session's prompter (`PromptRequest::Secret`) once per connect attempt.
    pub password: Option<SecretString>,
}

impl fmt::Debug for UserAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let password = if self.password.is_some() {
            "<redacted>"
        } else {
            "<prompt>"
        };
        f.debug_struct("UserAuth")
            .field("username", &self.username)
            .field("password", &password)
            .finish()
    }
}

/// Settings for one OpenVPN server reached over UDP or TCP.
///
/// Experimental: TLS-EKM data keys and AES-256-GCM only, no compression. The client
/// authenticates with a certificate, a username and password, or both. Control packets
/// can be protected with tls-auth or tls-crypt (version 1). Renegotiations started by
/// either side keep the tunnel up past the server's `reneg-sec`.
///
/// Start from [`OpenVpnConfig::new`] and set the other fields; later versions may add some.
///
/// ```no_run
/// use vpn_openvpn::{OpenVpnConfig, UserAuth};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let ca = std::fs::read_to_string("ca.pem")?;
/// let mut config = OpenVpnConfig::new(vec!["vpn.example.com:1194".into()], ca);
/// config.verify_x509_name = Some("vpn.example.com".into());
/// config.user_auth = Some(UserAuth {
///     username: "alice".into(),
///     password: None, // asked through the session's prompter
/// });
/// config.redirect_gateway = true;
/// config.validate()?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub struct OpenVpnConfig {
    /// Server endpoints as `host:port` (`[v6]:port` for an IPv6 literal); 1 to
    /// [`MAX_REMOTES`]. `tcp://host:port` reaches the server over TCP; without a scheme,
    /// or with `udp://`, the transport is UDP. Prefer UDP: TCP inside a TCP tunnel stalls
    /// when the path loses packets, so list TCP remotes after the UDP ones, for networks
    /// that block UDP. Each is resolved again on every attempt, and every address it
    /// resolves to is tried. An attempt walks the list from where the previous one left
    /// off: the remote that last connected, or the one after those that failed.
    ///
    /// A rebinding session can reconnect to another remote than the one it started
    /// with. That reconnect survives only if the new server hands out the same address,
    /// routes, DNS servers and MTU; otherwise the session ends as `Failed` ("negotiated
    /// tunnel configuration changed"). List remotes of one service that share its
    /// address pool, or pin clients to fixed addresses.
    pub remotes: Vec<String>,
    /// PEM certificate(s) of the CA that signed the server certificate. Only this CA
    /// is trusted; the system trust store is never used. With `X509 CRL` blocks beside it,
    /// every certificate of the server's chain needs a current revocation list of its
    /// issuer that does not name it.
    pub ca_pem: String,
    /// Client certificate and key; `None` for a server that asks for no certificate
    /// (`verify-client-cert none`), which then needs `user_auth`.
    pub client_cert: Option<ClientCert>,
    /// Username and password; `None` sends none.
    pub user_auth: Option<UserAuth>,
    /// When set, the server certificate's subject common name must equal this value
    /// (openvpn `verify-x509-name <name> name`). Unset, as in openvpn, any server
    /// certificate the configured CA issued is accepted, so every server that CA ever
    /// certified can impersonate this one; set it unless the CA certifies only this
    /// server. [`OpenVpnEngine::new`](crate::OpenVpnEngine::new) logs a warning when it
    /// is unset. Required with `user_auth`, so the password never goes to another
    /// server of the same CA, unless `insecure_any_server_name` is set.
    pub verify_x509_name: Option<String>,
    /// Allows `user_auth` without `verify_x509_name`. Default false.
    pub insecure_any_server_name: bool,
    /// Tunnel MTU when the server pushes no `tun-mtu`; default [`DEFAULT_MTU`].
    pub mtu: u16,
    /// Client renegotiation interval (openvpn `reneg-sec`), counted from the
    /// establishment of each data channel key: when it passes, the client starts a
    /// renegotiation unless the server already did. Default [`DEFAULT_RENEG_SEC`];
    /// [`Duration::ZERO`] disables the client timer and leaves renegotiation to the
    /// server and the packet-id limit. Whole seconds as in openvpn, at most
    /// `u32::MAX`: a value with a sub-second fraction, or a larger one, is refused.
    pub reneg_sec: Duration,
    /// tls-auth or tls-crypt static key; default [`ControlAuthConfig::None`]. It must
    /// match the server's: with another key or mode every server packet is dropped and
    /// the connect fails with a handshake timeout.
    pub control_auth: ControlAuthConfig,
    /// The legacy mechanisms this connection may use; none by default. OpenVPN knows
    /// [`LegacyMechanism::OpenVpnTls12WithoutEms`] and
    /// [`LegacyMechanism::OpenVpnTls1PrfDataKeys`], which are independent: an old server
    /// may need either or both.
    pub security: SecurityPolicy,
    /// Send every IPv4 destination of the session through the tunnel, also when the server
    /// does not push `redirect-gateway` (openvpn `redirect-gateway` in a client
    /// configuration). Default false: only the networks the server pushes. The server must
    /// forward the traffic. The routes of the host never change. IPv6 destinations have
    /// their own setting, [`redirect_gateway_ipv6`](Self::redirect_gateway_ipv6).
    pub redirect_gateway: bool,
    /// The same for every IPv6 destination (openvpn `redirect-gateway ipv6`). Default
    /// false. It needs a server that assigns an IPv6 address; without one the session
    /// carries only IPv4 and reports a warning.
    pub redirect_gateway_ipv6: bool,
}

impl OpenVpnConfig {
    /// A configuration for the servers `remotes`, whose certificates the CA in `ca_pem`
    /// signed, with every other field at its default. It names no way to log in yet: set
    /// [`client_cert`](Self::client_cert), or [`user_auth`](Self::user_auth) with
    /// [`verify_x509_name`](Self::verify_x509_name), or both.
    pub fn new(remotes: Vec<String>, ca_pem: impl Into<String>) -> Self {
        Self {
            remotes,
            ca_pem: ca_pem.into(),
            client_cert: None,
            user_auth: None,
            verify_x509_name: None,
            insecure_any_server_name: false,
            mtu: DEFAULT_MTU,
            reneg_sec: DEFAULT_RENEG_SEC,
            control_auth: ControlAuthConfig::None,
            security: SecurityPolicy::STRICT,
            redirect_gateway: false,
            redirect_gateway_ipv6: false,
        }
    }

    /// Parses the certificates and key and checks every field; fails on anything
    /// unusable. A password never reaches the error.
    pub fn validate(&self) -> Result<(), VpnError> {
        if self.remotes.is_empty() || self.remotes.len() > MAX_REMOTES {
            return Err(VpnError::Config(format!(
                "remotes: 1 to {MAX_REMOTES} required, got {}",
                self.remotes.len()
            )));
        }
        for remote in &self.remotes {
            validate_remote(remote)?;
        }
        self.security.only(
            &[
                LegacyMechanism::OpenVpnTls12WithoutEms,
                LegacyMechanism::OpenVpnTls1PrfDataKeys,
            ],
            "OpenVPN",
        )?;
        parse_ca(&self.ca_pem)?;
        if let Some(cert) = &self.client_cert {
            parse_certs(&cert.cert_chain_pem, "client certificate")?;
            cert.key.to_der()?;
        }
        match &self.user_auth {
            None if self.client_cert.is_none() => {
                return Err(VpnError::Config(
                    "a client certificate, user_auth, or both are required".into(),
                ));
            }
            None => {}
            Some(auth) => {
                validate_username(&auth.username)?;
                if let Some(password) = &auth.password {
                    validate_password(password.expose_secret())?;
                }
                let pinned = self
                    .verify_x509_name
                    .as_deref()
                    .is_some_and(|n| !n.trim().is_empty());
                if !pinned && !self.insecure_any_server_name {
                    return Err(VpnError::Config(
                        "user_auth sends a password: set verify_x509_name to the server \
                         certificate's common name (not empty), or \
                         insecure_any_server_name = true"
                            .into(),
                    ));
                }
            }
        }
        if !(576..=9000).contains(&self.mtu) {
            return Err(VpnError::Config(format!(
                "mtu {} outside 576..=9000",
                self.mtu
            )));
        }
        if self.reneg_sec.subsec_nanos() != 0 || self.reneg_sec > MAX_RENEG_SEC {
            return Err(VpnError::Config(format!(
                "reneg_sec {:?} must be whole seconds, at most {} s; zero disables",
                self.reneg_sec,
                MAX_RENEG_SEC.as_secs()
            )));
        }
        Ok(())
    }

    /// True when a connect attempt asks the user for the password.
    pub fn needs_prompter(&self) -> bool {
        self.user_auth
            .as_ref()
            .is_some_and(|a| a.password.is_none())
    }
}

/// How a remote is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

/// The transport a remote names, and the rest: its `host:port`.
pub(crate) fn split_transport(remote: &str) -> (Transport, &str) {
    if let Some(rest) = remote.strip_prefix("tcp://") {
        (Transport::Tcp, rest)
    } else {
        (
            Transport::Udp,
            remote.strip_prefix("udp://").unwrap_or(remote),
        )
    }
}

/// `host:port`, with or without a scheme: a non-empty host of printable ASCII and a non-zero port; an IPv6
/// literal is bracketed. Resolution happens on each connect attempt.
fn validate_remote(remote: &str) -> Result<(), VpnError> {
    let bad = || {
        VpnError::Config(format!(
            "remote {:?}: expected host:port or tcp://host:port",
            vpn_core::sanitize_text(remote.as_bytes(), 64)
        ))
    };
    let (_, address) = split_transport(remote);
    let (host, port) = address.rsplit_once(':').ok_or_else(bad)?;
    let host = match host.strip_prefix('[') {
        Some(rest) => {
            let v6 = rest.strip_suffix(']').ok_or_else(bad)?;
            v6.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
            v6
        }
        None if host.contains(':') => return Err(bad()),
        None => host,
    };
    // A `/` would be another scheme, or a path.
    let printable = host
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b'/');
    if host.is_empty() || host.len() > 253 || !printable {
        return Err(bad());
    }
    match port.parse::<u16>() {
        Ok(p) if p != 0 => Ok(()),
        _ => Err(bad()),
    }
}

/// Non-empty, no control characters, at most [`MAX_CREDENTIAL_LEN`] bytes.
fn validate_username(username: &str) -> Result<(), VpnError> {
    if username.is_empty()
        || username.len() > MAX_CREDENTIAL_LEN
        || username.chars().any(char::is_control)
    {
        return Err(VpnError::Config(format!(
            "username: 1 to {MAX_CREDENTIAL_LEN} bytes without control characters required"
        )));
    }
    Ok(())
}

/// At most [`MAX_CREDENTIAL_LEN`] bytes and no NUL; the value never reaches the error.
pub(crate) fn validate_password(password: &str) -> Result<(), VpnError> {
    if password.len() > MAX_CREDENTIAL_LEN || password.contains('\0') {
        return Err(VpnError::Config(format!(
            "password: at most {MAX_CREDENTIAL_LEN} bytes and no NUL"
        )));
    }
    Ok(())
}

/// The CA certificates and revocation lists in `pem`; at least one certificate is required.
pub(crate) fn parse_ca(pem: &str) -> Result<TrustStore, VpnError> {
    TrustStore::from_pem(pem).map_err(|e| VpnError::Config(format!("ca: {e}")))
}

/// Parses every certificate in `pem`; at least one is required.
pub(crate) fn parse_certs(pem: &str, what: &str) -> Result<Vec<CertificateDer<'static>>, VpnError> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| VpnError::Config(format!("{what}: invalid PEM certificate")))?;
    if certs.is_empty() {
        return Err(VpnError::Config(format!("{what}: no certificate")));
    }
    // Here a list would have no effect, which its owner must learn.
    if vpn_trust::supplied_lists(pem) != Some(0) {
        return Err(VpnError::Config(format!(
            "{what}: more than certificates and keys; revocation lists belong beside the CA"
        )));
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_revocation_list_beside_the_client_certificate_is_refused() {
        let certificate = vpn_trust::testing::expired_ca().pem();
        assert_eq!(parse_certs(&certificate, "cert").unwrap().len(), 1);
        let list = "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n";
        let e = parse_certs(&format!("{certificate}{list}"), "cert").unwrap_err();
        assert!(e.to_string().contains("beside the CA"), "{e}");
    }

    #[test]
    fn key_debug_is_redacted() {
        let k = ClientKey::from_pem(b"-----BEGIN PRIVATE KEY-----".to_vec());
        assert_eq!(format!("{k:?}"), "ClientKey(<redacted>)");
    }

    /// A valid certificate-only configuration for `pki`.
    fn valid(pki: &crate::testing::Pki) -> OpenVpnConfig {
        let mut cfg = OpenVpnConfig::new(vec!["127.0.0.1:1194".into()], &pki.ca.pem);
        cfg.client_cert = Some(ClientCert {
            cert_chain_pem: pki.client.pem.clone(),
            key: ClientKey::from_pem(pki.client.key.serialize_pem().into_bytes()),
        });
        cfg
    }

    fn user(username: &str, password: Option<&str>) -> Option<UserAuth> {
        Some(UserAuth {
            username: username.into(),
            password: password.map(SecretString::from),
        })
    }

    fn config_error(cfg: &OpenVpnConfig) -> String {
        match cfg.validate() {
            Err(VpnError::Config(m)) => m,
            other => panic!("expected a configuration error, got {other:?}"),
        }
    }

    #[test]
    fn only_openvpn_mechanisms_can_be_allowed() {
        let mut cfg = valid(&crate::testing::Pki::new());
        cfg.security = LegacyMechanism::ALL.into_iter().take(2).collect();
        cfg.validate().unwrap();
        cfg.security = SecurityPolicy::STRICT.allow(LegacyMechanism::PppMschapv2);
        assert!(config_error(&cfg).contains("does not apply to OpenVPN"));
    }

    /// `new` alone never connects to a server without a login, and allows nothing unsafe.
    #[test]
    fn a_new_configuration_is_strict_and_needs_a_login() {
        let pki = crate::testing::Pki::new();
        let cfg = OpenVpnConfig::new(vec!["127.0.0.1:1194".into()], &pki.ca.pem);
        assert_eq!(cfg.security, SecurityPolicy::STRICT);
        assert!(!cfg.insecure_any_server_name);
        assert!(!cfg.redirect_gateway && !cfg.redirect_gateway_ipv6);
        config_error(&cfg);
    }

    #[test]
    fn garbage_is_rejected() {
        let mut cfg = OpenVpnConfig::new(vec!["127.0.0.1:1194".into()], "not pem");
        cfg.client_cert = Some(ClientCert {
            cert_chain_pem: String::new(),
            key: ClientKey::from_pem(Vec::new()),
        });
        assert!(matches!(cfg.validate(), Err(VpnError::Config(_))));
    }

    #[test]
    fn remotes_must_be_one_to_eight_host_port_strings() {
        let pki = crate::testing::Pki::new();
        let mut cfg = valid(&pki);
        for ok in [
            "vpn.example.net:1194",
            "10.0.0.1:443",
            "[2001:db8::1]:1194",
            "localhost:65535",
            "tcp://vpn.example.net:443",
            "tcp://[2001:db8::1]:443",
            "udp://10.0.0.1:1194",
        ] {
            cfg.remotes = vec![ok.into()];
            cfg.validate().unwrap();
        }
        for bad in [
            "",
            "vpn.example.net",
            ":1194",
            "host:0",
            "host:65536",
            "host:port",
            "2001:db8::1:1194",
            "[not-v6]:1194",
            "two words:1194",
            "tab\there:1194",
            "tcp://",
            "tcp://host",
            "tcp6://host:443",
            "tcp://udp://host:443",
            "https://host:443",
        ] {
            cfg.remotes = vec![bad.into()];
            assert!(config_error(&cfg).contains("expected host:port"), "{bad:?}");
        }
        cfg.remotes = Vec::new();
        assert!(config_error(&cfg).contains("remotes"));
        cfg.remotes = vec!["127.0.0.1:1194".to_owned(); MAX_REMOTES];
        cfg.validate().unwrap();
        cfg.remotes.push("127.0.0.1:1194".into());
        assert!(config_error(&cfg).contains("remotes"));
    }

    #[test]
    fn certificate_or_user_auth_is_required() {
        let pki = crate::testing::Pki::new();
        let mut cfg = valid(&pki);
        cfg.client_cert = None;
        assert!(config_error(&cfg).contains("client certificate, user_auth"));
        cfg.user_auth = user("alice", Some("secret"));
        cfg.verify_x509_name = Some("server".into());
        cfg.validate().unwrap();
    }

    #[test]
    fn user_auth_requires_a_pinned_server_name_unless_waived() {
        let pki = crate::testing::Pki::new();
        let mut cfg = valid(&pki);
        cfg.user_auth = user("alice", Some("secret"));
        assert!(config_error(&cfg).contains("verify_x509_name"));
        cfg.insecure_any_server_name = true;
        cfg.validate().unwrap();
        cfg.insecure_any_server_name = false;
        for empty in ["", "  "] {
            cfg.verify_x509_name = Some(empty.into());
            assert!(config_error(&cfg).contains("verify_x509_name"), "{empty:?}");
        }
        cfg.verify_x509_name = Some("server".into());
        cfg.validate().unwrap();
    }

    #[test]
    fn credentials_are_bounded_and_printable_and_never_echoed() {
        let pki = crate::testing::Pki::new();
        let mut cfg = valid(&pki);
        cfg.verify_x509_name = Some("server".into());
        let longest = "u".repeat(MAX_CREDENTIAL_LEN);
        for (username, password) in [
            ("alice", Some("")),
            ("alice smith", Some("pa ss,word\u{e9}")),
            (longest.as_str(), Some(longest.as_str())),
            ("alice", None),
        ] {
            cfg.user_auth = user(username, password);
            cfg.validate().unwrap();
        }
        let too_long = "u".repeat(MAX_CREDENTIAL_LEN + 1);
        for username in ["", "ali\nce", "ali\0ce", "\u{7f}", too_long.as_str()] {
            cfg.user_auth = user(username, Some("secret"));
            assert!(config_error(&cfg).contains("username"), "{username:?}");
        }
        for password in ["sec\0ret-NUL", &format!("{too_long}-LONG")] {
            cfg.user_auth = user("alice", Some(password));
            let m = config_error(&cfg);
            assert!(m.contains("password") && !m.contains("ret-") && !m.contains("LONG"));
        }
    }

    #[test]
    fn debug_never_shows_the_password() {
        let auth = user("alice", Some("hunter2")).unwrap();
        let shown = format!("{auth:?}");
        assert!(shown.contains("alice") && shown.contains("<redacted>"));
        assert!(!shown.contains("hunter2"));
        assert!(format!("{:?}", user("alice", None).unwrap()).contains("<prompt>"));
    }

    #[test]
    fn a_missing_password_needs_a_prompter() {
        let pki = crate::testing::Pki::new();
        let mut cfg = valid(&pki);
        assert!(!cfg.needs_prompter());
        cfg.user_auth = user("alice", Some("secret"));
        assert!(!cfg.needs_prompter());
        cfg.user_auth = user("alice", None);
        assert!(cfg.needs_prompter());
    }

    #[test]
    fn reneg_sec_must_be_whole_seconds_within_u32() {
        let pki = crate::testing::Pki::new();
        let mut cfg = valid(&pki);
        for bad in [
            Duration::from_millis(500),
            Duration::from_millis(1500),
            MAX_RENEG_SEC + Duration::from_secs(1),
            Duration::MAX,
        ] {
            cfg.reneg_sec = bad;
            assert!(
                matches!(cfg.validate(), Err(VpnError::Config(m)) if m.contains("reneg_sec")),
                "{bad:?}"
            );
        }
        for ok in [
            Duration::ZERO,
            Duration::from_secs(1),
            DEFAULT_RENEG_SEC,
            MAX_RENEG_SEC,
        ] {
            cfg.reneg_sec = ok;
            cfg.validate().unwrap();
        }
    }
}

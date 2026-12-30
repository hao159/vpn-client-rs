//! Public API of vpn-client-rs: isolated VPN sessions that open TCP and UDP sockets
//! through an in-process tunnel.
//!
//! A [`VpnClient`] creates [`Session`]s. Each session owns one tunnel and one userspace
//! network stack, so sessions with identical tunnel addresses never share routes,
//! sockets or ports. Nothing touches the host's interfaces, routes or DNS.
//!
//! ```no_run
//! use std::path::Path;
//!
//! use tokio::io::{AsyncReadExt, AsyncWriteExt};
//! use vpn_client::{ConnectOptions, Profile, VpnClient};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # #[cfg(any(feature = "wireguard", feature = "ipsec", feature = "openvpn", feature = "sstp"))]
//! # {
//!     let profile = Profile::load(Path::new("/etc/vpn-client/profiles"), "company")?;
//!     let client = VpnClient::new();
//!     let session = client
//!         .connect(profile.into_connect_config()?, ConnectOptions::default())
//!         .await?;
//!     let mut stream = session.tcp_connect("10.99.0.1:7".parse()?).await?;
//!     stream.write_all(b"hello\n").await?;
//!     let mut buf = [0u8; 1024];
//!     let n = stream.read(&mut buf).await?;
//!     println!("received {n} bytes: {}", String::from_utf8_lossy(&buf[..n]));
//!     drop(stream);
//!     session.disconnect().await?;
//! # }
//!     Ok(())
//! }
//! ```
//!
//! # Overview
//!
//! - [`Profile`] loads a WireGuard, OpenVPN, IPsec, SSTP or L2TP profile and its checked
//!   files into a [`ConnectConfig`]. An application can also build the configuration in
//!   code, which Fortinet SSL VPN and CSTP always need: start from the type's `new` or
//!   `default` and set its fields.
//! - [`VpnClient::connect`] establishes the tunnel and returns a [`Session`];
//!   [`VpnClient::connect_rebinding`] also replaces a lost WireGuard, OpenVPN, IPsec,
//!   certificate-based SSTP, L2TP/IPsec or fresh-cookie-enabled CSTP
//!   tunnel on the same session. [`ConnectOptions`] carries timeouts, retries, cancellation and the
//!   [`Prompter`] for interactive authentication.
//! - A [`Session`] opens [`TcpStream`]s and [`UdpSocket`]s through its tunnel, resolves
//!   names with its own DNS servers ([`Session::resolve`]), and reports
//!   [`SessionState`] and [`SessionEvent`]s.
//! - Every fallible call returns [`Error`].
//!
//! # Features
//!
//! | Feature | Default | Engine | Stability |
//! | --- | --- | --- | --- |
//! | `wireguard` | yes | WireGuard (boringtun) and TOML profiles | 0.x: patch releases do not break it |
//! | `openvpn` | no | OpenVPN over UDP or TCP, client certificates, passwords | experimental |
//! | `ipsec` | no | IKEv2/IPsec, EAP-MSCHAPv2 or EAP-TLS, UDP-encapsulated ESP | experimental |
//! | `fortissl` | no | Fortinet SSL VPN tunnel mode | experimental |
//! | `anyconnect` | no | IPv4 or dual-stack split CSTP over TLS, caller-authorized cookie | experimental |
//! | `sstp` | no | SSTP over verified TLS, EAP-TLS 1.3, IPv4 split routes, TOML profiles | experimental |
//! | `l2tp` | no | L2TP/IPsec: IKEv2 transport mode, PPP EAP-TLS, IPv4 split routes, TOML profiles | experimental |
//! | `mock` | no | In-process mock engine for tests | test surface, no promise |
//!
//! [`protocols`] lists the compiled-in engines. The stability classes come from ADR 0009
//! and the verified scope of each protocol from `docs/PROTOCOL_MATRIX.md` in the
//! repository. The repository's user guide (`docs/guide/`) covers installation,
//! profiles, the `vpn-client` CLI and this API with compiled examples
//! (`crates/vpn-client/examples/`).

// Only the Windows ACL module may use `unsafe`; see `Cargo.toml` and ADR 0009.
#![cfg_attr(not(windows), forbid(unsafe_code))]

#[cfg(not(any(
    feature = "wireguard",
    feature = "openvpn",
    feature = "ipsec",
    feature = "fortissl",
    feature = "anyconnect",
    feature = "sstp",
    feature = "mock"
)))]
compile_error!(
    "enable at least one of the `wireguard`, `openvpn`, `ipsec`, `fortissl`, `anyconnect`, `sstp`, `l2tp` or `mock` features"
);

mod client;
mod dns;
mod error;
#[doc(hidden)]
pub mod platform;
mod profile;
pub mod proxy;
mod session;
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;

#[cfg(feature = "l2tp-lab")]
#[doc(hidden)]
pub use client::L2tpLabSession;
pub use client::{ConnectConfig, ConnectOptions, VpnClient};
pub use error::{DnsError, Error};
/// Networks, for routes and tunnel addresses.
pub use ipnet::{IpNet, Ipv4Net, Ipv6Net};
#[cfg(feature = "ipsec")]
#[doc(hidden)]
pub use profile::IpsecSection;
#[cfg(feature = "l2tp")]
#[doc(hidden)]
pub use profile::L2tpSection;
#[cfg(feature = "sstp")]
#[doc(hidden)]
pub use profile::SstpSection;
#[cfg(feature = "openvpn")]
#[doc(hidden)]
pub use profile::ovpn;
#[doc(hidden)]
pub use profile::{NewFile, ProfileSection, write_profile};
#[cfg(feature = "openvpn")]
#[doc(hidden)]
pub use profile::{OpenVpnSection, UserAuthSection};
#[cfg(feature = "wireguard")]
#[doc(hidden)]
pub use profile::{PeerSection, WireGuardSection};
pub use profile::{Profile, ProfileReconnect};
/// DER certificates and keys, for the PPP and EAP-TLS configurations.
#[cfg(any(feature = "ipsec", feature = "sstp"))]
pub use rustls::pki_types;
/// A password or answer that is wiped from memory and never printed.
pub use secrecy::SecretString;
pub use session::Session;
/// Cancels a session from outside, for [`SessionOptions::cancel`].
pub use tokio_util::sync::CancellationToken;
#[cfg(feature = "anyconnect")]
pub use vpn_anyconnect::AnyConnectConfig;
#[cfg(feature = "mock")]
pub use vpn_core::mock::{MockBehavior, MockEngine, MockPeers};
pub use vpn_core::{
    Capabilities, ChannelPrompter, Direction, LegacyMechanism, OperatingMode, OtpMode,
    PendingPrompt, PromptAnswer, PromptAnswers, PromptId, PromptRequest, Prompter, ProtocolKind,
    ReconnectPolicy, RecoveryPolicy, RecoveryStop, SecurityPolicy, SecurityWarning, SessionEvent,
    SessionId, SessionOptions, SessionState, TunnelConfig, VpnError, prompt_channel, sanitize_text,
};
#[cfg(feature = "fortissl")]
pub use vpn_fortissl::{
    Auth as FortiSslAuth, ClientCertificate as FortiSslClientCertificate, FortiSslConfig,
    FortiSslCookie, Gateway as FortiSslGateway,
};
#[cfg(feature = "ipsec")]
pub use vpn_ipsec::{
    EapPassword, EapTls as IpsecEapTls, EapTlsServer as IpsecEapTlsServer, IkePresharedKey,
    IpsecConfig,
};
#[cfg(feature = "l2tp")]
pub use vpn_ipsec::{IkeVersion, L2tpConfig, L2tpEapTls, L2tpGateway, L2tpPppAuth};
#[cfg(feature = "l2tp-lab")]
#[doc(hidden)]
pub use vpn_ipsec::{L2tpLabAuth, L2tpLabGateway};
pub use vpn_netstack::{TcpStream, UdpSocket};
#[cfg(feature = "openvpn")]
pub use vpn_openvpn::{
    ClientCert, ClientKey, ControlAuthConfig, OpenVpnConfig, StaticKey, TlsAuthDigest, UserAuth,
};
#[cfg(any(feature = "sstp", feature = "l2tp"))]
pub use vpn_ppp_eap::ChapCredentials;
#[cfg(feature = "sstp")]
pub use vpn_sstp::{EapTls as SstpEapTls, Gateway as SstpGateway, SstpConfig};
#[cfg(feature = "wireguard")]
pub use vpn_wireguard::{PeerConfig, PresharedKey, PrivateKey, PublicKey, WireGuardConfig};

/// Capabilities of every compiled-in protocol, in this order: WireGuard (feature
/// `wireguard`), OpenVPN (feature `openvpn`, experimental), IPsec (feature `ipsec`,
/// experimental), Fortinet SSL VPN (feature `fortissl`, experimental),
/// IPv4 or dual-stack CSTP (feature `anyconnect`, experimental), SSTP (feature `sstp`, experimental),
/// L2TP/IPsec (feature `l2tp`, experimental), then Mock
/// (feature `mock`).
pub fn protocols() -> Vec<Capabilities> {
    Vec::from([
        #[cfg(feature = "wireguard")]
        vpn_wireguard::WireGuardEngine::static_capabilities(),
        #[cfg(feature = "openvpn")]
        vpn_openvpn::OpenVpnEngine::static_capabilities(),
        #[cfg(feature = "ipsec")]
        vpn_ipsec::IpsecEngine::static_capabilities(),
        #[cfg(feature = "fortissl")]
        vpn_fortissl::FortiSslEngine::static_capabilities(),
        #[cfg(feature = "anyconnect")]
        vpn_anyconnect::AnyConnectEngine::static_capabilities(),
        #[cfg(feature = "sstp")]
        vpn_sstp::SstpEngine::static_capabilities(),
        #[cfg(feature = "l2tp")]
        vpn_ipsec::L2tpEngine::static_capabilities(),
        #[cfg(feature = "mock")]
        vpn_core::mock::MockEngine::static_capabilities(),
    ])
}

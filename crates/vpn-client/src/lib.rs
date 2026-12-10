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
//!     Ok(())
//! }
//! ```

// Only the Windows ACL module may use `unsafe`; see `Cargo.toml` and ADR 0009.
#![cfg_attr(not(windows), forbid(unsafe_code))]

#[cfg(not(any(
    feature = "wireguard",
    feature = "openvpn",
    feature = "ipsec",
    feature = "fortissl",
    feature = "mock"
)))]
compile_error!(
    "enable at least one of the `wireguard`, `openvpn`, `ipsec`, `fortissl` or `mock` features"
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

pub use client::{ConnectConfig, ConnectOptions, VpnClient};
pub use error::{DnsError, Error};
pub use profile::Profile;
pub use session::Session;
#[cfg(feature = "mock")]
pub use vpn_core::mock::{MockBehavior, MockEngine, MockPeers};
pub use vpn_core::{
    Capabilities, ChannelPrompter, Direction, OperatingMode, OtpMode, PendingPrompt, PromptAnswer,
    PromptAnswers, PromptId, PromptRequest, Prompter, ProtocolKind, ReconnectPolicy, SessionEvent,
    SessionId, SessionState, TunnelConfig, prompt_channel,
};
#[cfg(feature = "fortissl")]
pub use vpn_fortissl::{
    Auth as FortiSslAuth, ClientCertificate as FortiSslClientCertificate, FortiSslConfig,
    Gateway as FortiSslGateway,
};
#[cfg(feature = "ipsec")]
pub use vpn_ipsec::{EapPassword, IpsecConfig};
pub use vpn_netstack::{TcpStream, UdpSocket};
#[cfg(feature = "openvpn")]
pub use vpn_openvpn::{ClientKey, OpenVpnConfig};
#[cfg(feature = "wireguard")]
pub use vpn_wireguard::{PeerConfig, PresharedKey, PrivateKey, PublicKey, WireGuardConfig};

/// Capabilities of every compiled-in protocol, in this order: WireGuard (feature
/// `wireguard`), OpenVPN (feature `openvpn`, experimental), IPsec (feature `ipsec`,
/// experimental), Fortinet SSL VPN (feature `fortissl`, experimental), then Mock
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
        #[cfg(feature = "mock")]
        vpn_core::mock::MockEngine::static_capabilities(),
    ])
}

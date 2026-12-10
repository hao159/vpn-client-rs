//! WireGuard tunnel backend for vpn-client-rs, built on boringtun.
//!
//! [`WireGuardEngine`] implements [`vpn_core::VpnEngine`] in userspace: boringtun's
//! sans-IO `Tunn` runs over a tokio UDP socket, and decrypted IP packets travel over
//! the engine's packet channel to an in-process network stack. One engine serves one
//! peer; inner packets are checked against the peer's allowed IPs in both directions.

mod config;
mod driver;
mod engine;
mod filter;
mod keys;
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;

pub use config::{PeerConfig, WireGuardConfig};
pub use engine::WireGuardEngine;
pub use keys::{KeyError, PresharedKey, PrivateKey, PublicKey};

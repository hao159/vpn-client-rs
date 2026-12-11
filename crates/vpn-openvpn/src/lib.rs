//! Experimental OpenVPN backend for vpn-client-rs: UDP transport, certificate
//! authentication, TLS-EKM data keys and AES-256-GCM `DATA_V2` packets, in userspace.
//!
//! The control channel (`control`) is sans-I/O; the engine owns the UDP socket and
//! moves decrypted IP packets over the packet channel to an in-process network stack.
//! Renegotiations started by either side replace the data channel keys in place.
//! Control packets can be protected with a static key: tls-auth or tls-crypt v1
//! (`control_auth`). Compression, tls-crypt-v2, TCP transport and username/password
//! authentication are not supported; see ADR 0006.

mod config;
mod control;
mod control_auth;
mod data;
mod driver;
mod engine;
mod push;
mod reliable;
mod static_key;
mod tls;
mod wire;

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;

pub use config::{
    ClientKey, ControlAuthConfig, DEFAULT_MTU, DEFAULT_RENEG_SEC, OpenVpnConfig, TlsAuthDigest,
};
pub use engine::OpenVpnEngine;
pub use static_key::StaticKey;

//! Experimental OpenVPN backend for vpn-client-rs: UDP transport, certificate
//! authentication, TLS-EKM data keys and AES-256-GCM `DATA_V2` packets, in userspace.
//!
//! The control channel (`control`) is sans-I/O; the engine owns the UDP socket and
//! moves decrypted IP packets over the packet channel to an in-process network stack.
//! Renegotiations started by either side replace the data channel keys in place.
//! Compression, tls-auth/tls-crypt, TCP transport and username/password
//! authentication are not supported; see ADR 0006.

mod config;
mod control;
mod data;
mod driver;
mod engine;
mod push;
mod reliable;
mod tls;
mod wire;

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;

pub use config::{ClientKey, DEFAULT_MTU, DEFAULT_RENEG_SEC, OpenVpnConfig};
pub use engine::OpenVpnEngine;

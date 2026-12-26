//! Experimental OpenVPN backend for vpn-client-rs: UDP or TCP, certificate and
//! username/password authentication, TLS-EKM data keys and AES-256-GCM `DATA_V2`
//! packets (`DATA_V1` when the server assigns no peer id), in userspace.
//!
//! The control channel (`control`) is sans-I/O; the engine owns the connection (`link`) and
//! moves decrypted IP packets over the packet channel to an in-process network stack.
//! Renegotiations started by either side replace the data channel keys in place and
//! resend the credentials, or the server's `auth-token` once one is pushed. Control
//! packets can be protected with a static key: tls-auth or tls-crypt v1
//! (`control_auth`). Each connect attempt tries the configured remotes in order.
//! Compression, tls-crypt-v2 and challenge or pending authentication
//! are not supported; see ADR 0006 and ADR 0011.

mod config;
mod control;
mod control_auth;
mod data;
mod driver;
mod engine;
mod legacy_keys;
mod link;
mod push;
mod reliable;
mod static_key;
mod tls;
mod wire;

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;

pub use config::{
    ClientCert, ClientKey, ControlAuthConfig, DEFAULT_MTU, DEFAULT_RENEG_SEC, MAX_CREDENTIAL_LEN,
    MAX_REMOTES, OpenVpnConfig, TlsAuthDigest, UserAuth,
};
pub use engine::OpenVpnEngine;
pub use static_key::StaticKey;

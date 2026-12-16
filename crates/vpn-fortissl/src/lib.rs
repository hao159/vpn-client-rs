//! Experimental Fortinet SSL VPN backend for vpn-client-rs: tunnel mode (PPP over TLS)
//! in userspace.
//!
//! The portal login (`login`, `saml`) runs over a minimal HTTP/1.1 client
//! (`http`, `form`) on a verified TLS connection (`tls`) and yields the session
//! cookie; the tunnel configuration comes from an XML document (`xml`). The tunnel
//! carries PPP in 6-byte frames (`frame`) with hand-written LCP and IPCP (`ppp`,
//! `lcp`, `ipcp`); the `driver` bridges IPv4 packets to the netstack, and the
//! engine-owned portal sessions are logged out (`logout`). Explicit managed recovery
//! only uses fresh caller-owned cookies; these are never logged out by the engine. The wire protocol is unpublished; what
//! this crate relies on is recorded in `docs/research/fortinet-protocol-notes.md`, and
//! the decisions in ADR 0008.

mod config;
mod driver;
mod engine;
mod form;
mod frame;
mod http;
mod ipcp;
mod lcp;
mod login;
mod logout;
mod ppp;
mod recovery;
mod saml;
mod tls;
mod xml;

#[cfg(test)]
mod test_support;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// Secret caller-owned cookie supplied to managed FortiSSL recovery.
pub use secrecy::SecretString as FortiSslCookie;

pub use config::{
    Auth, ClientCertificate, DEFAULT_IDLE, DEFAULT_MRU, DEFAULT_PUSH_WAIT, DEFAULT_SAML_PORT,
    FortiSslConfig, Gateway,
};
pub use engine::{DEFAULT_SHUTDOWN_TIMEOUT, FortiSslEngine};

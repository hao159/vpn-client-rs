//! Experimental Fortinet SSL VPN backend for vpn-client-rs: tunnel mode (PPP over TLS)
//! in userspace.
//!
//! The portal login ([`login`], [`saml`]) runs over a minimal HTTP/1.1 client
//! ([`http`], [`form`]) on a verified TLS connection ([`tls`]) and yields the session
//! cookie; the tunnel configuration comes from an XML document ([`xml`]). The wire
//! protocol is unpublished; what this crate relies on is recorded in
//! `docs/research/fortinet-protocol-notes.md`, and the decisions in ADR 0008.

// The engine that drives the login and the configuration is not written yet; until it
// is, only the tests reach most items.
#![allow(dead_code)]

mod config;
mod form;
mod http;
mod login;
mod saml;
mod tls;
mod xml;

#[cfg(test)]
mod test_support;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use config::{
    Auth, ClientCertificate, DEFAULT_IDLE, DEFAULT_MRU, DEFAULT_SAML_PORT, FortiSslConfig, Gateway,
};

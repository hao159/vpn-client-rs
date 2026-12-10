//! The `vpn-client` CLI's control daemon, its control protocol and the client side of
//! it, shared by the binary and the integration tests.
//!
//! Not a public API: it carries no stability promise (ADR 0010).

pub mod control;
pub mod daemon;
pub mod relay;

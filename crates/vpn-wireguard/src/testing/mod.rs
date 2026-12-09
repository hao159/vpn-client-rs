//! Test and fuzz support: a loopback WireGuard peer for integration tests and
//! benchmarks, and the fuzz entry points.

pub mod fuzz;
mod peer;

pub use peer::*;

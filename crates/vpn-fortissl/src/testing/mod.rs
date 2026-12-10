//! An in-process protocol fixture for offline tests.
//!
//! It implements the gateway side of the behaviour described in
//! `docs/research/fortinet-protocol-notes.md`, as this project reads it. It exists only
//! to test this client's parsing and state machines: client and fixture share one
//! reading of an unpublished protocol, so a passing test proves nothing about interop
//! with a real FortiGate.

pub mod fuzz;
mod gateway;
mod peer;

pub use gateway::*;
pub use peer::*;

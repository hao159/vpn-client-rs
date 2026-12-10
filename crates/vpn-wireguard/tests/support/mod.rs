//! The loopback peer lives in the crate's `testing` module so benchmarks can share it.

pub use vpn_wireguard::testing::{PEER_ADDR, PeerOptions, TCP_BUFFER, TestPeer};

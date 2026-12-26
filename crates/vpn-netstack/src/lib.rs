//! Userspace TCP/IP stack for vpn-client-rs, built on smoltcp.
//!
//! A [`NetStack`] runs one smoltcp interface over a [`vpn_core::NetstackPackets`]
//! channel and exposes TCP ([`TcpStream`], [`TcpListener`]) and UDP ([`UdpSocket`]).

mod config;
mod device;
mod error;
mod flows;
mod ports;
mod reassembly;
mod segment;
mod stack;
mod tcp;
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;
mod udp;

pub use config::NetStackConfig;
pub use error::NetStackError;
pub use stack::NetStack;
pub use tcp::{LISTEN_BACKLOG, TcpListener, TcpStream};
pub use udp::UdpSocket;

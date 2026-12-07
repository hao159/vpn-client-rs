//! Userspace TCP/IP stack for vpn-client-rs, built on smoltcp.
//!
//! A [`NetStack`] runs one smoltcp interface over a [`vpn_core::NetstackPackets`]
//! channel and exposes TCP through [`TcpStream`] and [`TcpListener`].

mod config;
mod device;
mod error;
mod ports;
mod stack;
mod tcp;

pub use config::NetStackConfig;
pub use error::NetStackError;
pub use stack::NetStack;
pub use tcp::{LISTEN_BACKLOG, TcpListener, TcpStream};

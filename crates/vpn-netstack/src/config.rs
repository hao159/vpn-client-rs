//! Network stack configuration.

use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;
use vpn_core::TunnelConfig;

use crate::error::NetStackError;

/// Smallest accepted MTU.
const MIN_MTU: u16 = 576;
/// Largest accepted MTU.
const MAX_MTU: u16 = 9000;
/// Interface address capacity of smoltcp's default build configuration.
const MAX_ADDRESSES: usize = 2;
/// Smallest accepted TCP socket buffer.
const MIN_BUFFER: usize = 4096;
/// Default TCP receive and transmit buffer size per socket.
const DEFAULT_BUFFER: usize = 512 * 1024;
/// Default socket limit per stack.
const DEFAULT_MAX_SOCKETS: usize = 256;
/// Default TCP handshake timeout.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Addresses, MTU and resource limits of one [`NetStack`](crate::NetStack).
#[derive(Debug, Clone)]
pub struct NetStackConfig {
    /// Interface addresses: at most one IPv4 and one IPv6 network.
    pub addresses: Vec<IpNet>,
    /// IP MTU in bytes (576..=9000).
    pub mtu: u16,
    /// TCP receive buffer per socket in bytes (at least 4096).
    pub tcp_rx_buffer: usize,
    /// TCP transmit buffer per socket in bytes (at least 4096).
    pub tcp_tx_buffer: usize,
    /// Maximum number of sockets, including listening sockets.
    pub max_sockets: usize,
    /// Time limit for an outbound TCP handshake.
    pub connect_timeout: Duration,
}

impl NetStackConfig {
    /// Builds a configuration from a tunnel's addresses and MTU with default limits:
    /// 512 KiB buffers, 256 sockets and a 10 s connect timeout.
    pub fn from_tunnel(cfg: &TunnelConfig) -> Self {
        Self {
            addresses: cfg.addresses.clone(),
            mtu: cfg.mtu,
            tcp_rx_buffer: DEFAULT_BUFFER,
            tcp_tx_buffer: DEFAULT_BUFFER,
            max_sockets: DEFAULT_MAX_SOCKETS,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    /// Checks address count and families, MTU range, buffer sizes and the socket limit.
    pub(crate) fn validate(&self) -> Result<(), NetStackError> {
        if self.addresses.is_empty() {
            return Err(NetStackError::Config("no interface addresses".into()));
        }
        if self.addresses.len() > MAX_ADDRESSES {
            return Err(NetStackError::Config(format!(
                "at most {MAX_ADDRESSES} interface addresses are supported"
            )));
        }
        let ipv4 = self
            .addresses
            .iter()
            .filter(|net| net.addr().is_ipv4())
            .count();
        if ipv4 > 1 || self.addresses.len() - ipv4 > 1 {
            return Err(NetStackError::Config(
                "at most one IPv4 and one IPv6 address are supported".into(),
            ));
        }
        // smoltcp panics on an interface address that is multicast or broadcast.
        let host = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
        };
        if let Some(net) = self.addresses.iter().find(|net| !host(net.addr())) {
            return Err(NetStackError::Config(format!(
                "interface address {} is not a host address",
                net.addr()
            )));
        }
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err(NetStackError::Config(format!(
                "mtu {} outside {MIN_MTU}..={MAX_MTU}",
                self.mtu
            )));
        }
        if self.tcp_rx_buffer < MIN_BUFFER || self.tcp_tx_buffer < MIN_BUFFER {
            return Err(NetStackError::Config(format!(
                "tcp buffers must be at least {MIN_BUFFER} bytes"
            )));
        }
        if self.max_sockets == 0 {
            return Err(NetStackError::Config(
                "max_sockets must be at least 1".into(),
            ));
        }
        Ok(())
    }
}

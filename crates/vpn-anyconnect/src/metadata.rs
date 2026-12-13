//! Parse only the supported subset of a successful CSTP CONNECT response.

use std::{net::Ipv4Addr, time::Duration};

use ipnet::Ipv4Net;

use crate::Error;

/// Server-provided values, not a routing policy. In particular, never treat
/// absent split includes as authorization for a default route.
#[derive(PartialEq, Eq)]
pub struct Parameters {
    /// IPv4 interface address including the assigned prefix length.
    pub address: Ipv4Net,
    /// Inner MTU of the TLS channel (not the DTLS or outer MTU).
    pub mtu: u16,
    /// DNS resolvers in the order supplied by the server.
    pub dns: Vec<Ipv4Addr>,
    /// Advertised IPv4 networks.
    pub includes: Vec<Ipv4Net>,
    /// Exclusions kept separate until a routing policy is implemented.
    pub excludes: Vec<Ipv4Net>,
    /// Suggested interval for peer detection, if enabled.
    pub dpd: Option<Duration>,
    /// Suggested interval for keepalives, if enabled.
    pub keepalive: Option<Duration>,
}

fn unicast(value: &str) -> Result<Ipv4Addr, Error> {
    let ip: Ipv4Addr = value.parse().map_err(|_| Error::Metadata)?;
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || ip.is_loopback() {
        return Err(Error::Metadata);
    }
    Ok(ip)
}

fn route(value: &str) -> Result<Ipv4Net, Error> {
    let (address, mask) = value.split_once('/').ok_or(Error::Metadata)?;
    let network = if mask.contains('.') {
        Ipv4Net::with_netmask(
            address.parse().map_err(|_| Error::Metadata)?,
            mask.parse().map_err(|_| Error::Metadata)?,
        )
        .map_err(|_| Error::Metadata)?
    } else {
        value.parse().map_err(|_| Error::Metadata)?
    };
    if network != network.trunc() {
        return Err(Error::Metadata);
    }
    Ok(network)
}

fn decimal(value: &str) -> Result<u32, Error> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Metadata);
    }
    value.parse().map_err(|_| Error::Metadata)
}

fn interval(seconds: Option<u32>) -> Option<Duration> {
    seconds
        .filter(|&n| n != 0)
        .map(|n| Duration::from_secs(n.into()))
}

fn once<T>(field: &mut Option<T>, value: T) -> Result<(), Error> {
    if field.replace(value).is_some() {
        return Err(Error::Metadata);
    }
    Ok(())
}

pub(crate) fn parse(bytes: &[u8]) -> Result<Parameters, Error> {
    let mut headers = [httparse::EMPTY_HEADER; 96];
    let mut response = httparse::Response::new(&mut headers);
    if response.parse(bytes).map_err(|_| Error::Metadata)?
        != httparse::Status::Complete(bytes.len())
        || response.version != Some(1)
    {
        return Err(Error::Metadata);
    }
    if response.code != Some(200) {
        return Err(Error::Refused);
    }

    let (mut version, mut address, mut mask, mut mtu) = (None, None, None, None);
    let (mut dpd, mut keepalive) = (None, None);
    let (mut dns, mut includes, mut excludes) = (Vec::new(), Vec::new(), Vec::new());
    for header in response.headers.iter() {
        let value = std::str::from_utf8(header.value).map_err(|_| Error::Metadata)?;
        match header.name.to_ascii_lowercase().as_str() {
            "x-cstp-version" => once(&mut version, value)?,
            "x-cstp-address" => once(&mut address, unicast(value)?)?,
            "x-cstp-netmask" => once(&mut mask, value.parse().map_err(|_| Error::Metadata)?)?,
            "x-cstp-dns" => dns.push(unicast(value)?),
            "x-cstp-split-include" => includes.push(route(value)?),
            "x-cstp-split-exclude" => excludes.push(route(value)?),
            "x-cstp-mtu" => once(&mut mtu, decimal(value)?)?,
            "x-cstp-dpd" => once(&mut dpd, decimal(value)?)?,
            "x-cstp-keepalive" => once(&mut keepalive, decimal(value)?)?,
            "x-cstp-content-encoding"
            | "content-encoding"
            | "transfer-encoding"
            | "x-cstp-post-auth-xml"
            | "x-cstp-address-ip6"
            | "x-cstp-netmask-ip6"
            | "x-cstp-split-include-ip6"
            | "x-cstp-split-exclude-ip6" => return Err(Error::Unsupported),
            // Never retain arbitrary server attributes, cookies or DTLS values.
            _ => {}
        }
    }

    if version != Some("1") {
        return Err(Error::Unsupported);
    }
    // Match vpn_core::TunnelConfig limits without advertising a working tunnel.
    let mtu = mtu
        .filter(|n| (576..=9000).contains(n))
        .ok_or(Error::Metadata)? as u16;
    Ok(Parameters {
        address: Ipv4Net::with_netmask(
            address.ok_or(Error::Metadata)?,
            mask.ok_or(Error::Metadata)?,
        )
        .map_err(|_| Error::Metadata)?,
        mtu,
        dns,
        includes,
        excludes,
        dpd: interval(dpd),
        keepalive: interval(keepalive),
    })
}

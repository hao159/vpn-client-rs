//! The tunnel configuration from `GET /remote/fortisslvpn_xml`.
//!
//! Element nesting and attribute spellings are not confirmed by a capture, so elements
//! are looked up by name anywhere under the `<sslvpn-tunnel>` root. Anything under an
//! `<ipv6>` element is ignored: IPv6 is not requested. DTDs are refused and the input
//! size and node count are bounded.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use ipnet::{IpNet, Ipv4Net};
use vpn_core::{TunnelConfig, VpnError};

/// Largest configuration accepted.
pub(crate) const MAX_XML: usize = 64 * 1024;
/// Most XML nodes accepted.
const MAX_NODES: u32 = 4096;
/// Most DNS servers and split-tunnel entries kept.
const MAX_ENTRIES: usize = 64;

/// What the client uses from the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TunnelXml {
    /// The address the gateway assigned.
    pub(crate) address: Ipv4Addr,
    /// DNS servers, in order.
    pub(crate) dns: Vec<Ipv4Addr>,
    /// Split-tunnel networks; empty means a full tunnel.
    pub(crate) includes: Vec<Ipv4Net>,
    /// Split-tunnel excludes (`negate="1"`).
    pub(crate) excludes: Vec<Ipv4Net>,
    /// The gateway ends a session idle this long; `None` when unset or zero.
    pub(crate) idle_timeout: Option<Duration>,
    /// The gateway ends a session this long after login; `None` when unset or zero.
    pub(crate) auth_timeout: Option<Duration>,
}

/// Why a configuration was refused. Messages never echo the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum XmlError {
    TooLarge,
    NotText,
    Malformed,
    WrongRoot,
    NoAddress,
    Invalid(&'static str),
}

impl std::fmt::Display for XmlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            XmlError::TooLarge => write!(f, "larger than {MAX_XML} bytes"),
            XmlError::NotText => f.write_str("not UTF-8 text"),
            XmlError::Malformed => f.write_str("malformed XML or a DTD"),
            XmlError::WrongRoot => f.write_str("root is not <sslvpn-tunnel>"),
            XmlError::NoAddress => f.write_str("no assigned IPv4 address"),
            XmlError::Invalid(why) => f.write_str(why),
        }
    }
}

impl From<XmlError> for VpnError {
    fn from(e: XmlError) -> Self {
        VpnError::Handshake(format!("tunnel configuration: {e}"))
    }
}

/// Parses the configuration document.
pub(crate) fn parse(bytes: &[u8]) -> Result<TunnelXml, XmlError> {
    if bytes.len() > MAX_XML {
        return Err(XmlError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| XmlError::NotText)?;
    let options = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_NODES,
        ..roxmltree::ParsingOptions::default()
    };
    let doc =
        roxmltree::Document::parse_with_options(text, options).map_err(|_| XmlError::Malformed)?;
    let root = doc.root_element();
    if root.tag_name().name() != "sslvpn-tunnel" {
        return Err(XmlError::WrongRoot);
    }
    let mut address = None;
    let mut dns = Vec::new();
    let mut includes = Vec::new();
    let mut excludes = Vec::new();
    let mut idle_timeout = None;
    let mut auth_timeout = None;
    for node in root.descendants().filter(|n| n.is_element()) {
        if node.ancestors().any(|a| a.has_tag_name("ipv6")) {
            continue;
        }
        match node.tag_name().name() {
            "assigned-addr" => {
                let Some(v) = node.attribute("ipv4") else {
                    continue;
                };
                let ip = ipv4(v)?;
                if address.replace(ip).is_some_and(|old| old != ip) {
                    return Err(XmlError::Invalid("several assigned addresses"));
                }
            }
            "dns" => {
                if let Some(v) = node.attribute("ip") {
                    let ip = ipv4(v)?;
                    if !dns.contains(&ip) && dns.len() < MAX_ENTRIES {
                        dns.push(ip);
                    }
                }
            }
            "addr"
                if node
                    .parent_element()
                    .is_some_and(|p| p.has_tag_name("split-tunnel-info")) =>
            {
                let (Some(ip), Some(mask)) = (node.attribute("ip"), node.attribute("mask")) else {
                    return Err(XmlError::Invalid("split-tunnel entry without ip or mask"));
                };
                let net = Ipv4Net::with_netmask(ipv4(ip)?, ipv4(mask)?)
                    .map_err(|_| XmlError::Invalid("split-tunnel mask is not contiguous"))?
                    .trunc();
                let list = if node.attribute("negate") == Some("1") {
                    &mut excludes
                } else {
                    &mut includes
                };
                if !list.contains(&net) {
                    if list.len() >= MAX_ENTRIES {
                        return Err(XmlError::Invalid("too many split-tunnel entries"));
                    }
                    list.push(net);
                }
            }
            "idle-timeout" => idle_timeout = seconds(node)?,
            "auth-timeout" => auth_timeout = seconds(node)?,
            _ => {}
        }
    }
    let address = address.ok_or(XmlError::NoAddress)?;
    if address.is_unspecified() || address.is_broadcast() || address.is_multicast() {
        return Err(XmlError::Invalid(
            "assigned address is not a unicast address",
        ));
    }
    Ok(TunnelXml {
        address,
        dns,
        includes,
        excludes,
        idle_timeout,
        auth_timeout,
    })
}

fn ipv4(v: &str) -> Result<Ipv4Addr, XmlError> {
    v.trim()
        .parse()
        .map_err(|_| XmlError::Invalid("not an IPv4 address"))
}

fn seconds(node: roxmltree::Node<'_, '_>) -> Result<Option<Duration>, XmlError> {
    let Some(v) = node.attribute("val") else {
        return Ok(None);
    };
    let s: u32 = v
        .trim()
        .parse()
        .map_err(|_| XmlError::Invalid("timeout is not a number of seconds"))?;
    Ok((s > 0).then(|| Duration::from_secs(u64::from(s))))
}

impl TunnelXml {
    /// The interface configuration: the address as /32; the split includes as routes,
    /// or a full tunnel without any; every DNS server kept, with a host route for each
    /// one outside the routes. `extra_dns` (from IPCP) is appended after the XML servers.
    pub(crate) fn tunnel_config(&self, mtu: u16, extra_dns: &[Ipv4Addr]) -> TunnelConfig {
        let mut routes: Vec<IpNet> = if self.includes.is_empty() {
            vec![IpNet::V4(Ipv4Net::default())]
        } else {
            self.includes.iter().copied().map(IpNet::V4).collect()
        };
        let mut dns: Vec<Ipv4Addr> = self.dns.clone();
        for ip in extra_dns {
            if !dns.contains(ip) && !ip.is_unspecified() {
                dns.push(*ip);
            }
        }
        for ip in &dns {
            let addr = IpAddr::V4(*ip);
            if !routes.iter().any(|r| r.contains(&addr)) {
                routes.push(IpNet::V4(Ipv4Net::from(*ip)));
            }
        }
        TunnelConfig {
            addresses: vec![IpNet::V4(Ipv4Net::from(self.address))],
            dns: dns.into_iter().map(IpAddr::V4).collect(),
            mtu,
            routes,
        }
    }

    /// The warning reported once when the gateway lists excludes. In userspace mode
    /// they would not change which traffic enters the tunnel, so they are not
    /// subtracted from the routes.
    pub(crate) fn excludes_warning(&self) -> Option<String> {
        (!self.excludes.is_empty()).then(|| {
            format!(
                "the gateway lists {} split-tunnel exclude(s); they are ignored: in userspace \
                 mode only traffic the application opens through the session enters the tunnel",
                self.excludes.len()
            )
        })
    }
}

#[cfg(test)]
mod tests;

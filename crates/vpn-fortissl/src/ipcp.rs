//! IPCP options (RFC 1332 and RFC 1877).
//!
//! The client requests IP-Address 0.0.0.0 and the primary and secondary DNS servers,
//! and takes the values the gateway proposes in its Configure-Nak. The address must be
//! the one the XML configuration assigned; a different one is refused. The gateway's
//! own IP-Address is acknowledged; any other option it requests is rejected.

use std::net::Ipv4Addr;

use vpn_core::VpnError;

use crate::ppp::{IPCP, Opt, Options, Verdict, put_option};

pub(crate) const OPT_ADDRESS: u8 = 3;
pub(crate) const OPT_DNS1: u8 = 129;
pub(crate) const OPT_DNS2: u8 = 131;

/// The client's IPCP options.
#[derive(Debug)]
pub(crate) struct IpcpOptions {
    /// The address from the XML configuration.
    expected: Ipv4Addr,
    /// The requested address.
    address: Ipv4Addr,
    /// Requested DNS servers; `None` once the gateway rejected the option.
    dns1: Option<Ipv4Addr>,
    dns2: Option<Ipv4Addr>,
}

fn ipv4(v: &[u8]) -> Option<Ipv4Addr> {
    Some(Ipv4Addr::from(<[u8; 4]>::try_from(v).ok()?))
}

impl IpcpOptions {
    pub(crate) fn new(expected: Ipv4Addr) -> Self {
        Self {
            expected,
            address: Ipv4Addr::UNSPECIFIED,
            dns1: Some(Ipv4Addr::UNSPECIFIED),
            dns2: Some(Ipv4Addr::UNSPECIFIED),
        }
    }

    /// The acknowledged address, which equals the expected one.
    pub(crate) fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// The DNS servers the gateway proposed.
    pub(crate) fn dns(&self) -> Vec<Ipv4Addr> {
        [self.dns1, self.dns2]
            .into_iter()
            .flatten()
            .filter(|ip| !ip.is_unspecified())
            .collect()
    }
}

impl Options for IpcpOptions {
    const PROTOCOL: u16 = IPCP;
    const NAME: &'static str = "IPCP";

    fn request(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_option(&mut out, OPT_ADDRESS, &self.address.octets());
        if let Some(d) = self.dns1 {
            put_option(&mut out, OPT_DNS1, &d.octets());
        }
        if let Some(d) = self.dns2 {
            put_option(&mut out, OPT_DNS2, &d.octets());
        }
        out
    }

    fn nak(&mut self, options: &[Opt<'_>]) -> Result<(), VpnError> {
        for &(ty, value) in options {
            let Some(ip) = ipv4(value) else {
                continue;
            };
            match ty {
                OPT_ADDRESS => {
                    if ip != self.expected {
                        return Err(VpnError::Rejected(format!(
                            "IPCP assigns {ip}, but the tunnel configuration assigned {}",
                            self.expected
                        )));
                    }
                    self.address = ip;
                }
                OPT_DNS1 if self.dns1.is_some() => self.dns1 = Some(ip),
                OPT_DNS2 if self.dns2.is_some() => self.dns2 = Some(ip),
                _ => {}
            }
        }
        Ok(())
    }

    fn reject(&mut self, options: &[Opt<'_>]) -> Result<(), VpnError> {
        for &(ty, _) in options {
            match ty {
                OPT_ADDRESS => {
                    return Err(VpnError::Handshake(
                        "IPCP: the gateway rejected the IP-Address option".into(),
                    ));
                }
                OPT_DNS1 => self.dns1 = None,
                OPT_DNS2 => self.dns2 = None,
                _ => {}
            }
        }
        Ok(())
    }

    fn peer_request(&mut self, options: &[Opt<'_>]) -> Verdict {
        let mut reject = Vec::new();
        for &(ty, value) in options {
            if !(ty == OPT_ADDRESS && value.len() == 4) {
                put_option(&mut reject, ty, value);
            }
        }
        if reject.is_empty() {
            Verdict::Ack
        } else {
            Verdict::Reject(reject)
        }
    }
}

//! LCP options (RFC 1661 §6).
//!
//! The client requests a Maximum-Receive-Unit and a Magic-Number and never ACCM, ACFC or
//! PFC: the frame needs no HDLC escaping and the gateway rejects them. From the gateway
//! it accepts MRU and Magic-Number and rejects every other option, the
//! Authentication-Protocol included: this tunnel has no PPP authentication.

use vpn_core::VpnError;

use crate::ppp::{LCP, Opt, Options, Verdict, put_option};

pub(crate) const OPT_MRU: u8 = 1;
pub(crate) const OPT_MAGIC: u8 = 5;
/// RFC 1661 default MRU, assumed when an MRU is not negotiated.
const DEFAULT_MRU: u16 = 1500;
/// Smallest MRU the client agrees to, in either direction.
const MIN_MRU: u16 = 576;
/// Largest MRU the client agrees to.
const MAX_MRU: u16 = 9000;

/// The client's LCP options and what the gateway asked for.
#[derive(Debug)]
pub(crate) struct LcpOptions {
    /// Requested MRU; `None` once the gateway rejected the option.
    mru: Option<u16>,
    /// Requested Magic-Number; `None` once rejected.
    magic: Option<u32>,
    /// The gateway's MRU: the largest packet the client may send.
    peer_mru: u16,
}

/// A random non-zero magic number.
fn random_magic() -> u32 {
    loop {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).expect("OS RNG unavailable");
        let m = u32::from_be_bytes(b);
        if m != 0 {
            return m;
        }
    }
}

impl LcpOptions {
    pub(crate) fn new(mru: u16) -> Self {
        Self {
            mru: Some(mru),
            magic: Some(random_magic()),
            peer_mru: DEFAULT_MRU,
        }
    }

    /// The negotiated magic number, or 0 when none was negotiated.
    pub(crate) fn magic(&self) -> u32 {
        self.magic.unwrap_or(0)
    }

    /// Largest information field the client accepts.
    pub(crate) fn receive_mru(&self) -> u16 {
        self.mru.unwrap_or(DEFAULT_MRU)
    }

    /// Largest information field the client may send.
    pub(crate) fn peer_mru(&self) -> u16 {
        self.peer_mru
    }
}

fn u16_value(v: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(v.try_into().ok()?))
}

fn u32_value(v: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(v.try_into().ok()?))
}

impl Options for LcpOptions {
    const PROTOCOL: u16 = LCP;
    const NAME: &'static str = "LCP";

    fn request(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(mru) = self.mru {
            put_option(&mut out, OPT_MRU, &mru.to_be_bytes());
        }
        if let Some(magic) = self.magic {
            put_option(&mut out, OPT_MAGIC, &magic.to_be_bytes());
        }
        out
    }

    fn nak(&mut self, options: &[Opt<'_>]) -> Result<(), VpnError> {
        for &(ty, value) in options {
            match ty {
                OPT_MRU if self.mru.is_some() => match u16_value(value) {
                    Some(v) if (MIN_MRU..=MAX_MRU).contains(&v) => self.mru = Some(v),
                    _ => {
                        return Err(VpnError::Handshake(
                            "LCP: the gateway asks for an unusable MRU".into(),
                        ));
                    }
                },
                OPT_MAGIC if self.magic.is_some() => self.magic = Some(random_magic()),
                // Options the gateway would like us to request are not requested.
                _ => {}
            }
        }
        Ok(())
    }

    fn reject(&mut self, options: &[Opt<'_>]) -> Result<(), VpnError> {
        for &(ty, _) in options {
            match ty {
                OPT_MRU => self.mru = None,
                OPT_MAGIC => self.magic = None,
                _ => {}
            }
        }
        Ok(())
    }

    fn peer_request(&mut self, options: &[Opt<'_>]) -> Verdict {
        let mut reject = Vec::new();
        let mut nak = Vec::new();
        let mut peer_mru = None;
        for &(ty, value) in options {
            match (ty, value.len()) {
                (OPT_MRU, 2) => {
                    let v = u16_value(value).unwrap_or(0);
                    if v < MIN_MRU {
                        put_option(&mut nak, OPT_MRU, &MIN_MRU.to_be_bytes());
                    } else {
                        peer_mru = Some(v);
                    }
                }
                (OPT_MAGIC, 4) => {
                    let v = u32_value(value).unwrap_or(0);
                    // Zero is invalid; our own number suggests a looped-back link.
                    if v == 0 || Some(v) == self.magic {
                        put_option(&mut nak, OPT_MAGIC, &random_magic().to_be_bytes());
                    }
                }
                _ => put_option(&mut reject, ty, value),
            }
        }
        if !reject.is_empty() {
            Verdict::Reject(reject)
        } else if !nak.is_empty() {
            Verdict::Nak(nak)
        } else {
            self.peer_mru = peer_mru.unwrap_or(DEFAULT_MRU);
            Verdict::Ack
        }
    }
}

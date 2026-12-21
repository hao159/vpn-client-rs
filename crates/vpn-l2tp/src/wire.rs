//! Bounded, one-datagram codec (RFC 2661 §§3, 4 and 6).
use super::{Error, Ids, NonZeroU16};

const CONTROL: u16 = 0x8000;
const LENGTH: u16 = 0x4000;
const SEQUENCE: u16 = 0x0800;
const OFFSET: u16 = 0x0200;
const PRIORITY: u16 = 0x0100;
const VERSION: u16 = 2;
const CONTROL_FLAGS: u16 = CONTROL | LENGTH | SEQUENCE | VERSION;
const MANDATORY: u16 = 0x8000;
const HIDDEN: u16 = 0x4000;
const AVP_LENGTH: u16 = 0x03ff;
const SYNC: u32 = 1;

fn take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8], Error> {
    let (field, tail) = input.split_at_checked(count).ok_or(Error::Format)?;
    *input = tail;
    Ok(field)
}

fn number(input: &mut &[u8]) -> Result<u16, Error> {
    word(take(input, 2)?)
}

fn word(value: &[u8]) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(
        value.try_into().map_err(|_| Error::Format)?,
    ))
}

fn flags(input: &mut &[u8]) -> Result<u16, Error> {
    let len = u16::try_from(input.len()).map_err(|_| Error::Format)?;
    let flags = number(input)?;
    if flags & 0xf != VERSION || (flags & LENGTH != 0 && number(input)? != len) {
        return Err(Error::Format);
    }
    Ok(flags)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Message {
    Ack,
    Start(NonZeroU16),
    StartReply(NonZeroU16),
    ConfirmTunnel,
    Stop(NonZeroU16),
    Hello,
    RequestCall(NonZeroU16, u32),
    ReplyCall(NonZeroU16),
    ConfirmCall(u32),
    Disconnect(NonZeroU16),
    SetLinkInfo,
}

pub(super) struct Control<'a> {
    pub tunnel: u16,
    pub session: u16,
    pub ns: u16,
    pub nr: u16,
    pub body: &'a [u8],
}

impl<'a> Control<'a> {
    pub fn parse(mut input: &'a [u8]) -> Result<Self, Error> {
        // RFC 2661 §3.1: ignore reserved bits; O and P are for data only.
        if flags(&mut input)? & (CONTROL | LENGTH | SEQUENCE | OFFSET | PRIORITY | 0xf)
            != CONTROL_FLAGS
        {
            return Err(Error::Format);
        }
        Ok(Self {
            tunnel: number(&mut input)?,
            session: number(&mut input)?,
            ns: number(&mut input)?,
            nr: number(&mut input)?,
            body: input,
        })
    }

    // Parse only messages received by this LAC. Retain no text or optional AVPs.
    pub fn message(&self) -> Result<Message, Error> {
        if self.body.is_empty() {
            return Ok(Message::Ack);
        }
        let mut body = self.body;
        let mut kind = None;
        let mut assigned = None;
        let (mut version, mut sync, mut host, mut result) = (false, false, false, false);
        while !body.is_empty() {
            let bits = number(&mut body)?;
            let vendor = number(&mut body)?;
            let ty = number(&mut body)?;
            let len = (bits & AVP_LENGTH).checked_sub(6).ok_or(Error::Format)?;
            let value = take(&mut body, usize::from(len))?;
            let mandatory = bits & MANDATORY != 0;
            if bits & HIDDEN != 0 {
                return Err(Error::Unsupported);
            }
            if kind.is_none() {
                if !mandatory || vendor != 0 || ty != 0 {
                    return Err(Error::Format);
                }
                kind = Some(word(value)?);
                continue;
            }
            match (vendor, ty, kind) {
                (0, 0, _) => return Err(Error::Format),
                (0, 2, Some(2)) if !version && mandatory => {
                    // Protocol Version AVP is version 1, revision 0 despite header v2.
                    version = word(value)? == 0x0100;
                    if !version {
                        return Err(Error::Unsupported);
                    }
                }
                (0, 3, Some(2)) if !sync && mandatory => {
                    let mask = u32::from_be_bytes(value.try_into().map_err(|_| Error::Format)?);
                    sync = mask & SYNC != 0;
                    if !sync {
                        return Err(Error::Unsupported);
                    }
                }
                (0, 7, Some(2)) if !host && mandatory && !value.is_empty() => host = true,
                (0, 9, Some(2 | 4)) | (0, 14, Some(11 | 14)) if mandatory && assigned.is_none() => {
                    assigned = Some(NonZeroU16::new(word(value)?).ok_or(Error::Format)?);
                }
                (0, 10, Some(2)) if mandatory && word(value)? != 0 => {}
                (0, 4, Some(2)) if mandatory && value.len() == 4 => {}
                // ACCM (RFC 2661 §4.4.6), meaningful to asynchronous framing only.
                (0, 35, Some(16)) if mandatory && value.len() == 10 => {}
                (0, 1, Some(4 | 14))
                    if mandatory && !result && (value.len() == 2 || value.len() >= 4) =>
                {
                    result = true
                }
                _ if !mandatory => {}
                _ => return Err(Error::Unsupported),
            }
        }
        match (kind, self.session) {
            (Some(2), 0) if host && version && sync => {
                Ok(Message::StartReply(assigned.ok_or(Error::Format)?))
            }
            (Some(4), 0) if result => Ok(Message::Stop(assigned.ok_or(Error::Format)?)),
            (Some(6), 0) => Ok(Message::Hello),
            (Some(11), 1..) => Ok(Message::ReplyCall(assigned.ok_or(Error::Format)?)),
            (Some(14), 1..) if result => Ok(Message::Disconnect(assigned.ok_or(Error::Format)?)),
            (Some(16), 1..) => Ok(Message::SetLinkInfo),
            (Some(2 | 4 | 6 | 11 | 14 | 16), _) => Err(Error::Format),
            _ => Err(Error::Unsupported),
        }
    }
}

fn write(out: &mut Vec<u8>, n: u16) {
    out.extend_from_slice(&n.to_be_bytes());
}

fn attribute(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    // Only fixed-size, locally constructed attributes reach this function.
    write(out, MANDATORY | (6 + value.len() as u16));
    write(out, 0);
    write(out, kind);
    out.extend_from_slice(value);
}

pub(super) fn encode(tunnel: u16, session: u16, ns: u16, nr: u16, message: Message) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    for field in [CONTROL_FLAGS, 0, tunnel, session, ns, nr] {
        write(&mut out, field);
    }
    let kind: u16 = match message {
        Message::Start(_) => 1,
        Message::StartReply(_) => 2,
        Message::ConfirmTunnel => 3,
        Message::Stop(_) => 4,
        Message::Hello => 6,
        Message::RequestCall(_, _) => 10,
        Message::ReplyCall(_) => 11,
        Message::ConfirmCall(_) => 12,
        Message::Disconnect(_) => 14,
        Message::SetLinkInfo => 16,
        Message::Ack => 0,
    };
    if message != Message::Ack {
        attribute(&mut out, 0, &kind.to_be_bytes());
    }
    match message {
        Message::Start(id) | Message::StartReply(id) => {
            attribute(&mut out, 2, &[1, 0]);
            attribute(&mut out, 3, &SYNC.to_be_bytes());
            attribute(&mut out, 7, b"vpn-client");
            attribute(&mut out, 9, &id.get().to_be_bytes());
            attribute(&mut out, 10, &1_u16.to_be_bytes());
        }
        Message::RequestCall(id, serial) => {
            attribute(&mut out, 14, &id.get().to_be_bytes());
            attribute(&mut out, 15, &serial.to_be_bytes());
        }
        Message::ReplyCall(id) => attribute(&mut out, 14, &id.get().to_be_bytes()),
        Message::ConfirmCall(speed) => {
            attribute(&mut out, 24, &speed.to_be_bytes());
            attribute(&mut out, 19, &SYNC.to_be_bytes());
        }
        Message::Stop(id) | Message::Disconnect(id) => {
            // Result codes: general clear request for StopCCN, administrative
            // disconnect for CDN (RFC 2661 §4.4.2).
            let (ty, result) = if matches!(message, Message::Stop(_)) {
                (9, 1_u16)
            } else {
                (14, 3)
            };
            attribute(&mut out, ty, &id.get().to_be_bytes());
            attribute(&mut out, 1, &result.to_be_bytes());
        }
        _ => {}
    }
    let len = out.len() as u16;
    out[2..4].copy_from_slice(&len.to_be_bytes());
    out
}

pub(super) fn data(tunnel: u16, session: u16, ppp: &[u8]) -> Result<Vec<u8>, Error> {
    if ppp.is_empty() || ppp.len() > usize::from(u16::MAX) - crate::DATA_HEADER_LEN {
        return Err(Error::Format);
    }
    let mut out = Vec::with_capacity(crate::DATA_HEADER_LEN + ppp.len());
    for n in [VERSION, tunnel, session] {
        write(&mut out, n);
    }
    out.extend_from_slice(ppp);
    Ok(out)
}

pub(super) fn payload(mut input: &[u8], ids: Ids) -> Result<&[u8], Error> {
    let bits = flags(&mut input)?;
    if bits & CONTROL != 0 {
        return Err(Error::Format);
    }
    if number(&mut input)? != ids.tunnel.get() || number(&mut input)? != ids.session.get() {
        return Err(Error::WrongRecipient);
    }
    if bits & SEQUENCE != 0 {
        take(&mut input, 4)?;
    }
    if bits & OFFSET != 0 {
        let n = number(&mut input)?;
        take(&mut input, usize::from(n))?;
    }
    if input.is_empty() {
        return Err(Error::Format);
    }
    Ok(input)
}

//! Fuzz entry points. Each takes arbitrary bytes and drives one L2TP or PPP parser
//! through the code path a protected call runs on peer input; results are discarded, and
//! the oracle is that nothing panics and time and memory stay bounded.
//!
//! The inputs are sequences of records: a big-endian `u16` length, then that many bytes
//! (fewer at the end of the input). A record stands for what the authenticated ESP
//! transport has already opened, so the transport here passes bytes through unchanged;
//! the ESP layer itself has its own targets in `vpn-ipsec`.

use std::convert::Infallible;
use std::num::NonZeroU16;

use crate::wire::{self, Control, Message};
use crate::{EspTransport, Ids, ProtectedCall};

/// The local tunnel and session identifiers of the fuzzed call.
pub const LOCAL: Ids = Ids {
    tunnel: NonZeroU16::new(0x1234).unwrap(),
    session: NonZeroU16::new(0x56).unwrap(),
};
/// The identifiers the seed network server assigns.
const PEER_TUNNEL: NonZeroU16 = NonZeroU16::new(0x789a).unwrap();
const PEER_SESSION: NonZeroU16 = NonZeroU16::new(0x4321).unwrap();
const SERIAL: u32 = 0x0102_0304;
const SPEED: u32 = 10_000_000;

/// A transport whose packets are already-opened L2TP datagrams: `open` and `seal` pass
/// the bytes through, so the fuzzer reaches the call itself.
struct Opened;

impl EspTransport for Opened {
    type Packet = Vec<u8>;
    type Failure = Infallible;

    fn seal(&mut self, frame: &[u8]) -> Result<Vec<u8>, Infallible> {
        Ok(frame.to_vec())
    }

    fn open(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, Infallible> {
        Ok(Some(packet.to_vec()))
    }
}

fn records(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = data;
    std::iter::from_fn(move || {
        let (len, tail) = rest.split_first_chunk::<2>()?;
        let n = usize::from(u16::from_be_bytes(*len)).min(tail.len());
        let (record, next) = tail.split_at(n);
        rest = next;
        Some(record)
    })
}

fn new_call() -> ProtectedCall<Opened> {
    let Ok((call, _)) = ProtectedCall::start(Opened, LOCAL, SERIAL, SPEED);
    call
}

/// The network server's side of a successful setup, in order: the tunnel reply, the
/// acknowledgement of our confirmation, the call reply and the acknowledgement of ICCN.
fn handshake() -> [Vec<u8>; 4] {
    let (tunnel, session) = (LOCAL.tunnel.get(), LOCAL.session.get());
    [
        wire::encode(tunnel, 0, 0, 1, Message::StartReply(PEER_TUNNEL)),
        wire::encode(tunnel, 0, 1, 2, Message::Ack),
        wire::encode(tunnel, session, 1, 3, Message::ReplyCall(PEER_SESSION)),
        wire::encode(tunnel, 0, 2, 4, Message::Ack),
    ]
}

/// Datagrams from the network server to one call, each through the control-or-data
/// dispatch of a protected call: control parsing, AVPs and the state machine, or the data
/// header and PPP payload once the call carries PPP. Each control datagram is also parsed
/// on its own, whatever the call state. The first input byte chooses local actions after
/// each datagram: bit 0 cancels a pending call before PPP, bit 1 requests a stop once the
/// call carries PPP, bit 2 retransmits the outstanding control message.
pub fn l2tp_datagram(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut call = new_call();
    for datagram in records(rest) {
        if let Ok(control) = Control::parse(datagram) {
            let _ = control.message();
        }
        let _ = call.receive(datagram);
        if mode & 1 != 0 {
            let _ = call.stop_before_ppp();
        }
        if mode & 2 != 0 {
            let _ = call.request_stop();
        }
        if mode & 4 != 0 {
            let _ = call.retransmit();
        }
    }
}

/// PPP frames from the network server on a call that has reached PPP: each goes, inside
/// an L2TP data header for this call, to the restricted PPP setup (LCP options and echo,
/// then the EAP-TLS gate), and on its own to an IPCP negotiation, which the setup reaches
/// only after a full TLS handshake the fuzzer cannot complete.
#[cfg(feature = "eap-tls")]
pub fn l2tp_ppp(data: &[u8]) {
    use crate::{Ipcp, Phase, PppSetup};

    let mut call = new_call();
    for datagram in handshake() {
        call.receive(&datagram)
            .expect("the fixed handshake is accepted");
    }
    assert_eq!(call.phase(), Phase::Ppp, "the fixed handshake reaches PPP");
    let (mut setup, _) = PppSetup::start(call, vpn_ppp_eap::testing::credentials())
        .expect("PPP setup starts on a call that carries PPP");
    let (mut ipcp, _) = Ipcp::start(1);
    for ppp in records(data) {
        if let Ok(datagram) = wire::data(LOCAL.tunnel.get(), LOCAL.session.get(), ppp) {
            let _ = setup.receive(&datagram);
        }
        let _ = ipcp.receive(ppp);
    }
}

fn record(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).expect("a seed record fits a u16 length");
    [&len.to_be_bytes()[..], bytes].concat()
}

fn framed<B: AsRef<[u8]>>(prefix: &[u8], items: &[B]) -> Vec<u8> {
    let mut out = prefix.to_vec();
    for item in items {
        out.extend(record(item.as_ref()));
    }
    out
}

/// A data datagram for the local call around `ppp`.
fn data_frame(ppp: &[u8]) -> Vec<u8> {
    wire::data(LOCAL.tunnel.get(), LOCAL.session.get(), ppp).expect("a seed PPP frame fits")
}

/// Seed inputs per target, from the unit-test vectors.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut out: Vec<(&'static str, Vec<u8>)> = Vec::new();
    let tunnel = LOCAL.tunnel.get();
    let session = LOCAL.session.get();
    let [reply, ack, answer, iccn_ack] = handshake();
    let lcp = [0xc0, 0x21, 1, 9, 0, 4];
    // L, S, O and P flags, three bytes of padding and an independent data sequence.
    let packed = vec![
        0x4b, 2, 0, 23, 0x12, 0x34, 0, 0x56, 0, 78, 0, 0, 0, 3, 0x10, 0x20, 0x30, 0xc0, 0x21, 1, 9,
        0, 4,
    ];
    // A reply from an independent implementation: host "lns", sync and async framing.
    let independent = vec![
        0xc8, 2, 0, 55, 0x12, 0x34, 0, 0, 0, 0, 0, 1, 0x80, 8, 0, 0, 0, 0, 0, 2, 0x80, 8, 0, 0, 0,
        2, 1, 0, 0x80, 10, 0, 0, 0, 3, 0, 0, 0, 3, 0x80, 9, 0, 0, 0, 7, b'l', b'n', b's', 0x80, 8,
        0, 0, 0, 9, 0, 5,
    ];
    let mut vendor = reply.clone();
    vendor.extend_from_slice(&[0, 6, 0, 44, 0, 1]);
    let len = vendor.len() as u16;
    vendor[2..4].copy_from_slice(&len.to_be_bytes());
    let datagrams = [
        framed(
            &[0],
            &[
                reply.clone(),
                ack.clone(),
                answer.clone(),
                data_frame(&lcp),
                packed,
                iccn_ack.clone(),
                wire::encode(tunnel, 0, 2, 4, Message::Hello),
            ],
        ),
        framed(
            &[0],
            &[
                reply.clone(),
                ack.clone(),
                answer.clone(),
                wire::encode(tunnel, 0, 2, 4, Message::Stop(PEER_TUNNEL)),
                wire::encode(tunnel, 0, 2, 4, Message::Stop(PEER_TUNNEL)),
            ],
        ),
        framed(
            &[0],
            &[
                reply.clone(),
                ack.clone(),
                answer.clone(),
                wire::encode(tunnel, session, 2, 4, Message::Disconnect(PEER_SESSION)),
            ],
        ),
        framed(
            &[1],
            &[reply.clone(), ack.clone(), answer.clone(), iccn_ack.clone()],
        ),
        framed(
            &[6],
            &[reply.clone(), ack, answer, iccn_ack.clone(), iccn_ack],
        ),
        framed(
            &[0],
            &[independent, wire::encode(tunnel, 0, 1, 2, Message::Hello)],
        ),
        framed(&[0], &[vendor]),
        framed(&[0], &[reply[..reply.len() - 3].to_vec(), reply]),
    ];
    out.extend(datagrams.into_iter().map(|s| ("l2tp_datagram", s)));

    let lcp_request = [
        0xc0, 0x21, 1, 8, 0, 18, 1, 4, 5, 0xdc, 3, 4, 0xc2, 0x27, 5, 6, 1, 2, 3, 4,
    ];
    let lcp_ack = [0xc0, 0x21, 2, 1, 0, 4];
    let lcp_echo = [0xc0, 0x21, 9, 3, 0, 12, 0, 0, 0, 0, 0xab, 0xcd, 0xef, 0x01];
    let eap_identity = [0xc2, 0x27, 1, 1, 0, 5, 1];
    let eap_start = [0xc2, 0x27, 1, 2, 0, 6, 13, 0x20];
    let ipcp_request = [0x80, 0x21, 1, 9, 0, 10, 3, 6, 192, 0, 2, 1];
    let ipcp_nak = [0xff, 3, 0x80, 0x21, 3, 1, 0, 10, 3, 6, 192, 0, 2, 20];
    let ipcp_ack = [0x80, 0x21, 2, 2, 0, 10, 3, 6, 192, 0, 2, 20];
    let ppp = [
        framed(
            &[],
            &[
                &lcp_request[..],
                &lcp_ack,
                &lcp_echo,
                &eap_identity,
                &eap_start,
            ],
        ),
        framed(&[], &[&ipcp_request[..], &ipcp_nak, &ipcp_ack]),
        framed(
            &[],
            &[
                &[
                    0xff, 3, 0xc0, 0x21, 1, 8, 0, 14, 3, 4, 0xc2, 0x27, 13, 4, 0, 0,
                ][..],
                &[0xc0, 0x21, 1, 8, 0, 8, 3, 4, 0xc0, 0x23][..],
            ],
        ),
    ];
    out.extend(ppp.into_iter().map(|s| ("l2tp_ppp", s)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Incoming, Phase};

    fn adversarial() -> Vec<Vec<u8>> {
        let mut inputs = vec![Vec::new(), vec![0], vec![0xff; 64]];
        for mode in 0u8..8 {
            inputs.push(framed(
                &[mode],
                &[vec![0xc8, 2, 0, 12, 0x12, 0x34, 0, 0, 0, 0, 0, 0]],
            ));
            inputs.push(framed(&[mode], &[vec![0x4a, 2, 0, 6, 0x12, 0x34]]));
            inputs.push(framed(&[mode], &[vec![0x80; 300]]));
        }
        inputs
    }

    fn run(target: &str, entry: fn(&[u8])) {
        let seeds: Vec<Vec<u8>> = seeds()
            .into_iter()
            .filter(|(t, _)| *t == target)
            .map(|(_, s)| s)
            .collect();
        assert!(!seeds.is_empty(), "no seeds for {target}");
        for input in seeds.iter().chain(&adversarial()) {
            entry(input);
        }
    }

    #[test]
    fn datagram_entry_survives_seeds_and_junk() {
        run("l2tp_datagram", l2tp_datagram);
    }

    #[cfg(feature = "eap-tls")]
    #[test]
    fn ppp_entry_survives_seeds_and_junk() {
        run("l2tp_ppp", l2tp_ppp);
    }

    #[test]
    fn handshake_seed_reaches_ppp_data() {
        let mut call = new_call();
        for datagram in handshake() {
            assert!(call.receive(&datagram).is_ok());
        }
        assert_eq!(call.phase(), Phase::Ppp);
        assert_eq!(
            call.receive(&data_frame(&[0xc0, 0x21, 1, 9, 0, 4])),
            Ok(Incoming::Ppp(vec![0xc0, 0x21, 1, 9, 0, 4]))
        );
    }

    #[test]
    fn records_split_on_length_prefixes_and_stop_at_the_end() {
        let input = [0, 2, 7, 8, 0, 0, 0, 5, 9];
        let got: Vec<&[u8]> = records(&input).collect();
        assert_eq!(got, [&[7u8, 8][..], &[], &[9]]);
    }
}

//! Fuzz entry points. Each takes arbitrary bytes and drives one SSTP parser through the
//! code path the client runs on gateway input; results are discarded, and the oracle is
//! that nothing panics and time and memory stay bounded, plus the round trip that
//! [`sstp_frames`] documents. The gateway certificate digest and the binding key are
//! fixed, so a failing input reproduces on its own. Nothing here does I/O.

use std::net::Ipv4Addr;

use zeroize::Zeroizing;

use crate::https::validate_response;
use crate::link::{Inbound, LIMIT, ProtocolRejects, check_ip, inbound, options, parse};
use crate::{Call, Event, packet_len};

/// The verified gateway leaf digest the call binds to.
const LEAF_SHA256: [u8; 32] = [0x5a; 32];
/// A non-zero higher-layer authentication key, as a successful EAP-TLS run exports.
const HLAK: [u8; 32] = [0x2a; 32];
/// The smallest MRU the client accepts from LCP.
const MIN_MRU: usize = 576;
/// The IPCP-assigned address the IPv4 checks compare against.
const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
/// Header offsets of the source and destination addresses in an IPv4 packet.
const IPV4_SOURCE: usize = 12;
const IPV4_DESTINATION: usize = 16;

/// Splits `stream` into frames as the reader does: a four-byte header, the length it
/// gives, then the rest of the frame. Stops at an invalid header or a truncated frame,
/// where the reader fails the channel.
fn frames(mut stream: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let header = *stream.first_chunk::<4>()?;
        let len = packet_len(header).ok()?;
        let (frame, rest) = stream.split_at_checked(len)?;
        stream = rest;
        Some(frame)
    })
}

/// Gateway frames on one call. The first input byte chooses local actions: bit 0 binds
/// the call after the Connect Acknowledge, as a finished EAP-TLS run does; bit 1 then
/// starts a local disconnect; bit 2 sets the negotiated MRU to its minimum instead of
/// 1500. The rest is the gateway's byte stream. Its first frame goes to the call as the
/// channel opens it; every later frame goes through the dispatcher the serial link and
/// the engine share, and any error closes the call, as both treat it.
///
/// Oracle: the data frame of every PPP packet the call accepts re-encodes through
/// `send_ppp` to the received bytes, with the reserved header bits cleared. The encoding
/// is canonical apart from those bits, which the receiver ignores.
pub fn sstp_frames(data: &[u8]) {
    let Some((&mode, stream)) = data.split_first() else {
        return;
    };
    let mut frames = frames(stream);
    let mut call = Call::new(LEAF_SHA256);
    let Some(ack) = frames.next() else {
        return;
    };
    if !matches!(call.receive(ack), Ok(Event::Authenticate)) {
        return;
    }
    if mode & 1 != 0 && call.bind(&Zeroizing::new(HLAK)).is_err() {
        return;
    }
    if mode & 2 != 0 && call.disconnect().is_err() {
        return;
    }
    let mru = if mode & 4 != 0 { MIN_MRU } else { LIMIT };
    let mut rejects = ProtocolRejects { id: 0, mru };
    for frame in frames {
        match inbound(&mut call, &mut rejects, frame) {
            Ok(Inbound::Data(..)) => {
                let wire = call
                    .send_ppp(&frame[4..])
                    .expect("a PPP packet the call accepted re-encodes");
                let mut canonical = frame.to_vec();
                canonical[1] = 0;
                canonical[2] &= 0x0f;
                assert_eq!(
                    wire.as_slice(),
                    canonical.as_slice(),
                    "data frame round trip"
                );
            }
            Ok(Inbound::Reply(..) | Inbound::Echoed) => {}
            Err(_) => return,
        }
    }
}

/// The gateway's answer to the duplex POST, as the channel validates it before sending
/// Call Connect Request.
pub fn sstp_http_response(data: &[u8]) {
    let _ = validate_response(data);
}

/// One PPP control packet (code, identifier, length) and its option list, as LCP and IPCP
/// negotiation read them; and the same bytes as an IPv4 packet through the checks on
/// tunnel traffic in both directions.
pub fn sstp_ppp_control(data: &[u8]) {
    if let Ok((_, _, body)) = parse(data) {
        let _ = options(body);
    }
    let _ = check_ip(data, LIMIT, ADDRESS, IPV4_DESTINATION);
    let _ = check_ip(data, MIN_MRU, ADDRESS, IPV4_SOURCE);
}

/// A data frame around one PPP packet, as the gateway sends it.
fn data_frame(ppp: &[u8]) -> Vec<u8> {
    let len = u16::try_from(ppp.len() + 4).expect("a seed frame fits the length field");
    [&[0x10, 0][..], &len.to_be_bytes(), ppp].concat()
}

/// A control packet: code, identifier, length, then `body`.
fn control(code: u8, id: u8, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len() + 4).expect("a seed packet fits the length field");
    [&[code, id][..], &len.to_be_bytes(), body].concat()
}

/// A PPP packet with the address and control field, for `protocol`.
fn ppp(protocol: u16, packet: &[u8]) -> Vec<u8> {
    [&[0xff, 3][..], &protocol.to_be_bytes(), packet].concat()
}

/// An IPv4/UDP packet from `source` to `destination` with an eight-byte payload.
fn ipv4(source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
    let mut packet = vec![0x45, 0, 0, 36, 0, 0, 0, 0, 64, 17, 0, 0];
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());
    packet.extend_from_slice(&[0x1f, 0x90, 0x1f, 0x91, 0, 16, 0, 0]);
    packet.extend_from_slice(&[0x5a; 8]);
    packet
}

/// The Call Connect Acknowledge of the MS-SSTP §4.7 example, offering SHA-256 binding.
const ACK: [u8; 48] = [
    0x10, 0x01, 0x00, 0x30, 0x00, 0x02, 0x00, 0x01, 0x00, 0x04, 0x00, 0x28, 0x00, 0x00, 0x00, 0x02,
    0x41, 0x2b, 0x48, 0x9a, 0xeb, 0xd7, 0xec, 0xc7, 0xd0, 0x89, 0x66, 0xf2, 0x6b, 0xe7, 0xcd, 0x72,
    0xb2, 0x31, 0xa0, 0xe9, 0x21, 0x0d, 0x7c, 0x91, 0xb3, 0x08, 0x86, 0x2b, 0x03, 0x44, 0xc4, 0x35,
];
/// Echo request, echo response, Call Disconnect and its acknowledgement, and Call Abort.
const ECHO_REQUEST: [u8; 8] = [0x10, 1, 0, 8, 0, 8, 0, 0];
const ECHO_RESPONSE: [u8; 8] = [0x10, 1, 0, 8, 0, 9, 0, 0];
const DISCONNECT_ACK: [u8; 8] = [0x10, 1, 0, 8, 0, 7, 0, 0];
const ABORT: [u8; 8] = [0x10, 1, 0, 8, 0, 5, 0, 0];
const DISCONNECT_NO_ERROR: [u8; 20] = [
    0x10, 1, 0, 20, 0, 6, 0, 1, 0, 2, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0,
];
const LCP: u16 = 0xc021;
const EAP: u16 = 0xc227;
const IPCP: u16 = 0x8021;
const CCP: u16 = 0x80fd;
const IP: u16 = 0x0021;

/// An LCP Configure-Request with MRU 1400, EAP and a Magic-Number.
fn lcp_request() -> Vec<u8> {
    control(
        1,
        1,
        &[
            1, 4, 0x05, 0x78, 3, 4, 0xc2, 0x27, 5, 6, 0x12, 0x34, 0x56, 0x78,
        ],
    )
}

/// An IPCP Configure-Nak proposing an address and both DNS servers.
fn ipcp_nak() -> Vec<u8> {
    control(
        3,
        1,
        &[
            3, 6, 192, 0, 2, 20, 129, 6, 192, 0, 2, 53, 131, 6, 198, 51, 100, 53,
        ],
    )
}

fn input<B: AsRef<[u8]>>(mode: u8, frames: &[B]) -> Vec<u8> {
    let mut out = vec![mode];
    for frame in frames {
        out.extend_from_slice(frame.as_ref());
    }
    out
}

/// Seed inputs per target, from the MS-SSTP examples and the unit-test vectors.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut out: Vec<(&'static str, Vec<u8>)> = Vec::new();
    let peer = Ipv4Addr::new(198, 51, 100, 1);
    let lcp_ack = data_frame(&ppp(LCP, &control(2, 1, &[])));
    let mut reserved = ACK;
    reserved[1] = 0xff;
    reserved[2] = 0xf0;
    reserved[8] = 0xaa;
    let frames = [
        input(
            0,
            &[
                ACK.to_vec(),
                data_frame(&ppp(LCP, &lcp_request())),
                lcp_ack.clone(),
                data_frame(&ppp(EAP, &[1, 1, 0, 5, 1])),
                data_frame(&[0xc0, 0x21, 1, 2, 0, 4]),
            ],
        ),
        input(
            1,
            &[
                ACK.to_vec(),
                ECHO_REQUEST.to_vec(),
                ECHO_RESPONSE.to_vec(),
                data_frame(&ppp(LCP, &control(9, 7, &[0, 0, 0, 0, 0xab, 0xcd]))),
                data_frame(&ppp(CCP, &control(1, 1, &[18, 6, 0, 0, 0, 1]))),
                data_frame(&ppp(IPCP, &ipcp_nak())),
                data_frame(&ppp(IP, &ipv4(peer, ADDRESS))),
                DISCONNECT_NO_ERROR.to_vec(),
            ],
        ),
        input(3, &[ACK.to_vec(), DISCONNECT_ACK.to_vec()]),
        input(
            5,
            &[
                ACK.to_vec(),
                data_frame(&ppp(0x8057, &control(1, 1, &[1; 600]))),
            ],
        ),
        input(0, &[reserved.to_vec(), ABORT.to_vec()]),
    ];
    out.extend(frames.into_iter().map(|s| ("sstp_frames", s)));

    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n";
    let responses: [&[u8]; 6] = [
        ok,
        b"HTTP/1.1 200 OK\r\nServer: gw\r\ncontent-length: 18446744073709551615\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nContent-Length: 18446744073709551615\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nContent-Length: 18446744073709551615\r\n\r\n",
    ];
    out.extend(responses.map(|r| ("sstp_http_response", r.to_vec())));

    let packets = [
        lcp_request(),
        ipcp_nak(),
        control(1, 2, &[3, 6, 0, 0, 0, 0, 129, 6, 0, 0, 0, 0]),
        control(9, 1, &[0, 0, 0, 0]),
        control(1, 3, &[1, 4, 5, 0xdc, 1, 4, 5, 0xdc]),
        ipv4(peer, ADDRESS),
        ipv4(ADDRESS, peer),
    ];
    out.extend(packets.into_iter().map(|p| ("sstp_ppp_control", p)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adversarial() -> Vec<Vec<u8>> {
        let mut inputs = vec![Vec::new(), vec![0], vec![0xff; 64]];
        for mode in 0u8..8 {
            inputs.push(input(mode, &[ACK.to_vec(), vec![0x10, 0, 0, 5, 0]]));
            inputs.push(input(
                mode,
                &[ACK.to_vec(), vec![0x10, 0, 0, 7, 0xff, 3, 0xc0]],
            ));
            inputs.push(input(mode, &[ACK.to_vec(), data_frame(&[0xff; 0xffb])]));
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
    fn frames_entry_survives_seeds_and_junk() {
        run("sstp_frames", sstp_frames);
    }

    #[test]
    fn http_response_entry_survives_seeds_and_junk() {
        run("sstp_http_response", sstp_http_response);
    }

    #[test]
    fn ppp_control_entry_survives_seeds_and_junk() {
        run("sstp_ppp_control", sstp_ppp_control);
    }

    #[test]
    fn seeds_reach_the_accepting_paths() {
        let all = seeds();
        let first = |t: &str| all.iter().find(|(n, _)| *n == t).unwrap().1.clone();
        assert!(validate_response(&first("sstp_http_response")).is_ok());
        let lcp = first("sstp_ppp_control");
        let (_, _, body) = parse(&lcp).unwrap();
        assert_eq!(options(body).unwrap().len(), 3);
        assert!(
            check_ip(
                &ipv4(Ipv4Addr::new(198, 51, 100, 1), ADDRESS),
                LIMIT,
                ADDRESS,
                16
            )
            .is_ok()
        );

        // The bound seed passes every frame through the dispatcher to the closing reply.
        let bound = &all
            .iter()
            .filter(|(n, _)| *n == "sstp_frames")
            .nth(1)
            .unwrap()
            .1;
        let mut frames = frames(&bound[1..]);
        let mut call = Call::new(LEAF_SHA256);
        let ack = frames.next().unwrap();
        assert!(matches!(call.receive(ack), Ok(Event::Authenticate)));
        call.bind(&Zeroizing::new(HLAK)).unwrap();
        let mut rejects = ProtocolRejects { id: 0, mru: LIMIT };
        let results: Vec<_> = frames
            .map(|f| inbound(&mut call, &mut rejects, f).map(|i| matches!(i, Inbound::Data(..))))
            .collect();
        assert_eq!(results.len(), 7);
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(results.iter().filter(|r| matches!(r, Ok(true))).count(), 2);
    }

    #[test]
    fn reserved_bits_do_not_break_the_round_trip() {
        let mut lcp = data_frame(&ppp(LCP, &lcp_request()));
        lcp[1] = 0xfe;
        lcp[2] |= 0xf0;
        sstp_frames(&input(0, &[ACK.to_vec(), lcp]));
    }
}

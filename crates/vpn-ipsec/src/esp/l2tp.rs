//! In-memory integration only. The synthetic SAs exercise the existing ESP
//! implementation in both directions. No IKE negotiation, actual gateway,
//! network sockets, PPP authentication, or external credentials are involved.

use std::net::SocketAddrV4;
use std::num::NonZeroU16;
use std::time::Instant;

use smoltcp::wire::{IpAddress, UdpPacket};
use vpn_l2tp::{EspTransport, Ids, Incoming, Phase, ProtectedCall, ProtectedError};

use super::{EspDrop, EspInbound, EspSa, Payload, SealError};
use crate::testing::esp_pair;

// Fixed non-routed selectors. This is not an IKE-negotiated child SA.
const LOCAL: SocketAddrV4 = SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 4), 45020);
const PEER: SocketAddrV4 = SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 5), 1701);
const IDS: Ids = Ids {
    tunnel: NonZeroU16::new(0x1234).unwrap(),
    session: NonZeroU16::new(0x56).unwrap(),
};

struct Transport {
    esp: EspSa,
    local: SocketAddrV4,
    remote: SocketAddrV4,
}

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Size,
    Protection(SealError),
}

impl EspTransport for Transport {
    type Packet = Vec<u8>;
    type Failure = Failure;

    fn seal(&mut self, frame: &[u8]) -> Result<Vec<u8>, Failure> {
        // RFC 4303 transport-mode plaintext starts with UDP, not an IP header.
        let len = u16::try_from(8 + frame.len()).map_err(|_| Failure::Size)?;
        let mut udp = UdpPacket::new_unchecked(vec![0; usize::from(len)]);
        udp.set_src_port(self.local.port());
        udp.set_dst_port(self.remote.port());
        udp.set_len(len);
        udp.payload_mut().copy_from_slice(frame);
        udp.fill_checksum(
            &IpAddress::Ipv4(*self.local.ip()),
            &IpAddress::Ipv4(*self.remote.ip()),
        );
        let mut packet = Vec::new();
        self.esp
            .seal_as(Payload::TransportUdp, udp.as_ref(), &mut packet)
            .map_err(Failure::Protection)?;
        Ok(packet)
    }

    fn open(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
        let Ok(EspInbound::Packet(bytes)) =
            self.esp
                .open_as(Payload::TransportUdp, packet, Instant::now())
        else {
            return Ok(None);
        };
        let Ok(udp) = UdpPacket::new_checked(bytes.as_slice()) else {
            return Ok(None);
        };
        if usize::from(udp.len()) != bytes.len()
            || udp.src_port() != self.remote.port()
            || udp.dst_port() != self.local.port()
            || udp.checksum() == 0
            || !udp.verify_checksum(
                &IpAddress::Ipv4(*self.remote.ip()),
                &IpAddress::Ipv4(*self.local.ip()),
            )
        {
            return Ok(None);
        }
        Ok(Some(udp.payload().to_vec()))
    }
}

fn pair() -> (Transport, Transport) {
    let (client, peer) = esp_pair();
    (
        Transport {
            esp: client,
            local: LOCAL,
            remote: PEER,
        },
        Transport {
            esp: peer,
            local: PEER,
            remote: LOCAL,
        },
    )
}

// Independent LNS-side byte fixtures (RFC 2661 §6).
const SCCRP: &[u8] = &[
    0xc8, 2, 0, 55, 0x12, 0x34, 0, 0, 0, 0, 0, 1, 0x80, 8, 0, 0, 0, 0, 0, 2, 0x80, 8, 0, 0, 0, 2,
    1, 0, 0x80, 10, 0, 0, 0, 3, 0, 0, 0, 3, 0x80, 9, 0, 0, 0, 7, b'l', b'n', b's', 0x80, 8, 0, 0,
    0, 9, 0, 5,
];
const ICRP: &[u8] = &[
    0xc8, 2, 0, 28, 0x12, 0x34, 0, 0x56, 0, 1, 0, 3, 0x80, 8, 0, 0, 0, 0, 0, 11, 0x80, 8, 0, 0, 0,
    14, 0, 7,
];

fn ack(ns: u8, nr: u8) -> [u8; 12] {
    [0xc8, 2, 0, 12, 0x12, 0x34, 0, 0, 0, ns, 0, nr]
}

fn exchange(
    client: &mut ProtectedCall<Transport>,
    peer: &mut Transport,
    response: &[u8],
) -> Vec<u8> {
    let incoming = peer.seal(response).unwrap();
    let Incoming::Reply(packet) = client.receive(&incoming).unwrap() else {
        panic!("expected a protected control reply");
    };
    peer.open(&packet).unwrap().unwrap()
}

#[test]
fn transport_mode_carries_control_ppp_and_shutdown_without_plaintext_fallback() {
    let (sa, mut peer) = pair();
    let (mut client, first) = ProtectedCall::start(sa, IDS, 49, 10_000_000).unwrap();
    let start = peer.open(&first).unwrap().unwrap();
    assert_eq!(&start[..12], &[0xc8, 2, 0, 70, 0, 0, 0, 0, 0, 0, 0, 0]);
    // One L2TP flight: same control sequence, fresh ESP packet and nonce per retry.
    let retry = client.retransmit().unwrap().unwrap();
    assert_eq!(&first[4..8], &1u32.to_be_bytes());
    assert_eq!(&retry[4..8], &2u32.to_be_bytes());
    assert_eq!(peer.open(&retry).unwrap().unwrap(), start);
    assert_eq!(
        &exchange(&mut client, &mut peer, SCCRP)[4..12],
        &[0, 5, 0, 0, 0, 1, 0, 1]
    );
    assert_eq!(
        &exchange(&mut client, &mut peer, &ack(1, 2))[18..20],
        &[0, 10]
    );
    assert_eq!(
        &exchange(&mut client, &mut peer, ICRP)[4..12],
        &[0, 5, 0, 7, 0, 3, 0, 2]
    );
    assert_eq!(client.phase(), Phase::Ppp);
    let acknowledged = peer.seal(&ack(2, 4)).unwrap();
    assert_eq!(client.receive(&acknowledged).unwrap(), Incoming::Consumed);

    let ppp = [0xc0, 0x21, 1, 9, 0, 4]; // PPP LCP Configure-Request
    let packet = client.send_ppp(&ppp).unwrap();
    let mut frame = peer.open(&packet).unwrap().unwrap();
    assert_eq!(&frame[..6], &[0, 2, 0, 5, 0, 7]);
    assert_eq!(&frame[6..], &ppp);
    frame[2..6].copy_from_slice(&[0x12, 0x34, 0, 0x56]);
    frame[8] = 2; // Configure-Ack
    let reply = peer.seal(&frame).unwrap();
    assert_eq!(
        client.receive(&reply).unwrap(),
        Incoming::Ppp(frame[6..].to_vec())
    );
    assert_eq!(client.receive(&reply).unwrap(), Incoming::Dropped);

    let stop = client.request_stop().unwrap();
    assert_eq!(&peer.open(&stop).unwrap().unwrap()[18..20], &[0, 4]);
    assert_eq!(
        client.receive(&peer.seal(&ack(2, 5)).unwrap()).unwrap(),
        Incoming::Consumed
    );
    assert_eq!(client.phase(), Phase::Closed);
    assert!(client.send_ppp(&ppp).is_err());
}

#[test]
fn only_authenticated_udp_on_the_configured_selectors_reaches_the_call() {
    let (sa, mut peer) = pair();
    let (mut client, _) = ProtectedCall::start(sa, IDS, 1, 1500).unwrap();
    assert_eq!(client.receive(SCCRP).unwrap(), Incoming::Dropped);
    peer.local.set_port(1702);
    let other_selector = peer.seal(SCCRP).unwrap();
    assert_eq!(client.receive(&other_selector).unwrap(), Incoming::Dropped);
    peer.local = PEER;
    let mut unrelated = Vec::new();
    peer.esp
        .seal(&crate::testing::ipv4(40), &mut unrelated)
        .unwrap();
    assert_eq!(client.receive(&unrelated).unwrap(), Incoming::Dropped);
    assert_eq!(client.phase(), Phase::WaitTunnel);
    let valid = peer.seal(SCCRP).unwrap();
    assert!(matches!(client.receive(&valid), Ok(Incoming::Reply(_))));
    assert_eq!(client.phase(), Phase::WaitAck);
}

#[test]
fn sequence_exhaustion_retires_the_call_instead_of_releasing_a_retry() {
    let (mut sa, _) = pair();
    sa.esp.skip_to_sequence(u64::from(u32::MAX));
    let (mut client, _) = ProtectedCall::start(sa, IDS, 1, 1500).unwrap();
    assert_eq!(
        client.retransmit(),
        Err(ProtectedError::ProtectionLost(Failure::Protection(
            SealError::SequenceExhausted
        )))
    );
    assert_eq!(client.phase(), Phase::Closed);
    assert_eq!(client.retransmit(), Ok(None));
}

#[test]
fn existing_tunnel_mode_still_rejects_transport_datagrams() {
    let (mut client, mut peer) = pair();
    let packet = client.seal(&ack(1, 2)).unwrap();
    assert_eq!(
        peer.esp.open(&packet, Instant::now()),
        Err(EspDrop::NextHeader(17))
    );
}

#[test]
fn address_only_ipcp_negotiates_both_endpoints_over_protected_ppp() {
    let (sa, mut peer) = pair();
    let (mut client, _) = ProtectedCall::start(sa, IDS, 1, 1500).unwrap();
    exchange(&mut client, &mut peer, SCCRP);
    exchange(&mut client, &mut peer, &ack(1, 2));
    exchange(&mut client, &mut peer, ICRP);
    let established = peer.seal(&ack(2, 4)).unwrap();
    assert_eq!(client.receive(&established).unwrap(), Incoming::Consumed);

    // Start directly at IPCP for this isolated exercise. LCP and the required
    // PPP authentication are not simulated, and no IP traffic is authorized.
    let (mut ipcp, first) = vpn_l2tp::Ipcp::start(7);
    let request = client.send_ppp(&first).unwrap();
    assert_eq!(
        peer.open(&request).unwrap().unwrap(),
        [
            0, 2, 0, 5, 0, 7, 0xff, 3, 0x80, 0x21, 1, 7, 0, 10, 3, 6, 0, 0, 0, 0
        ]
    );
    // The remote address request arrives first; the Nak then suggests
    // the client's address, which must be requested again with a new id.
    for (code, id, host, expected_reply) in [
        (1, 21, 1, Some((2, 21))),
        (3, 7, 42, Some((1, 8))),
        (2, 8, 42, None),
    ] {
        assert_eq!(ipcp.addresses(), None);
        let incoming = peer
            .seal(&[
                0, 2, 0x12, 0x34, 0, 0x56, 0xff, 3, 0x80, 0x21, code, id, 0, 10, 3, 6, 192, 0, 2,
                host,
            ])
            .unwrap();
        let Incoming::Ppp(ppp) = client.receive(&incoming).unwrap() else {
            panic!("expected IPCP in an authenticated L2TP datagram");
        };
        let reply = ipcp.receive(&ppp).unwrap();
        if let Some((reply_code, reply_id)) = expected_reply {
            let sealed = client.send_ppp(&reply.unwrap()).unwrap();
            assert_eq!(
                peer.open(&sealed).unwrap().unwrap(),
                [
                    0, 2, 0, 5, 0, 7, 0xff, 3, 0x80, 0x21, reply_code, reply_id, 0, 10, 3, 6, 192,
                    0, 2, host,
                ]
            );
        } else {
            assert!(reply.is_none());
        }
    }
    assert_eq!(
        ipcp.addresses(),
        Some(([192, 0, 2, 42].into(), [192, 0, 2, 1].into()))
    );
}

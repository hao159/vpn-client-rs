//! Synthetic fixtures. Neither a gateway transcript nor a TLS implementation.

use std::time::Duration;
use vpn_anyconnect::{Cstp, Error, Event, Outbound};

const HEAD: &[u8] = b"HTTP/1.1 200 CONNECTED\r\n\
    X-CSTP-Version: 1\r\n\
    x-cstp-address: 192.0.2.14\r\n\
    X-CSTP-Netmask: 255.255.255.0\r\n\
    X-CSTP-DNS: 192.0.2.3\r\n\
    X-CSTP-DNS: 192.0.2.4\r\n\
    X-CSTP-Split-Include: 198.51.100.0/255.255.255.0\r\n\
    X-CSTP-Split-Include: 203.0.113.0/24\r\n\
    X-CSTP-Split-Exclude: 198.51.100.50/255.255.255.255\r\n\
    X-CSTP-DPD: 30\r\n\
    X-CSTP-Keepalive: 20\r\n\
    X-DTLS-MTU: 1360\r\n\
    X-CSTP-MTU: 1395\r\n\r\n";
const IP: &[u8] = &[
    0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 14, 198, 51, 100, 1, 0x1f, 0x90, 0x1f,
    0x91, 0, 8, 0, 0,
];

fn negotiated() -> Cstp {
    let mut channel = Cstp::default();
    let mut reply = HEAD;
    assert!(matches!(
        channel.receive(&mut reply),
        Ok(Some(Event::Configured(_)))
    ));
    assert!(reply.is_empty());
    channel
}

#[test]
fn parameters_preserve_server_order_and_split_exclusions() {
    let mut channel = Cstp::default();
    assert_eq!(channel.encode(Outbound::Keepalive), Err(Error::Pending));
    let mut reply = HEAD;
    let Some(Event::Configured(params)) = channel.receive(&mut reply).unwrap() else {
        panic!("expected configuration");
    };
    assert_eq!(params.address.to_string(), "192.0.2.14/24");
    assert_eq!(params.mtu, 1395);
    assert_eq!(params.dpd, Some(Duration::from_secs(30)));
    assert_eq!(params.keepalive, Some(Duration::from_secs(20)));
    assert_eq!(
        params.dns,
        [[192, 0, 2, 3], [192, 0, 2, 4]].map(std::net::Ipv4Addr::from)
    );
    assert_eq!(
        params
            .includes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["198.51.100.0/24", "203.0.113.0/24"]
    );
    assert_eq!(params.excludes[0].to_string(), "198.51.100.50/32");
}

#[test]
fn every_stream_chunk_size_preserves_the_same_event_sequence() {
    let wire = [
        HEAD,
        b"STF\x01\0\0\x07\0",
        b"STF\x01\0\x03\x03\0abc",
        b"STF\x01\0\x1c\0\0",
        IP,
        b"STF\x01\0\x01\x05\0\xb0",
    ]
    .concat();
    for size in 1..=wire.len() {
        let mut channel = Cstp::default();
        let mut events = Vec::new();
        for mut part in wire.chunks(size) {
            while !part.is_empty() {
                match channel.receive(&mut part).unwrap() {
                    Some(e) => events.push(e),
                    None => assert!(part.is_empty()),
                }
            }
        }
        assert!(matches!(events.as_slice(), [
            Event::Configured(_), Event::Keepalive, Event::Probe(probe), Event::Ipv4(packet),
            Event::Disconnect
        ] if probe == b"abc" && packet == IP));
        assert_eq!(channel.finish(), Ok(()));
    }
}

#[test]
fn coalesced_records_wait_for_the_consumer_and_do_not_cross_sessions() {
    let mut a = negotiated();
    let mut b = negotiated();
    let mut input = b"STF\x01\0\x03\x03\0abcSTF\x01\0\0\x09\0".as_slice();
    let Some(Event::Probe(ping)) = a.receive(&mut input).unwrap() else {
        panic!("probe")
    };
    assert_eq!(input, b"STF\x01\0\0\x09\0");
    let reply = a.encode(Outbound::Reply(&ping)).unwrap();
    assert_eq!(reply, b"STF\x01\0\x03\x04\0abc");
    assert!(matches!(b.receive(&mut reply.as_slice()), Ok(Some(Event::Reply(p))) if p == ping));
    assert!(matches!(a.receive(&mut input), Ok(Some(Event::Terminated))));
    assert_eq!(a.encode(Outbound::Keepalive), Err(Error::Closed));
    assert_eq!(b.encode(Outbound::Keepalive).unwrap(), b"STF\x01\0\0\x07\0");
    assert_eq!(
        b.encode(Outbound::Disconnect).unwrap(),
        b"STF\x01\0\x01\x05\0\xb0"
    );
    assert_eq!(b.finish(), Ok(()));
}

#[test]
fn full_mtu_ipv4_packets_round_trip_with_big_endian_length() {
    let mut channel = negotiated();
    let mut ip = IP.to_vec();
    ip.resize(1395, 0);
    ip[2..4].copy_from_slice(&1395u16.to_be_bytes());
    ip[24..26].copy_from_slice(&1375u16.to_be_bytes());
    let wire = channel.encode(Outbound::Ipv4(&ip)).unwrap();
    assert_eq!(&wire[..8], b"STF\x01\x05\x73\0\0");
    assert!(
        matches!(channel.receive(&mut wire.as_slice()), Ok(Some(Event::Ipv4(data))) if data == ip)
    );
    assert_eq!(
        channel.encode(Outbound::Probe(&[0; 1396])),
        Err(Error::Limit)
    );
}

#[test]
fn incomplete_input_is_not_a_disconnect() {
    let mut channel = negotiated();
    let mut part = b"STF\x01\0\x1c\0\0\x45".as_slice();
    assert!(channel.receive(&mut part).unwrap().is_none());
    assert_eq!(channel.finish(), Err(Error::UnexpectedEof));
}

#[test]
fn declined_or_incompatible_negotiation_is_terminal() {
    for (input, expected) in [
        (b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec(), Error::Refused),
        (
            [
                &HEAD[..HEAD.len() - 2],
                b"X-CSTP-Content-Encoding: deflate\r\n\r\n",
            ]
            .concat(),
            Error::Unsupported,
        ),
        (
            [&HEAD[..HEAD.len() - 2], b"X-CSTP-MTU: 1280\r\n\r\n"].concat(),
            Error::Metadata,
        ),
        (vec![b' '; 16 * 1024], Error::Limit),
    ] {
        let mut channel = Cstp::default();
        assert!(matches!(channel.receive(&mut input.as_slice()), Err(e) if e == expected));
        assert_eq!(channel.encode(Outbound::Keepalive), Err(Error::Closed));
        assert_eq!(channel.finish(), Err(expected));
    }
}

#[test]
fn no_split_route_is_invented_and_zero_disables_timers() {
    let mut response = b"HTTP/1.1 200 OK\r\nX-CSTP-Version: 1\r\n\
        X-CSTP-Address: 192.0.2.1\r\nX-CSTP-Netmask: 255.255.255.255\r\n\
        X-CSTP-MTU: 1280\r\nX-CSTP-DPD: 0\r\nX-CSTP-Keepalive: 0\r\n\r\n"
        .as_slice();
    let Some(Event::Configured(params)) = Cstp::default().receive(&mut response).unwrap() else {
        panic!("configuration missing");
    };
    assert_eq!(params.address.prefix_len(), 32);
    assert!(params.includes.is_empty() && params.excludes.is_empty() && params.dns.is_empty());
    assert!(params.dpd.is_none() && params.keepalive.is_none());
}

#[test]
fn a_probe_can_be_sent_while_an_incoming_frame_is_partial() {
    let mut channel = negotiated();
    let mut start = b"STF\x01\0\x03\x04\0a".as_slice();
    assert!(channel.receive(&mut start).unwrap().is_none());
    assert_eq!(
        channel.encode(Outbound::Probe(&[])).unwrap(),
        b"STF\x01\0\0\x03\0"
    );
    assert!(matches!(
        channel.receive(&mut b"bc".as_slice()),
        Ok(Some(Event::Reply(data))) if data == b"abc"
    ));
}

fn dual_head(extra: &str) -> Vec<u8> {
    [
        &HEAD[..HEAD.len() - 2],
        b"X-CSTP-Address-IP6: 2001:db8::14/64\r\n",
        extra.as_bytes(),
        b"\r\n",
    ]
    .concat()
}

#[test]
fn dual_stack_metadata_requires_explicit_agreement_and_valid_ipv6() {
    let head = dual_head(
        "X-CSTP-DNS-IP6: 2001:db8::1\r\nX-CSTP-DNS: 2001:db8::2\r\n\
         X-CSTP-Split-Include-IP6: 2001:db8::/64\r\n\
         X-CSTP-Split-Exclude-IP6: 2001:db8::3/128\r\n",
    );
    assert!(matches!(
        Cstp::default().receive(&mut head.as_slice()),
        Err(Error::Unsupported)
    ));
    let mut channel = Cstp::dual_stack();
    let Some(Event::Configured(params)) = channel.receive(&mut head.as_slice()).unwrap() else {
        panic!("configuration missing")
    };
    let v6 = params.ipv6.unwrap();
    assert_eq!(v6.address.to_string(), "2001:db8::14/64");
    assert_eq!(
        v6.dns.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["2001:db8::1", "2001:db8::2"]
    );
    assert_eq!(v6.includes[0].to_string(), "2001:db8::/64");
    assert_eq!(v6.excludes[0].to_string(), "2001:db8::3/128");

    let valid = String::from_utf8(dual_head("")).unwrap();
    for invalid in [
        HEAD.to_vec(),
        dual_head("X-CSTP-Address-IP6: 2001:db8::2/64\r\n"),
        dual_head("X-CSTP-DNS-IP6: 192.0.2.1\r\n"),
        dual_head("X-CSTP-DNS: ::ffff:192.0.2.1\r\n"),
        dual_head("X-CSTP-Split-Exclude-IP6: 2001:db8::1/64\r\n"),
        dual_head("X-CSTP-Netmask-IP6: 64\r\n"),
        valid.replace("1395", "1279").into_bytes(),
        valid.replace("2001:db8::14", "fe80::1").into_bytes(),
        valid.replace("2001:db8::14", "::").into_bytes(),
    ] {
        let mut channel = Cstp::dual_stack();
        assert!(channel.receive(&mut invalid.as_slice()).is_err());
        assert_eq!(channel.encode(Outbound::Keepalive), Err(Error::Closed));
    }
}

#[test]
fn both_families_share_one_codec_and_mtu_but_not_length_fields() {
    let mut channel = Cstp::dual_stack();
    channel.receive(&mut dual_head("").as_slice()).unwrap();
    let mut ip = vec![0; 1395];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&1355u16.to_be_bytes());
    let frame = channel.encode(Outbound::Ipv6(&ip)).unwrap();
    assert_eq!(&frame[..8], b"STF\x01\x05\x73\0\0");
    let mut v4 = negotiated();
    assert_eq!(v4.encode(Outbound::Ipv6(&ip)), Err(Error::Unsupported));
    // An IPv4-only channel hands a stray IPv6 packet to its caller, who drops it.
    assert!(matches!(v4.receive(&mut frame.as_slice()), Ok(Some(Event::Ipv6(data))) if data == ip));

    for &byte in &frame[..frame.len() - 1] {
        assert!(channel.receive(&mut &[byte][..]).unwrap().is_none());
    }
    assert!(
        matches!(channel.receive(&mut &frame[frame.len()-1..]), Ok(Some(Event::Ipv6(data))) if data == ip)
    );
    let frame4 = channel.encode(Outbound::Ipv4(IP)).unwrap();
    assert!(
        matches!(channel.receive(&mut frame4.as_slice()), Ok(Some(Event::Ipv4(data))) if data == IP)
    );

    assert_eq!(channel.encode(Outbound::Ipv6(IP)), Err(Error::Record));
    assert_eq!(
        channel.encode(Outbound::Ipv6(&ip[..39])),
        Err(Error::Record)
    );
    ip.push(0);
    assert_eq!(channel.encode(Outbound::Ipv6(&ip)), Err(Error::Record));
    ip[4..6].copy_from_slice(&1356u16.to_be_bytes());
    assert_eq!(channel.encode(Outbound::Ipv6(&ip)), Err(Error::Limit));
    let mut invalid = frame;
    invalid[12..14].copy_from_slice(&0u16.to_be_bytes());
    assert!(matches!(
        channel.receive(&mut invalid.as_slice()),
        Err(Error::Record)
    ));
}

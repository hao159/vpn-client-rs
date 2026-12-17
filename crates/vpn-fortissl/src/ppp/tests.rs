use super::*;
use crate::ipcp::{OPT_ADDRESS, OPT_DNS1, OPT_DNS2};
use crate::lcp::{OPT_MAGIC, OPT_MRU};

const ADDR: Ipv4Addr = Ipv4Addr::new(10, 212, 134, 200);
const PEER_MAGIC: u32 = 0x0bad_cafe;

/// Protocol, code, id and data of a control packet the link sent.
fn parse(pkt: &[u8]) -> (u16, u8, u8, Vec<u8>) {
    let (protocol, at) = split(pkt).unwrap();
    let ctl = parse_control(&pkt[at..]).unwrap();
    (protocol, ctl.code, ctl.id, ctl.data.to_vec())
}

fn opts(list: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (t, v) in list {
        put_option(&mut out, *t, v);
    }
    out
}

fn types(data: &[u8]) -> Vec<u8> {
    parse_options(data)
        .unwrap()
        .iter()
        .map(|(t, _)| *t)
        .collect()
}

fn send(link: &mut Link, protocol: u16, code: u8, id: u8, data: &[u8], now: Instant) -> Output {
    link.on_packet(Bytes::from(control(protocol, code, id, data)), now)
}

/// Opens LCP: the peer acks our request and we ack its plain request.
fn open_lcp(link: &mut Link, now: Instant) -> Output {
    let (_, _, id, data) = parse(&link.start(now));
    assert!(
        send(link, LCP, code::CONFIGURE_ACK, id, &data, now)
            .replies
            .is_empty()
    );
    let peer = opts(&[
        (OPT_MRU, &1354u16.to_be_bytes()),
        (OPT_MAGIC, &PEER_MAGIC.to_be_bytes()),
    ]);
    let out = send(link, LCP, code::CONFIGURE_REQUEST, 1, &peer, now);
    assert!(link.lcp.is_open());
    out
}

/// Opens both layers, the way the fixture does: IPCP Nak with the address and DNS.
fn open_link(now: Instant) -> Link {
    let mut link = Link::new(1354, ADDR);
    let out = open_lcp(&mut link, now);
    let (p, c, id, _) = parse(&out.replies[1]);
    assert_eq!((p, c), (IPCP, code::CONFIGURE_REQUEST));
    let nak = opts(&[
        (OPT_ADDRESS, &ADDR.octets()),
        (OPT_DNS1, &[10, 0, 0, 53]),
        (OPT_DNS2, &[10, 0, 0, 54]),
    ]);
    let out = send(&mut link, IPCP, code::CONFIGURE_NAK, id, &nak, now);
    let (_, c, id, data) = parse(&out.replies[0]);
    assert_eq!((c, data.clone()), (code::CONFIGURE_REQUEST, nak));
    send(&mut link, IPCP, code::CONFIGURE_ACK, id, &data, now);
    let out = send(
        &mut link,
        IPCP,
        code::CONFIGURE_REQUEST,
        1,
        &opts(&[(OPT_ADDRESS, &[10, 212, 134, 1])]),
        now,
    );
    assert_eq!(parse(&out.replies[0]).1, code::CONFIGURE_ACK);
    assert!(link.is_open());
    link
}

#[test]
fn packets_split_with_or_without_address_and_control() {
    assert_eq!(split(&[0xff, 0x03, 0xc0, 0x21, 1]), Some((LCP, 4)));
    assert_eq!(split(&[0x00, 0x21, 0x45]), Some((IPV4, 2)));
    assert_eq!(split(&[0xff, 0x03, 0xc0]), None);
    assert_eq!(split(&[]), None);
}

#[test]
fn control_packets_honour_their_length_field() {
    let ctl = parse_control(&[1, 7, 0, 6, 0xaa, 0xbb, 0xcc]).unwrap();
    assert_eq!((ctl.code, ctl.id, ctl.data), (1, 7, &[0xaa, 0xbb][..]));
    assert_eq!(parse_control(&[1, 7, 0, 3]), None);
    assert_eq!(parse_control(&[1, 7, 0, 9, 0]), None);
    assert_eq!(parse_options(&[1, 1]), None);
    assert_eq!(parse_options(&[1, 5, 0]), None);
}

#[test]
fn lcp_requests_mru_and_magic_only() {
    let mut link = Link::new(1354, ADDR);
    let (p, c, _, data) = parse(&link.start(Instant::now()));
    assert_eq!((p, c), (LCP, code::CONFIGURE_REQUEST));
    assert_eq!(types(&data), vec![OPT_MRU, OPT_MAGIC]);
    assert_eq!(parse_options(&data).unwrap()[0].1, &1354u16.to_be_bytes());
}

#[test]
fn lcp_rejects_authentication_and_unknown_options() {
    let now = Instant::now();
    let mut link = Link::new(1354, ADDR);
    link.start(now);
    for (ty, value) in [
        (3u8, &[0xc0, 0x23][..]),
        (2, &[0, 0, 0, 0]),
        (7, &[]),
        (8, &[]),
        (99, &[1]),
    ] {
        let req = opts(&[(OPT_MRU, &1400u16.to_be_bytes()), (ty, value)]);
        let out = send(&mut link, LCP, code::CONFIGURE_REQUEST, 4, &req, now);
        let (_, c, id, data) = parse(&out.replies[0]);
        assert_eq!((c, id), (code::CONFIGURE_REJECT, 4), "option {ty}");
        assert_eq!(types(&data), vec![ty]);
    }
    assert!(!link.lcp.is_open());
}

#[test]
fn lcp_naks_a_small_mru_and_a_looped_magic() {
    let now = Instant::now();
    let mut link = Link::new(1354, ADDR);
    let (_, _, _, ours) = parse(&link.start(now));
    let our_magic = parse_options(&ours).unwrap()[1].1.to_vec();
    let req = opts(&[(OPT_MRU, &100u16.to_be_bytes()), (OPT_MAGIC, &our_magic)]);
    let out = send(&mut link, LCP, code::CONFIGURE_REQUEST, 2, &req, now);
    let (_, c, _, data) = parse(&out.replies[0]);
    assert_eq!(c, code::CONFIGURE_NAK);
    assert_eq!(types(&data), vec![OPT_MRU, OPT_MAGIC]);
}

#[test]
fn lcp_follows_naks_and_rejects_of_its_request() {
    let now = Instant::now();
    let mut link = Link::new(1354, ADDR);
    let (_, _, id, _) = parse(&link.start(now));
    let out = send(
        &mut link,
        LCP,
        code::CONFIGURE_NAK,
        id,
        &opts(&[(OPT_MRU, &1400u16.to_be_bytes())]),
        now,
    );
    let (_, c, id2, data) = parse(&out.replies[0]);
    assert_eq!(c, code::CONFIGURE_REQUEST);
    assert_ne!(id, id2);
    assert_eq!(parse_options(&data).unwrap()[0].1, &1400u16.to_be_bytes());
    // A stale Nak for the old id is ignored.
    assert!(
        send(&mut link, LCP, code::CONFIGURE_NAK, id, &[], now)
            .replies
            .is_empty()
    );
    let out = send(
        &mut link,
        LCP,
        code::CONFIGURE_REJECT,
        id2,
        &opts(&[(OPT_MAGIC, &[0; 4])]),
        now,
    );
    let (_, _, _, data) = parse(&out.replies[0]);
    assert_eq!(types(&data), vec![OPT_MRU]);
    assert_eq!(link.lcp.options.magic(), 0);
    let mut link = Link::new(1354, ADDR);
    let (_, _, id, _) = parse(&link.start(now));
    let out = send(
        &mut link,
        LCP,
        code::CONFIGURE_NAK,
        id,
        &opts(&[(OPT_MRU, &64u16.to_be_bytes())]),
        now,
    );
    assert!(matches!(out.end, Some(VpnError::Handshake(_))));
}

#[test]
fn the_restart_timer_resends_until_max_configure() {
    let t0 = Instant::now();
    let mut link = Link::new(1354, ADDR);
    link.start(t0);
    assert_eq!(link.next_timer(), Some(t0 + RESTART));
    assert!(link.on_timer(t0 + RESTART / 2).unwrap().is_empty());
    let mut now = t0;
    for sent in 2..=MAX_CONFIGURE {
        now += RESTART;
        let out = link.on_timer(now).unwrap();
        assert_eq!(out.len(), 1, "request {sent}");
        assert_eq!(link.next_timer(), Some(now + RESTART));
    }
    now += RESTART;
    assert!(matches!(link.on_timer(now), Err(VpnError::Handshake(_))));
}

#[test]
fn endless_naks_hit_max_failure() {
    let now = Instant::now();
    let mut link = Link::new(1354, ADDR);
    let (_, _, mut id, _) = parse(&link.start(now));
    for _ in 0..MAX_FAILURE {
        let out = send(
            &mut link,
            LCP,
            code::CONFIGURE_NAK,
            id,
            &opts(&[(OPT_MAGIC, &[1, 2, 3, 4])]),
            now,
        );
        assert!(out.end.is_none());
        id = parse(&out.replies[0]).2;
    }
    let out = send(
        &mut link,
        LCP,
        code::CONFIGURE_NAK,
        id,
        &opts(&[(OPT_MAGIC, &[1, 2, 3, 4])]),
        now,
    );
    assert!(matches!(out.end, Some(VpnError::Handshake(_))));
    // Past Max-Failure, our own Naks turn into Rejects.
    let mut link = Link::new(1354, ADDR);
    link.start(now);
    let zero_magic = opts(&[(OPT_MAGIC, &[0; 4])]);
    let mut codes = Vec::new();
    for id in 0..=MAX_FAILURE as u8 {
        let out = send(
            &mut link,
            LCP,
            code::CONFIGURE_REQUEST,
            id,
            &zero_magic,
            now,
        );
        codes.push(parse(&out.replies[0]).1);
    }
    assert_eq!(codes.last(), Some(&code::CONFIGURE_REJECT));
    assert!(
        codes[..MAX_FAILURE as usize]
            .iter()
            .all(|&c| c == code::CONFIGURE_NAK)
    );
}

#[test]
fn ipcp_takes_the_naked_address_and_dns() {
    let link = open_link(Instant::now());
    assert_eq!(link.ipcp.options.address(), ADDR);
    assert_eq!(
        link.ipcp.options.dns(),
        vec![Ipv4Addr::new(10, 0, 0, 53), Ipv4Addr::new(10, 0, 0, 54)]
    );
    assert_eq!(link.next_timer(), None);
}

#[test]
fn ipcp_refuses_another_address_and_survives_a_dns_reject() {
    let now = Instant::now();
    let mut link = Link::new(1354, ADDR);
    let out = open_lcp(&mut link, now);
    let (_, _, id, _) = parse(&out.replies[1]);
    let out = send(
        &mut link,
        IPCP,
        code::CONFIGURE_REJECT,
        id,
        &opts(&[(OPT_DNS2, &[0; 4])]),
        now,
    );
    let (_, _, id, data) = parse(&out.replies[0]);
    assert_eq!(types(&data), vec![OPT_ADDRESS, OPT_DNS1]);
    let out = send(
        &mut link,
        IPCP,
        code::CONFIGURE_NAK,
        id,
        &opts(&[(OPT_ADDRESS, &[10, 9, 9, 9])]),
        now,
    );
    assert!(matches!(out.end, Some(VpnError::Rejected(_))));
    let mut link = Link::new(1354, ADDR);
    let out = open_lcp(&mut link, now);
    let (_, _, id, _) = parse(&out.replies[1]);
    let out = send(
        &mut link,
        IPCP,
        code::CONFIGURE_REJECT,
        id,
        &opts(&[(OPT_ADDRESS, &[0; 4])]),
        now,
    );
    assert!(matches!(out.end, Some(VpnError::Handshake(_))));
}

#[test]
fn ipcp_and_ipv4_wait_for_their_layer() {
    let now = Instant::now();
    let mut link = Link::new(1354, ADDR);
    link.start(now);
    let out = send(&mut link, IPCP, code::CONFIGURE_REQUEST, 1, &[], now);
    assert!(out.dropped && out.replies.is_empty());
    let out = link.on_packet(Bytes::from(packet(IPV4, &[0x45; 20])), now);
    assert!(out.dropped && out.ip.is_none());
    let out = link.on_packet(Bytes::from(packet(0x80fd, &[1, 1, 0, 4])), now);
    assert!(out.dropped && out.replies.is_empty());
}

#[test]
fn an_open_link_answers_echoes_and_rejects_unknown_protocols() {
    let now = Instant::now();
    let mut link = open_link(now);
    let out = send(
        &mut link,
        LCP,
        code::ECHO_REQUEST,
        9,
        &[0, 0, 0, 1, 0xee],
        now,
    );
    let (_, c, id, data) = parse(&out.replies[0]);
    assert_eq!((c, id), (code::ECHO_REPLY, 9));
    assert_eq!(&data[..4], &link.lcp.options.magic().to_be_bytes());
    assert_eq!(&data[4..], &[0xee]);
    assert!(send(&mut link, LCP, code::ECHO_REPLY, 1, &[0; 4], now).echo_reply);
    assert!(
        send(&mut link, LCP, code::DISCARD_REQUEST, 1, &[0; 4], now)
            .replies
            .is_empty()
    );

    let out = link.on_packet(Bytes::from(packet(0x80fd, &[1, 1, 0, 4])), now);
    let (p, c, _, data) = parse(&out.replies[0]);
    assert_eq!((p, c), (LCP, code::PROTOCOL_REJECT));
    assert_eq!(data, vec![0x80, 0xfd, 1, 1, 0, 4]);

    let out = send(&mut link, LCP, 42, 3, &[], now);
    let (_, c, _, data) = parse(&out.replies[0]);
    assert_eq!(c, code::CODE_REJECT);
    assert_eq!(data, vec![42, 3, 0, 4]);

    let ip = [0x45u8; 20];
    let out = link.on_packet(Bytes::from(packet(IPV4, &ip)), now);
    assert_eq!(out.ip.as_deref(), Some(&ip[..]));
}

#[test]
fn terminate_and_renegotiation_end_the_link() {
    let now = Instant::now();
    let mut link = open_link(now);
    let out = send(&mut link, LCP, code::TERMINATE_REQUEST, 5, &[], now);
    assert_eq!(parse(&out.replies[0]).1, code::TERMINATE_ACK);
    assert!(matches!(out.end, Some(VpnError::Rejected(_))));
    let mut link = open_link(now);
    let out = send(&mut link, LCP, code::CONFIGURE_REQUEST, 6, &[], now);
    assert!(matches!(out.end, Some(VpnError::Rejected(_))));
    let mut link = open_link(now);
    let out = send(
        &mut link,
        LCP,
        code::PROTOCOL_REJECT,
        6,
        &IPCP.to_be_bytes(),
        now,
    );
    assert!(matches!(out.end, Some(VpnError::Rejected(_))));
    assert!(send(&mut link, LCP, code::TERMINATE_ACK, 1, &[], now).terminate_ack);
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut seed = 0xc021_8021_0021_5050u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let now = Instant::now();
    let protocols = [LCP, IPCP, IPV4, 0x80fd];
    for round in 0..4_000 {
        let mut link = if round % 2 == 0 {
            Link::new(1354, ADDR)
        } else {
            open_link(now)
        };
        for _ in 0..4 {
            let len = (next() % 40) as usize;
            let mut info: Vec<u8> = (0..len).map(|_| (next() >> 32) as u8).collect();
            if info.len() >= 4 && next() % 2 == 0 {
                info[0] = (next() % 12) as u8;
                let l = info.len() as u16;
                info[2..4].copy_from_slice(&l.to_be_bytes());
            }
            let protocol = protocols[(next() % 4) as usize];
            let _ = link.on_packet(Bytes::from(packet(protocol, &info)), now);
            let raw: Vec<u8> = (0..(next() % 8)).map(|_| next() as u8).collect();
            let _ = link.on_packet(Bytes::from(raw), now);
        }
    }
}

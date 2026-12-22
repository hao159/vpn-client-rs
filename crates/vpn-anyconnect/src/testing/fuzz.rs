//! Fuzz entry points. Each takes arbitrary bytes and drives one CSTP parser through the
//! code path the client runs on gateway input; results are discarded, and the oracle is
//! that nothing panics and time and memory stay bounded, plus the properties each target
//! documents. Nothing here does I/O or reads a clock.

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use vpn_core::{Direction, TunnelConfig};

use crate::{Cstp, Event, Outbound, Parameters, policy};

/// A CONNECT response that configures an IPv4-only codec (MTU 1395).
pub const V4_HEAD: &[u8] = b"HTTP/1.1 200 CONNECTED\r\n\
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

/// A CONNECT response that configures a dual-stack codec (MTU 1395).
pub const DUAL_HEAD: &[u8] = b"HTTP/1.1 200 CONNECTED\r\n\
    X-CSTP-Version: 1\r\n\
    X-CSTP-Address: 192.0.2.14\r\n\
    X-CSTP-Netmask: 255.255.255.0\r\n\
    X-CSTP-Address-IP6: 2001:db8::14/64\r\n\
    X-CSTP-DNS: 192.0.2.3\r\n\
    X-CSTP-DNS-IP6: 2001:db8::1\r\n\
    X-CSTP-Split-Include: 203.0.113.0/24\r\n\
    X-CSTP-Split-Include-IP6: 2001:db8::/64\r\n\
    X-CSTP-Split-Exclude-IP6: 2001:db8::3/128\r\n\
    X-CSTP-MTU: 1395\r\n\r\n";

/// The end of an HTTP response head.
const HEAD_END: &[u8] = b"\r\n\r\n";
/// The largest number of routes a session may publish.
const MAX_ROUTES: usize = 256;

/// The broadest local allow list the configuration accepts: every address, as two
/// non-default halves per family, so every gateway split include intersects it.
fn allow() -> ([Ipv4Net; 2], [Ipv6Net; 2]) {
    let v4 = |s: &str| s.parse::<Ipv4Net>().expect("a valid IPv4 allow entry");
    let v6 = |s: &str| s.parse::<Ipv6Net>().expect("a valid IPv6 allow entry");
    (
        [v4("0.0.0.0/1"), v4("128.0.0.0/1")],
        [v6("::/1"), v6("8000::/1")],
    )
}

/// The CSTP data stream after a fixed CONNECT response. The first input byte chooses the
/// codec: bit 0 set for dual stack. The second chooses the read size, `1 + 8 * byte`
/// bytes, and the rest is the stream, offered to the codec one read at a time with the
/// unconsumed suffix passed back until it is empty, as the channel does.
///
/// Oracles: a call that returns no event has consumed its whole input; and every
/// received data, probe, reply or keepalive record re-encodes through the codec to
/// exactly the bytes it was read from. The record encoding is canonical: the magic, the
/// length, the type and a zero byte, then the body. An IPv4-only codec reports an IPv6
/// record but never sends one.
pub fn anyconnect_stream(data: &[u8]) {
    let [mode, read_size, stream @ ..] = data else {
        return;
    };
    let (mut cstp, head) = if mode & 1 != 0 {
        (Cstp::dual_stack(), DUAL_HEAD)
    } else {
        (Cstp::default(), V4_HEAD)
    };
    let mut head = head;
    assert!(
        matches!(cstp.receive(&mut head), Ok(Some(Event::Configured(_)))),
        "the fixed CONNECT response configures the codec"
    );
    let mut record = Vec::new();
    for read in stream.chunks(1 + 8 * usize::from(*read_size)) {
        let mut rest = read;
        while !rest.is_empty() {
            let offset = read.len() - rest.len();
            let result = cstp.receive(&mut rest);
            record.extend_from_slice(&read[offset..read.len() - rest.len()]);
            match result {
                Ok(Some(event)) => {
                    round_trip(&mut cstp, mode & 1 != 0, &event, &record);
                    record.clear();
                }
                Ok(None) => assert!(rest.is_empty(), "no event, yet input left unconsumed"),
                Err(_) => return,
            }
        }
    }
    let _ = cstp.finish();
}

fn round_trip(cstp: &mut Cstp, dual_stack: bool, event: &Event, wire: &[u8]) {
    let outbound = match event {
        Event::Ipv4(packet) => Outbound::Ipv4(packet),
        Event::Ipv6(packet) => Outbound::Ipv6(packet),
        Event::Probe(data) => Outbound::Probe(data),
        Event::Reply(data) => Outbound::Reply(data),
        Event::Keepalive => Outbound::Keepalive,
        Event::Configured(_) | Event::Disconnect | Event::Terminated => return,
    };
    if matches!(event, Event::Ipv6(_)) && !dual_stack {
        assert!(cstp.encode(outbound).is_err());
        return;
    }
    let encoded = cstp
        .encode(outbound)
        .expect("a received record re-encodes within the same MTU");
    assert_eq!(encoded, wire, "record round trip");
}

/// A CONNECT response head, up to and including the first blank line (one is appended
/// when the input has none), read by an IPv4-only and by a dual-stack codec. Each lease
/// goes through the split policy with the broadest allow list; the bytes after the head
/// are one IPv6 packet through the inbound and outbound filters of the result.
///
/// Oracle: every published route lies inside both the allow list and the gateway's
/// includes, overlaps no gateway exclude, and the session publishes at most 256 routes.
pub fn anyconnect_connect(data: &[u8]) {
    let (head, packet) = match data.windows(HEAD_END.len()).position(|w| w == HEAD_END) {
        Some(at) => data.split_at(at + HEAD_END.len()),
        None => (data, &[][..]),
    };
    let head = if head.ends_with(HEAD_END) {
        head.to_vec()
    } else {
        [head, HEAD_END].concat()
    };
    let (allow, allow6) = allow();
    for dual_stack in [false, true] {
        let mut cstp = if dual_stack {
            Cstp::dual_stack()
        } else {
            Cstp::default()
        };
        let mut input = head.as_slice();
        let Ok(Some(Event::Configured(params))) = cstp.receive(&mut input) else {
            continue;
        };
        let allow6: &[Ipv6Net] = if dual_stack { &allow6 } else { &[] };
        let Ok(config) = policy::tunnel(&params, &allow, allow6) else {
            continue;
        };
        check_routes(&config, &params, &allow, allow6);
        for direction in [Direction::Inbound, Direction::Outbound] {
            let _ = policy::allowed6(packet, &config, direction);
        }
    }
}

fn check_routes(config: &TunnelConfig, params: &Parameters, allow: &[Ipv4Net], allow6: &[Ipv6Net]) {
    assert!(config.routes.len() <= MAX_ROUTES, "route budget exceeded");
    let nets = |list: &mut dyn Iterator<Item = IpNet>| IpNet::aggregate(&list.collect());
    let v6 = params.ipv6.as_deref();
    let allowed = nets(
        &mut allow
            .iter()
            .map(|&n| n.into())
            .chain(allow6.iter().map(|&n| n.into())),
    );
    let offered = nets(
        &mut params.includes.iter().map(|&n| n.into()).chain(
            v6.into_iter()
                .flat_map(|v| v.includes.iter().map(|&n| n.into())),
        ),
    );
    let excluded: Vec<IpNet> = params
        .excludes
        .iter()
        .map(|&n| n.into())
        .chain(
            v6.into_iter()
                .flat_map(|v| v.excludes.iter().map(|&n| n.into())),
        )
        .collect();
    // An aggregate is the canonical cover of its union, so a CIDR lies inside the union
    // exactly when one aggregated block contains it; and two CIDRs overlap only if one
    // contains the other.
    for route in &config.routes {
        assert!(
            allowed.iter().any(|n| n.contains(route)),
            "route outside the allow list"
        );
        assert!(
            offered.iter().any(|n| n.contains(route)),
            "route outside the includes"
        );
        assert!(
            !excluded
                .iter()
                .any(|e| e.contains(route) || route.contains(e)),
            "route overlaps an exclude"
        );
    }
}

/// A CSTP record: magic, length, type and a zero byte, then `body`.
fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("a seed record fits the length field");
    [&b"STF\x01"[..], &len.to_be_bytes(), &[kind, 0], body].concat()
}

/// An IPv4/UDP packet from 192.0.2.14 to 198.51.100.1.
const IPV4: &[u8] = &[
    0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 14, 198, 51, 100, 1, 0x1f, 0x90, 0x1f,
    0x91, 0, 8, 0, 0,
];

/// An IPv6 packet with no next header between two addresses of 2001:db8::/64.
fn ipv6(source: u8, destination: u8) -> Vec<u8> {
    let mut packet = vec![0; 40];
    packet[0] = 0x60;
    packet[6] = 59;
    packet[8..10].copy_from_slice(&[0x20, 0x01]);
    packet[10..12].copy_from_slice(&[0x0d, 0xb8]);
    packet[23] = source;
    packet[24..26].copy_from_slice(&[0x20, 0x01]);
    packet[26..28].copy_from_slice(&[0x0d, 0xb8]);
    packet[39] = destination;
    packet
}

fn stream(mode: u8, read_size: u8, records: &[Vec<u8>]) -> Vec<u8> {
    [vec![mode, read_size], records.concat()].concat()
}

/// Seed inputs per target, from the unit-test vectors.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut out: Vec<(&'static str, Vec<u8>)> = Vec::new();
    let v4_records = vec![
        record(7, &[]),
        record(3, b"abc"),
        record(0, IPV4),
        record(4, b"abc"),
        record(5, &[0xb0]),
    ];
    let dual_records = vec![
        record(0, &ipv6(1, 0x14)),
        record(0, IPV4),
        record(3, &[]),
        record(9, &[]),
    ];
    for input in [
        stream(0, 0, &v4_records),
        stream(0, 255, &v4_records),
        stream(1, 2, &dual_records),
        stream(0, 0, &[record(0, &ipv6(1, 0x14))]),
        stream(0, 1, &[record(7, b"x")]),
    ] {
        out.push(("anyconnect_stream", input));
    }

    let v4_lines = &V4_HEAD[..V4_HEAD.len() - 2];
    let many_excludes: Vec<u8> = (0..40u8)
        .flat_map(|i| format!("X-CSTP-Split-Exclude: 203.0.113.{i}/32\r\n").into_bytes())
        .collect();
    let many_excludes6: Vec<u8> = (1..40u8)
        .flat_map(|i| format!("X-CSTP-Split-Exclude-IP6: 2001:db8::{i:x}/128\r\n").into_bytes())
        .collect();
    let dual_lines = &DUAL_HEAD[..DUAL_HEAD.len() - 2];
    for input in [
        V4_HEAD.to_vec(),
        [DUAL_HEAD, &ipv6(0x14, 1)].concat(),
        [DUAL_HEAD, &ipv6(1, 0x14)].concat(),
        b"HTTP/1.1 200 OK\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 192.0.2.1\r\n\
          X-CSTP-Netmask: 255.255.255.255\r\nX-CSTP-MTU: 1280\r\nX-CSTP-DPD: 0\r\n\
          X-CSTP-Keepalive: 0\r\nX-CSTP-Split-Include: 0.0.0.0/0\r\n\r\n"
            .to_vec(),
        b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec(),
        [v4_lines, b"X-CSTP-Content-Encoding: deflate\r\n\r\n"].concat(),
        [v4_lines, &many_excludes, b"\r\n"].concat(),
        [dual_lines, &many_excludes6, b"\r\n"].concat(),
    ] {
        out.push(("anyconnect_connect", input));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adversarial() -> Vec<Vec<u8>> {
        let mut inputs = vec![Vec::new(), vec![0], vec![0xff; 64], vec![b' '; 17 * 1024]];
        for mode in 0u8..2 {
            inputs.push(stream(mode, 0, &[b"STF\x01\xff\xff\0\0".to_vec()]));
            inputs.push(stream(mode, 0, &[record(0, &[0x45; 20])]));
            inputs.push(stream(mode, 0, &[record(0, &[0x60; 40])]));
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
    fn stream_entry_survives_seeds_and_junk() {
        run("anyconnect_stream", anyconnect_stream);
    }

    #[test]
    fn connect_entry_survives_seeds_and_junk() {
        run("anyconnect_connect", anyconnect_connect);
    }

    #[test]
    fn the_allow_list_is_one_the_configuration_accepts() {
        let (allow, allow6) = allow();
        assert!(policy::validate(&allow).is_ok());
        assert!(policy::validate(&allow6).is_ok());
    }

    #[test]
    fn seeds_reach_policy_and_the_ipv6_filter() {
        let (allow, allow6) = allow();
        let mut head = DUAL_HEAD;
        let Ok(Some(Event::Configured(params))) = Cstp::dual_stack().receive(&mut head) else {
            panic!("dual-stack head configures");
        };
        let config = policy::tunnel(&params, &allow, &allow6).unwrap();
        check_routes(&config, &params, &allow, &allow6);
        assert!(policy::allowed6(
            &ipv6(1, 0x14),
            &config,
            Direction::Inbound
        ));
        assert!(policy::allowed6(
            &ipv6(0x14, 1),
            &config,
            Direction::Outbound
        ));
    }
}

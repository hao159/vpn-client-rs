//! Session-scoped tunnel DNS resolution over the session's userspace UDP/TCP stack.
//!
//! Never touches the host resolver, `/etc/resolv.conf`, public fallback resolvers, or
//! any shared cache. Encodes absolute names without search suffixes and queries `A` and
//! `AAAA` independently across the configured ordered, deduplicated, routable unicast
//! tunnel DNS servers on port 53.
//!
//! A server that does not answer within one exchange is asked again in a later round,
//! after the other servers, up to `UDP_ROUNDS` times, so one lost datagram on a lossy
//! tunnel path does not drop a family. Every resend is charged to the same question
//! budget and the same overall deadline.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder};
use ipnet::IpNet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};
use vpn_core::TunnelConfig;
use vpn_netstack::{NetStack, NetStackError};

use crate::error::DnsError;

/// Standard DNS service port inside the tunnel.
const DNS_PORT: u16 = 53;
/// Absolute deadline across both `A` and `AAAA` queries for one `resolve` call.
const OVERALL_DEADLINE: Duration = Duration::from_secs(5);
/// Per-exchange cap for one UDP exchange or one TCP fallback exchange.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(1);
/// Classic DNS over UDP payload size.
const UDP_MAX_PACKET: usize = 512;
/// Minimum valid DNS message length on TCP (12-byte header).
const TCP_MIN_BODY: usize = 12;
/// Maximum CNAME hops followed per server attempt.
const MAX_CNAME_HOPS: usize = 8;
/// Maximum wire questions attempted per address family across all servers and CNAME hops.
const MAX_QUESTION_ATTEMPTS_PER_FAMILY: usize = 16;
/// Maximum malformed, unmatched, or locally truncated UDP packets discarded in one exchange.
const MAX_DISCARDED_UDP_PACKETS: usize = 32;
/// Rounds over the servers that timed out: the first try and up to two resends each.
const UDP_ROUNDS: usize = 3;

/// Resolves `name` to `A` and `AAAA` addresses using only `netstack` and `tunnel_config`.
pub(crate) async fn resolve_on_stack(
    netstack: &NetStack,
    tunnel_config: &TunnelConfig,
    name: &str,
) -> Result<Vec<IpAddr>, DnsError> {
    let qname = parse_query_name(name)?;
    let servers = eligible_servers(tunnel_config);
    if servers.is_empty() {
        return Err(DnsError::NoServers);
    }

    let deadline = Instant::now() + OVERALL_DEADLINE;
    let (res_a, res_aaaa) = tokio::join!(
        resolve_family(netstack, &servers, &qname, RecordType::A, deadline),
        resolve_family(netstack, &servers, &qname, RecordType::AAAA, deadline),
    );

    combine_family_outcomes(name, res_a, res_aaaa)
}

/// Parses `raw` as an absolute DNS name without applying any search suffix.
fn parse_query_name(raw: &str) -> Result<Name, DnsError> {
    if raw.is_empty() || raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(DnsError::InvalidName(format!(
            "empty or whitespace DNS name: {raw:?}"
        )));
    }
    let mut name =
        Name::from_ascii(raw).map_err(|e| DnsError::InvalidName(format!("{raw:?}: {e}")))?;
    name.set_fqdn(true);
    if name.is_root() {
        return Err(DnsError::InvalidName("root name '.' is not valid".into()));
    }
    Ok(name)
}

/// Returns ordered, deduplicated, routable unicast DNS server IPs matching a configured
/// local address family on the stack.
pub(crate) fn eligible_servers(config: &TunnelConfig) -> Vec<IpAddr> {
    let has_v4 = config.addresses.iter().any(|net| net.addr().is_ipv4());
    let has_v6 = config.addresses.iter().any(|net| net.addr().is_ipv6());
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for &ip in &config.dns {
        if !seen.insert(ip) {
            continue;
        }
        if !is_unicast_routable_ip(ip) {
            continue;
        }
        let family_ok = match ip {
            IpAddr::V4(v4) => {
                has_v4
                    && !config.addresses.iter().any(|addr| {
                        matches!(addr, IpNet::V4(net) if net.prefix_len() < 31 && net.broadcast() == v4)
                    })
            }
            IpAddr::V6(_) => has_v6,
        };
        if !family_ok {
            continue;
        }
        let routed = if !config.routes.is_empty() {
            config.routes.iter().any(|route| route.contains(&ip))
        } else {
            config.addresses.iter().any(|addr| addr.contains(&ip))
        };
        if routed {
            out.push(ip);
        }
    }
    out
}

fn is_unicast_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified() && !v4.is_broadcast() && !v4.is_multicast() && !v4.is_loopback()
        }
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast() && !v6.is_loopback(),
    }
}

enum FamilyOutcome {
    Addresses(Vec<IpAddr>),
    NxDomain,
    NoData,
    Error(DnsError),
}

fn combine_family_outcomes(
    raw_name: &str,
    a: FamilyOutcome,
    aaaa: FamilyOutcome,
) -> Result<Vec<IpAddr>, DnsError> {
    // An ordinary failure can leave a usable answer from the other family. A closed
    // transport instead invalidates the pinned generation for the entire lookup.
    if matches!(
        (&a, &aaaa),
        (
            FamilyOutcome::Error(DnsError::Net(NetStackError::Closed)),
            _
        ) | (
            _,
            FamilyOutcome::Error(DnsError::Net(NetStackError::Closed))
        )
    ) {
        return Err(DnsError::Net(NetStackError::Closed));
    }

    let mut combined = Vec::new();
    let mut seen = HashSet::new();
    for outcome in [&a, &aaaa] {
        if let FamilyOutcome::Addresses(addrs) = outcome {
            for &ip in addrs {
                if seen.insert(ip) {
                    combined.push(ip);
                }
            }
        }
    }
    if !combined.is_empty() {
        return Ok(combined);
    }

    match (a, aaaa) {
        (FamilyOutcome::NxDomain, FamilyOutcome::NxDomain)
        | (FamilyOutcome::NxDomain, FamilyOutcome::NoData)
        | (FamilyOutcome::NoData, FamilyOutcome::NxDomain) => {
            Err(DnsError::NotFound(raw_name.to_owned()))
        }
        (FamilyOutcome::NoData, FamilyOutcome::NoData) => {
            Err(DnsError::NoRecords(raw_name.to_owned()))
        }
        (FamilyOutcome::Error(e), _) | (_, FamilyOutcome::Error(e)) => Err(e),
        (FamilyOutcome::Addresses(_), _) | (_, FamilyOutcome::Addresses(_)) => {
            unreachable!("non-empty address outcomes returned above")
        }
    }
}

async fn resolve_family(
    netstack: &NetStack,
    servers: &[IpAddr],
    orig_name: &Name,
    qtype: RecordType,
    deadline: Instant,
) -> FamilyOutcome {
    let mut questions_left = MAX_QUESTION_ATTEMPTS_PER_FAMILY;
    let mut last_err = DnsError::Protocol("no DNS response".into());
    let mut pending: Vec<IpAddr> = servers.to_vec();

    for _round in 0..UDP_ROUNDS {
        let mut timed_out = Vec::new();
        for &server in &pending {
            match resolve_on_server(
                netstack,
                server,
                orig_name,
                qtype,
                deadline,
                &mut questions_left,
            )
            .await
            {
                ServerOutcome::Done(outcome) => return outcome,
                ServerOutcome::Failed(DnsError::Timeout) => {
                    // A reply may have been lost: ask this server again next round.
                    last_err = DnsError::Timeout;
                    timed_out.push(server);
                }
                ServerOutcome::Failed(e) => last_err = e,
            }
        }
        if timed_out.is_empty() {
            break;
        }
        pending = timed_out;
    }

    FamilyOutcome::Error(last_err)
}

/// How one server attempt ended: a final outcome for the family, or a failure after
/// which the next server (or a later round) is tried.
enum ServerOutcome {
    Done(FamilyOutcome),
    Failed(DnsError),
}

/// Resolves `orig_name` on one server, following CNAMEs from the original name.
async fn resolve_on_server(
    netstack: &NetStack,
    server: IpAddr,
    orig_name: &Name,
    qtype: RecordType,
    deadline: Instant,
    questions_left: &mut usize,
) -> ServerOutcome {
    // Failover always restarts at the original queried name.
    let mut current = orig_name.clone();
    let mut hops = 0usize;
    let mut visited = vec![orig_name.clone()];

    loop {
        if let Err(e) = check_deadline(deadline).and_then(|()| charge_question(questions_left)) {
            return ServerOutcome::Done(FamilyOutcome::Error(e));
        }

        let msg = match exchange_udp_then_tcp(
            netstack,
            server,
            &current,
            qtype,
            deadline,
            questions_left,
        )
        .await
        {
            Ok(msg) => msg,
            Err(DnsError::Net(NetStackError::Closed)) => {
                return ServerOutcome::Done(FamilyOutcome::Error(DnsError::Net(
                    NetStackError::Closed,
                )));
            }
            Err(e) => return ServerOutcome::Failed(e),
        };

        let outcome = classify_and_extract(&msg, &current, qtype, &mut visited, &mut hops);
        if let Err(e) = check_deadline(deadline) {
            return ServerOutcome::Done(FamilyOutcome::Error(e));
        }
        match outcome {
            StepOutcome::Addresses(addrs) => {
                return ServerOutcome::Done(FamilyOutcome::Addresses(addrs));
            }
            StepOutcome::NxDomain => return ServerOutcome::Done(FamilyOutcome::NxDomain),
            StepOutcome::NoData => return ServerOutcome::Done(FamilyOutcome::NoData),
            StepOutcome::FollowCname(next) => current = next,
            StepOutcome::OperationalError(e) => return ServerOutcome::Failed(e),
        }
    }
}

pub(crate) enum StepOutcome {
    Addresses(Vec<IpAddr>),
    NxDomain,
    NoData,
    FollowCname(Name),
    OperationalError(DnsError),
}

/// Classifies the full RCODE first, then walks reachable `IN` CNAMEs and extracts
/// matching `A` / `AAAA` records owned by the resolved chain tip.
pub(crate) fn classify_and_extract(
    msg: &Message,
    current_name: &Name,
    qtype: RecordType,
    visited: &mut Vec<Name>,
    hops: &mut usize,
) -> StepOutcome {
    match msg.metadata.response_code {
        ResponseCode::NoError => {}
        ResponseCode::NXDomain => return StepOutcome::NxDomain,
        other => {
            return StepOutcome::OperationalError(DnsError::Protocol(format!(
                "DNS server returned {other}"
            )));
        }
    }

    let mut owner = current_name.clone();
    loop {
        let mut addrs = Vec::new();
        let mut seen_addrs = HashSet::new();
        let mut cnames: Vec<Name> = Vec::new();
        let mut has_address_record = false;

        for record in &msg.answers {
            if record.dns_class != DNSClass::IN || record.name != owner {
                continue;
            }
            match &record.data {
                RData::A(a) => {
                    has_address_record = true;
                    let ip = IpAddr::V4(a.0);
                    if qtype == RecordType::A && seen_addrs.insert(ip) {
                        addrs.push(ip);
                    }
                }
                RData::AAAA(aaaa) => {
                    has_address_record = true;
                    let ip = IpAddr::V6(aaaa.0);
                    if qtype == RecordType::AAAA && seen_addrs.insert(ip) {
                        addrs.push(ip);
                    }
                }
                RData::CNAME(cname) => {
                    let mut target = cname.0.clone();
                    target.set_fqdn(true);
                    if !cnames.iter().any(|existing| existing == &target) {
                        cnames.push(target);
                    }
                }
                _ => {}
            }
        }

        if !cnames.is_empty() && has_address_record {
            return StepOutcome::OperationalError(DnsError::Protocol(format!(
                "conflicting CNAME and address records for {owner}"
            )));
        }
        if cnames.len() > 1 {
            return StepOutcome::OperationalError(DnsError::Protocol(format!(
                "conflicting multiple CNAME targets for {owner}"
            )));
        }
        if !addrs.is_empty() {
            return StepOutcome::Addresses(addrs);
        }
        if let Some(next) = cnames.into_iter().next() {
            *hops += 1;
            if *hops > MAX_CNAME_HOPS {
                return StepOutcome::OperationalError(DnsError::Protocol(
                    "CNAME hop limit exceeded".into(),
                ));
            }
            if visited.iter().any(|seen| seen == &next) {
                return StepOutcome::OperationalError(DnsError::Protocol(format!(
                    "CNAME loop detected at {next}"
                )));
            }
            visited.push(next.clone());
            owner = next;
            continue;
        }

        // No further CNAME and no matching target record in this response.
        if &owner != current_name {
            return StepOutcome::FollowCname(owner);
        }

        let has_ns = msg
            .authorities
            .iter()
            .any(|r| r.dns_class == DNSClass::IN && r.record_type() == RecordType::NS);
        let has_soa = msg
            .authorities
            .iter()
            .any(|r| r.dns_class == DNSClass::IN && r.record_type() == RecordType::SOA);
        if has_ns && !has_soa {
            return StepOutcome::OperationalError(DnsError::Protocol(
                "unsupported DNS referral".into(),
            ));
        }

        return StepOutcome::NoData;
    }
}

fn random_tx_id() -> Result<u16, DnsError> {
    let mut bytes = [0u8; 2];
    getrandom::fill(&mut bytes).map_err(|e| DnsError::Protocol(format!("OS RNG failed: {e}")))?;
    Ok(u16::from_be_bytes(bytes))
}

fn build_query_wire(id: u16, qname: &Name, qtype: RecordType) -> Result<Vec<u8>, DnsError> {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    let mut query = Query::query(qname.clone(), qtype);
    query.set_query_class(DNSClass::IN);
    msg.add_query(query);

    let mut wire = Vec::with_capacity(64);
    let mut encoder = BinEncoder::new(&mut wire);
    msg.emit(&mut encoder)
        .map_err(|e| DnsError::Protocol(format!("DNS encode failed: {e}")))?;
    Ok(wire)
}

/// Decodes a complete DNS wire message and checks ID, QR, opcode, single echoed question,
/// and zero trailing bytes.
pub(crate) fn decode_and_validate(
    wire: &[u8],
    expected_id: u16,
    expected_name: &Name,
    expected_type: RecordType,
) -> Option<Message> {
    let mut decoder = BinDecoder::new(wire);
    let msg = Message::read(&mut decoder).ok()?;
    if !decoder.is_empty() {
        return None;
    }
    if msg.metadata.id != expected_id
        || msg.metadata.message_type != MessageType::Response
        || msg.metadata.op_code != OpCode::Query
    {
        return None;
    }
    if msg.queries.len() != 1 {
        return None;
    }
    let echoed = &msg.queries[0];
    if echoed.query_type() != expected_type
        || echoed.query_class() != DNSClass::IN
        || echoed.name() != expected_name
    {
        return None;
    }
    Some(msg)
}

fn check_deadline(deadline: Instant) -> Result<(), DnsError> {
    if Instant::now() >= deadline {
        return Err(DnsError::Timeout);
    }
    Ok(())
}

fn charge_question(questions_left: &mut usize) -> Result<(), DnsError> {
    if *questions_left == 0 {
        return Err(DnsError::Protocol(
            "DNS question attempt budget exhausted".into(),
        ));
    }
    *questions_left -= 1;
    Ok(())
}

/// Tokio polls the I/O first, so `timeout_at` alone can accept a late ready result.
async fn exchange_io<T, E: Into<DnsError>>(
    deadline: Instant,
    io: impl Future<Output = Result<T, E>>,
) -> Result<T, DnsError> {
    check_deadline(deadline)?;
    let result = timeout_at(deadline, io)
        .await
        .map_err(|_| DnsError::Timeout)?;
    let value = result.map_err(Into::into)?;
    check_deadline(deadline)?;
    Ok(value)
}

async fn exchange_udp_then_tcp(
    netstack: &NetStack,
    server: IpAddr,
    qname: &Name,
    qtype: RecordType,
    overall_deadline: Instant,
    questions_left: &mut usize,
) -> Result<Message, DnsError> {
    let now = Instant::now();
    if now >= overall_deadline {
        return Err(DnsError::Timeout);
    }
    let udp_deadline = (now + EXCHANGE_TIMEOUT).min(overall_deadline);

    let id = random_tx_id()?;
    let wire = build_query_wire(id, qname, qtype)?;
    let target = SocketAddr::new(server, DNS_PORT);
    let bind_addr = match server {
        IpAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        IpAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };

    let sock = netstack.udp_bind(bind_addr)?;
    exchange_io(udp_deadline, sock.send_to(&wire, target)).await?;

    let mut buf = [0u8; UDP_MAX_PACKET];
    let mut discarded = 0usize;
    loop {
        match exchange_io(udp_deadline, sock.recv_from(&mut buf)).await {
            Ok((n, src)) => {
                if src == target
                    && let Some(msg) = decode_and_validate(&buf[..n], id, qname, qtype)
                {
                    check_deadline(udp_deadline)?;
                    if !msg.metadata.truncation {
                        return Ok(msg);
                    }
                    drop(sock);
                    charge_question(questions_left)?;
                    return exchange_tcp(netstack, target, qname, qtype, overall_deadline).await;
                }
            }
            // Local receive truncation (>512 B) is discarded, never treated as wire TC.
            Err(DnsError::Net(NetStackError::DatagramTruncated { .. })) => {}
            Err(e) => return Err(e),
        }
        discarded += 1;
        if discarded >= MAX_DISCARDED_UDP_PACKETS {
            return Err(DnsError::Protocol(
                "too many discarded UDP DNS packets".into(),
            ));
        }
    }
}

async fn exchange_tcp(
    netstack: &NetStack,
    target: SocketAddr,
    qname: &Name,
    qtype: RecordType,
    overall_deadline: Instant,
) -> Result<Message, DnsError> {
    let now = Instant::now();
    if now >= overall_deadline {
        return Err(DnsError::Timeout);
    }
    let tcp_deadline = (now + EXCHANGE_TIMEOUT).min(overall_deadline);

    let id = random_tx_id()?;
    let wire = build_query_wire(id, qname, qtype)?;
    let wire_len = u16::try_from(wire.len())
        .map_err(|_| DnsError::Protocol("DNS TCP query exceeds 65535 bytes".into()))?;

    let mut frame = Vec::with_capacity(2 + wire.len());
    frame.extend_from_slice(&wire_len.to_be_bytes());
    frame.extend_from_slice(&wire);

    let mut stream = exchange_io(tcp_deadline, netstack.tcp_connect_oneshot(target)).await?;
    exchange_io(tcp_deadline, stream.write_all(&frame)).await?;

    let mut len_buf = [0u8; 2];
    exchange_io(tcp_deadline, stream.read_exact(&mut len_buf)).await?;

    let body_len = usize::from(u16::from_be_bytes(len_buf));
    if body_len < TCP_MIN_BODY {
        return Err(DnsError::Protocol(format!(
            "TCP DNS response body too short ({body_len} bytes)"
        )));
    }

    let mut body = vec![0u8; body_len];
    exchange_io(tcp_deadline, stream.read_exact(&mut body)).await?;

    // Promptly abort and release socket admission regardless of peer FIN behavior.
    drop(stream);

    let msg = decode_and_validate(&body, id, qname, qtype)
        .ok_or_else(|| DnsError::Protocol("invalid or mismatched TCP DNS response".into()))?;
    check_deadline(tcp_deadline)?;
    if msg.metadata.truncation {
        return Err(DnsError::Protocol(
            "TCP DNS response unexpectedly set TC flag".into(),
        ));
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use super::*;

    #[test]
    fn closed_family_invalidates_an_answer_from_the_other_family() {
        let answer = || FamilyOutcome::Addresses(vec![Ipv4Addr::new(10, 0, 0, 1).into()]);
        let closed = || FamilyOutcome::Error(DnsError::Net(NetStackError::Closed));
        for (a, aaaa) in [(answer(), closed()), (closed(), answer())] {
            assert!(matches!(
                combine_family_outcomes("name.test.", a, aaaa),
                Err(DnsError::Net(NetStackError::Closed))
            ));
        }
    }

    #[test]
    fn point_to_point_and_host_cidrs_do_not_have_directed_broadcasts() {
        for (local, server) in [("10.0.0.0/31", "10.0.0.1"), ("10.0.0.5/32", "10.0.0.5")] {
            let config = TunnelConfig {
                addresses: vec![local.parse().unwrap()],
                dns: vec![server.parse().unwrap()],
                mtu: 1420,
                routes: vec!["10.0.0.0/24".parse().unwrap()],
            };
            assert_eq!(eligible_servers(&config), config.dns);
        }
    }

    #[tokio::test]
    async fn late_ready_io_cannot_complete_an_exchange() {
        let deadline = Instant::now() + Duration::from_millis(50);
        let mut exchange = std::pin::pin!(exchange_io(deadline, async {
            tokio::time::sleep_until(deadline).await;
            Ok::<_, NetStackError>(42)
        }));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(exchange.as_mut().poll(&mut cx).is_pending());
        tokio::time::sleep_until(deadline).await;
        assert!(matches!(
            exchange.as_mut().poll(&mut cx),
            Poll::Ready(Err(DnsError::Timeout))
        ));
    }
}

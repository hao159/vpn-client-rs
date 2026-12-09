//! Live steps against the lab's strongSwan gateway, run by
//! `scripts/interop/run-m3.sh smoke|retry|data`. Ignored by default; they read the
//! `VPNRS_IPSEC_*` variables the fixture exports (`VPNRS_IPSEC_PASSWORD_FILE` is a path,
//! and the password itself is never printed).

use std::net::Ipv4Addr;
use std::time::Duration;

use std::time::Instant;

use bytes::Bytes;
use tokio_util::sync::CancellationToken;
use vpn_core::{EngineContext, SessionEvent, VpnEngine};
use vpn_ipsec::live::{HandshakeReport, handshake_then_delete};
use vpn_ipsec::{DEFAULT_DPD_INTERVAL, DEFAULT_MTU, EapPassword, IpsecConfig, IpsecEngine};

/// ECP_384, the group the retry variant's gateway insists on.
const ECP_384: u16 = 20;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

fn config() -> IpsecConfig {
    IpsecConfig {
        gateway: env("VPNRS_IPSEC_GATEWAY")
            .parse()
            .expect("VPNRS_IPSEC_GATEWAY is ip:port"),
        ca_pem: read(&env("VPNRS_IPSEC_CA")),
        gateway_id: env("VPNRS_IPSEC_GATEWAY_ID"),
        eap_identity: env("VPNRS_IPSEC_EAP_ID"),
        eap_password: EapPassword::new(
            read(&env("VPNRS_IPSEC_PASSWORD_FILE"))
                .trim_end()
                .to_owned(),
        ),
        mtu: DEFAULT_MTU,
        dpd_interval: DEFAULT_DPD_INTERVAL,
        ..IpsecConfig::default()
    }
}

fn expected_address() -> Ipv4Addr {
    let cidr = env("VPNRS_IPSEC_EXPECTED_ADDR");
    cidr.split('/')
        .next()
        .unwrap()
        .parse()
        .expect("VPNRS_IPSEC_EXPECTED_ADDR is a.b.c.d/32")
}

async fn handshake() -> HandshakeReport {
    let report = handshake_then_delete(&config(), Duration::from_secs(15))
        .await
        .unwrap_or_else(|e| panic!("handshake with the lab gateway failed: {e}"));
    println!(
        "handshake {} ms: address {}, dns {:?}, attempts {}, cookies {}, ke retry group {:?}",
        report.elapsed.as_millis(),
        report.address,
        report.dns,
        report.attempts,
        report.cookies,
        report.ke_retry_group,
    );
    assert_eq!(report.address, expected_address());
    assert!(report.elapsed < Duration::from_secs(14));
    report
}

/// Establishes an IKE SA with EAP-MSCHAPv2, checks the assigned address, then deletes it.
#[tokio::test]
#[ignore = "needs the lab strongSwan gateway (scripts/interop/run-m3.sh smoke)"]
async fn live_ipsec_handshake() {
    let report = handshake().await;
    assert_eq!(report.attempts, 1);
}

/// Against the retry variant: echoes a COOKIE and moves to ECP_384 on INVALID_KE_PAYLOAD.
#[tokio::test]
#[ignore = "needs the lab strongSwan retry gateway (scripts/interop/run-m3.sh retry)"]
async fn live_ipsec_retry() {
    let report = handshake().await;
    assert!(report.cookies >= 1, "no COOKIE was demanded");
    assert_eq!(report.ke_retry_group, Some(ECP_384));
}

/// The gateway's inner address (`10.209.0.1` on its loopback).
const GATEWAY_INNER: Ipv4Addr = Ipv4Addr::new(10, 209, 0, 1);

/// RFC 1071 Internet checksum.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An ICMP echo request from `src` to `dst`.
fn echo_request(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(payload);
    let c = checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let total = u16::try_from(20 + icmp.len()).unwrap();
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[0x12, 0x34, 0, 0, 64, 1, 0, 0]);
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    let c = checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(&icmp);
    ip
}

/// Connects through the engine, then one ICMP echo request to the gateway's inner address
/// gets its reply through ESP.
#[tokio::test]
#[ignore = "needs the lab strongSwan gateway (scripts/interop/run-m3.sh data)"]
async fn live_ipsec_data() {
    let engine = IpsecEngine::new(config()).expect("valid config");
    let cancel = CancellationToken::new();
    let (events, mut events_rx) = tokio::sync::mpsc::channel(64);
    let started = Instant::now();
    let mut tunnel = engine
        .connect(EngineContext {
            cancel: cancel.clone(),
            events,
            packet_capacity: 64,
            deadline: vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::ZERO),
            prompter: None,
        })
        .await
        .expect("connect to the lab gateway");
    println!(
        "established in {} ms: config {:?}",
        started.elapsed().as_millis(),
        tunnel.config
    );
    assert_eq!(
        events_rx.recv().await,
        Some(SessionEvent::HandshakeCompleted)
    );
    let local = expected_address();
    let marker = env("VPNRS_IPSEC_MARKER");
    let (id, mut reply) = (0x7a7a, None);
    for seq in 1..=3u16 {
        let sent = Instant::now();
        let request = echo_request(local, GATEWAY_INNER, id, seq, marker.as_bytes());
        tunnel
            .packets
            .tx
            .send(Bytes::from(request))
            .await
            .expect("tunnel accepts the packet");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while let Ok(Some(p)) = tokio::time::timeout_at(deadline, tunnel.packets.rx.recv()).await {
            let is_reply = p.len() >= 28
                && p[9] == 1
                && p[12..16] == GATEWAY_INNER.octets()
                && p[16..20] == local.octets()
                && p[20] == 0
                && p[24..26] == id.to_be_bytes()
                && p[26..28] == seq.to_be_bytes();
            if is_reply {
                assert_eq!(&p[28..], marker.as_bytes(), "echo payload");
                reply = Some((seq, sent.elapsed()));
                break;
            }
        }
        if reply.is_some() {
            break;
        }
    }
    let (seq, rtt) = reply.expect("no ICMP echo reply through the tunnel");
    println!(
        "icmp echo reply from {GATEWAY_INNER} (seq {seq}) in {} ms",
        rtt.as_millis()
    );
    cancel.cancel();
    tunnel
        .driver
        .await
        .expect("driver task")
        .expect("driver stopped cleanly");
    // The DELETE on exit is fire-and-forget; give the gateway a moment before the runner
    // checks that no SA is left.
    tokio::time::sleep(Duration::from_millis(500)).await;
}

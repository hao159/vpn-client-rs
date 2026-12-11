//! Live steps against the lab's stock OpenVPN 2.6 server, run by
//! `scripts/interop/run-m2.sh smoke|data`. Ignored by default; they read
//! `VPNRS_OVPN_REMOTE`, `VPNRS_OVPN_CA`, `VPNRS_OVPN_CERT`, `VPNRS_OVPN_KEY` (paths) and
//! `VPNRS_OVPN_EXPECTED_ADDR`.

use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use vpn_core::{EngineContext, EstablishedTunnel, SessionEvent, VpnEngine};
use vpn_openvpn::{
    ClientCert, ClientKey, ControlAuthConfig, DEFAULT_MTU, DEFAULT_RENEG_SEC, OpenVpnConfig,
    OpenVpnEngine,
};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

async fn connect() -> (EstablishedTunnel, CancellationToken, Duration) {
    let remote: std::net::SocketAddr = env("VPNRS_OVPN_REMOTE")
        .parse()
        .expect("VPNRS_OVPN_REMOTE is ip:port");
    let config = OpenVpnConfig {
        remotes: vec![remote.to_string()],
        ca_pem: String::from_utf8(read(&env("VPNRS_OVPN_CA"))).unwrap(),
        client_cert: Some(ClientCert {
            cert_chain_pem: String::from_utf8(read(&env("VPNRS_OVPN_CERT"))).unwrap(),
            key: ClientKey::from_pem(read(&env("VPNRS_OVPN_KEY"))),
        }),
        user_auth: None,
        verify_x509_name: None,
        insecure_any_server_name: false,
        mtu: DEFAULT_MTU,
        reneg_sec: DEFAULT_RENEG_SEC,
        control_auth: ControlAuthConfig::None,
    };
    let engine = OpenVpnEngine::new(config).unwrap();
    let cancel = CancellationToken::new();
    let (events, mut events_rx) = tokio::sync::mpsc::channel(64);
    let started = Instant::now();
    let tunnel = engine
        .connect(EngineContext {
            cancel: cancel.clone(),
            events,
            packet_capacity: 64,
            deadline: vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::ZERO),
            prompter: None,
        })
        .await
        .expect("connect to the lab server");
    let elapsed = started.elapsed();
    assert_eq!(
        events_rx.recv().await,
        Some(SessionEvent::RemoteSelected { remote })
    );
    assert_eq!(
        events_rx.recv().await,
        Some(SessionEvent::HandshakeCompleted)
    );
    (tunnel, cancel, elapsed)
}

/// Reaches `Established` and checks the pushed configuration.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server (scripts/interop/run-m2.sh smoke)"]
async fn live_smoke() {
    let (tunnel, cancel, elapsed) = connect().await;
    let c = &tunnel.config;
    println!(
        "established in {} ms: addresses {:?}, dns {:?}, mtu {}, routes {:?}",
        elapsed.as_millis(),
        c.addresses,
        c.dns,
        c.mtu,
        c.routes
    );
    assert_eq!(
        c.addresses,
        vec![env("VPNRS_OVPN_EXPECTED_ADDR").parse().unwrap()]
    );
    assert!(!c.dns.is_empty(), "pushed DNS");
    cancel.cancel();
    tunnel.driver.await.unwrap().unwrap();
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]);
        sum += u32::from(word);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv4 ICMP echo request from `src` to `dst` carrying `payload`.
fn icmp_echo(src: [u8; 4], dst: [u8; 4], id: u16, payload: &[u8]) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&1u16.to_be_bytes());
    icmp.extend_from_slice(payload);
    let c = checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let total = 20 + icmp.len();
    let mut p = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 1, 0, 0];
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    let c = checksum(&p);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(&icmp);
    p
}

/// One ICMP echo through the tunnel: the server decrypts it (its kernel answers) and
/// the reply decrypts here. Pings are sent by the driver while idle.
#[tokio::test]
#[ignore = "needs the lab OpenVPN server (scripts/interop/run-m2.sh data)"]
async fn live_data() {
    let (mut tunnel, cancel, _) = connect().await;
    let me = match tunnel.config.addresses[0] {
        ipnet::IpNet::V4(n) => n.addr().octets(),
        ipnet::IpNet::V6(_) => panic!("ipv4 expected"),
    };
    let gateway = [me[0], me[1], me[2], 1];
    let marker = format!("vpnrs-m2-{}", std::process::id());
    tunnel
        .packets
        .tx
        .send(icmp_echo(me, gateway, 0x4d32, marker.as_bytes()).into())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), tunnel.packets.rx.recv())
        .await
        .expect("echo reply within 5 s")
        .expect("packet channel open");
    assert_eq!(&reply[12..16], &gateway, "reply source");
    assert_eq!(&reply[16..20], &me, "reply destination");
    assert_eq!(reply[9], 1, "icmp");
    assert_eq!(reply[20], 0, "echo reply");
    assert!(reply.ends_with(marker.as_bytes()), "marker echoed");
    println!("icmp echo through the tunnel ok ({} bytes)", reply.len());
    // Stay idle past one ping interval so the server log shows a keepalive.
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(!tunnel.driver.is_finished());
    cancel.cancel();
    tunnel.driver.await.unwrap().unwrap();
}

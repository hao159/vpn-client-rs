use std::net::Ipv4Addr;

use bytes::Bytes;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::config::tests::config;
use crate::handshake::tests::{ASSIGNED, Behaviour, Gateway, IDENTITY, PASSWORD, serve};
use crate::verifier::tests::{GATEWAY, TestCa};

fn selector(start: Ipv4Addr, end: Ipv4Addr) -> TrafficSelector {
    TrafficSelector {
        ip_protocol: 0,
        start_port: 0,
        end_port: 65535,
        start: IpAddr::V4(start),
        end: IpAddr::V4(end),
    }
}

fn context(
    cancel: &CancellationToken,
) -> (EngineContext, tokio::sync::mpsc::Receiver<SessionEvent>) {
    let (events, events_rx) = tokio::sync::mpsc::channel(64);
    let ctx = EngineContext {
        cancel: cancel.clone(),
        events,
        packet_capacity: 64,
        deadline: vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::ZERO),
        prompter: None,
    };
    (ctx, events_rx)
}

#[tokio::test(start_paused = true)]
async fn one_packet_echoes_through_connect_and_the_packet_channel() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    let mut cfg = config(addr, ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    cfg.eap_identity = IDENTITY.into();
    cfg.eap_password = crate::config::EapPassword::new(PASSWORD.into());
    let engine = IpsecEngine::new(cfg).unwrap();
    assert_eq!(engine.capabilities(), IpsecEngine::static_capabilities());
    let cancel = CancellationToken::new();
    let (ctx, mut events) = context(&cancel);
    let mut tunnel = engine.connect(ctx).await.unwrap();
    assert_eq!(events.recv().await, Some(SessionEvent::HandshakeCompleted));
    assert_eq!(
        tunnel.config.addresses,
        vec!["10.209.0.2/32".parse::<IpNet>().unwrap()]
    );
    assert_eq!(
        tunnel.config.routes,
        vec!["10.209.0.1/32".parse::<IpNet>().unwrap()]
    );
    assert_eq!(
        tunnel.config.dns,
        vec![IpAddr::V4(Ipv4Addr::new(10, 209, 0, 1))]
    );
    assert_eq!(tunnel.config.mtu, crate::DEFAULT_MTU);

    let mut packet = vec![0u8; 84];
    packet[0] = 0x45;
    packet[12..16].copy_from_slice(&ASSIGNED.octets());
    packet[16..20].copy_from_slice(&[10, 209, 0, 1]);
    packet[20] = 8; // ICMP echo request
    tunnel
        .packets
        .tx
        .send(Bytes::from(packet.clone()))
        .await
        .unwrap();
    let echo = tunnel.packets.rx.recv().await.unwrap();
    assert_eq!(echo[12..16], [10, 209, 0, 1]);
    assert_eq!(echo[16..20], ASSIGNED.octets());
    assert_eq!(echo[20..], packet[20..]);

    cancel.cancel();
    assert!(tunnel.driver.await.unwrap().is_ok());
    tokio::time::sleep(Duration::from_millis(50)).await;
    stop.send(()).unwrap();
    let gw = gateway.await.unwrap();
    assert_eq!(gw.deletes, 1, "the DELETE on exit reached the gateway");
    // One IV counter across the handshake and the driver: no (key, IV) pair repeats.
    let ivs: Vec<u64> = gw
        .client_ivs
        .iter()
        .map(|iv| u64::from_be_bytes(*iv))
        .collect();
    assert!(ivs.len() >= 5, "{ivs:?}");
    assert!(
        ivs.windows(2).all(|w| w[0] < w[1]),
        "IVs repeat or go back: {ivs:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn cancelled_before_the_handshake() {
    let ca = TestCa::new("engine ca");
    let mut cfg = config("127.0.0.1:9".parse().unwrap(), ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    let engine = IpsecEngine::new(cfg).unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();
    let (ctx, _events) = context(&cancel);
    assert!(matches!(
        engine.connect(ctx).await,
        Err(VpnError::Cancelled)
    ));
}

#[test]
fn traffic_selectors_become_routes() {
    let tunnel = |routes| TunnelParams {
        address: ASSIGNED,
        dns: vec![],
        routes,
    };
    let one = selector(Ipv4Addr::new(10, 209, 0, 1), Ipv4Addr::new(10, 209, 0, 1));
    let range = selector(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 2, 255));
    let all = selector(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST);
    let config = tunnel_config(&tunnel(vec![one, range]), 1400).unwrap();
    let nets: Vec<String> = config.routes.iter().map(ToString::to_string).collect();
    assert_eq!(nets, ["10.209.0.1/32", "10.0.0.0/23", "10.0.2.0/24"]);
    assert_eq!(
        config.addresses,
        vec!["10.209.0.2/32".parse::<IpNet>().unwrap()]
    );
    let full = tunnel_config(&tunnel(vec![all]), 1400).unwrap();
    assert_eq!(full.routes, vec!["0.0.0.0/0".parse::<IpNet>().unwrap()]);
    let v6 = TrafficSelector {
        start: "::".parse().unwrap(),
        end: "::1".parse().unwrap(),
        ..one
    };
    assert!(matches!(
        tunnel_config(&tunnel(vec![v6]), 1400),
        Err(VpnError::Rejected(_))
    ));
}

#[tokio::test(start_paused = true)]
async fn a_failure_after_the_handshake_deletes_the_ike_sa() {
    let ca = TestCa::new("engine ca");
    let mut behaviour = Behaviour::default();
    behaviour.tsr_ipv6_only = true;
    let (addr, gateway, stop) = serve(Gateway::new(behaviour, &ca)).await;
    let mut cfg = config(addr, ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    cfg.eap_identity = IDENTITY.into();
    cfg.eap_password = crate::config::EapPassword::new(PASSWORD.into());
    let cancel = CancellationToken::new();
    let (ctx, _events) = context(&cancel);
    let r = IpsecEngine::new(cfg).unwrap().connect(ctx).await;
    assert!(
        matches!(r, Err(VpnError::Rejected(ref why)) if why.contains("no IPv4 network")),
        "{:?}",
        r.err()
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    stop.send(()).unwrap();
    let gw = gateway.await.unwrap();
    assert!(gw.established);
    assert_eq!(gw.deletes, 1);
}

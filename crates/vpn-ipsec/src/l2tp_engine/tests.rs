use std::net::Ipv4Addr;

use super::*;
use crate::config::tests::config;
use crate::verifier::tests::{GATEWAY, TestCa};

// The disposable PPP identities, shared by path with the session tests.
#[allow(clippy::duplicate_mod)]
#[path = "../../../vpn-l2tp/tests/common/eap_tls.rs"]
mod eap_tls;

const PASSWORD: &str = "not-a-real-password";

fn l2tp_config() -> L2tpConfig {
    let ca = TestCa::new("l2tp engine ca");
    let mut ipsec = config("192.0.2.1:4500".parse().unwrap(), ca.pem.clone());
    ipsec.gateway_id = GATEWAY.into();
    let (ppp, _) = eap_tls::identities(true);
    L2tpConfig::new(ipsec, ppp, vec!["198.51.100.0/24".parse().unwrap()])
}

#[test]
fn l2tp_config_debug_is_redacted() {
    let config = l2tp_config();
    let key = config.ppp.private_key.secret_der().to_vec();
    let shown = format!("{config:?}");
    assert!(!shown.contains(PASSWORD), "{shown}");
    // No run of the key's bytes, in Debug's decimal list form or as hex.
    let window = &key[key.len() / 2..key.len() / 2 + 8];
    let decimal = format!("{window:?}");
    let decimal = &decimal[1..decimal.len() - 1];
    let hex: String = window.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!shown.contains(decimal), "{shown}");
    assert!(!shown.to_lowercase().contains(&hex), "{shown}");
    assert!(shown.contains("ppp_private_key: \"<redacted>\""), "{shown}");
    assert!(shown.contains("EapPassword(<redacted>)"), "{shown}");
    assert!(shown.contains("198.51.100.0/24"), "{shown}");
    assert!(shown.contains("local_port: 1701"), "{shown}");
    let engine = L2tpEngine::new(l2tp_config()).unwrap();
    assert!(!format!("{engine:?}").contains(PASSWORD));
}

#[test]
fn config_needs_split_routes_a_port_and_usable_ppp_identities() {
    l2tp_config().validate().unwrap();
    for routes in [
        vec![],
        vec!["0.0.0.0/0".parse().unwrap()],
        vec!["198.51.100.1/24".parse().unwrap()],
        // Two halves that aggregate to a default route.
        vec!["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()],
    ] {
        let config = L2tpConfig {
            routes,
            ..l2tp_config()
        };
        assert!(
            matches!(config.validate(), Err(VpnError::Config(_))),
            "{config:?}"
        );
    }
    let config = L2tpConfig {
        local_port: 0,
        ..l2tp_config()
    };
    assert!(matches!(config.validate(), Err(VpnError::Config(_))));
    let mut config = l2tp_config();
    config.ppp.identity.clear();
    assert!(matches!(
        L2tpEngine::new_rebinding(config),
        Err(VpnError::Config(_))
    ));
    let mut config = l2tp_config();
    config.ipsec.gateway_id.clear();
    assert!(L2tpEngine::new(config).is_err(), "the IPsec section too");
}

#[test]
fn a_one_shot_engine_hands_out_its_configuration_once() {
    let engine = L2tpEngine::new(l2tp_config()).unwrap();
    assert!(engine.config(&mut None).is_ok());
    assert!(matches!(
        engine.config(&mut None),
        Err(VpnError::Rejected(_))
    ));
    let engine = L2tpEngine::new_rebinding(l2tp_config()).unwrap();
    for _ in 0..3 {
        assert_eq!(engine.config(&mut None).unwrap().local_port, 1701);
    }
    let ipsec = crate::IpsecEngine::static_capabilities();
    assert_eq!(
        L2tpEngine::static_capabilities(),
        Capabilities {
            protocol: ProtocolKind::L2tp,
            ..ipsec
        },
        "IPv4 only, userspace, interactive as for IPsec"
    );
}

#[test]
fn driver_mtu_holds_a_full_inner_packet_in_ppp_l2tp_ipv4_and_udp() {
    assert_eq!(DRIVER_MTU, 1438);
    assert_eq!(l2tp_session::MAX_MTU + 4 + 6 + 28, DRIVER_MTU);
}

#[test]
fn transport_endpoints_come_from_single_udp_selectors() {
    let host = |ip: [u8; 4], port| crate::l2tp_policy::selector(SocketAddrV4::new(ip.into(), port));
    assert_eq!(
        endpoint(&host([192, 0, 2, 7], 1701)),
        Some(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 1701))
    );
    let mut range = host([192, 0, 2, 7], 1701);
    range.end_port = 1702;
    assert_eq!(endpoint(&range), None);
    let mut any = host([192, 0, 2, 7], 1701);
    any.ip_protocol = 0;
    assert_eq!(endpoint(&any), None);
    let mut wide = host([192, 0, 2, 7], 1701);
    wide.end = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8));
    assert_eq!(endpoint(&wide), None);
}

#[test]
fn ids_are_nonzero_and_fresh() {
    let a = fresh_ids().unwrap();
    let b = fresh_ids().unwrap();
    assert_ne!((a.tunnel, a.session), (b.tunnel, b.session));
}

#[test]
fn a_setup_that_lost_its_peer_is_a_handshake_failure_and_refusals_stay_terminal() {
    assert!(matches!(
        setup_failure(VpnError::TunnelLost("no SCCRP".into())),
        VpnError::Handshake(why) if why.contains("no SCCRP")
    ));
    assert!(matches!(
        setup_failure(VpnError::Rejected("auth".into())),
        VpnError::Rejected(_)
    ));
    let timeout = VpnError::Timeout {
        operation: "L2TP PPP negotiation",
        after: Duration::from_secs(30),
    };
    assert!(matches!(setup_failure(timeout), VpnError::Timeout { .. }));
}

#[tokio::test(start_paused = true)]
async fn the_driver_error_wins_when_the_driver_stopped_first() {
    let driver = tokio::spawn(async { Err(VpnError::TunnelLost("dead peer".into())) });
    let session = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        Err(VpnError::TunnelLost("IPsec transport stopped".into()))
    };
    let result = supervise(session, driver, CancellationToken::new()).await;
    assert!(matches!(result, Err(VpnError::TunnelLost(why)) if why == "dead peer"));

    // A session that ended on its own keeps its result; the driver then stops cleanly.
    let driver = tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        Ok(())
    });
    let result = supervise(async { Ok(()) }, driver, CancellationToken::new()).await;
    assert!(result.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_driver_that_does_not_stop_is_cancelled_after_the_bound() {
    let cancel = CancellationToken::new();
    let watched = cancel.clone();
    let driver = tokio::spawn(async move {
        watched.cancelled().await;
        Ok(())
    });
    let start = tokio::time::Instant::now();
    let result = supervise(
        async { Err(VpnError::Rejected("auth".into())) },
        driver,
        cancel.clone(),
    )
    .await;
    assert!(matches!(result, Err(VpnError::Rejected(_))));
    assert_eq!(start.elapsed(), DRIVER_STOP);
    assert!(cancel.is_cancelled());
}

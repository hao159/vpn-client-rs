//! The production handshake asking for a transport-mode CHILD SA (L2TP/IPsec), against the
//! in-test gateway, and its refusal of address translation.

use super::transport_review::{GW, LOCAL, MODE, Reply, child_offer, pair, udp};
use super::*;
use std::net::SocketAddrV4;

/// Runs IKE_AUTH in memory for a transport request, to the final step.
fn negotiate(b: Behaviour) -> (AuthSession, Result<IkeSa, Failure>) {
    let (mut auth, mut peer) = pair(b, false);
    auth.request_transport(LOCAL, *GW.ip()).unwrap();
    let mut request = auth.first_request().unwrap();
    for _ in 0..8 {
        let response = peer.handle(&request).pop().unwrap();
        match auth.on_response(&response) {
            AuthStep::Send(next) => request = next,
            AuthStep::Done(sa) => return (auth, Ok(*sa)),
            AuthStep::Failed(failure) => return (auth, Err(failure)),
            AuthStep::Ignore => panic!("expected a single unfragmented response"),
        }
    }
    panic!("the in-test gateway did not finish within eight messages");
}

fn refused_with(result: Result<IkeSa, Failure>, needle: &str) {
    match result {
        Err(Failure::Final(VpnError::Rejected(why))) => {
            assert!(
                why.contains(needle),
                "refused for {why:?}, expected {needle:?}"
            );
        }
        Err(Failure::Final(e) | Failure::Unauthenticated(e)) => panic!("unexpected {e:?}"),
        Ok(_) => panic!("expected a refusal naming {needle:?}"),
    }
}

#[test]
fn transport_child_is_offered_with_mode_notify_and_exact_selectors() {
    let (mut auth, peer) = pair(Behaviour::default(), false);
    auth.request_transport(LOCAL, *GW.ip()).unwrap();
    let request = auth.first_request().unwrap();
    assert_eq!(
        child_offer(&peer, &request),
        [
            Payload::Notify(Notify::new(MODE, vec![])),
            Payload::Sa(proposal::esp_offer(auth.inbound_spi, false)),
            Payload::TsI(vec![udp(*LOCAL.ip(), LOCAL.port())]),
            Payload::TsR(vec![udp(*GW.ip(), 1701)]),
        ]
    );
}

#[test]
fn a_confirmed_transport_child_is_handed_over_with_its_selectors_and_auth_lifetime() {
    let (_, result) = negotiate(Behaviour {
        transport: Some(Reply::Confirm),
        auth_lifetime_first_sa: Some(3600),
        ..Behaviour::default()
    });
    let sa = result.unwrap_or_else(|_| panic!("transport child refused"));
    assert_eq!(sa.tunnel.address, *LOCAL.ip());
    assert_eq!(sa.tunnel.local_selectors, [udp(*LOCAL.ip(), LOCAL.port())]);
    assert_eq!(sa.tunnel.routes, [udp(*GW.ip(), 1701)]);
    assert!(sa.tunnel.dns.is_empty() && sa.tunnel.subnets.is_empty());
    assert_eq!(sa.auth_lifetime, Some(Duration::from_secs(3600)));
}

#[test]
fn a_response_without_transport_mode_is_refused_and_deleted() {
    let (auth, result) = negotiate(Behaviour {
        transport: Some(Reply::Decline),
        ..Behaviour::default()
    });
    refused_with(result, "Mode");
    // A final refusal after the gateway authenticated: `establish` sends an
    // authenticated IKE DELETE and does not fall back to a tunnel.
    assert!(auth.gateway_authenticated());
}

#[test]
fn a_response_with_other_selectors_is_refused_and_deleted() {
    let (auth, result) = negotiate(Behaviour {
        transport: Some(Reply::OtherPort),
        ..Behaviour::default()
    });
    refused_with(result, "Selectors");
    assert!(auth.gateway_authenticated());
}

#[test]
fn a_virtual_ip_in_a_transport_response_is_refused() {
    let (auth, result) = negotiate(Behaviour {
        transport: Some(Reply::WithAddress),
        ..Behaviour::default()
    });
    refused_with(result, "Selectors");
    assert!(auth.gateway_authenticated());
}

#[test]
fn a_transport_request_needs_a_fresh_aes_gcm_session() {
    let (mut legacy, _) = pair(Behaviour::default(), true);
    assert!(legacy.request_transport(LOCAL, *GW.ip()).is_err());
    let (mut started, _) = pair(Behaviour::default(), false);
    started.first_request().unwrap();
    assert!(started.request_transport(LOCAL, *GW.ip()).is_err());
}

/// The client address and port the gateway sees in these NAT detection checks.
const SEEN: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 4), 4500));

/// Whether the gateway's IKE_SA_INIT reply with `natd` shows no translation of SEEN.
fn untranslated(natd: Option<(SocketAddr, SocketAddr)>) -> bool {
    let mut peer = Gateway::new(
        Behaviour {
            natd,
            ..Behaviour::default()
        },
        &TestCa::new("nat detection"),
    );
    let rng = SystemRandom::new();
    let mut init = InitExchange::new(GW.into(), false, &rng).unwrap();
    let response = peer.handle(init.request()).pop().unwrap();
    let InitEvent::Reply(reply) = init.on_message(&response, &rng) else {
        panic!("expected an IKE_SA_INIT reply");
    };
    init.untranslated(&reply, SEEN, GW.into())
}

#[test]
fn transport_child_without_translation_proceeds_to_ike_auth() {
    assert!(untranslated(Some((SEEN, GW.into()))));
}

#[test]
fn nat_detection_spots_a_translated_client_or_gateway() {
    let elsewhere: SocketAddr = "198.51.100.7:4500".parse().unwrap();
    let other_port: SocketAddr = "192.0.2.4:61000".parse().unwrap();
    for natd in [
        (elsewhere, GW.into()),
        (other_port, GW.into()),
        (SEEN, elsewhere),
    ] {
        assert!(!untranslated(Some(natd)), "{natd:?}");
    }
    assert!(!untranslated(None));
}

/// `establish_child` for a transport child against the gateway on loopback.
async fn establish_transport(b: Behaviour) -> (Result<IkeSa, VpnError>, Gateway) {
    let ca = TestCa::new("test ca");
    let (addr, task, stop) = serve(Gateway::new(b, &ca)).await;
    let mut cfg = config(addr, ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    cfg.eap_identity = IDENTITY.into();
    cfg.eap_password = Some(crate::config::EapPassword::new(PASSWORD.into()));
    let ex = Exchanger::connect(
        addr,
        vpn_core::ConnectDeadline::new(Duration::from_secs(14), Duration::ZERO),
    )
    .await
    .unwrap();
    let child = ChildRequest::Transport {
        local_port: std::num::NonZeroU16::new(45020).unwrap(),
    };
    let result = establish_child(
        &cfg,
        &ex,
        addr,
        UnixTime::now,
        Interactive::default(),
        child,
    )
    .await;
    stop.send(()).unwrap();
    (result, task.await.unwrap())
}

fn fails_closed_before_ike_auth(result: Result<IkeSa, VpnError>, gateway: &Gateway) {
    assert!(
        matches!(result, Err(VpnError::Unsupported("L2TP/IPsec through NAT"))),
        "{:?}",
        result.err()
    );
    // Every attempt stopped after IKE_SA_INIT: no identity or EAP reached the gateway.
    assert_eq!(gateway.init_count, MAX_ATTEMPTS);
    assert_eq!(gateway.distinct_requests, MAX_ATTEMPTS);
    assert!(!gateway.established);
}

#[tokio::test(start_paused = true)]
async fn an_untranslated_path_passes_the_nat_check_on_the_first_attempt() {
    let (result, gateway) = establish_transport(Behaviour {
        natd_untranslated: true,
        ..Behaviour::default()
    })
    .await;
    // The check passed with the real local and gateway addresses; only the loopback
    // endpoints, which a transport child never accepts, stopped it before IKE_AUTH.
    match result {
        Err(VpnError::Config(why)) => assert!(why.contains("endpoints refused"), "{why}"),
        other => panic!(
            "expected the loopback endpoints refused, got {:?}",
            other.err()
        ),
    }
    assert_eq!(gateway.init_count, 1);
}

#[tokio::test(start_paused = true)]
async fn transport_child_behind_nat_fails_closed() {
    let translated: SocketAddr = "198.51.100.7:4500".parse().unwrap();
    let (result, gateway) = establish_transport(Behaviour {
        natd: Some((translated, translated)),
        ..Behaviour::default()
    })
    .await;
    fails_closed_before_ike_auth(result, &gateway);
}

#[tokio::test(start_paused = true)]
async fn transport_child_with_missing_nat_detection_fails_closed() {
    let (result, gateway) = establish_transport(Behaviour::default()).await;
    fails_closed_before_ike_auth(result, &gateway);
}

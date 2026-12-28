//! EAP-TLS and pre-shared key client authentication against the scripted gateway.

use crate::wire::id_type;
use vpn_core::{EngineContext, LegacyReporter, SessionEvent, VpnEngine};
use vpn_ppp_eap::testing::{Rogue, credentials, rogue_server, server, server_with};

use super::*;
use crate::config::IkePresharedKey;

const PSK: &str = "not-a-real-pre-shared-key";

fn eap_tls(cfg: &mut IpsecConfig) {
    cfg.eap_password = None;
    cfg.eap_tls = Some(credentials());
}

fn psk(cfg: &mut IpsecConfig) {
    cfg.eap_password = None;
    cfg.security = SecurityPolicy::STRICT.allow(LegacyMechanism::IkePresharedKey);
    cfg.psk = Some(IkePresharedKey::new(PSK.into()));
}

fn tls12() -> rustls::ServerConnection {
    server_with(&rustls::version::TLS12, true)
}

fn one_sided() -> rustls::ServerConnection {
    server_with(&rustls::version::TLS13, false)
}

#[tokio::test(start_paused = true)]
async fn eap_tls_connects_with_tls_1_3_and_1_2() {
    for connection in [server as fn() -> _, tls12] {
        for other_eap_method_first in [false, true] {
            let o = run_as(
                Behaviour {
                    eap_tls: Some(connection),
                    other_eap_method_first,
                    ..Default::default()
                },
                eap_tls,
            )
            .await;
            // The gateway verified an AUTH keyed with the full MSK.
            let sa = o.result.unwrap();
            assert!(o.gateway.established);
            assert_eq!(sa.tunnel.address, ASSIGNED);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn eap_tls_survives_a_lost_response() {
    for nth in 2..=6 {
        let o = run_as(
            Behaviour {
                eap_tls: Some(server),
                drop_response: Some(nth),
                ..Default::default()
            },
            eap_tls,
        )
        .await;
        assert!(o.result.is_ok(), "response {nth}: {:?}", o.result.err());
    }
}

#[tokio::test(start_paused = true)]
async fn eap_tls_refuses_an_unproven_authentication_server() {
    let rogues: [fn() -> rustls::ServerConnection; 4] = [
        || rogue_server(Rogue::OtherCa),
        || rogue_server(Rogue::Expired),
        || rogue_server(Rogue::OtherName),
        one_sided,
    ];
    for connection in rogues {
        let o = run_as(
            Behaviour {
                eap_tls: Some(connection),
                ..Default::default()
            },
            eap_tls,
        )
        .await;
        rejected_with(&o, "EAP");
        assert!(!o.gateway.established);
        assert_eq!(o.gateway.init_count, 1, "a refusal is final");
    }
}

#[tokio::test(start_paused = true)]
async fn eap_methods_never_fall_back_to_each_other() {
    // The gateway only speaks MSCHAPv2.
    let o = run_as(Behaviour::default(), eap_tls).await;
    rejected_with(&o, "EAP");
    assert_eq!(o.gateway.verdict_requests, 0);
    // The gateway only speaks EAP-TLS.
    let o = run(Behaviour {
        eap_tls: Some(server),
        ..Default::default()
    })
    .await;
    rejected_with(&o, "EAP");
}

#[tokio::test(start_paused = true)]
async fn eap_tls_still_needs_the_gateway_certificate_first() {
    for first_auth in [
        FirstAuth::BadSignature,
        FirstAuth::Missing,
        FirstAuth::SharedKey,
    ] {
        let o = run_as(
            Behaviour {
                eap_tls: Some(server),
                first_auth,
                ..Default::default()
            },
            eap_tls,
        )
        .await;
        assert!(matches!(o.result, Err(VpnError::AuthenticationFailed(_))));
        assert_eq!(o.gateway.eap_seen_unauthenticated, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_pre_shared_key_connects_with_every_identity() {
    for identity in [IDENTITY, "client.example.test", "192.0.2.9", ""] {
        let o = run_as(
            Behaviour {
                psk: Some(PSK),
                ..Default::default()
            },
            |cfg| {
                psk(cfg);
                cfg.eap_identity = identity.into();
                cfg.ca_pem = String::new();
                cfg.validate().unwrap();
            },
        )
        .await;
        let sa = o.result.unwrap();
        assert!(o.gateway.established);
        assert_eq!(sa.tunnel.address, ASSIGNED);
        assert_eq!(sa.next_request_id, 2, "one IKE_AUTH exchange");
        let idi = o.gateway.sa.as_ref().unwrap().idi.clone().unwrap();
        let expected = match identity {
            IDENTITY => id_type::RFC822_ADDR,
            "client.example.test" => id_type::FQDN,
            _ => id_type::IPV4_ADDR,
        };
        assert_eq!(idi.id_type, expected);
        if identity.is_empty() {
            assert_eq!(idi.data, [127, 0, 0, 1]);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_gateway_that_does_not_prove_the_pre_shared_key_is_refused() {
    // The gateway holds another key, forges its proof, or omits it.
    for b in [
        Behaviour {
            psk: Some("another-key"),
            ..Default::default()
        },
        Behaviour {
            psk: Some(PSK),
            final_bad_auth: true,
            ..Default::default()
        },
        Behaviour {
            psk: Some(PSK),
            final_without_auth: true,
            ..Default::default()
        },
        Behaviour {
            psk: Some(PSK),
            psk_other_idr: true,
            ..Default::default()
        },
        // A certificate gateway: no fallback to EAP.
        Behaviour::default(),
    ] {
        let o = run_as(b, psk).await;
        assert!(
            matches!(o.result, Err(VpnError::AuthenticationFailed(_))),
            "{:?}",
            o.result.err()
        );
        assert_eq!(o.gateway.verdict_requests, 0);
    }
}

#[test]
fn client_authentication_is_one_method_with_its_opt_in() {
    let base = || {
        let mut cfg = config("192.0.2.1:4500".parse().unwrap(), TestCa::new("ca").pem);
        cfg.gateway_id = GATEWAY.into();
        cfg.eap_identity = IDENTITY.into();
        cfg
    };
    let check = |change: &dyn Fn(&mut IpsecConfig)| {
        let mut cfg = base();
        change(&mut cfg);
        cfg.validate()
    };
    check(&eap_tls).unwrap();
    check(&psk).unwrap();
    let refused: [&dyn Fn(&mut IpsecConfig); 7] = [
        &|c| {
            eap_tls(c);
            psk(c);
        },
        &|c| c.eap_tls = Some(credentials()),
        &|c| {
            eap_tls(c);
            c.otp = vpn_core::OtpMode::Append;
        },
        &|c| {
            eap_tls(c);
            c.ca_pem = String::new();
        },
        &|c| {
            psk(c);
            c.security = SecurityPolicy::STRICT;
        },
        &|c| {
            psk(c);
            c.psk = Some(IkePresharedKey::new(String::new()));
        },
        &|c| {
            psk(c);
            c.eap_identity = "not an identity".into();
        },
    ];
    for (n, change) in refused.iter().enumerate() {
        assert!(check(change).is_err(), "case {n}");
    }
    let mut cfg = base();
    psk(&mut cfg);
    assert!(!format!("{cfg:?}").contains(PSK));
    eap_tls(&mut cfg);
    assert!(!cfg.needs_prompter());
    assert!(format!("{cfg:?}").contains("private_key: \"<redacted>\""));
}

#[tokio::test(start_paused = true)]
async fn a_revoked_gateway_gets_no_eap_response() {
    for revoked in [false, true] {
        let ca = TestCa::new("test ca");
        let gateway = Gateway::new(Behaviour::default(), &ca);
        let certs = [gateway.leaf.der.as_slice()];
        let crl = ca.crl(if revoked { &certs } else { &[] }, 5);
        let (addr, task, stop) = serve(gateway).await;
        let mut cfg = config(addr, format!("{}{crl}", ca.pem));
        cfg.gateway_id = GATEWAY.into();
        cfg.eap_identity = IDENTITY.into();
        cfg.validate().unwrap();
        let deadline = vpn_core::ConnectDeadline::new(Duration::from_secs(14), Duration::ZERO);
        let ex = Exchanger::connect(addr, deadline).await.unwrap();
        let result = establish(&cfg, &ex, addr, UnixTime::now).await;
        stop.send(()).unwrap();
        let gateway = task.await.unwrap();
        assert_eq!(gateway.established, !revoked);
        assert_eq!(gateway.eap_seen_unauthenticated, 0);
        match result {
            Ok(_) => assert!(!revoked),
            Err(e) => assert!(revoked && e.to_string().contains("is revoked"), "{e}"),
        }
    }
}

/// Connects an engine; returns whether that worked, the legacy mechanisms announced, in
/// order, and whether the client claimed to be the identity's only connection.
async fn announced(
    behaviour: Behaviour,
    adjust: fn(&mut IpsecConfig),
) -> (bool, Vec<LegacyMechanism>, bool) {
    let ca = TestCa::new("test ca");
    let (addr, task, stop) = serve(Gateway::new(behaviour, &ca)).await;
    let mut cfg = config(addr, ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    adjust(&mut cfg);
    let (events, mut rx) = tokio::sync::mpsc::channel(64);
    let connected = crate::IpsecEngine::new(cfg)
        .unwrap()
        .connect(EngineContext {
            cancel: Default::default(),
            legacy: LegacyReporter::new(events.clone()),
            events,
            packet_capacity: 8,
            deadline: vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::ZERO),
            prompter: None,
        })
        .await
        .is_ok();
    let mut mechanisms = Vec::new();
    while let Ok(event) = rx.try_recv() {
        if let SessionEvent::SecurityWarning(warning) = event {
            mechanisms.push(warning.mechanism);
        }
    }
    let _ = stop.send(());
    let sa = task.await.unwrap().sa.unwrap();
    assert!(sa.idi.is_some(), "the gateway got our first IKE_AUTH");
    (connected, mechanisms, sa.initial_contact)
}

#[tokio::test(start_paused = true)]
async fn a_pre_shared_key_is_reported_even_when_the_connect_then_fails() {
    let gateway = |psk, tsr_ipv6_only| Behaviour {
        psk: Some(psk),
        tsr_ipv6_only,
        ..Default::default()
    };
    // The holder of the key; one that only answers, and so can test guesses against our
    // AUTH; and one whose CHILD SA is unusable. The handshake restarts without a second
    // warning.
    for (behaviour, up) in [
        (gateway(PSK, false), true),
        (gateway("another-key", false), false),
        (gateway(PSK, true), false),
    ] {
        let (connected, mechanisms, initial_contact) = announced(behaviour, psk).await;
        assert_eq!(connected, up);
        assert_eq!(mechanisms, [LegacyMechanism::IkePresharedKey]);
        // Holders of one key may share an identity (RFC 7296 §2.4).
        assert!(!initial_contact);
    }
    let (connected, mechanisms, initial_contact) = announced(Behaviour::default(), |_| {}).await;
    assert!(connected && mechanisms.is_empty() && initial_contact);
}

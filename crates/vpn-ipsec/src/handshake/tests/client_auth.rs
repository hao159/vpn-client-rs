//! EAP-TLS and pre-shared key client authentication against the scripted gateway.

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
            assert!(sa.legacy.is_empty(), "EAP-TLS is not a legacy mechanism");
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
        assert!(matches!(o.result, Err(VpnError::Handshake(_))));
        assert_eq!(o.gateway.eap_seen_unauthenticated, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_pre_shared_key_connects_and_is_reported() {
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
        assert_eq!(sa.legacy, [LegacyMechanism::IkePresharedKey]);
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
            matches!(o.result, Err(VpnError::Handshake(_))),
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

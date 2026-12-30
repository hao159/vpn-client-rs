//! L2TP/IPsec through the public API.
#![cfg(feature = "l2tp")]

use vpn_client::{
    ConnectConfig, ConnectOptions, EapPassword, Error, IpsecConfig, L2tpConfig,
    L2tpEapTls as EapTls, L2tpGateway as Gateway, ProtocolKind, VpnClient,
};
use vpn_core::VpnError;

// The disposable PPP identities of the L2TP tests; only `identities` is used here.
#[allow(dead_code)]
#[path = "../../vpn-l2tp/tests/common/eap_tls.rs"]
mod eap_tls;
#[path = "l2tp/profile.rs"]
mod profile;

const PASSWORD: &str = "not-a-real-password";

fn config() -> L2tpConfig {
    let mut ipsec = IpsecConfig::default();
    ipsec.gateway = "192.0.2.1:4500".into();
    ipsec.ca_pem = include_str!("../../vpn-ipsec/tests/fixtures/legacy-rsa/ca.pem").into();
    ipsec.gateway_id = "gw.example.test".into();
    ipsec.eap_identity = "user@example.test".into();
    ipsec.eap_password = Some(EapPassword::new(PASSWORD.into()));
    let (ppp, _) = eap_tls::identities(true);
    L2tpConfig::new(ipsec, ppp, vec!["198.51.100.0/24".parse().unwrap()])
}

#[test]
fn connect_config_is_redacted_rebinds_and_prompts_like_ipsec() {
    let cfg = ConnectConfig::L2tp(config());
    assert_eq!(format!("{cfg:?}"), "ConnectConfig::L2tp(<redacted>)");
    assert!(cfg.supports_rebinding());
    assert!(!cfg.needs_prompter());
    let mut prompted = config();
    prompted.ipsec.eap_password = None;
    assert!(ConnectConfig::L2tp(prompted).needs_prompter());
    assert!(!format!("{:?}", config()).contains(PASSWORD));
    assert!(
        vpn_client::protocols()
            .iter()
            .any(|c| c.protocol == ProtocolKind::L2tp)
    );
}

#[tokio::test]
async fn an_invalid_configuration_fails_before_any_attempt() {
    let client = VpnClient::new();
    for rebinding in [false, true] {
        let cfg = ConnectConfig::L2tp({
            let mut config = config();
            config.routes = vec![];
            config
        });
        let result = if rebinding {
            client
                .connect_rebinding(cfg, ConnectOptions::default())
                .await
        } else {
            client.connect(cfg, ConnectOptions::default()).await
        };
        assert!(
            matches!(result, Err(Error::Vpn(VpnError::Config(_)))),
            "{:?}",
            result.err()
        );
    }
}

/// Both connect paths reach the engine's IKE exchange: a silent loopback gateway sees an
/// IKE_SA_INIT and the attempt fails as a handshake that got no answer, not as a
/// configuration or policy refusal.
#[tokio::test]
async fn both_connect_paths_start_ike_toward_the_gateway() {
    use std::time::Duration;
    let client = VpnClient::new();
    for rebinding in [false, true] {
        let gateway = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = config();
        cfg.ipsec.gateway = gateway.local_addr().unwrap().to_string();
        let mut options = ConnectOptions::default();
        options.session.connect_timeout = Duration::from_secs(3);
        options.session.reconnect.max_attempts = 1;
        let connect = async {
            if rebinding {
                client
                    .connect_rebinding(ConnectConfig::L2tp(cfg), options)
                    .await
            } else {
                client.connect(ConnectConfig::L2tp(cfg), options).await
            }
        };
        let listen = async {
            let mut buf = [0; 2048];
            let n = gateway.recv(&mut buf).await.unwrap();
            // Non-ESP marker, then an IKE header whose exchange type is IKE_SA_INIT.
            assert!(n > 28 && buf[..4] == [0; 4] && buf[4 + 18] == 34, "{n}");
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(connect, listen)
        })
        .await
        .expect("the attempt ended in time");
        assert!(
            matches!(
                result,
                Err(Error::Vpn(
                    VpnError::Timeout { .. } | VpnError::Handshake(_)
                ))
            ),
            "{:?}",
            result.err()
        );
        assert!(client.sessions().is_empty());
    }
}

/// `connect` is one-shot for L2TP even when the caller's policy allows more attempts:
/// every IKE_SA_INIT the silent gateway sees comes from one attempt's socket, and the
/// session makes no second attempt.
#[tokio::test]
async fn one_shot_connect_makes_a_single_attempt_whatever_the_policy() {
    use std::collections::BTreeSet;
    use std::time::Duration;
    let client = VpnClient::new();
    let gateway = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config();
    cfg.ipsec.gateway = gateway.local_addr().unwrap().to_string();
    let mut options = ConnectOptions::default();
    options.session.connect_timeout = Duration::from_secs(2);
    options.session.reconnect.max_attempts = 3;
    options.session.reconnect.initial_backoff = Duration::from_millis(10);
    let connect = client.connect(ConnectConfig::L2tp(cfg), options);
    tokio::pin!(connect);
    let mut sources = BTreeSet::new();
    let mut buf = [0; 2048];
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                result = &mut connect => break result,
                got = gateway.recv_from(&mut buf) => {
                    let (n, from) = got.unwrap();
                    if n > 28 && buf[..4] == [0; 4] && buf[4 + 18] == 34 {
                        sources.insert(from);
                    }
                }
            }
        }
    })
    .await
    .expect("the attempt ended in time");
    assert_eq!(sources.len(), 1, "one attempt, one socket: {sources:?}");
    // The caller sees that attempt's own failure, not a refused second attempt of the
    // one-shot engine.
    assert!(
        matches!(
            result,
            Err(Error::Vpn(
                VpnError::Timeout { .. } | VpnError::Handshake(_)
            ))
        ),
        "{:?}",
        result.err()
    );
}

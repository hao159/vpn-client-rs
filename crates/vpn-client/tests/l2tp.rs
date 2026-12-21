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
    let ipsec = IpsecConfig {
        gateway: "192.0.2.1:4500".into(),
        ca_pem: include_str!("../../vpn-ipsec/tests/fixtures/legacy-rsa/ca.pem").into(),
        gateway_id: "gw.example.test".into(),
        eap_identity: "user@example.test".into(),
        eap_password: Some(EapPassword::new(PASSWORD.into())),
        ..IpsecConfig::default()
    };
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
        let cfg = ConnectConfig::L2tp(L2tpConfig {
            routes: vec![],
            ..config()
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

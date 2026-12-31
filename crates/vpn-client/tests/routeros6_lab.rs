//! Live interop tests against RouterOS 6.49 behind the simulated ISP
//! (`scripts/interop/routeros/README.md`): IKEv2 and L2TP over both IKE versions, and why SSTP
//! is refused.
//!
//! Every test is ignored and needs `VPNRS_ROUTEROS6_PROFILES`, the directory that
//! `lab.sh profiles-v6` writes, and `VPNRS_ROUTEROS_SSH_CONFIG`. A test passes only after
//! real traffic crossed the tunnel. Run them with `--test-threads=1`: they share a router.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use tokio::time::sleep;
use vpn_client::{ConnectOptions, LegacyMechanism, SessionState, VpnClient};

#[path = "support/lab_traffic.rs"]
#[allow(dead_code, reason = "each lab uses its own part")]
mod lab_traffic;
use lab_traffic::*;

const PROFILES_ENV: &str = "VPNRS_ROUTEROS6_PROFILES";
const SSH_CONFIG_ENV: &str = "VPNRS_ROUTEROS_SSH_CONFIG";
const TARGET: Ipv4Addr = Ipv4Addr::new(172, 30, 53, 10);
const TARGET_NAME: &str = "target-eth1.vpnrs.test";
const TARGET_BODY: &str = "vpnrs-lab-target";

/// Runs the traffic suite, checks the reported legacy mechanisms, then drops the session
/// on the router with `kill` and expects traffic again on the same session.
async fn suite(profile: &str, legacy: &[LegacyMechanism], kill: &str) {
    split_suite(profile).await;
    assert_eq!(legacy_warnings(profile).await, legacy);
    let session = VpnClient::new()
        .connect_rebinding(config(profile), ConnectOptions::default())
        .await
        .unwrap_or_else(|e| panic!("connect {profile}: {e}"));
    assert_lan_traffic(&session, profile).await;
    lab("v6-lab", kill);
    let started = Instant::now();
    while tcp_echo(&session, b"after\n").await.is_err() {
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "no traffic after the router dropped the session; state {:?}",
            session.state()
        );
        sleep(Duration::from_secs(1)).await;
    }
    println!("{profile}: traffic again after {:?}", started.elapsed());
    assert_eq!(session.state(), SessionState::Connected);
    session.disconnect().await.expect("disconnect");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the RouterOS 6 lab"]
async fn ikev2_pre_shared_key() {
    suite(
        "ipsec-psk",
        &[LegacyMechanism::IkePresharedKey],
        "/ip ipsec active-peers kill-connections",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the RouterOS 6 lab"]
async fn ikev2_with_eap_mschapv2() {
    split_suite("v6-ike-eap").await;
    assert_eq!(legacy_warnings("v6-ike-eap").await, []);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the RouterOS 6 lab"]
async fn ikev2_asked_for_ipv6_narrows_the_request() {
    ipv6_request_is_narrowed("ipsec-psk").await;
}

/// RouterOS 6 protects OpenVPN data with AES-CBC and HMAC-SHA1 at best and speaks TCP
/// only. This client offers AES-GCM alone, and has no setting that would change that.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the RouterOS 6 lab"]
async fn openvpn_without_an_aead_data_cipher_is_refused() {
    let errors = refused(&["v6-ovpn-tcp"]).await;
    println!("{errors:?}");
}

/// RouterOS 6 has only CBC cipher suites with HMAC-SHA1 for SSTP. This client does not
/// speak them, says so, and has no setting that would.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the RouterOS 6 lab"]
async fn sstp_without_an_aead_cipher_suite_is_refused_clearly() {
    let errors = refused(&["sstp"]).await;
    assert!(errors[0].contains("cipher suites"), "{errors:?}");
}

/// The pool gives a reconnecting client another address while the router still holds the
/// old PPP session, so these profiles are only checked for traffic.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the RouterOS 6 lab"]
async fn l2tp_over_both_ike_versions() {
    for profile in ["l2tp-ike2", "l2tp-ike1"] {
        split_suite(profile).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the RouterOS 6 lab"]
async fn wrong_secrets_are_refused() {
    refused(&[
        "ipsec-psk-wrong",
        "l2tp-ike2-wrong-password",
        "l2tp-ike1-wrong-psk",
    ])
    .await;
}

//! Live interop tests against stock VPN servers on Debian, one server per host
//! (`scripts/interop/debian-lab`).
//!
//! Every test is ignored and needs `VPNRS_DEBIAN_PROFILES`, the directory that
//! `lab.sh profiles` writes, and `VPNRS_DEBIAN_SSH_CONFIG`. A test passes only after real
//! traffic crossed the tunnel. The modules use different servers, so they can run at the
//! same time; within a module, run one test at a time.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::time::sleep;
use vpn_client::{ConnectOptions, Session, SessionState, VpnClient};

#[path = "support/lab_traffic.rs"]
#[allow(dead_code, reason = "each lab uses its own part")]
mod lab_traffic;
use lab_traffic::*;

const PROFILES_ENV: &str = "VPNRS_DEBIAN_PROFILES";
const SSH_CONFIG_ENV: &str = "VPNRS_DEBIAN_SSH_CONFIG";
/// The private LAN target behind every server: echo on 7, HTTP on 80, DNS on 53.
const TARGET: Ipv4Addr = Ipv4Addr::new(172, 30, 54, 10);
const TARGET_NAME: &str = "target-eth2.vpnrs.test";
const TARGET_BODY: &str = "vpnrs-lab-target";
/// Servers' management network, which no tunnel may reach.
const MANAGEMENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 222, 1, 240)), 22);

/// The full traffic suite, no legacy mechanism in use, and no way to the management LAN.
async fn modern_suite(profile: &str) {
    split_suite(profile).await;
    assert_eq!(legacy_warnings(profile).await, []);
    let session = connect(profile).await;
    assert_unrouted(&session, MANAGEMENT).await;
    session.disconnect().await.expect("disconnect");
}

async fn rebinding(profile: &str) -> Session {
    tracing();
    let session = VpnClient::new()
        .connect_rebinding(config(profile), ConnectOptions::default())
        .await
        .unwrap_or_else(|e| panic!("connect {profile}: {e}"));
    assert_lan_traffic(&session, profile).await;
    session
}

/// The same session carries traffic again within `limit`.
async fn assert_recovers(session: &Session, limit: Duration) {
    let started = Instant::now();
    while tcp_echo(session, b"after\n").await.is_err() {
        assert!(
            started.elapsed() < limit,
            "no traffic after {limit:?}; state {:?}",
            session.state()
        );
        sleep(Duration::from_secs(1)).await;
    }
    println!("traffic again after {:?}", started.elapsed());
    assert_lan_traffic(session, "recovered").await;
    assert_eq!(session.state(), SessionState::Connected);
}

mod wireguard {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn idle_session_stays_up() {
        idle("wg", 45).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn split_tunnel_carries_traffic() {
        modern_suite("wg").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn preshared_key_carries_traffic() {
        modern_suite("wg-psk").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn wrong_preshared_key_and_unknown_key_are_refused() {
        refused(&["wg-wrong-psk", "wg-unknown-key"]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn two_peers_at_once() {
        let (a, b) = tokio::join!(connect("wg"), connect("wg-psk"));
        tokio::join!(assert_lan_traffic(&a, "a"), assert_lan_traffic(&b, "b"));
        a.disconnect().await.expect("disconnect a");
        assert_lan_traffic(&b, "b-after-a").await;
        b.disconnect().await.expect("disconnect b");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn survives_a_server_restart() {
        let session = rebinding("wg").await;
        lab("vpn-wireguard", "sudo systemctl restart wg-quick@wg-vpnrs");
        assert_recovers(&session, Duration::from_secs(60)).await;
        session.disconnect().await.expect("disconnect");
    }
}

#[cfg(feature = "openvpn")]
mod openvpn {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn idle_session_stays_up() {
        idle("ovpn-cert", 45).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn client_certificate_over_tls13_carries_traffic() {
        modern_suite("ovpn-cert").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn password_with_tls_crypt_carries_traffic() {
        modern_suite("ovpn-password").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn certificate_and_password_with_tls_auth_over_tls12_carry_traffic() {
        modern_suite("ovpn-tls12").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn bad_logins_and_unproven_servers_are_refused() {
        refused(&[
            "ovpn-wrong-password",
            "ovpn-rogue-client",
            "ovpn-expired-client",
            "ovpn-rogue-ca",
            "ovpn-wrong-name",
            "ovpn-no-tls-crypt",
        ])
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn survives_a_server_restart() {
        let session = rebinding("ovpn-password").await;
        lab(
            "vpn-openvpn",
            "sudo systemctl restart openvpn-server@vpnrs-password",
        );
        assert_recovers(&session, Duration::from_secs(120)).await;
        session.disconnect().await.expect("disconnect");
    }
}

#[cfg(feature = "ipsec")]
mod strongswan {
    use super::*;
    use vpn_client::LegacyMechanism;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn idle_session_stays_up() {
        idle("ike-tls-alice", 45).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn eap_mschapv2_carries_traffic() {
        modern_suite("ike-mschapv2").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn eap_tls_carries_traffic() {
        modern_suite("ike-tls-alice").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn pre_shared_key_carries_traffic_and_is_reported() {
        split_suite("ike-psk").await;
        assert_eq!(
            legacy_warnings("ike-psk").await,
            [LegacyMechanism::IkePresharedKey]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn bad_logins_and_unproven_gateways_are_refused() {
        refused(&[
            "ike-wrong-password",
            "ike-rogue-ca",
            "ike-wrong-id",
            "ike-tls-mallory",
            "ike-tls-expired",
            "ike-psk-wrong",
        ])
        .await;
    }

    /// The gateway replaces the ESP and then the IKE SA while echoes run.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn gateway_rekeys_do_not_disturb_traffic() {
        let session = connect("ike-mschapv2").await;
        for what in ["--child net", "--ike vpnrs-mschapv2", "--child net"] {
            lab(
                "vpn-strongswan",
                &format!("sudo swanctl --rekey {what} 2>/dev/null"),
            );
            for i in 0..10 {
                tcp_echo(&session, b"during a rekey\n")
                    .await
                    .unwrap_or_else(|e| panic!("echo {i} after {what}: {e}"));
                sleep(Duration::from_millis(300)).await;
            }
        }
        assert_lan_traffic(&session, "rekeyed").await;
        session.disconnect().await.expect("disconnect");
        let left = lab("vpn-strongswan", "sudo swanctl --list-sas 2>/dev/null");
        assert!(!left.contains("bob@vpnrs.test"), "the SA stayed: {left}");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn survives_a_deleted_sa_and_a_gateway_restart() {
        let session = rebinding("ike-mschapv2").await;
        lab(
            "vpn-strongswan",
            "sudo swanctl --terminate --ike vpnrs-mschapv2 2>/dev/null",
        );
        assert_recovers(&session, Duration::from_secs(60)).await;
        lab("vpn-strongswan", "sudo systemctl restart strongswan");
        assert_recovers(&session, Duration::from_secs(120)).await;
        session.disconnect().await.expect("disconnect");
    }
}

#[cfg(feature = "ipsec")]
mod libreswan {
    use super::*;
    use vpn_client::LegacyMechanism;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn pre_shared_key_carries_traffic_and_is_reported() {
        split_suite("libreswan-psk").await;
        assert_eq!(
            legacy_warnings("libreswan-psk").await,
            [LegacyMechanism::IkePresharedKey]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn wrong_pre_shared_key_is_refused() {
        refused(&["libreswan-psk-wrong"]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn survives_a_gateway_restart() {
        let session = rebinding("libreswan-psk").await;
        lab("vpn-libreswan", "sudo systemctl restart ipsec");
        assert_recovers(&session, Duration::from_secs(120)).await;
        session.disconnect().await.expect("disconnect");
    }
}

#[cfg(feature = "l2tp")]
mod l2tp {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn over_ikev2_carries_traffic() {
        split_suite("l2tp-ike2").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn over_ikev1_carries_traffic() {
        split_suite("l2tp-ike1").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn wrong_secrets_are_refused() {
        refused(&["l2tp-ike2-wrong-password", "l2tp-ike1-wrong-psk"]).await;
    }
}
